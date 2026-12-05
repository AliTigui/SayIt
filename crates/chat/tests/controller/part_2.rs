#[test]
fn configured_scanner_releases_only_after_validation_and_approval() {
    let directory = tempfile::tempdir().expect("temp file directory");
    let sentinel = b"CONTROLLER_RELEASE_PLAINTEXT_SENTINEL";
    let source = directory.path().join("report.txt");
    let cancel_source = directory.path().join("cancel.txt");
    fs::write(&source, sentinel).expect("source file");
    fs::write(&cancel_source, b"cancelled controller payload").expect("cancel source file");

    let alice_identity = Identity::generate().expect("alice identity");
    let bob_identity = Identity::generate().expect("bob identity");
    let file_config = FileConfig {
        quarantine_dir: directory.path().join("quarantine"),
        quarantine_deletion: QuarantineDeletionPolicy::Retain,
    };
    let security = SecurityConfig::default()
        .with_scanner(FixedScanner(ScanResult::CleanNoThreatDetected))
        .with_release_policy(ReleasePolicy::new(u64::MAX, vec!["txt".to_owned()]));

    let mut alice = start_file_controller(
        &alice_identity, &bob_identity, &directory.path().join("alice-controller-vault"),
        file_config.clone(), SecurityConfig::default(), p2p_chat::DEFAULT_FILE_TRANSFER_TIMEOUT,
    );
    let mut bob = start_file_controller(
        &bob_identity, &alice_identity, &directory.path().join("bob-controller-vault"),
        file_config, security, p2p_chat::DEFAULT_FILE_TRANSFER_TIMEOUT,
    );
    connect_controllers(&mut alice, &mut bob, &bob_identity);

    let alice_peer = alice_identity.peer_id();
    let bob_peer = bob_identity.peer_id();
    alice.start_conversation(bob_peer).expect("start MLS setup");
    wait_for_joined(&mut alice, &mut bob);

    let transfer_id = alice.send_file(bob_peer, &source).expect("offer file");
    wait_for(
        "both sides reach integrity verified",
        || {
            alice.poll();
            bob.poll();
            alice.file_transfers().into_iter().any(|info| {
                info.transfer_id == transfer_id && info.status == TransferStatus::IntegrityVerified
            }) && bob.file_transfers().into_iter().any(|info| {
                info.transfer_id == transfer_id && info.status == TransferStatus::IntegrityVerified
            })
        },
        Duration::from_secs(20),
    );

    let stale_scan = bob.file_scan_task(alice_peer).expect("prepare delayed scan");
    let scan = bob.file_scan_task(alice_peer).expect("prepare worker scan");
    let result = thread::spawn(scan).join().expect("scanner thread");
    assert_eq!(
        bob.apply_file_scan(result).expect("apply bound scan"),
        ScanStatus::CleanNoThreatDetected
    );
    let before_approval = bob
        .file_transfers()
        .into_iter()
        .find(|info| info.transfer_id == transfer_id)
        .expect("bob transfer info");
    assert_eq!(before_approval.approval, ReleaseApproval::Pending);
    assert_eq!(before_approval.format, Some(FileFormat::Text));
    assert!(bob.release_file(alice_peer).is_err());

    let released = bob
        .approve_and_release_file(alice_peer)
        .expect("approved in-memory release");
    assert_eq!(released.name(), "report.txt");
    assert_eq!(released.bytes(), sentinel.as_slice());
    assert!(!format!("{released:?}").contains(std::str::from_utf8(sentinel).expect("sentinel")));

    let bob_info = bob
        .file_transfers()
        .into_iter()
        .find(|info| info.transfer_id == transfer_id)
        .expect("bob transfer info");
    assert!(bob_info.released);
    assert_eq!(bob_info.scan, ScanStatus::CleanNoThreatDetected);
    assert_eq!(bob_info.approval, ReleaseApproval::Approved);
    let alice_info = alice
        .file_transfers()
        .into_iter()
        .find(|info| info.transfer_id == transfer_id)
        .expect("alice transfer info");
    assert!(!alice_info.released);
    assert_eq!(alice_info.scan, ScanStatus::Unavailable);
    assert_eq!(alice_info.approval, ReleaseApproval::NotApplicable);

    let cancel_transfer = alice
        .send_file(bob_peer, &cancel_source)
        .expect("offer cancel file");
    wait_for(
        "cancel transfer reaches integrity verified",
        || {
            alice.poll();
            bob.poll();
            bob.file_transfers().into_iter().any(|info| {
                info.transfer_id == cancel_transfer
                    && info.status == TransferStatus::IntegrityVerified
            })
        },
        Duration::from_secs(20),
    );
    assert_eq!(
        bob.apply_file_scan(stale_scan()).expect_err("old scan must not authorize the replacement transfer").to_string(),
        p2p_chat::ChatError::FileTransferMissing.to_string(),
    );
    assert_eq!(
        bob.scan_file(alice_peer).expect("scan cancel file"),
        ScanStatus::CleanNoThreatDetected
    );
    bob.cancel_file(alice_peer).expect("cancel release");
    let cancelled = bob
        .file_transfers()
        .into_iter()
        .find(|info| info.transfer_id == cancel_transfer)
        .expect("cancelled transfer info");
    assert_eq!(cancelled.approval, ReleaseApproval::Cancelled);
    assert!(!cancelled.released);
    assert!(bob.release_file(alice_peer).is_err());

    let transfer_dir = directory.path().join("quarantine").join(
        transfer_id
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect::<String>(),
    );
    let mut quarantine = Vec::new();
    for entry in fs::read_dir(transfer_dir).expect("quarantine transfer directory") {
        let path = entry.expect("quarantine entry").path();
        if path.is_file() {
            quarantine.extend(fs::read(path).expect("quarantine file"));
        }
    }
    assert!(
        !contains(&quarantine, sentinel),
        "quarantine contains plaintext file content after release"
    );
}

#[test]
fn released_file_is_stored_encrypted_and_quarantine_deleted_only_on_request() {
    let directory = tempfile::tempdir().expect("temp directory");
    let sentinel = b"ENCRYPTED_ATTACHMENT_STORE_SENTINEL_6142";
    let source = directory.path().join("attachment.txt");
    fs::write(&source, sentinel).expect("source file");

    let alice_identity = Identity::generate().expect("alice identity");
    let bob_identity = Identity::generate().expect("bob identity");
    let file_config = FileConfig {
        quarantine_dir: directory.path().join("quarantine"),
        quarantine_deletion: QuarantineDeletionPolicy::Explicit,
    };
    let security = SecurityConfig::default()
        .with_scanner(FixedScanner(ScanResult::CleanNoThreatDetected))
        .with_release_policy(ReleasePolicy::new(u64::MAX, vec!["txt".to_owned()]));

    let mut alice = start_file_controller(
        &alice_identity, &bob_identity, &directory.path().join("alice-controller-vault"),
        file_config.clone(), SecurityConfig::default(), p2p_chat::DEFAULT_FILE_TRANSFER_TIMEOUT,
    );
    let mut bob = start_file_controller(
        &bob_identity, &alice_identity, &directory.path().join("bob-controller-vault"),
        file_config, security, p2p_chat::DEFAULT_FILE_TRANSFER_TIMEOUT,
    );
    connect_controllers(&mut alice, &mut bob, &bob_identity);

    let alice_peer = alice_identity.peer_id();
    let bob_peer = bob_identity.peer_id();
    alice.start_conversation(bob_peer).expect("start MLS setup");
    wait_for_joined(&mut alice, &mut bob);

    let transfer_id = alice.send_file(bob_peer, &source).expect("offer file");
    wait_for(
        "attachment transfer reaches integrity verified",
        || {
            alice.poll();
            bob.poll();
            bob.file_transfers().into_iter().any(|info| {
                info.transfer_id == transfer_id && info.status == TransferStatus::IntegrityVerified
            })
        },
        Duration::from_secs(20),
    );
    assert_eq!(
        bob.scan_file(alice_peer).expect("scan attachment"),
        ScanStatus::CleanNoThreatDetected
    );
    let released = bob
        .approve_and_release_file(alice_peer)
        .expect("approved release");

    let vault = Vault::open(directory.path().join("vault")).expect("open vault");
    let session = vault
        .create("attachment-user", "attachment-password", &bob_identity)
        .expect("create vault");
    let attachment_id = session
        .store_attachment(
            released.name(),
            released.bytes(),
            released.plaintext_hash(),
            released.format_label(),
        )
        .expect("store encrypted attachment");
    let infos = session.attachment_infos().expect("attachment infos");
    assert_eq!(infos.len(), 1);
    assert_eq!(infos[0].id, attachment_id);
    assert_eq!(infos[0].name, "attachment.txt");
    assert_eq!(infos[0].size, sentinel.len() as u64);
    assert_eq!(infos[0].format.as_deref(), Some("TXT"));
    assert_eq!(
        session
            .read_attachment(&attachment_id)
            .expect("read encrypted attachment")
            .as_slice(),
        sentinel
    );

    let transfer_dir = directory.path().join("quarantine").join(
        transfer_id
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect::<String>(),
    );
    assert!(transfer_dir.is_dir());
    let before_delete = bob
        .file_transfers()
        .into_iter()
        .find(|info| info.transfer_id == transfer_id)
        .expect("transfer info");
    assert!(before_delete.released);
    assert!(!before_delete.quarantine_deleted);

    bob.delete_file_quarantine(alice_peer)
        .expect("explicit quarantine deletion");
    let after_delete = bob
        .file_transfers()
        .into_iter()
        .find(|info| info.transfer_id == transfer_id)
        .expect("transfer info after deletion");
    assert!(after_delete.quarantine_deleted);
    assert!(!transfer_dir.exists());
    assert!(bob.delete_file_quarantine(alice_peer).is_err());

    for path in every_file(&directory.path().join("vault")) {
        let bytes = fs::read(&path).expect("vault raw file");
        assert!(!contains(&bytes, sentinel), "vault blob contains plaintext");
        assert!(
            !contains(&bytes, b"attachment.txt"),
            "vault blob contains a plaintext filename"
        );
    }
    assert!(!format!("{released:?}").contains(std::str::from_utf8(sentinel).unwrap()));
}

struct Trio {
    alice_identity: Identity,
    bob_identity: Identity,
    charlie_identity: Identity,
    alice: MessengerController,
    bob: MessengerController,
    charlie: MessengerController,
    conversation_id: [u8; 16],
}

fn three_connected_controllers() -> Trio {
    let alice_identity = Identity::generate().expect("alice identity");
    let bob_identity = Identity::generate().expect("bob identity");
    let charlie_identity = Identity::generate().expect("charlie identity");
    let mut alice = start_pq_controller(
        &alice_identity, local_config(), &[&bob_identity, &charlie_identity],
    );
    let mut bob = start_pq_controller(
        &bob_identity, local_config(), &[&alice_identity, &charlie_identity],
    );
    let mut charlie = start_pq_controller(
        &charlie_identity, local_config(), &[&alice_identity, &bob_identity],
    );
    connect_controllers(&mut alice, &mut bob, &bob_identity);

    wait_for(
        "charlie listening",
        || {
            charlie.poll();
            matches!(
                charlie.connection_state(),
                ConnectionState::Listening { addresses } if !addresses.is_empty()
            )
        },
        Duration::from_secs(10),
    );
    let address = charlie
        .listen_addresses()
        .into_iter()
        .next()
        .expect("charlie listen address");
    let target = format!("{address}/p2p/{}", charlie_identity.peer_id());
    alice
        .connect(parse_address(&target).expect("valid charlie target"))
        .expect("charlie dial queued");
    wait_for(
        "alice connected to charlie",
        || {
            alice.poll();
            charlie.poll();
            matches!(
                alice.connection_state(),
                ConnectionState::Connected { peers } if peers.len() == 2
            ) && matches!(
                charlie.connection_state(),
                ConnectionState::Connected { peers } if peers.len() == 1
            )
        },
        Duration::from_secs(10),
    );

    let conversation_id = alice
        .start_conversation(bob_identity.peer_id())
        .expect("start MLS setup");
    wait_for_joined(&mut alice, &mut bob);

    Trio {
        alice_identity,
        bob_identity,
        charlie_identity,
        alice,
        bob,
        charlie,
        conversation_id,
    }
}

fn wait_for_add_completion(trio: &mut Trio) {
    let label = format!(
        "add operation acknowledged; alice={:?} bob={:?} charlie={:?} errors=({:?}, {:?}, {:?})",
        trio.alice.active_info(),
        trio.bob.active_info(),
        trio.charlie.active_info(),
        trio.alice.last_error(),
        trio.bob.last_error(),
        trio.charlie.last_error()
    );
    wait_for(
        &label,
        || {
            trio.alice.poll();
            trio.bob.poll();
            trio.charlie.poll();
            let alice = trio.alice.active_info();
            let bob = trio.bob.active_info();
            let charlie = trio.charlie.active_info();
            alice.as_ref().is_some_and(|info| {
                info.pending_operation.is_none()
                    && info.members.len() == 3
                    && info.epoch == bob.as_ref().map_or(0, |info| info.epoch)
                    && info.epoch == charlie.as_ref().map_or(0, |info| info.epoch)
            }) && bob.as_ref().is_some_and(|info| {
                info.pending_operation.is_none()
                    && info.members.len() == 3
                    && info.status == ConversationStatus::Joined
            }) && charlie.as_ref().is_some_and(|info| {
                info.pending_operation.is_none()
                    && info.members.len() == 3
                    && info.status == ConversationStatus::Joined
            })
        },
        Duration::from_secs(15),
    );
    assert_eq!(trio.alice.last_error(), None);
    assert_eq!(trio.bob.last_error(), None);
    assert_eq!(trio.charlie.last_error(), None);
}

fn add_charlie(trio: &mut Trio) {
    trio.alice
        .add_member(trio.conversation_id, trio.charlie_identity.peer_id())
        .expect("admin adds charlie");
    wait_for_add_completion(trio);
}

#[test]
fn admin_adds_member_and_group_text_waits_for_every_receipt() {
    let mut trio = three_connected_controllers();
    let alice_peer = trio.alice_identity.peer_id();
    let bob_peer = trio.bob_identity.peer_id();
    let charlie_peer = trio.charlie_identity.peer_id();

    assert!(matches!(
        trio.bob.remove_member(trio.conversation_id, charlie_peer),
        Err(ChatError::NotAdmin)
    ));
    trio.alice
        .add_member(trio.conversation_id, charlie_peer)
        .expect("admin starts add");
    wait_for_add_completion(&mut trio);

    for info in [
        trio.alice.active_info().expect("alice active"),
        trio.bob.active_info().expect("bob active"),
        trio.charlie.active_info().expect("charlie active"),
    ] {
        assert_eq!(info.admin, alice_peer);
        assert_eq!(info.members.len(), 3);
        assert_eq!(info.pending_operation, None);
    }

    let secret = "MLS text reaches both group members";
    let message_id = trio
        .alice
        .send_text(bob_peer, secret)
        .expect("broadcast text");
    wait_for(
        "broadcast delivered after all receipts",
        || {
            trio.alice.poll();
            trio.bob.poll();
            trio.charlie.poll();
            let alice_delivered = trio.alice.active_messages().iter().any(|message| {
                message.message_id == message_id
                    && message.origin == MessageOrigin::Local
                    && message.delivery == Some(DeliveryState::Delivered)
            });
            let bob_received =
                trio.bob.active_messages().iter().any(|message| {
                    message.origin == MessageOrigin::Remote && message.text == secret
                });
            let charlie_received =
                trio.charlie.active_messages().iter().any(|message| {
                    message.origin == MessageOrigin::Remote && message.text == secret
                });
            alice_delivered && bob_received && charlie_received
        },
        Duration::from_secs(15),
    );
    assert_eq!(trio.alice.last_error(), None);
    assert_eq!(trio.bob.last_error(), None);
    assert_eq!(trio.charlie.last_error(), None);
}

#[test]
fn admin_removes_member_and_removed_member_cannot_read_new_epoch() {
    let mut trio = three_connected_controllers();
    add_charlie(&mut trio);

    let bob_peer = trio.bob_identity.peer_id();
    let charlie_peer = trio.charlie_identity.peer_id();
    let old_epoch = trio
        .charlie
        .active_info()
        .expect("charlie before removal")
        .epoch;

    trio.alice
        .remove_member(trio.conversation_id, charlie_peer)
        .expect("admin removes charlie");
    assert_eq!(
        trio.alice
            .active_info()
            .expect("alice active")
            .pending_operation,
        Some(GroupOperation::Remove)
    );
    wait_for(
        "remove operation acknowledged",
        || {
            trio.alice.poll();
            trio.bob.poll();
            trio.charlie.poll();
            let alice = trio.alice.active_info();
            let bob = trio.bob.active_info();
            alice.as_ref().is_some_and(|info| {
                info.pending_operation.is_none()
                    && info.epoch > old_epoch
                    && !info.members.contains(&charlie_peer)
            }) && bob.as_ref().is_some_and(|info| {
                info.pending_operation.is_none()
                    && info.epoch == alice.as_ref().map_or(0, |info| info.epoch)
                    && !info.members.contains(&charlie_peer)
            })
        },
        Duration::from_secs(15),
    );

    assert_eq!(
        trio.charlie
            .active_info()
            .expect("charlie after removal")
            .epoch,
        old_epoch,
        "removed member must stay on the excluded epoch"
    );

    let fresh = "plaintext for remaining members only";
    trio.alice
        .send_text(bob_peer, fresh)
        .expect("send after removal");
    wait_for(
        "remaining member receives new-epoch text",
        || {
            trio.alice.poll();
            trio.bob.poll();
            trio.charlie.poll();
            trio.bob
                .active_messages()
                .iter()
                .any(|message| message.origin == MessageOrigin::Remote && message.text == fresh)
        },
        Duration::from_secs(10),
    );

    let stale = "plaintext from the excluded epoch";
    trio.charlie
        .send_text(bob_peer, stale)
        .expect("removed member can only compose on its old epoch");
    for _ in 0..50 {
        trio.alice.poll();
        trio.bob.poll();
        trio.charlie.poll();
        thread::sleep(Duration::from_millis(10));
    }
    assert!(
        !trio
            .bob
            .active_messages()
            .iter()
            .any(|message| message.text == stale),
        "old-epoch ciphertext must not decrypt in the new epoch"
    );
}

#[test]
fn admin_key_update_is_acknowledged_by_every_member() {
    let mut trio = three_connected_controllers();
    add_charlie(&mut trio);

    let before = trio.alice.active_info().expect("alice before update").epoch;
    trio.alice
        .update_member_key(trio.conversation_id)
        .expect("admin starts key update");
    assert_eq!(
        trio.alice
            .active_info()
            .expect("alice active")
            .pending_operation,
        Some(GroupOperation::Update)
    );
    wait_for(
        "update operation acknowledged",
        || {
            trio.alice.poll();
            trio.bob.poll();
            trio.charlie.poll();
            let alice = trio.alice.active_info();
            alice.as_ref().is_some_and(|info| {
                info.pending_operation.is_none()
                    && info.epoch == before + 1
                    && info.members.len() == 3
            }) && [&trio.bob, &trio.charlie].iter().all(|controller| {
                controller.active_info().is_some_and(|info| {
                    info.pending_operation.is_none()
                        && info.epoch == before + 1
                        && info.members.len() == 3
                        && info.status == ConversationStatus::Joined
                })
            })
        },
        Duration::from_secs(15),
    );
    assert_eq!(trio.alice.last_error(), None);
    assert_eq!(trio.bob.last_error(), None);
    assert_eq!(trio.charlie.last_error(), None);
}

#[test]
fn non_admin_cannot_start_group_operations() {
    let mut trio = three_connected_controllers();
    let charlie_peer = trio.charlie_identity.peer_id();

    // `add_member` requires a direct connection to the candidate, so this
    // denial is checked with operations that have no extra transport precondition.
    assert!(matches!(
        trio.bob.remove_member(trio.conversation_id, charlie_peer),
        Err(ChatError::NotAdmin)
    ));
    assert!(matches!(
        trio.bob.update_member_key(trio.conversation_id),
        Err(ChatError::NotAdmin)
    ));
}

#[test]
fn channels_are_logical_partitions_inside_one_mls_group() {
    let (alice_identity, bob_identity, mut alice, mut bob, _bob_target) = connected_controllers();
    let alice_peer = alice_identity.peer_id();
    let bob_peer = bob_identity.peer_id();

    alice.start_conversation(bob_peer).expect("start MLS setup");
    wait_for_joined(&mut alice, &mut bob);

    let conversation_id = alice.active_info().expect("alice active").conversation_id;
    for controller in [&alice, &bob] {
        let info = controller.active_info().expect("joined info");
        assert_eq!(info.channels.len(), 1);
        assert_eq!(info.channels[0].channel_id, DEFAULT_CHANNEL_ID);
        assert_eq!(info.channels[0].name, "general");
        assert_eq!(info.active_channel, Some(DEFAULT_CHANNEL_ID));
    }

    let channel_id = alice
        .create_channel(conversation_id, "ops", vec![alice_peer, bob_peer])
        .expect("admin creates channel");
    assert_ne!(channel_id, DEFAULT_CHANNEL_ID);

    wait_for(
        "bob receives signed channel metadata",
        || {
            alice.poll();
            bob.poll();
            bob.active_info().is_some_and(|info| {
                info.channels.iter().any(|channel| {
                    channel.channel_id == channel_id
                        && channel.name == "ops"
                        && channel.revision == 1
                        && channel.members.len() == 2
                })
            })
        },
        Duration::from_secs(10),
    );
    wait_for(
        "channel policy receipt is acknowledged",
        || {
            alice.poll();
            bob.poll();
            alice
                .active_info()
                .and_then(|info| {
                    info.channels
                        .into_iter()
                        .find(|channel| channel.channel_id == channel_id)
                })
                .is_some_and(|channel| {
                    channel.policy_acknowledged
                        && channel.group_status == ChannelGroupStatus::DerivedReady
                })
        },
        Duration::from_secs(10),
    );

    alice
        .select_channel(conversation_id, channel_id)
        .expect("alice selects ops");
    bob.select_channel(conversation_id, channel_id)
        .expect("bob selects ops");
    assert_eq!(
        alice.active_info().unwrap().active_channel,
        Some(channel_id)
    );
    assert_eq!(bob.active_info().unwrap().active_channel, Some(channel_id));

    let secret = "channel-only plaintext";
    let message_id = alice
        .send_channel_text(bob_peer, channel_id, secret)
        .expect("send channel text");
    wait_for(
        "channel text delivered and decrypted",
        || {
            alice.poll();
            bob.poll();
            let delivered = alice.active_messages().iter().any(|message| {
                message.message_id == message_id
                    && message.channel_id == channel_id
                    && message.delivery == Some(DeliveryState::Delivered)
            });
            let received = bob.active_messages().iter().any(|message| {
                message.channel_id == channel_id
                    && message.origin == MessageOrigin::Remote
                    && message.text == secret
            });
            delivered && received
        },
        Duration::from_secs(10),
    );

    alice
        .select_channel(conversation_id, DEFAULT_CHANNEL_ID)
        .expect("return to general");
    assert!(
        alice
            .active_messages()
            .iter()
            .all(|message| message.channel_id == DEFAULT_CHANNEL_ID && message.text != secret)
    );
    assert_eq!(alice.last_error(), None);
    assert_eq!(bob.last_error(), None);
}

#[test]
fn channel_policy_is_admin_only_and_membership_is_enforced() {
    let (alice_identity, bob_identity, mut alice, mut bob, _bob_target) = connected_controllers();
    let alice_peer = alice_identity.peer_id();
    let bob_peer = bob_identity.peer_id();

    alice.start_conversation(bob_peer).expect("start MLS setup");
    wait_for_joined(&mut alice, &mut bob);
    let conversation_id = alice.active_info().expect("alice active").conversation_id;

    assert!(matches!(
        bob.create_channel(conversation_id, "ops", vec![bob_peer]),
        Err(ChatError::NotAdmin)
    ));
    assert!(matches!(
        bob.rename_channel(conversation_id, DEFAULT_CHANNEL_ID, "ops"),
        Err(ChatError::NotAdmin)
    ));
    assert!(matches!(
        bob.set_channel_members(conversation_id, DEFAULT_CHANNEL_ID, vec![bob_peer]),
        Err(ChatError::NotAdmin)
    ));

    let channel_id = alice
        .create_channel(conversation_id, "ops", vec![alice_peer, bob_peer])
        .expect("admin creates channel");
    wait_for(
        "bob sees channel before policy change",
        || {
            alice.poll();
            bob.poll();
            bob.active_info().is_some_and(|info| {
                info.channels
                    .iter()
                    .any(|channel| channel.channel_id == channel_id)
            })
        },
        Duration::from_secs(10),
    );

    alice
        .set_channel_members(conversation_id, channel_id, vec![alice_peer])
        .expect("admin restricts channel");
    wait_for(
        "bob sees restricted channel",
        || {
            alice.poll();
            bob.poll();
            bob.active_info().is_some_and(|info| {
                info.channels.iter().any(|channel| {
                    channel.channel_id == channel_id
                        && channel.revision == 2
                        && channel.members == vec![alice_peer]
                })
            })
        },
        Duration::from_secs(10),
    );

    assert!(matches!(
        bob.send_channel_text(alice_peer, channel_id, "blocked local"),
        Err(ChatError::NotChannelMember)
    ));
    assert!(matches!(
        alice.send_channel_text(bob_peer, channel_id, "blocked peer"),
        Err(ChatError::NotChannelMember)
    ));
    assert!(matches!(
        alice.select_channel(conversation_id, [1; 16]),
        Err(ChatError::ChannelNotFound)
    ));

    alice
        .set_channel_members(conversation_id, channel_id, vec![alice_peer, bob_peer])
        .expect("admin restores channel membership");
    wait_for(
        "bob sees restored channel",
        || {
            alice.poll();
            bob.poll();
            bob.active_info().is_some_and(|info| {
                info.channels.iter().any(|channel| {
                    channel.channel_id == channel_id
                        && channel.revision == 3
                        && channel.members.len() == 2
                })
            })
        },
        Duration::from_secs(10),
    );
    wait_for(
        "restored channel group is acknowledged",
        || {
            alice.poll();
            bob.poll();
            [&alice, &bob].iter().all(|controller| {
                controller.active_info().is_some_and(|info| {
                    info.channels.iter().any(|channel| {
                        channel.channel_id == channel_id
                            && channel.policy_acknowledged
                            && channel.group_status == ChannelGroupStatus::DerivedReady
                    })
                })
            })
        },
        Duration::from_secs(10),
    );
    alice
        .select_channel(conversation_id, channel_id)
        .expect("alice selects ops");
    bob.select_channel(conversation_id, channel_id)
        .expect("bob selects ops");

    let message_id = alice
        .send_channel_text(bob_peer, channel_id, "allowed now")
        .expect("send after restore");
    wait_for(
        "restored channel delivers text",
        || {
            alice.poll();
            bob.poll();
            alice.active_messages().iter().any(|message| {
                message.message_id == message_id
                    && message.delivery == Some(DeliveryState::Delivered)
            }) && bob
                .active_messages()
                .iter()
                .any(|message| message.text == "allowed now")
        },
        Duration::from_secs(10),
    );
    assert_eq!(alice.last_error(), None);
    assert_eq!(bob.last_error(), None);
}
