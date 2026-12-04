#[test]
fn restricted_channel_text_reaches_only_allowed_members() {
    let mut trio = three_connected_controllers();
    add_charlie(&mut trio);
    let conversation_id = trio.conversation_id;
    let alice_peer = trio.alice_identity.peer_id();
    let bob_peer = trio.bob_identity.peer_id();

    let channel_id = trio
        .alice
        .create_channel(conversation_id, "ops", vec![alice_peer, bob_peer])
        .expect("admin creates restricted channel");
    let metadata_label = format!(
        "all members see channel metadata; alice={:?} bob={:?} charlie={:?} errors=({:?}, {:?}, {:?})",
        trio.alice.active_info(),
        trio.bob.active_info(),
        trio.charlie.active_info(),
        trio.alice.last_error(),
        trio.bob.last_error(),
        trio.charlie.last_error()
    );
    wait_for(
        &metadata_label,
        || {
            trio.alice.poll();
            trio.bob.poll();
            trio.charlie.poll();
            [&trio.alice, &trio.bob, &trio.charlie]
                .iter()
                .all(|controller| {
                    controller.active_info().is_some_and(|info| {
                        info.channels.iter().any(|channel| {
                            channel.channel_id == channel_id
                                && channel.members.len() == 2
                                && channel.members.contains(&alice_peer)
                                && channel.members.contains(&bob_peer)
                        })
                    })
                })
        },
        Duration::from_secs(60),
    );
    wait_for(
        "allowed members acknowledge the channel group",
        || {
            trio.alice.poll();
            trio.bob.poll();
            trio.charlie.poll();
            [&trio.alice, &trio.bob].iter().all(|controller| {
                controller.active_info().is_some_and(|info| {
                    info.channels.iter().any(|channel| {
                        channel.channel_id == channel_id
                            && channel.policy_acknowledged
                            && channel.group_status == ChannelGroupStatus::DerivedReady
                    })
                })
            })
        },
        Duration::from_secs(60),
    );

    trio.alice
        .select_channel(conversation_id, channel_id)
        .expect("alice selects ops");
    trio.bob
        .select_channel(conversation_id, channel_id)
        .expect("bob selects ops");
    trio.charlie
        .select_channel(conversation_id, channel_id)
        .expect("charlie can view the channel entry");

    let secret = "restricted channel plaintext";
    let message_id = trio
        .alice
        .send_channel_text(bob_peer, channel_id, secret)
        .expect("send to allowed member only");
    wait_for(
        "allowed member receives restricted channel text",
        || {
            trio.alice.poll();
            trio.bob.poll();
            trio.charlie.poll();
            let delivered = trio.alice.active_messages().iter().any(|message| {
                message.message_id == message_id
                    && message.channel_id == channel_id
                    && message.delivery == Some(DeliveryState::Delivered)
            });
            let bob_received = trio.bob.active_messages().iter().any(|message| {
                message.channel_id == channel_id
                    && message.origin == MessageOrigin::Remote
                    && message.text == secret
            });
            delivered && bob_received
        },
        Duration::from_secs(60),
    );

    for _ in 0..30 {
        trio.alice.poll();
        trio.bob.poll();
        trio.charlie.poll();
        thread::sleep(Duration::from_millis(10));
    }
    assert!(
        trio.charlie
            .active_messages()
            .iter()
            .all(|message| message.text != secret),
        "excluded member must not receive channel ciphertext"
    );
    assert_eq!(trio.alice.last_error(), None);
    assert_eq!(trio.bob.last_error(), None);
    assert_eq!(trio.charlie.last_error(), None);
}

#[test]
fn setup_frames_carry_and_sign_transaction_ids_and_reject_v1() {
    let identity = Identity::generate().expect("identity");
    let conversation_id = [7u8; 16];
    let transaction_id = [8u8; 16];
    let envelope = SetupEnvelope::new(
        &identity,
        SetupMessage::WelcomeAck {
            conversation_id,
            transaction_id,
            accepted: true,
        },
    )
    .expect("signed ack");
    let mut bytes = envelope.to_bytes().expect("encoded ack");

    assert_eq!(&bytes[..4], b"MLS1");
    assert_eq!(&bytes[4..6], &SETUP_VERSION.to_le_bytes());
    assert_eq!(&bytes[6..8], &CIPHERSUITE_ID.to_le_bytes());
    assert_eq!(&bytes[8..24], &transaction_id);

    let decoded = SetupEnvelope::from_bytes(&bytes).expect("decoded ack");
    decoded
        .verify(&identity.peer_id())
        .expect("valid signature");

    bytes[8] ^= 1;
    let tampered = SetupEnvelope::from_bytes(&bytes).expect("decoded tampered ack");
    assert!(matches!(
        tampered.verify(&identity.peer_id()),
        Err(ChatError::InvalidSetup(_))
    ));

    bytes[8] ^= 1;
    bytes[4..6].copy_from_slice(&1u16.to_le_bytes());
    let legacy = SetupEnvelope::from_bytes(&bytes).expect_err("version 1 is rejected");
    assert!(legacy.to_string().contains("version 1"));
}

fn vault_controller(
    label: &str,
    identity: &Identity,
    directory: &Path,
    password: &str,
    create: bool,
    peers: &[&Identity],
) -> MessengerController {
    let vault = Vault::open(directory).expect("open vault");
    let storage = if create {
        vault
            .create("hardening-user", password, identity)
            .expect("create vault")
    } else {
        vault.unlock(password).expect("unlock vault")
    };
    if create {
        seed_verified_contacts(&storage, identity, peers);
    }
    MessengerController::start_with_control_log(identity, local_config(), storage)
        .unwrap_or_else(|error| panic!("{label}: {error:?}"))
}

fn connect_vault_peer(
    alice: &mut MessengerController,
    peer: &mut MessengerController,
    peer_identity: &Identity,
) -> String {
    wait_for(
        "peer has a listen address",
        || {
            peer.poll();
            !peer.listen_addresses().is_empty()
        },
        Duration::from_secs(10),
    );
    let address = peer
        .listen_addresses()
        .into_iter()
        .next()
        .expect("peer listen address");
    let target = format!("{address}/p2p/{}", peer_identity.peer_id());
    alice
        .connect(parse_address(&target).expect("valid target"))
        .expect("dial queued");

    let local_peer = alice.identity().peer_id();
    let remote_peer = peer_identity.peer_id();
    wait_for(
        "vault-backed controllers connected",
        || {
            alice.poll();
            peer.poll();
            let alice_ready = matches!(
                alice.connection_state(),
                ConnectionState::Connected { peers } if peers.contains(&remote_peer)
            );
            let peer_ready = matches!(
                peer.connection_state(),
                ConnectionState::Connected { peers } if peers.contains(&local_peer)
            );
            alice_ready && peer_ready
        },
        Duration::from_secs(10),
    );
    target
}

fn conversation_info(
    controller: &MessengerController,
    conversation_id: [u8; 16],
) -> ConversationInfo {
    controller
        .conversation_infos()
        .into_iter()
        .find(|info| info.conversation_id == conversation_id)
        .expect("restored conversation")
}

const PERSISTED_CONVERSATION_LABEL: &str = "p2p.app.conversation/v1";

fn assert_vault_has_metadata(directory: &Path, password: &str, conversation_id: [u8; 16],derived_group_id: [u8; 16],) {
    let vault = Vault::open(directory).expect("open vault for metadata check");
    let session = vault
        .unlock(password)
        .expect("unlock vault for metadata check");
    let mut actual = session.mls_group_ids().expect("list persisted groups");
let mut expected = vec![conversation_id, derived_group_id];
actual.sort_unstable();
expected.sort_unstable();

assert_eq!(
    actual, expected,
    "vault at {} must contain exactly the parent and hardening channel MLS groups",
    directory.display()
);
    assert!(
        session
            .load_mls_state(
                &conversation_id,
                PERSISTED_CONVERSATION_LABEL,
                PERSISTED_CONVERSATION_LABEL.as_bytes()
            )
            .expect("load persisted metadata")
            .is_some(),
        "vault must contain encrypted conversation metadata"
    );
}

fn assert_group_snapshot(
    info: &ConversationInfo,
    conversation_id: [u8; 16],
    epoch: u64,
    members: &[PeerId],
    channel_id: [u8; 16],
    channel_name: &str,
) {
    assert_eq!(info.conversation_id, conversation_id);
    assert_eq!(info.status, ConversationStatus::Joined);
    assert_eq!(info.pending_operation, None);
    assert_eq!(info.epoch, epoch, "MLS epoch must survive restart");
    assert_eq!(
        info.members.iter().copied().collect::<BTreeSet<_>>(),
        members.iter().copied().collect::<BTreeSet<_>>(),
        "group membership must survive restart"
    );
    let channel = info
        .channels
        .iter()
        .find(|channel| channel.channel_id == channel_id)
        .expect("channel must survive restart");
    assert_eq!(channel.name, channel_name);
    assert!(
        channel
            .members
            .iter()
            .all(|member| members.contains(member)),
        "restored channel policy must stay inside the restored member set"
    );
}

#[test]
fn vault_backed_group_operations_survive_controlled_restarts() {
    let alice_dir = tempfile::tempdir().expect("alice vault dir");
    let bob_dir = tempfile::tempdir().expect("bob vault dir");
    let charlie_dir = tempfile::tempdir().expect("charlie vault dir");
    let alice_identity = Identity::generate().expect("alice");
    let bob_identity = Identity::generate().expect("bob");
    let charlie_identity = Identity::generate().expect("charlie");
    let password = "group-hardening-password";

    let mut alice = vault_controller(
        "alice initial",
        &alice_identity,
        alice_dir.path(),
        password,
        true,
        &[&bob_identity, &charlie_identity],
    );
    let mut bob = vault_controller(
        "bob initial", &bob_identity, bob_dir.path(), password, true,
        &[&alice_identity, &charlie_identity],
    );
    let mut charlie = vault_controller(
        "charlie initial",
        &charlie_identity,
        charlie_dir.path(),
        password,
        true,
        &[&alice_identity, &bob_identity],
    );
    connect_vault_peer(&mut alice, &mut bob, &bob_identity);
    connect_vault_peer(&mut alice, &mut charlie, &charlie_identity);

    let alice_peer = alice_identity.peer_id();
    let bob_peer = bob_identity.peer_id();
    let charlie_peer = charlie_identity.peer_id();

    // Create: both sides persist the joined MLS group.
    let conversation_id = alice.start_conversation(bob_peer).expect("create group");
    wait_for_joined(&mut alice, &mut bob);

    // Add: the joiner consumes and deletes its KeyPackage in the same vault
    // transaction that persists the joined group.
    alice
        .add_member(conversation_id, charlie_peer)
        .expect("admin adds charlie");
    wait_for(
        "initial add completed",
        || {
            alice.poll();
            bob.poll();
            charlie.poll();
            [&alice, &bob, &charlie].iter().all(|controller| {
                controller.active_info().is_some_and(|info| {
                    info.status == ConversationStatus::Joined
                        && info.pending_operation.is_none()
                        && info.members.len() == 3
                })
            })
        },
        Duration::from_secs(60),
    );
    let after_add = alice.active_info().expect("alice after add").epoch;

    let channel_id = alice
        .create_channel(
            conversation_id,
            "hardening",
            vec![alice_peer, bob_peer, charlie_peer],
        )
        .expect("create channel");
        let mut previous_state = String::new();
    wait_for(
        "channel policy acknowledged by every member",
        || {
            alice.poll();
            bob.poll();
            charlie.poll();
            let mut state = Vec::new();
for (name, controller) in [("alice", &alice), ("bob", &bob), ("charlie", &charlie)] {
    let detail = match controller.active_info() {
        None => "no active conversation".to_owned(),
        Some(info) => match info.channels.iter().find(|ch| ch.channel_id == channel_id) {
            None => "channel missing".to_owned(),
            Some(ch) => format!(
                "name={:?} members={} derived_ready={} policy_ack={}",
                ch.name,
                ch.members.len(),
                ch.group_status == ChannelGroupStatus::DerivedReady,
                ch.policy_acknowledged,
            ),
        },
    };
    state.push(format!("{name}: {detail}"));
}

let state = state.join(" | ");
if state != previous_state {
    eprintln!("{state}");
    previous_state = state;
}
            let visible_to_all = [&alice, &bob, &charlie].iter().all(|controller| {
    controller.active_info().is_some_and(|info| {
        info.channels.iter().any(|channel| {
            channel.channel_id == channel_id
    && channel.name == "hardening"
    && channel.members.len() == 3
    && channel.group_status == ChannelGroupStatus::DerivedReady
        })
    })
});

let acknowledged_by_alice = alice.active_info().is_some_and(|info| {
    info.channels.iter().any(|channel| {
        channel.channel_id == channel_id && channel.policy_acknowledged
    })
});

visible_to_all && acknowledged_by_alice
        },
        Duration::from_secs(60),
    );

    // Restart every participant from encrypted provider state only.
    drop(alice);
    drop(bob);
    drop(charlie);
    let derived_group_id = p2p_groups::channel_group_id(conversation_id, channel_id);
for directory in [alice_dir.path(), bob_dir.path(), charlie_dir.path()] {
    assert_vault_has_metadata(directory, password, conversation_id, derived_group_id);
}
    let mut alice = vault_controller(
        "alice restart",
        &alice_identity,
        alice_dir.path(),
        password,
        false,
        &[],
    );
    let mut bob = vault_controller(
        "bob restart",
        &bob_identity,
        bob_dir.path(),
        password,
        false,
        &[],
    );
    let mut charlie = vault_controller(
        "charlie restart",
        &charlie_identity,
        charlie_dir.path(),
        password,
        false,
        &[],
    );
    connect_vault_peer(&mut alice, &mut bob, &bob_identity);
    connect_vault_peer(&mut alice, &mut charlie, &charlie_identity);

    for controller in [&alice, &bob, &charlie] {
        let info = conversation_info(controller, conversation_id);
        assert_group_snapshot(
            &info,
            conversation_id,
            after_add,
            &[alice_peer, bob_peer, charlie_peer],
            channel_id,
            "hardening",
        );
    }

    // Remove and Update: the admin's advanced epoch and pruned channel policy
    // must both be restored after another controlled restart.
    alice
        .remove_member(conversation_id, charlie_peer)
        .expect("admin removes charlie");
    wait_for(
        "remove acknowledged after restart",
        || {
            alice.poll();
            bob.poll();
            charlie.poll();
            let alice_info = alice.active_info();
            alice_info.as_ref().is_some_and(|info| {
                info.pending_operation.is_none()
                    && info.epoch > after_add
                    && !info.members.contains(&charlie_peer)
            }) && bob.active_info().is_some_and(|info| {
                info.pending_operation.is_none()
                    && info.epoch == alice_info.as_ref().map_or(0, |info| info.epoch)
                    && !info.members.contains(&charlie_peer)
            })
        },
        Duration::from_secs(60),
    );
    let after_remove = alice.active_info().expect("alice after remove").epoch;

    wait_for(
    "pending deliveries clear and admin starts key update",
    || {
        alice.poll();
        bob.poll();
        charlie.poll();

        match alice.update_member_key(conversation_id) {
            Ok(()) => true,
            Err(p2p_chat::ChatError::KeyRefreshDeliveryPending) => false,
            Err(err) => panic!("admin key update failed: {err:?}"),
        }
    },
    Duration::from_secs(60),
);
    wait_for(
        "update acknowledged after restart",
        || {
            alice.poll();
            bob.poll();
            let alice_info = alice.active_info();
            alice_info.as_ref().is_some_and(|info| {
                info.pending_operation.is_none() && info.epoch == after_remove + 1
            }) && bob.active_info().is_some_and(|info| {
                info.pending_operation.is_none()
                    && info.epoch == alice_info.as_ref().map_or(0, |info| info.epoch)
            })
        },
        Duration::from_secs(60),
    );
    let final_epoch = alice.active_info().expect("alice final").epoch;

    drop(alice);
    drop(bob);
    drop(charlie);
    let mut alice = vault_controller(
        "alice final restart",
        &alice_identity,
        alice_dir.path(),
        password,
        false,
        &[],
    );
    let mut bob = vault_controller(
        "bob final restart",
        &bob_identity,
        bob_dir.path(),
        password,
        false,
        &[],
    );
    connect_vault_peer(&mut alice, &mut bob, &bob_identity);
    for controller in [&alice, &bob] {
        let info = conversation_info(controller, conversation_id);
        assert_group_snapshot(
            &info,
            conversation_id,
            final_epoch,
            &[alice_peer, bob_peer],
            channel_id,
            "hardening",
        );
    }
}
