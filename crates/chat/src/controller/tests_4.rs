fn joined_state(identity: &Identity, peer: PeerId, admin: PeerId) -> ConversationState {
    let conversation = MlsConversation::new(identity).expect("MLS conversation");
    ConversationState::new(
        conversation,
        admin,
        BTreeSet::from([identity.peer_id(), peer]),
    )
}

#[test]
fn duplicate_key_package_requests_cannot_replace_a_pending_transaction() {
    let (_local, mut controller) = test_controller();
    let peer = Identity::generate().expect("peer");
    let other_peer = Identity::generate().expect("other peer");
    let conversation_id = [31u8; 16];
    let first = [32u8; 16];
    let second = [33u8; 16];

    let first_outcome = controller
        .process_setup_request(
            peer.peer_id(),
            signed(
                &peer,
                SetupMessage::KeyPackageRequest {
                    conversation_id,
                    transaction_id: first,
                },
            ),
        )
        .expect("first request");
    let first_key_package = match first_outcome.response.expect("response") {
        SetupMessage::KeyPackageResponse {
            transaction_id,
            key_package,
            ..
        } => {
            assert_eq!(transaction_id, first);
            key_package
        }
        _ => panic!("unexpected response type"),
    };
    assert_eq!(controller.pending_key_packages.len(), 1);
    assert_eq!(
        controller
            .pending_key_packages
            .get(&(conversation_id, first))
            .map(|pending| pending.peer),
        Some(peer.peer_id())
    );

    let conflicting = signed(
        &peer,
        SetupMessage::KeyPackageRequest {
            conversation_id,
            transaction_id: second,
        },
    );
    assert!(matches!(
        controller.process_setup_request(peer.peer_id(), conflicting),
        Err(ChatError::InvalidSetup(_))
    ));
    let from_other_peer = signed(
        &other_peer,
        SetupMessage::KeyPackageRequest {
            conversation_id,
            transaction_id: second,
        },
    );
    assert!(matches!(
        controller.process_setup_request(other_peer.peer_id(), from_other_peer),
        Err(ChatError::InvalidSetup(_))
    ));
    let wrong_kind = signed(
        &peer,
        SetupMessage::GroupJoinRequest {
            conversation_id,
            transaction_id: first,
        },
    );
    assert!(matches!(
        controller.process_setup_request(peer.peer_id(), wrong_kind),
        Err(ChatError::InvalidSetup(_))
    ));
    assert_eq!(controller.pending_key_packages.len(), 1);
    assert!(
        controller
            .pending_key_packages
            .contains_key(&(conversation_id, first))
    );
    assert!(
        !controller
            .pending_key_packages
            .contains_key(&(conversation_id, second))
    );

    let duplicate = signed(
        &peer,
        SetupMessage::KeyPackageRequest {
            conversation_id,
            transaction_id: first,
        },
    );
    let duplicate_outcome = controller
        .process_setup_request(peer.peer_id(), duplicate)
        .expect("idempotent duplicate request");
    match duplicate_outcome.response.expect("response") {
        SetupMessage::KeyPackageResponse {
            transaction_id,
            key_package,
            ..
        } => {
            assert_eq!(transaction_id, first);
            assert_eq!(key_package, first_key_package);
        }
        _ => panic!("unexpected duplicate response type"),
    }
    assert_eq!(controller.pending_key_packages.len(), 1);
    assert_eq!(
        controller
            .pending_key_packages
            .get(&(conversation_id, first))
            .map(|pending| pending.response_bytes.clone()),
        Some(first_key_package)
    );
}

#[test]
fn stale_welcome_acknowledgements_are_rejected() {
    let (identity, mut controller) = test_controller();
    let peer = Identity::generate().expect("peer");
    let conversation_id = [34u8; 16];
    let current = [35u8; 16];
    let stale = [36u8; 16];
    let mut state = joined_state(&identity, peer.peer_id(), identity.peer_id());
    state.status = ConversationStatus::WelcomeSent;
    controller.conversations.insert(conversation_id, state);

    let outgoing = OutgoingSetup {
        conversation_id,
        transaction_id: current,
        kind: OutgoingSetupKind::Welcome,
        scope: None,
    };
    let stale_frame = signed(
        &peer,
        SetupMessage::WelcomeAck {
            conversation_id,
            transaction_id: stale,
            accepted: true,
        },
    );
    assert!(matches!(
        controller.process_setup_response(peer.peer_id(), stale_frame, Some(outgoing.clone())),
        Err(ChatError::InvalidSetup(_))
    ));
    assert_eq!(
        controller.conversations[&conversation_id].status,
        ConversationStatus::WelcomeSent
    );

    let wrong_conversation = signed(
        &peer,
        SetupMessage::WelcomeAck {
            conversation_id: [37u8; 16],
            transaction_id: current,
            accepted: true,
        },
    );
    assert!(matches!(
        controller.process_setup_response(
            peer.peer_id(),
            wrong_conversation,
            Some(outgoing.clone())
        ),
        Err(ChatError::InvalidSetup(_))
    ));
    assert_eq!(
        controller.conversations[&conversation_id].status,
        ConversationStatus::WelcomeSent
    );

    let valid = signed(
        &peer,
        SetupMessage::WelcomeAck {
            conversation_id,
            transaction_id: current,
            accepted: true,
        },
    );
    controller
        .process_setup_response(peer.peer_id(), valid, Some(outgoing))
        .expect("valid welcome ack");
    assert_eq!(
        controller.conversations[&conversation_id].status,
        ConversationStatus::Joined
    );

    let duplicate = signed(
        &peer,
        SetupMessage::WelcomeAck {
            conversation_id,
            transaction_id: current,
            accepted: true,
        },
    );
    assert!(
        controller
            .process_setup_response(peer.peer_id(), duplicate, None)
            .is_err()
    );
    assert_eq!(
        controller.conversations[&conversation_id].status,
        ConversationStatus::Joined
    );
}

#[test]
fn stale_group_commit_and_welcome_acks_are_rejected() {
    let (identity, mut controller) = test_controller();
    let member = Identity::generate().expect("member");
    let conversation_id = [38u8; 16];
    let current = [39u8; 16];
    let stale = [40u8; 16];
    let mut state = joined_state(&identity, member.peer_id(), identity.peer_id());
    state.pending_operation = Some(PendingOperation {
        transaction_id: current,
        operation: GroupOperation::Add,
        target: Some(member.peer_id()),
        commit: vec![1, 2, 3],
        awaited: BTreeMap::from([(member.peer_id(), false)]),
        welcome_target: Some(member.peer_id()),
        welcome: Some(vec![9]),
        welcome_acked: false,
    });
    controller.conversations.insert(conversation_id, state);
    let welcome_request = GroupRequest {
        conversation_id,
        channel_scope: None,
        transaction_id: current,
        peer: member.peer_id(),
        operation: GroupOperation::Add,
        kind: GroupRequestKind::Welcome,
    };
    let commit_request = GroupRequest {
        conversation_id,
        channel_scope: None,
        transaction_id: current,
        peer: member.peer_id(),
        operation: GroupOperation::Add,
        kind: GroupRequestKind::Commit,
    };

    let stale_welcome_ack = signed(
        &member,
        SetupMessage::GroupWelcomeAck {
            conversation_id,
            transaction_id: stale,
            accepted: true,
        },
    );
    assert!(matches!(
        controller.handle_group_ack(member.peer_id(), stale_welcome_ack.message, welcome_request),
        Err(ChatError::InvalidSetup(_))
    ));
    let stale_commit_ack = signed(
        &member,
        SetupMessage::GroupCommitAck {
            conversation_id,
            transaction_id: stale,
            operation: GroupOperation::Add,
            accepted: true,
        },
    );
    assert!(matches!(
        controller.handle_group_ack(member.peer_id(), stale_commit_ack.message, commit_request),
        Err(ChatError::InvalidSetup(_))
    ));
    let cross_conversation = signed(
        &member,
        SetupMessage::GroupCommitAck {
            conversation_id: [41u8; 16],
            transaction_id: current,
            operation: GroupOperation::Add,
            accepted: true,
        },
    );
    assert!(matches!(
        controller.handle_group_ack(member.peer_id(), cross_conversation.message, commit_request),
        Err(ChatError::InvalidSetup(_))
    ));
    let operation = controller.conversations[&conversation_id]
        .pending_operation
        .as_ref()
        .expect("pending operation");
    assert!(!operation.welcome_acked);
    assert_eq!(operation.awaited.get(&member.peer_id()), Some(&false));

    let valid_welcome_ack = signed(
        &member,
        SetupMessage::GroupWelcomeAck {
            conversation_id,
            transaction_id: current,
            accepted: true,
        },
    );
    controller
        .handle_group_ack(member.peer_id(), valid_welcome_ack.message, welcome_request)
        .expect("valid welcome ack");
    let valid_commit_ack = signed(
        &member,
        SetupMessage::GroupCommitAck {
            conversation_id,
            transaction_id: current,
            operation: GroupOperation::Add,
            accepted: true,
        },
    );
    controller
        .handle_group_ack(member.peer_id(), valid_commit_ack.message, commit_request)
        .expect("valid commit ack");
    assert!(
        controller.conversations[&conversation_id]
            .pending_operation
            .is_none()
    );
}

#[test]
fn cross_conversation_and_transaction_substitution_is_rejected() {
    let (identity, mut controller) = test_controller();
    let admin = Identity::generate().expect("admin");
    let conversation_id = [42u8; 16];
    let other_conversation = [43u8; 16];
    let transaction_id = [44u8; 16];
    let other_transaction = [45u8; 16];

    let key_package = MlsConversation::key_package(&identity).expect("key package");
    controller.pending_key_packages.insert(
        (conversation_id, transaction_id),
        PendingKeyPackage {
            peer: admin.peer_id(),
            kind: PendingKeyPackageKind::GroupJoin,
            key_package,
            response_bytes: b"key package bytes".to_vec(),
        },
    );
    let wrong_conversation = signed(
        &admin,
        SetupMessage::GroupWelcome {
            conversation_id: other_conversation,
            transaction_id,
            welcome: b"welcome".to_vec(),
        },
    );
    assert!(matches!(
        controller.process_setup_request(admin.peer_id(), wrong_conversation),
        Err(ChatError::PendingKeyPackageMissing)
    ));
    let wrong_transaction = signed(
        &admin,
        SetupMessage::GroupWelcome {
            conversation_id,
            transaction_id: other_transaction,
            welcome: b"welcome".to_vec(),
        },
    );
    assert!(matches!(
        controller.process_setup_request(admin.peer_id(), wrong_transaction),
        Err(ChatError::PendingKeyPackageMissing)
    ));
    let wrong_welcome_kind = signed(
        &admin,
        SetupMessage::Welcome {
            conversation_id,
            transaction_id,
            welcome: b"welcome".to_vec(),
        },
    );
    assert!(matches!(
        controller.process_setup_request(admin.peer_id(), wrong_welcome_kind),
        Err(ChatError::InvalidSetup(_))
    ));
    assert_eq!(controller.pending_key_packages.len(), 1);
    assert!(
        controller
            .pending_key_packages
            .contains_key(&(conversation_id, transaction_id))
    );

    let mut state = joined_state(&identity, admin.peer_id(), admin.peer_id());
    state.pending_operation = Some(PendingOperation {
        transaction_id,
        operation: GroupOperation::Update,
        target: None,
        commit: vec![1, 2, 3],
        awaited: BTreeMap::from([(admin.peer_id(), false)]),
        welcome_target: None,
        welcome: None,
        welcome_acked: true,
    });
    controller.conversations.insert(conversation_id, state);
    let substituted_commit = signed(
        &admin,
        SetupMessage::GroupCommit {
            conversation_id,
            transaction_id: other_transaction,
            operation: GroupOperation::Update,
            target: None,
            commit: b"substituted commit".to_vec(),
        },
    );
    assert!(matches!(
        controller.process_setup_request(admin.peer_id(), substituted_commit),
        Err(ChatError::InvalidSetup(
            "group commit transaction does not match pending operation"
        ))
    ));
    assert!(controller.applied_commits.is_empty());
    let operation = controller.conversations[&conversation_id]
        .pending_operation
        .as_ref()
        .expect("pending operation");
    assert_eq!(operation.transaction_id, transaction_id);
    assert_eq!(operation.awaited.get(&admin.peer_id()), Some(&false));
}

/// A vault with one joined parent conversation and one ready derived
/// channel group, plus one queued ciphertext and its outstanding receipt.
struct ChannelVaultFixture {
    identity: Identity,
    peer: Identity,
    vault: Vault,
    parent: [u8; 16],
    channel: [u8; 16],
    group_id: [u8; 16],
    message_id: [u8; 16],
    peer_parent: MlsConversation,
    peer_group: MlsChannelGroup,
}

fn ready_channel_vault(directory: &Path, secret: &str) -> ChannelVaultFixture {
    let identity = Identity::generate().expect("local identity");
    let peer = Identity::generate().expect("channel peer");
    let vault = Vault::open(directory).expect("vault");
    let session = vault
        .create("phase4", "phase4-password", &identity)
        .expect("vault session");
    seed_dummy_pq_pin(&session, &identity);
    let parent = [0x91u8; 16];
    let channel = [0x92u8; 16];
    let binding = ChannelGroupBinding::new(parent, channel);
    let group_id = binding.group_id();

    let mut admin_parent = MlsConversation::create_with_storage(
        &identity,
        parent,
        session.try_clone().expect("clone session"),
    )
    .expect("vault-backed parent group");
    let parent_package = MlsConversation::key_package(&peer).expect("peer parent key package");
    let (parent_welcome, _parent_commit) = admin_parent
        .add_member_parts(
            parent_package.bytes(),
            peer.peer_id(),
            &mls_public_key(&peer),
        )
        .expect("admin adds peer to parent");
    let peer_parent = MlsConversation::join(&peer, parent, parent_package, &parent_welcome)
        .expect("peer joins parent");
    let members = BTreeSet::from([identity.peer_id(), peer.peer_id()]);

    let mut admin_group = MlsChannelGroup::create_with_storage(
        &identity,
        binding,
        session.try_clone().expect("clone session"),
    )
    .expect("vault-backed channel group");
    let channel_package =
        MlsChannelGroup::key_package(&peer, binding).expect("peer channel key package");
    let (welcome, _commit) = admin_group
        .add_member_parts(&channel_package, peer.peer_id(), &mls_public_key(&peer))
        .expect("admin adds peer to channel group");
    let peer_group = MlsChannelGroup::join(&peer, binding, channel_package, &welcome)
        .expect("peer joins channel group");

    let frame = ChannelFrame::text(channel, 1, secret).expect("channel text frame");
    let (envelope, message_id) = admin_group
        .compose_v4(
            &identity,
            MessageKind::Channel,
            &frame.to_bytes().expect("frame bytes"),
        )
        .expect("compose queued channel ciphertext");
    admin_group
        .mark_queued(&message_id)
        .expect("mark queued ciphertext");
    let queued = QueuedMessage {
        peer: peer.peer_id(),
        conversation_id: parent,
        channel_id: channel,
        message_id,
        queued_at: unix_time_seconds(),
        expires_at: u64::MAX,
        envelope_bytes: envelope.to_bytes().expect("encode ciphertext"),
    };

    let mut state = ConversationState::new(admin_parent, identity.peer_id(), members.clone());
    state.channels.insert(
        channel,
        ChannelState {
            name: "private".to_owned(),
            creator: identity.peer_id(),
            members,
            revision: 1,
            last_frame_id: None,
        },
    );
    // Use the no-restore constructor because this fixture creates its MLS
    // state before an application record exists. The controller identity
    // must still match the vault identity: `persist_conversation` derives
    // the display peer by excluding the controller's local peer.
    let (_, mut controller) = test_controller();
    controller.identity = identity.clone();
    controller.storage = Some(session.try_clone().expect("clone session"));
    controller.conversations.insert(parent, state);
    controller.channel_groups.insert(
        group_id,
        ChannelGroupState {
            binding,
            group: admin_group,
            awaited: BTreeSet::new(),
            ready: true,
        },
    );
    controller
        .pending_receipts
        .insert(message_id, BTreeSet::from([peer.peer_id()]));
    controller.message_conversations.insert(message_id, parent);
    controller
        .message_channel_routes
        .insert(message_id, channel);
    controller.offline_queue.push_back(queued);
    controller
        .persist_conversation(parent)
        .expect("persist parent and channel records");
    drop(controller);
    drop(session);

    ChannelVaultFixture {
        identity,
        peer,
        vault,
        parent,
        channel,
        group_id,
        message_id,
        peer_parent,
        peer_group,
    }
}

fn reopen_vault(vault: &Vault, identity: &Identity) -> Result<MessengerController, ChatError> {
    let storage = vault.unlock("phase4-password")?;
    // PQ is mandatory; test fixtures that predate PQ pinning need a seed.
    seed_dummy_pq_pin(&storage, identity);
    MessengerController::start_with_control_log(identity, NetworkConfig::direct(), storage)
}

/// A vault where MLS state for a derived channel exists but its
/// authenticated application record was never written. This models a
/// shutdown during channel setup, before the group became ready.
fn pending_channel_vault(directory: &Path) -> (Vault, Identity) {
    let identity = Identity::generate().expect("local identity");
    let peer = Identity::generate().expect("channel peer");
    let vault = Vault::open(directory).expect("vault");
    let session = vault
        .create("phase4", "phase4-password", &identity)
        .expect("vault session");
    seed_dummy_pq_pin(&session, &identity);
    seed_dummy_pq_pin(&session, &identity);
    let parent = [0x97u8; 16];
    let channel = [0x98u8; 16];
    let binding = ChannelGroupBinding::new(parent, channel);

    let mut admin_parent = MlsConversation::create_with_storage(
        &identity,
        parent,
        session.try_clone().expect("clone session"),
    )
    .expect("vault-backed parent group");
    let parent_package = MlsConversation::key_package(&peer).expect("peer parent key package");
    let (parent_welcome, _parent_commit) = admin_parent
        .add_member_parts(
            parent_package.bytes(),
            peer.peer_id(),
            &mls_public_key(&peer),
        )
        .expect("admin adds peer to parent");
    let _peer_parent = MlsConversation::join(&peer, parent, parent_package, &parent_welcome)
        .expect("peer joins parent");

    let mut admin_group = MlsChannelGroup::create_with_storage(
        &identity,
        binding,
        session.try_clone().expect("clone session"),
    )
    .expect("vault-backed channel group");
    let channel_package =
        MlsChannelGroup::key_package(&peer, binding).expect("peer channel key package");
    let (_welcome, _commit) = admin_group
        .add_member_parts(&channel_package, peer.peer_id(), &mls_public_key(&peer))
        .expect("admin adds peer to channel group");

    let members = BTreeSet::from([identity.peer_id(), peer.peer_id()]);
    let mut state = ConversationState::new(admin_parent, identity.peer_id(), members.clone());
    state.channels.insert(
        channel,
        ChannelState {
            name: "private".to_owned(),
            creator: identity.peer_id(),
            members,
            revision: 1,
            last_frame_id: None,
        },
    );
    let (_, mut controller) = test_controller();
    controller.identity = identity.clone();
    controller.storage = Some(session.try_clone().expect("clone session"));
    controller.conversations.insert(parent, state);
    controller
        .persist_conversation(parent)
        .expect("persist parent record only");
    drop(controller);
    drop(session);
    (vault, identity)
}

fn mutate_channel_record(
    vault: &Vault,
    group_id: [u8; 16],
    mutate: impl FnOnce(&mut PersistedChannelGroup),
) {
    let mut storage = vault.unlock("phase4-password").expect("unlock vault");
    let bytes = storage
        .load_mls_state(
            &group_id,
            PERSISTED_CHANNEL_GROUP_LABEL,
            PERSISTED_CHANNEL_GROUP_LABEL.as_bytes(),
        )
        .expect("load channel record")
        .expect("channel record exists");
    let mut record = PersistedChannelGroup::decode(&bytes).expect("decode channel record");
    mutate(&mut record);
    let epoch = record.epoch;
    let bytes = serde_json::to_vec(&record).expect("encode channel record");
    storage
        .store_mls_state(
            &group_id,
            PERSISTED_CHANNEL_GROUP_LABEL,
            PERSISTED_CHANNEL_GROUP_LABEL.as_bytes(),
            epoch,
            &bytes,
        )
        .expect("store mutated channel record");
}

fn assert_channel_restore_fails(mutate: impl FnOnce(&mut PersistedChannelGroup)) {
    let directory = tempfile::tempdir().expect("temp dir");
    let fixture = ready_channel_vault(directory.path(), "restore must fail closed");
    mutate_channel_record(&fixture.vault, fixture.group_id, mutate);
    let error = reopen_vault(&fixture.vault, &fixture.identity)
        .expect_err("tampered channel metadata must fail startup");
    assert!(
        matches!(error, ChatError::MlsRestore(_) | ChatError::ControlLog(_)),
        "unexpected error: {error}"
    );
}

#[test]
fn channel_group_and_queued_ciphertext_restore_without_plaintext() {
    let directory = tempfile::tempdir().expect("temp dir");
    let secret = "P1e plaintext must never be persisted";
    let fixture = ready_channel_vault(directory.path(), secret);
    let controller = reopen_vault(&fixture.vault, &fixture.identity).expect("restart restores");

    assert_eq!(controller.conversations.len(), 1);
    let state = controller
        .channel_groups
        .get(&fixture.group_id)
        .expect("derived channel group restored");
    assert!(state.ready);
    assert!(state.awaited.is_empty());
    assert_eq!(state.binding.parent_conversation_id(), fixture.parent);
    assert_eq!(state.binding.channel_id(), fixture.channel);
    assert_eq!(
        state.group.delivery_state(&fixture.message_id),
        Some(DeliveryState::Queued)
    );
    assert!(state.group.next_sequence() > 1);
    assert!(
        controller
            .pending_receipts
            .contains_key(&fixture.message_id)
    );
    assert_eq!(
        controller.message_channel_routes.get(&fixture.message_id),
        Some(&fixture.channel)
    );
    assert_eq!(controller.offline_queue.len(), 1);
    assert_eq!(controller.offline_queue[0].channel_id, fixture.channel);
    assert_eq!(controller.offline_queue[0].message_id, fixture.message_id);
    assert!(controller.messages.is_empty());

    let storage = controller.storage.as_ref().expect("storage is attached");
    for group_id in storage.mls_group_ids().expect("encrypted group ids") {
        for entry in storage
            .load_mls_state_group(&group_id)
            .expect("encrypted group state")
        {
            assert!(
                !entry
                    .value
                    .windows(secret.len())
                    .any(|window| window == secret.as_bytes()),
                "decrypted text appeared in a persisted record"
            );
        }
    }
}

#[test]
fn restored_channel_group_routes_a_bound_receipt_and_rejects_parent_group_receipt() {
    let directory = tempfile::tempdir().expect("temp dir");
    let mut fixture = ready_channel_vault(directory.path(), "receipt routing secret");
    let mut controller = reopen_vault(&fixture.vault, &fixture.identity).expect("restart");
    let swarm_peer = swarm_peer(&fixture.peer.peer_id()).expect("swarm peer id");

    let parent_receipt = fixture
        .peer_parent
        .receipt_v4(&fixture.peer, ReceiptStatus::Delivered, fixture.message_id)
        .expect("peer parent receipt")
        .0
        .to_bytes()
        .expect("encode parent receipt");
    let first_request = controller
        .network
        .send_message(swarm_peer, parent_receipt.clone())
        .expect("track parent receipt request");
    controller
        .outstanding_messages
        .insert(first_request, fixture.message_id);
    assert!(matches!(
        controller.handle_message_response(first_request, swarm_peer, &parent_receipt),
        Err(ChatError::Group(GroupError::Message(MessageError::BadMac)))
    ));
    assert!(
        controller
            .pending_receipts
            .contains_key(&fixture.message_id)
    );

    let channel_receipt = fixture
        .peer_group
        .receipt_v4(&fixture.peer, ReceiptStatus::Delivered, fixture.message_id)
        .expect("peer channel receipt")
        .0
        .to_bytes()
        .expect("encode channel receipt");
    let second_request = controller
        .network
        .send_message(swarm_peer, channel_receipt.clone())
        .expect("track channel receipt request");
    controller
        .outstanding_messages
        .insert(second_request, fixture.message_id);
    controller
        .handle_message_response(second_request, swarm_peer, &channel_receipt)
        .expect("bound channel receipt is accepted after restart");
    assert!(
        !controller
            .pending_receipts
            .contains_key(&fixture.message_id)
    );
    assert_eq!(controller.last_error, None);
}

#[test]
fn receipt_from_an_unexpected_peer_is_rejected_before_it_changes_delivery() {
    let directory = tempfile::tempdir().expect("temp dir");
    let mut fixture = ready_channel_vault(directory.path(), "unexpected receipt secret");
    let mut controller = reopen_vault(&fixture.vault, &fixture.identity).expect("restart");
    let swarm_peer = swarm_peer(&fixture.peer.peer_id()).expect("swarm peer id");
    let expected = Identity::generate().expect("expected recipient");
    controller
        .pending_receipts
        .insert(fixture.message_id, BTreeSet::from([expected.peer_id()]));

    let receipt = fixture
        .peer_group
        .receipt_v4(&fixture.peer, ReceiptStatus::Delivered, fixture.message_id)
        .expect("peer receipt")
        .0
        .to_bytes()
        .expect("encode receipt");
    let request = controller
        .network
        .send_message(swarm_peer, receipt.clone())
        .expect("track receipt request");
    controller
        .outstanding_messages
        .insert(request, fixture.message_id);

    assert!(matches!(
        controller.handle_message_response(request, swarm_peer, &receipt),
        Err(ChatError::UnexpectedSender)
    ));
    assert_eq!(
        controller.pending_receipts.get(&fixture.message_id),
        Some(&BTreeSet::from([expected.peer_id()])),
        "rejected receipt must not consume the expected sender"
    );
}

#[test]
fn tampered_channel_binding_or_policy_fails_startup() {
    assert_channel_restore_fails(|record| {
        record.parent_conversation_id = [0x93u8; 16];
    });
    assert_channel_restore_fails(|record| {
        record.channel_id = [0x94u8; 16];
    });
    assert_channel_restore_fails(|record| {
        record.group_id = [0x95u8; 16];
    });
    assert_channel_restore_fails(|record| {
        record.channel_revision = record.channel_revision.saturating_add(1);
    });
}
