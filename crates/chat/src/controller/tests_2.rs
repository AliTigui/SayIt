fn bound_channel_pair(
    parent: [u8; 16],
    channel: [u8; 16],
) -> (
    Identity,
    Identity,
    ChannelGroupBinding,
    MlsChannelGroup,
    MlsChannelGroup,
) {
    let admin = Identity::generate().expect("channel admin");
    let allowed = Identity::generate().expect("allowed member");
    let binding = ChannelGroupBinding::new(parent, channel);
    let mut admin_group = MlsChannelGroup::create(&admin, binding).expect("admin channel group");
    let package = MlsChannelGroup::key_package(&allowed, binding).expect("allowed key package");
    let (welcome, _commit) = admin_group
        .add_member_parts(&package, allowed.peer_id(), &mls_public_key(&allowed))
        .expect("admin adds allowed member");
    let allowed_group =
        MlsChannelGroup::join(&allowed, binding, package, &welcome).expect("allowed joins");
    (admin, allowed, binding, admin_group, allowed_group)
}

fn channel_parent_state(
    local: &Identity,
    peer: PeerId,
    channel: [u8; 16],
    members: &[PeerId],
) -> ConversationState {
    let mut state = joined_state(local, peer, local.peer_id());
    state.channels.insert(
        channel,
        ChannelState {
            name: "private".to_owned(),
            creator: local.peer_id(),
            members: members.iter().copied().collect(),
            revision: 1,
            last_frame_id: None,
        },
    );
    state
}

#[test]
fn excluded_parent_member_cannot_decrypt_injected_channel_ciphertext() {
    let parent = [0x71u8; 16];
    let channel = [0x72u8; 16];
    let secret = "excluded member must not decrypt this";
    let (admin, allowed, binding, mut admin_group, _allowed_group) =
        bound_channel_pair(parent, channel);
    let frame = ChannelFrame::text(channel, 1, secret).expect("channel text frame");
    let (envelope, _message_id) = admin_group
        .compose_v4(
            &admin,
            MessageKind::Channel,
            &frame.to_bytes().expect("frame bytes"),
        )
        .expect("compose channel ciphertext");
    let ciphertext = envelope.to_bytes().expect("encode channel ciphertext");

    let (excluded, mut controller) = test_controller();
    let allowed_members = [admin.peer_id(), allowed.peer_id()];
    let state = channel_parent_state(&excluded, admin.peer_id(), channel, &allowed_members);
    controller.conversations.insert(parent, state);

    let error = controller
        .receive_message(admin.peer_id(), &ciphertext)
        .expect_err("excluded member has no bound channel group");
    assert!(matches!(error, ChatError::UnknownMessageRoute));
    assert!(controller.messages.is_empty());
    assert_eq!(controller.last_error, None);
    assert!(binding.group_id() != parent);
}

#[test]
fn allowed_member_decrypts_channel_ciphertext_and_receipt_uses_the_bound_group() {
    let parent = [0x73u8; 16];
    let channel = [0x74u8; 16];
    let secret = "bound group decrypts this";
    let (admin, allowed, binding, mut admin_group, allowed_group) =
        bound_channel_pair(parent, channel);
    let frame = ChannelFrame::text(channel, 1, secret).expect("channel text frame");
    let (envelope, message_id) = admin_group
        .compose_v4(
            &admin,
            MessageKind::Channel,
            &frame.to_bytes().expect("frame bytes"),
        )
        .expect("compose channel ciphertext");
    let ciphertext = envelope.to_bytes().expect("encode channel ciphertext");

    let mut controller = start_pq_controller(&allowed, NetworkConfig::direct());
    let allowed_members = [admin.peer_id(), allowed.peer_id()];
    let state = channel_parent_state(&allowed, admin.peer_id(), channel, &allowed_members);
    controller.conversations.insert(parent, state);
    controller.channel_groups.insert(
        binding.group_id(),
        ChannelGroupState {
            binding,
            group: allowed_group,
            awaited: BTreeSet::new(),
            ready: true,
        },
    );

    let receipt_bytes = controller
        .receive_message(admin.peer_id(), &ciphertext)
        .expect("bound member decrypts channel ciphertext")
        .expect("delivery receipt");
    let receipt = EnvelopeV4::from_bytes(&receipt_bytes).expect("decode receipt");
    let verified = admin_group
        .receive_v4(receipt)
        .expect("receipt is in admin group");
    assert_eq!(verified.metadata.sender, allowed.peer_id());
    assert_eq!(verified.metadata.kind, MessageKind::Receipt);
    assert_eq!(
        verified.metadata.receipt.expect("receipt body").message_id,
        message_id
    );
    assert_eq!(controller.messages.len(), 1);
    assert_eq!(controller.messages[0].channel_id, channel);
    assert_eq!(controller.messages[0].text, secret);
}

#[test]
fn non_default_channel_text_on_the_parent_group_is_rejected() {
    let admin = Identity::generate().expect("admin");
    let member = Identity::generate().expect("parent member");
    let mut admin_parent = MlsConversation::new(&admin).expect("admin parent group");
    let member_package = MlsConversation::key_package(&member).expect("member parent key package");
    let (welcome, _commit) = admin_parent
        .add_member_parts(
            member_package.bytes(),
            member.peer_id(),
            &mls_public_key(&member),
        )
        .expect("admin adds parent member");
    let member_parent = MlsConversation::join(&member, admin_parent.id(), member_package, &welcome)
        .expect("member joins parent group");

    let channel = [0x75u8; 16];
    let secret = "parent group must not carry this";
    let mut state = ConversationState::new(
        member_parent,
        admin.peer_id(),
        BTreeSet::from([admin.peer_id(), member.peer_id()]),
    );
    state.channels.insert(
        channel,
        ChannelState {
            name: "private".to_owned(),
            creator: admin.peer_id(),
            members: [admin.peer_id(), member.peer_id()].into_iter().collect(),
            revision: 1,
            last_frame_id: None,
        },
    );
    let frame = ChannelFrame::text(channel, 1, secret).expect("channel text frame");
    let parent = admin_parent.id();
    let (envelope, _message_id) = admin_parent
        .compose_v4(
            &admin,
            MessageKind::Channel,
            &frame.to_bytes().expect("frame bytes"),
        )
        .expect("compose parent-group frame");
    let ciphertext = envelope.to_bytes().expect("encode parent-group frame");
    let mut controller = start_pq_controller(&member, NetworkConfig::direct());
    controller.conversations.insert(parent, state);

    let receipt = controller
        .receive_message(admin.peer_id(), &ciphertext)
        .expect("invalid placement is rejected without a transport error");
    assert!(receipt.is_none());
    assert!(controller.last_error.is_some());
    assert!(controller.messages.is_empty());
}

#[test]
fn setup_replay_cache_is_bounded_and_keyed_by_peer_and_digest() {
    let (_, mut controller) = test_controller();
    let peer = Identity::generate().expect("peer");
    let other_peer = Identity::generate().expect("other peer");
    let first = 0u64.to_le_bytes();

    assert!(controller.setup_replay.remember(peer.peer_id(), &first));
    assert!(!controller.setup_replay.remember(peer.peer_id(), &first));
    assert!(
        controller
            .setup_replay
            .remember(other_peer.peer_id(), &first),
        "the same bytes from another authenticated peer are a distinct key"
    );
    assert_eq!(controller.setup_replay.seen.len(), 2);

    let second = 1u64.to_le_bytes();
    assert!(controller.setup_replay.remember(peer.peer_id(), &second));
    for value in 2..MAX_SETUP_REPLAY_ENTRIES as u64 {
        assert!(
            controller
                .setup_replay
                .remember(peer.peer_id(), &value.to_le_bytes())
        );
    }
    assert!(controller.setup_replay.remember(
        peer.peer_id(),
        &(MAX_SETUP_REPLAY_ENTRIES as u64).to_le_bytes()
    ));
    assert_eq!(controller.setup_replay.seen.len(), MAX_SETUP_REPLAY_ENTRIES);
    assert_eq!(
        controller.setup_replay.order.len(),
        MAX_SETUP_REPLAY_ENTRIES
    );
    assert!(
        controller.setup_replay.remember(peer.peer_id(), &first),
        "the oldest entry must be evicted once the bound is reached"
    );
}

#[test]
fn exact_setup_request_replay_is_ignored_after_verification() {
    let (_, mut controller) = test_controller();
    let peer = Identity::generate().expect("peer");
    let bytes = signed(
        &peer,
        SetupMessage::WelcomeAck {
            conversation_id: [7u8; 16],
            transaction_id: [8u8; 16],
            accepted: true,
        },
    )
    .to_bytes()
    .expect("encoded setup frame");
    let event = || SetupEvent::RequestReceived {
        response_id: SetupResponseId::new(11),
        peer: swarm_peer(&peer.peer_id()).expect("swarm peer"),
        bytes: bytes.clone(),
    };

    assert!(controller.handle_setup_event(event()).is_err());
    assert!(
        controller.handle_setup_event(event()).is_ok(),
        "an exact replay must not be re-applied or re-reported"
    );
    assert_eq!(controller.setup_replay.seen.len(), 1);
}

#[test]
fn exact_setup_response_replay_is_ignored_after_verification() {
    let (_, mut controller) = test_controller();
    let peer = Identity::generate().expect("peer");
    let bytes = signed(
        &peer,
        SetupMessage::WelcomeAck {
            conversation_id: [9u8; 16],
            transaction_id: [10u8; 16],
            accepted: false,
        },
    )
    .to_bytes()
    .expect("encoded setup frame");
    let event = || SetupEvent::ResponseReceived {
        request_id: p2p_network::SetupRequestId::new(12),
        peer: swarm_peer(&peer.peer_id()).expect("swarm peer"),
        bytes: bytes.clone(),
    };

    assert!(controller.handle_setup_event(event()).is_err());
    assert!(
        controller.handle_setup_event(event()).is_ok(),
        "an exact response replay must not be re-applied"
    );
    assert_eq!(controller.setup_replay.seen.len(), 1);
}

#[test]
fn durable_control_log_rejects_exact_authenticated_frame_after_reopen() {
    let directory = tempfile::tempdir().expect("temp dir");
    let identity = Identity::generate().expect("identity");
    let peer = Identity::generate().expect("peer");
    let vault = Vault::open(directory.path()).expect("open vault");
    let bytes = signed(
        &peer,
        SetupMessage::WelcomeAck {
            conversation_id: [17u8; 16],
            transaction_id: [18u8; 16],
            accepted: true,
        },
    )
    .to_bytes()
    .expect("encoded setup frame");
    let digest: [u8; 32] = Sha256::digest(&bytes).into();
    let mut session = vault
        .create("controller", "vault-password", &identity)
        .expect("create vault");
    seed_dummy_pq_pin(&session, &identity);
    assert_eq!(
        session
            .record_control_frame(&peer.peer_id().to_bytes(), &digest, false)
            .expect("record authenticated frame"),
        ControlRecordOutcome::Appended(1)
    );
    drop(session);

    let storage = vault.unlock("vault-password").expect("reopen vault");
    let mut controller =
        MessengerController::start_with_control_log(&identity, NetworkConfig::direct(), storage)
            .expect("controller with durable replay log");
    let event = SetupEvent::RequestReceived {
        response_id: SetupResponseId::new(13),
        peer: swarm_peer(&peer.peer_id()).expect("swarm peer"),
        bytes: bytes.clone(),
    };
    assert!(
        controller.handle_setup_event(event).is_ok(),
        "a durable replay is ignored rather than re-applied"
    );
    assert!(
        controller.setup_replay.seen.is_empty(),
        "a durable replay must be rejected before entering the in-memory cache"
    );
    assert!(controller.last_error().is_none());
}

#[test]
fn durable_channel_acks_are_separate_from_parent_group_acks() {
    let directory = tempfile::tempdir().expect("temp dir");
    let (identity, vault, session) = vault_session(directory.path());
    let admin = Identity::generate().expect("admin");
    let conversation_id = [71u8; 16];
    let channel_id = [72u8; 16];
    let transaction_id = [73u8; 16];
    let payload = b"identical-looking MLS commit".to_vec();

    let parent_key = MessengerController::group_request_outcome_key(
        &admin.peer_id(),
        &SetupMessage::GroupCommit {
            conversation_id,
            transaction_id,
            operation: GroupOperation::Update,
            target: None,
            commit: payload.clone(),
        },
    )
    .expect("parent outcome key");
    let channel_key = MessengerController::group_request_outcome_key(
        &admin.peer_id(),
        &SetupMessage::ChannelCommit {
            conversation_id,
            channel_id,
            transaction_id,
            operation: GroupOperation::Update,
            target: None,
            commit: payload,
        },
    )
    .expect("channel outcome key");
    assert_ne!(parent_key, channel_key);

    let ack = SetupMessage::ChannelCommitAck {
        conversation_id,
        channel_id,
        transaction_id,
        operation: GroupOperation::Update,
        accepted: true,
    };
    {
        let mut controller = MessengerController::start_with_control_log(
            &identity,
            NetworkConfig::direct(),
            session,
        )
        .expect("controller with vault");
        controller
            .persist_group_ack(&channel_key, &RequestOutcome::respond(ack.clone()))
            .expect("persist channel ack");
    }

    let storage = vault.unlock("phase4-password").expect("reopen vault");
    let controller =
        MessengerController::start_with_control_log(&identity, NetworkConfig::direct(), storage)
            .expect("restored controller");
    assert_eq!(
        controller
            .durable_group_ack(&channel_key)
            .expect("channel ack"),
        Some(ack)
    );
    assert_eq!(
        controller
            .durable_group_ack(&parent_key)
            .expect("parent ack"),
        None
    );
}

#[test]
fn restored_group_commit_replay_returns_the_original_ack_without_reapplying() {
    let directory = tempfile::tempdir().expect("temp dir");
    let (identity, vault, mut session) = vault_session(directory.path());
    let admin = Identity::generate().expect("admin");
    let conversation_id = [58u8; 16];
    let members = BTreeSet::from([admin.peer_id(), identity.peer_id()]);

    let mut admin_conversation =
        MlsConversation::create(&admin, conversation_id).expect("admin group");
    let key_package = MlsConversation::key_package_with_storage(
        &identity,
        session.try_clone().expect("clone session for key package"),
    )
    .expect("vault-backed recipient key package");
    let welcome = admin_conversation
        .add_member(
            key_package.bytes(),
            identity.peer_id(),
            &mls_public_key(&identity),
        )
        .expect("add recipient");
    let conversation = MlsConversation::join(&identity, conversation_id, key_package, &welcome)
        .expect("recipient joins group");
    let before_epoch = conversation.epoch();
    let commit = admin_conversation
        .self_update_commit()
        .expect("admin update commit");
    let state = ConversationState::new(conversation, admin.peer_id(), members);
    let display_peer =
        MessengerController::display_peer(&state, &identity.peer_id()).expect("display peer");
    let record = PersistedConversation::from_state(
        &state,
        display_peer,
        None,
        &HashMap::new(),
        &HashMap::new(),
        &HashMap::new(),
        &VecDeque::new(),
    );
    store_record(&mut session, conversation_id, before_epoch, &record);
    let frame = signed(
        &admin,
        SetupMessage::GroupCommit {
            conversation_id,
            transaction_id: [59u8; 16],
            operation: GroupOperation::Update,
            target: None,
            commit,
        },
    );
    let bytes = frame.to_bytes().expect("encoded group commit");
    let outcome_key =
        MessengerController::group_request_outcome_key(&admin.peer_id(), &frame.message)
            .expect("group commit outcome key");

    let mut controller = MessengerController::start_with_control_log(
        &identity,
        NetworkConfig::direct(),
        session.try_clone().expect("controller session"),
    )
    .expect("controller");
    assert!(
        controller
            .durable_control_allows(admin.peer_id(), &bytes, false)
            .expect("first commit passes durable gate"),
        "the first authenticated commit must pass the durable gate"
    );
    let outcome = controller
        .process_setup_request(admin.peer_id(), frame.clone())
        .expect("apply group commit");
    assert!(
        matches!(
            &outcome.response,
            Some(SetupMessage::GroupCommitAck { accepted: true, .. })
        ),
        "the first commit must be acknowledged; last_error={:?}, response={:?}",
        controller.last_error(),
        outcome.response.as_ref().map(|_| "<setup message>")
    );
    let applied_epoch = controller.active_info().expect("active conversation").epoch;
    assert_eq!(applied_epoch, before_epoch + 1);
    drop(controller);
    drop(session);

    let storage = vault
        .unlock("phase4-password")
        .expect("unlock after restart");
    let mut restored =
        MessengerController::start_with_control_log(&identity, NetworkConfig::direct(), storage)
            .expect("restored controller");
    let replay_ack = restored
        .durable_group_ack(&outcome_key)
        .expect("load durable group ack")
        .expect("stored group ack");
    assert!(
        matches!(
            replay_ack,
            SetupMessage::GroupCommitAck { accepted: true, .. }
        ),
        "the original ack must be recoverable after restart"
    );
    assert!(
        restored
            .handle_setup_event(SetupEvent::RequestReceived {
                response_id: SetupResponseId::new(15),
                peer: swarm_peer(&admin.peer_id()).expect("swarm peer"),
                bytes,
            })
            .is_ok(),
        "an exact replay must be answered from the durable outcome"
    );
    assert_eq!(
        restored.active_info().expect("still active").epoch,
        applied_epoch,
        "a replay must not advance the MLS epoch again"
    );
}

#[test]
fn restored_group_welcome_replay_returns_the_original_ack_without_rejoining() {
    let directory = tempfile::tempdir().expect("temp dir");
    let (identity, vault, session) = vault_session(directory.path());
    let admin = Identity::generate().expect("admin");
    let conversation_id = [60u8; 16];
    let transaction_id = [61u8; 16];

    let mut admin_conversation =
        MlsConversation::create(&admin, conversation_id).expect("admin group");
    let key_package = MlsConversation::key_package_with_storage(
        &identity,
        session.try_clone().expect("clone session for key package"),
    )
    .expect("vault-backed group key package");
    let welcome = admin_conversation
        .add_member(
            key_package.bytes(),
            identity.peer_id(),
            &mls_public_key(&identity),
        )
        .expect("create group Welcome");

    let mut controller = MessengerController::start_with_control_log(
        &identity,
        NetworkConfig::direct(),
        session.try_clone().expect("controller session"),
    )
    .expect("controller");
    let response_bytes = signed(
        &admin,
        SetupMessage::GroupKeyPackageResponse {
            conversation_id,
            transaction_id,
            key_package: key_package.bytes().to_vec(),
        },
    )
    .to_bytes()
    .expect("encoded group key package response");
    controller.pending_key_packages.insert(
        (conversation_id, transaction_id),
        PendingKeyPackage {
            peer: admin.peer_id(),
            kind: PendingKeyPackageKind::GroupJoin,
            key_package,
            response_bytes,
        },
    );
    let frame = signed(
        &admin,
        SetupMessage::GroupWelcome {
            conversation_id,
            transaction_id,
            welcome,
        },
    );
    let bytes = frame.to_bytes().expect("encoded group welcome");
    let outcome_key =
        MessengerController::group_request_outcome_key(&admin.peer_id(), &frame.message)
            .expect("group welcome outcome key");
    assert!(
        controller
            .durable_control_allows(admin.peer_id(), &bytes, false)
            .expect("first welcome passes durable gate"),
        "the first authenticated welcome must pass the durable gate"
    );
    let outcome = controller
        .process_setup_request(admin.peer_id(), frame.clone())
        .expect("apply group welcome");
    assert!(
        matches!(
            &outcome.response,
            Some(SetupMessage::GroupWelcomeAck { accepted: true, .. })
        ),
        "the first welcome must be acknowledged; last_error={:?}",
        controller.last_error()
    );
    let applied_epoch = controller.active_info().expect("joined conversation").epoch;
    drop(controller);
    drop(session);

    let storage = vault
        .unlock("phase4-password")
        .expect("unlock after restart");
    let mut restored =
        MessengerController::start_with_control_log(&identity, NetworkConfig::direct(), storage)
            .expect("restored controller");
    let replay_ack = restored
        .durable_group_ack(&outcome_key)
        .expect("load durable group ack")
        .expect("stored group ack");
    assert!(
        matches!(
            replay_ack,
            SetupMessage::GroupWelcomeAck { accepted: true, .. }
        ),
        "the original welcome ack must be recoverable after restart"
    );
    assert!(
        restored
            .handle_setup_event(SetupEvent::RequestReceived {
                response_id: SetupResponseId::new(16),
                peer: swarm_peer(&admin.peer_id()).expect("swarm peer"),
                bytes,
            })
            .is_ok(),
        "an exact welcome replay must be answered from the durable outcome"
    );
    assert_eq!(
        restored.active_info().expect("still active").epoch,
        applied_epoch,
        "a welcome replay must not rejoin or advance the MLS epoch"
    );
}

#[test]
fn durable_control_log_keeps_request_retries_idempotent_after_reopen() {
    let directory = tempfile::tempdir().expect("temp dir");
    let identity = Identity::generate().expect("identity");
    let peer = Identity::generate().expect("peer");
    let vault = Vault::open(directory.path()).expect("open vault");
    let bytes = signed(
        &peer,
        SetupMessage::KeyPackageRequest {
            conversation_id: [19u8; 16],
            transaction_id: [20u8; 16],
        },
    )
    .to_bytes()
    .expect("encoded setup frame");
    let digest: [u8; 32] = Sha256::digest(&bytes).into();
    let mut session = vault
        .create("controller", "vault-password", &identity)
        .expect("create vault");
    seed_dummy_pq_pin(&session, &identity);
    assert_eq!(
        session
            .record_control_frame(&peer.peer_id().to_bytes(), &digest, true)
            .expect("record retryable request"),
        ControlRecordOutcome::Appended(1)
    );
    drop(session);

    let storage = vault.unlock("vault-password").expect("reopen vault");
    let mut controller =
        MessengerController::start_with_control_log(&identity, NetworkConfig::direct(), storage)
            .expect("controller with durable replay log");
    controller
        .handle_setup_event(SetupEvent::RequestReceived {
            response_id: SetupResponseId::new(14),
            peer: swarm_peer(&peer.peer_id()).expect("swarm peer"),
            bytes,
        })
        .expect("idempotent request retry");

    assert_eq!(controller.pending_key_packages.len(), 1);
    assert_eq!(controller.setup_replay.seen.len(), 1);
}

fn vault_session(directory: &Path) -> (Identity, Vault, Session) {
    let identity = Identity::generate().expect("identity");
    let vault = Vault::open(directory).expect("vault");
    let session = vault
        .create("phase4", "phase4-password", &identity)
        .expect("vault session");
    seed_dummy_pq_pin(&session, &identity);
    (identity, vault, session)
}

#[test]
fn start_with_control_log_rejects_a_wrong_vault_identity() {
    let directory = tempfile::tempdir().expect("temp dir");
    let (_identity, vault, session) = vault_session(directory.path());
    drop(session);
    let wrong = Identity::generate().expect("wrong identity");
    let storage = vault.unlock("phase4-password").expect("unlock vault");

    let error =
        MessengerController::start_with_control_log(&wrong, NetworkConfig::direct(), storage)
            .expect_err("wrong vault identity must fail startup");
    assert!(matches!(error, ChatError::ControlLogIdentityMismatch));
}

#[test]
fn pairwise_identity_lifecycle_survives_restart_without_changing_trust() {
    let directory = tempfile::tempdir().expect("temp dir");
    let (identity, vault, session) = vault_session(directory.path());
    let peer = Identity::generate().expect("peer");
    let mut controller =
        MessengerController::start_with_control_log(&identity, NetworkConfig::direct(), session)
            .expect("controller");

    assert!(
        controller
            .create_pairwise_identity(identity.peer_id())
            .is_err()
    );
    assert_eq!(controller.resolve_pairwise_send(&peer.peer_id()).expect("legacy route").0, RequestOwner::Global);
    let first = controller
        .create_pairwise_identity(peer.peer_id())
        .expect("create pairwise identity");
    assert!(controller.create_pairwise_identity(peer.peer_id()).is_err());
    assert_eq!(first.state(), PairwiseIdentityState::Active);
    assert!(controller.delete_pairwise_identity(first.relationship_id()).is_err());
    assert!(controller.resolve_pairwise_send(&peer.peer_id()).is_err());
    controller.set_pairwise_routing_enabled(false);
    assert!(controller.resolve_pairwise_send(&peer.peer_id()).is_err());
    assert!(controller.application_peer_for_transport(swarm_peer(&peer.peer_id()).expect("peer")).is_err());
    assert_eq!(
        controller
            .contact_trust_state(peer.peer_id())
            .expect("trust state"),
        ContactTrustState::Unverified
    );

    let second = controller
        .rotate_pairwise_identity(first.relationship_id())
        .expect("rotate pairwise identity");
    assert_eq!(second.generation(), first.generation() + 1);
    assert_ne!(second.pairwise_peer(), first.pairwise_peer());

    let revoked = controller
        .revoke_pairwise_identity(second.relationship_id())
        .expect("revoke pairwise identity");
    assert_eq!(revoked.state(), PairwiseIdentityState::Revoked);
    assert!(
        controller
            .active_pairwise_identity(peer.peer_id())
            .expect("active lookup")
            .is_none()
    );
    assert!(
        controller
            .rotate_pairwise_identity(first.relationship_id())
            .is_err()
    );
    assert_eq!(
        controller
            .contact_trust_state(peer.peer_id())
            .expect("trust state"),
        ContactTrustState::Unverified
    );

    drop(controller);
    let restored_storage = vault.unlock("phase4-password").expect("unlock vault");
    let mut restored = MessengerController::start_with_control_log(
        &identity,
        NetworkConfig::direct(),
        restored_storage,
    )
    .expect("restored controller");
    let persisted = restored
        .pairwise_identity(first.relationship_id())
        .expect("read persisted")
        .expect("persisted record");
    assert_eq!(persisted.state(), PairwiseIdentityState::Revoked);
    assert_eq!(persisted.pairwise_peer(), revoked.pairwise_peer());
    assert_eq!(restored.pairwise_identities().expect("list").len(), 1);
    assert!(restored.resolve_pairwise_send(&peer.peer_id()).is_err());
    restored.delete_pairwise_identity(first.relationship_id()).expect("delete revoked credential");
    assert_eq!(restored.pairwise_identities().expect("credential removed").len(), 0);
    assert!(restored.resolve_pairwise_send(&peer.peer_id()).is_err());
    drop(restored);
    let storage = vault.unlock("phase4-password").expect("unlock after credential removal");
    let restored = MessengerController::start_with_control_log(&identity, NetworkConfig::direct(), storage).expect("restart after removal");
    assert!(restored.resolve_pairwise_send(&peer.peer_id()).is_err());
}
