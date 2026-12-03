#[test]
fn pairwise_route_translation_preserves_logical_identity_and_trust() {
    let directory = tempfile::tempdir().expect("temp dir");
    let (identity, _vault, session) = vault_session(directory.path());
    let peer = Identity::generate().expect("peer");
    let mut controller =
        MessengerController::start_with_control_log(&identity, NetworkConfig::direct(), session)
            .expect("controller");
    let credential = controller
        .create_pairwise_identity(peer.peer_id())
        .expect("create pairwise identity");
    assert_eq!(
        controller
            .contact_trust_state(peer.peer_id())
            .expect("trust state"),
        ContactTrustState::Unverified
    );

    let alphabet = b"abcdefghijklmnopqrstuvwxyz234567";
    let mut onion_address = String::with_capacity(62);
    for index in 0..56 {
        onion_address.push(alphabet[index % alphabet.len()] as char);
    }
    onion_address.push_str(".onion");
    let route = controller
        .create_pairwise_route(
            credential.relationship_id(),
            "pairwise-route".to_owned(),
            [40u8; 32],
            onion_address,
            Some([41u8; 32]),
        )
        .expect("create pairwise route");
    assert_eq!(route.peer(), peer.peer_id());
    assert_eq!(route.pairwise_peer(), credential.pairwise_peer());
    assert_eq!(
        controller
            .pairwise_route(credential.relationship_id())
            .expect("read route"),
        Some(route.clone())
    );

    let translated = controller
        .translate_pairwise_transport_peer(route.pairwise_peer())
        .expect("translate transport")
        .expect("mapped credential");
    assert_eq!(translated.peer(), peer.peer_id());
    assert_eq!(translated.relationship_id(), credential.relationship_id());
    assert_eq!(
        controller
            .logical_peer_for_pairwise_transport(route.pairwise_peer())
            .expect("logical peer"),
        Some(peer.peer_id())
    );
    let active_route = controller
        .active_pairwise_route_for_transport(route.pairwise_peer())
        .expect("active route")
        .expect("active route exists");
    assert_eq!(active_route.relationship_id(), credential.relationship_id());
    assert_eq!(
        controller
            .contact_trust_state(peer.peer_id())
            .expect("trust state"),
        ContactTrustState::Unverified
    );

    controller
        .revoke_pairwise_identity(credential.relationship_id())
        .expect("revoke pairwise identity");
    assert!(
        controller
            .translate_pairwise_transport_peer(route.pairwise_peer())
            .expect("translate revoked transport")
            .is_none()
    );
    assert!(
        controller
            .active_pairwise_route_for_transport(route.pairwise_peer())
            .is_err()
    );
    assert_eq!(
        controller
            .contact_trust_state(peer.peer_id())
            .expect("trust state"),
        ContactTrustState::Unverified
    );
}

#[test]
fn load_with_storage_rejects_a_wrong_local_identity() {
    let directory = tempfile::tempdir().expect("temp dir");
    let (identity, vault, session) = vault_session(directory.path());
    let peer = Identity::generate().expect("peer");
    let conversation_id = [57u8; 16];
    let conversation = group_with_peer(
        &identity,
        &peer,
        conversation_id,
        session.try_clone().expect("clone session"),
    );
    drop(conversation);
    drop(session);
    let wrong = Identity::generate().expect("wrong identity");
    let storage = vault.unlock("phase4-password").expect("unlock vault");

    let error = MlsConversation::load_with_storage(&wrong, conversation_id, storage)
        .expect_err("wrong local identity must not restore the group");
    assert!(matches!(error, GroupError::WrongLocalIdentity));
}

fn group_with_peer(
    identity: &Identity,
    peer: &Identity,
    conversation_id: [u8; 16],
    storage: Session,
) -> MlsConversation {
    let mut conversation = MlsConversation::create_with_storage(identity, conversation_id, storage)
        .expect("vault-backed MLS group");
    let key_package = MlsConversation::key_package(peer).expect("peer key package");
    let public_key = mls_public_key(peer);
    conversation
        .add_member(key_package.bytes(), peer.peer_id(), &public_key)
        .expect("add peer to MLS group");
    conversation
}

fn persist_state(
    identity: &Identity,
    session: &mut Session,
    conversation_id: [u8; 16],
    state: ConversationState,
    active_channel: Option<[u8; 16]>,
) {
    let peer =
        MessengerController::display_peer(&state, &identity.peer_id()).expect("display peer");
    let pending_receipts: HashMap<[u8; 16], BTreeSet<PeerId>> = HashMap::new();
    let message_conversations: HashMap<[u8; 16], [u8; 16]> = HashMap::new();
    let message_channel_routes: HashMap<[u8; 16], [u8; 16]> = HashMap::new();
    let offline_queue: VecDeque<QueuedMessage> = VecDeque::new();
    let record = PersistedConversation::from_state(
        &state,
        peer,
        active_channel,
        &pending_receipts,
        &message_conversations,
        &message_channel_routes,
        &offline_queue,
    );
    let bytes = serde_json::to_vec(&record).expect("encode conversation policy");
    session
        .store_mls_state(
            &conversation_id,
            PERSISTED_CONVERSATION_LABEL,
            PERSISTED_CONVERSATION_LABEL.as_bytes(),
            state.conversation.epoch(),
            &bytes,
        )
        .expect("store conversation policy");
}

fn store_record(
    session: &mut Session,
    conversation_id: [u8; 16],
    epoch: u64,
    record: &PersistedConversation,
) {
    let bytes = serde_json::to_vec(record).expect("encode conversation policy");
    session
        .store_mls_state(
            &conversation_id,
            PERSISTED_CONVERSATION_LABEL,
            PERSISTED_CONVERSATION_LABEL.as_bytes(),
            epoch,
            &bytes,
        )
        .expect("store conversation policy");
}

#[allow(clippy::too_many_arguments)]
fn persist_full_state(
    identity: &Identity,
    session: &mut Session,
    conversation_id: [u8; 16],
    state: &ConversationState,
    active_channel: Option<[u8; 16]>,
    pending_receipts: &HashMap<[u8; 16], BTreeSet<PeerId>>,
    message_conversations: &HashMap<[u8; 16], [u8; 16]>,
    message_channel_routes: &HashMap<[u8; 16], [u8; 16]>,
    offline_queue: &VecDeque<QueuedMessage>,
) {
    let peer = MessengerController::display_peer(state, &identity.peer_id()).expect("display peer");
    let record = PersistedConversation::from_state(
        state,
        peer,
        active_channel,
        pending_receipts,
        message_conversations,
        message_channel_routes,
        offline_queue,
    );
    store_record(
        session,
        conversation_id,
        state.conversation.epoch(),
        &record,
    );
}

fn queued_message(
    identity: &Identity,
    state: &mut ConversationState,
    peer: PeerId,
    secret: &str,
) -> QueuedMessage {
    let conversation_id = state.conversation.id();
    let (envelope, message_id) = state
        .conversation
        .compose_v4(identity, MessageKind::Channel, secret.as_bytes())
        .expect("compose queued frame");
    state
        .conversation
        .mark_queued(&message_id)
        .expect("mark queued");
    QueuedMessage {
        peer,
        conversation_id,
        channel_id: DEFAULT_CHANNEL_ID,
        message_id,
        queued_at: unix_time_seconds(),
        expires_at: u64::MAX,
        envelope_bytes: envelope.to_bytes().expect("encode queued envelope"),
    }
}

fn assert_restore_fails_with_record_mutation(
    mutate: impl FnOnce(&mut PersistedConversation),
) -> Result<(), ChatError> {
    let directory = tempfile::tempdir().expect("temp dir");
    let (identity, vault, mut session) = vault_session(directory.path());
    let peer = Identity::generate().expect("peer");
    let conversation_id = [61u8; 16];
    let conversation = group_with_peer(
        &identity,
        &peer,
        conversation_id,
        session.try_clone().unwrap(),
    );
    let state = ConversationState::new(
        conversation,
        identity.peer_id(),
        BTreeSet::from([identity.peer_id(), peer.peer_id()]),
    );
    let epoch = state.conversation.epoch();
    persist_state(&identity, &mut session, conversation_id, state, None);
    let bytes = session
        .load_mls_state(
            &conversation_id,
            PERSISTED_CONVERSATION_LABEL,
            PERSISTED_CONVERSATION_LABEL.as_bytes(),
        )?
        .expect("persisted record");
    let mut record = PersistedConversation::decode(&bytes)?;
    mutate(&mut record);
    store_record(&mut session, conversation_id, epoch, &record);
    drop(session);

    let storage = vault
        .unlock("phase4-password")
        .expect("unlock after restart");
    MessengerController::start_with_control_log(&identity, NetworkConfig::direct(), storage)
        .map(|_| ())
}

#[test]
fn joined_conversation_and_channel_policy_restore_after_restart() {
    let directory = tempfile::tempdir().expect("temp dir");
    let (identity, vault, mut session) = vault_session(directory.path());
    let peer = Identity::generate().expect("peer");
    let conversation_id = [41u8; 16];
    let channel_id = [42u8; 16];
    let members = BTreeSet::from([identity.peer_id(), peer.peer_id()]);
    let conversation = group_with_peer(
        &identity,
        &peer,
        conversation_id,
        session.try_clone().unwrap(),
    );
    let mut state = ConversationState::new(conversation, identity.peer_id(), members);
    state.channels.insert(
        channel_id,
        ChannelState {
            name: "room".to_owned(),
            creator: identity.peer_id(),
            members: state.members.clone(),
            revision: 3,
            last_frame_id: None,
        },
    );
    persist_state(
        &identity,
        &mut session,
        conversation_id,
        state,
        Some(channel_id),
    );
    drop(session);

    let storage = vault
        .unlock("phase4-password")
        .expect("unlock after restart");
    let controller =
        MessengerController::start_with_control_log(&identity, NetworkConfig::direct(), storage)
            .expect("restore controller");
    let infos = controller.conversation_infos();
    assert_eq!(infos.len(), 1);
    let info = &infos[0];
    assert_eq!(info.conversation_id, conversation_id);
    assert_eq!(info.status, ConversationStatus::Joined);
    assert_eq!(info.admin, identity.peer_id());
    assert_eq!(
        info.members,
        vec![identity.peer_id(), peer.peer_id()]
            .into_iter()
            .collect::<BTreeSet<_>>()
            .into_iter()
            .collect::<Vec<_>>()
    );
    assert_eq!(info.channels.len(), 2);
    let restored_channel = info
        .channels
        .iter()
        .find(|channel| channel.channel_id == channel_id)
        .expect("restored channel");
    assert_eq!(restored_channel.name, "room");
    assert_eq!(restored_channel.revision, 3);
    assert_eq!(restored_channel.members.len(), 2);
    assert_eq!(info.active_channel, Some(channel_id));
}

#[test]
fn restart_fails_when_joined_metadata_is_missing() {
    let directory = tempfile::tempdir().expect("temp dir");
    let (identity, vault, session) = vault_session(directory.path());
    let peer = Identity::generate().expect("peer");
    let conversation_id = [43u8; 16];
    let _conversation = group_with_peer(
        &identity,
        &peer,
        conversation_id,
        session.try_clone().unwrap(),
    );
    drop(session);

    let storage = vault
        .unlock("phase4-password")
        .expect("unlock after restart");
    assert!(matches!(
        MessengerController::start_with_control_log(&identity, NetworkConfig::direct(), storage),
        Err(ChatError::MlsRestore(_))
    ));
}

#[test]
fn restart_fails_when_restored_membership_disagrees_with_mls_state() {
    let directory = tempfile::tempdir().expect("temp dir");
    let (identity, vault, mut session) = vault_session(directory.path());
    let peer = Identity::generate().expect("peer");
    let outsider = Identity::generate().expect("outsider");
    let conversation_id = [44u8; 16];
    let conversation = group_with_peer(
        &identity,
        &peer,
        conversation_id,
        session.try_clone().unwrap(),
    );
    let members = BTreeSet::from([identity.peer_id(), peer.peer_id(), outsider.peer_id()]);
    let state = ConversationState::new(conversation, identity.peer_id(), members);
    persist_state(&identity, &mut session, conversation_id, state, None);
    drop(session);

    let storage = vault
        .unlock("phase4-password")
        .expect("unlock after restart");
    assert!(matches!(
        MessengerController::start_with_control_log(&identity, NetworkConfig::direct(), storage),
        Err(ChatError::MlsRestore(_))
    ));
}

#[test]
fn pending_group_operation_restores_after_restart() {
    let directory = tempfile::tempdir().expect("temp dir");
    let (identity, vault, mut session) = vault_session(directory.path());
    let peer = Identity::generate().expect("peer");
    let conversation_id = [45u8; 16];
    let conversation = group_with_peer(
        &identity,
        &peer,
        conversation_id,
        session.try_clone().unwrap(),
    );
    let mut state = ConversationState::new(
        conversation,
        identity.peer_id(),
        BTreeSet::from([identity.peer_id(), peer.peer_id()]),
    );
    state.pending_operation = Some(PendingOperation {
        transaction_id: [46u8; 16],
        operation: GroupOperation::Add,
        target: Some(peer.peer_id()),
        commit: vec![1, 2, 3],
        awaited: BTreeMap::new(),
        welcome_target: Some(peer.peer_id()),
        welcome: Some(vec![4, 5, 6]),
        welcome_acked: false,
    });
    persist_state(&identity, &mut session, conversation_id, state, None);
    drop(session);

    let storage = vault
        .unlock("phase4-password")
        .expect("unlock after restart");
    let controller =
        MessengerController::start_with_control_log(&identity, NetworkConfig::direct(), storage)
            .expect("restore controller");
    let info = controller
        .info(conversation_id)
        .expect("restored conversation");
    assert_eq!(info.pending_operation, Some(GroupOperation::Add));
    let restored = controller
        .conversations
        .get(&conversation_id)
        .expect("restored state");
    let operation = restored
        .pending_operation
        .as_ref()
        .expect("pending operation");
    assert_eq!(operation.transaction_id, [46u8; 16]);
    assert_eq!(operation.target, Some(peer.peer_id()));
    assert_eq!(operation.welcome_target, Some(peer.peer_id()));
    assert!(!operation.welcome_acked);
}

#[test]
fn pruning_a_removed_peer_drops_only_that_peers_pending_state() {
    let (_, mut controller) = test_controller();
    let conversation_id = [63u8; 16];
    let other_conversation = [64u8; 16];
    let removed = Identity::generate().expect("removed").peer_id();
    let kept = Identity::generate().expect("kept").peer_id();
    let removed_only_message = [65u8; 16];
    let shared_message = [66u8; 16];
    let other_message = [67u8; 16];

    controller
        .message_conversations
        .insert(removed_only_message, conversation_id);
    controller
        .message_conversations
        .insert(shared_message, conversation_id);
    controller
        .message_conversations
        .insert(other_message, other_conversation);
    controller
        .pending_receipts
        .insert(removed_only_message, BTreeSet::from([removed]));
    controller
        .pending_receipts
        .insert(shared_message, BTreeSet::from([removed, kept]));
    controller
        .pending_receipts
        .insert(other_message, BTreeSet::from([removed]));
    controller.offline_queue.push_back(QueuedMessage {
        peer: removed,
        conversation_id,
        channel_id: DEFAULT_CHANNEL_ID,
        message_id: removed_only_message,
        queued_at: unix_time_seconds(),
        expires_at: u64::MAX,
        envelope_bytes: vec![1],
    });
    controller.offline_queue.push_back(QueuedMessage {
        peer: kept,
        conversation_id,
        channel_id: DEFAULT_CHANNEL_ID,
        message_id: shared_message,
        queued_at: unix_time_seconds(),
        expires_at: u64::MAX,
        envelope_bytes: vec![2],
    });

    controller.prune_removed_peer_state(conversation_id, &removed);

    assert!(
        !controller
            .pending_receipts
            .contains_key(&removed_only_message)
    );
    assert!(
        !controller
            .message_conversations
            .contains_key(&removed_only_message)
    );
    assert_eq!(
        controller.pending_receipts.get(&shared_message),
        Some(&BTreeSet::from([kept]))
    );
    assert_eq!(
        controller.pending_receipts.get(&other_message),
        Some(&BTreeSet::from([removed]))
    );
    assert_eq!(
        controller.message_conversations.get(&other_message),
        Some(&other_conversation)
    );
    assert_eq!(controller.offline_queue.len(), 1);
    assert_eq!(controller.offline_queue[0].peer, kept);
}

#[test]
fn receipt_expectations_and_channel_pending_state_restore_after_restart() {
    let directory = tempfile::tempdir().expect("temp dir");
    let (identity, vault, mut session) = vault_session(directory.path());
    let peer = Identity::generate().expect("peer");
    let conversation_id = [62u8; 16];
    let conversation = group_with_peer(
        &identity,
        &peer,
        conversation_id,
        session.try_clone().unwrap(),
    );
    let mut state = ConversationState::new(
        conversation,
        identity.peer_id(),
        BTreeSet::from([identity.peer_id(), peer.peer_id()]),
    );
    let (_envelope, message_id) = state
        .conversation
        .compose_v4(&identity, MessageKind::Channel, b"ciphertext")
        .expect("compose outgoing frame");
    state
        .conversation
        .mark_sent_to_peer(&message_id)
        .expect("mark sent to peer");
    state
        .channels
        .get_mut(&DEFAULT_CHANNEL_ID)
        .expect("default channel")
        .last_frame_id = Some(message_id);
    let mut pending_receipts = HashMap::new();
    pending_receipts.insert(message_id, BTreeSet::from([peer.peer_id()]));
    let mut message_conversations = HashMap::new();
    message_conversations.insert(message_id, conversation_id);
    persist_full_state(
        &identity,
        &mut session,
        conversation_id,
        &state,
        None,
        &pending_receipts,
        &message_conversations,
        &HashMap::new(),
        &VecDeque::new(),
    );
    drop(session);

    let storage = vault
        .unlock("phase4-password")
        .expect("unlock after restart");
    let controller =
        MessengerController::start_with_control_log(&identity, NetworkConfig::direct(), storage)
            .expect("restore controller");
    assert_eq!(
        controller.pending_receipts.get(&message_id),
        Some(&BTreeSet::from([peer.peer_id()]))
    );
    let restored = controller
        .conversations
        .get(&conversation_id)
        .expect("restored state");
    assert_eq!(
        restored.conversation.delivery_state(&message_id),
        Some(DeliveryState::SentToPeer)
    );
    assert_ne!(
        restored.conversation.delivery_state(&message_id),
        Some(DeliveryState::Delivered)
    );
    let info = controller.info(conversation_id).expect("conversation info");
    let default_channel = info
        .channels
        .iter()
        .find(|channel| channel.channel_id == DEFAULT_CHANNEL_ID)
        .expect("default channel");
    assert!(!default_channel.policy_acknowledged);
    assert_eq!(
        default_channel.group_status,
        ChannelGroupStatus::DefaultOnParent
    );
}

#[test]
fn queued_ciphertext_restores_without_persisting_plaintext() {
    let directory = tempfile::tempdir().expect("temp dir");
    let (identity, vault, mut session) = vault_session(directory.path());
    let peer = Identity::generate().expect("peer");
    let conversation_id = [63u8; 16];
    let conversation = group_with_peer(
        &identity,
        &peer,
        conversation_id,
        session.try_clone().unwrap(),
    );
    let mut state = ConversationState::new(
        conversation,
        identity.peer_id(),
        BTreeSet::from([identity.peer_id(), peer.peer_id()]),
    );
    let secret = "PENDING_QUEUE_SENTINEL_88";
    let queued = queued_message(&identity, &mut state, peer.peer_id(), secret);
    let message_id = queued.message_id;
    let mut pending_receipts = HashMap::new();
    pending_receipts.insert(message_id, BTreeSet::from([peer.peer_id()]));
    let mut message_conversations = HashMap::new();
    message_conversations.insert(message_id, conversation_id);
    let mut offline_queue = VecDeque::new();
    offline_queue.push_back(queued);
    persist_full_state(
        &identity,
        &mut session,
        conversation_id,
        &state,
        None,
        &pending_receipts,
        &message_conversations,
        &HashMap::new(),
        &offline_queue,
    );
    drop(session);

    for name in ["profile.db", "profile.db-wal", "profile.db-shm"] {
        let bytes = std::fs::read(directory.path().join(name)).unwrap_or_default();
        assert!(
            !bytes
                .windows(secret.len())
                .any(|window| window == secret.as_bytes()),
            "{name} contains queued plaintext"
        );
    }

    let storage = vault
        .unlock("phase4-password")
        .expect("unlock after restart");
    let controller =
        MessengerController::start_with_control_log(&identity, NetworkConfig::direct(), storage)
            .expect("restore controller");
    assert_eq!(controller.queued_count(&peer.peer_id()), 1);
    assert_eq!(
        controller.pending_receipts.get(&message_id),
        Some(&BTreeSet::from([peer.peer_id()]))
    );
    let restored = controller
        .conversations
        .get(&conversation_id)
        .expect("restored state");
    assert_eq!(
        restored.conversation.delivery_state(&message_id),
        Some(DeliveryState::Queued)
    );
    assert!(!format!("{controller:?}").contains(secret));
}

#[test]
fn restore_fails_when_record_epoch_disagrees_with_mls_state() {
    let result = assert_restore_fails_with_record_mutation(|record| {
        let epoch = record.epoch.expect("v2 epoch");
        record.epoch = Some(epoch.saturating_add(1));
    });
    assert!(matches!(result, Err(ChatError::MlsRestore(_))));
}

#[test]
fn restore_fails_when_record_group_id_is_tampered() {
    let result = assert_restore_fails_with_record_mutation(|record| {
        record.conversation_id = [99u8; 16];
    });
    assert!(matches!(result, Err(ChatError::MlsRestore(_))));
}

#[test]
fn restore_fails_when_record_peer_is_tampered() {
    let result = assert_restore_fails_with_record_mutation(|record| {
        record.peer = Identity::generate()
            .expect("outsider")
            .peer_id()
            .to_bytes()
            .to_vec();
    });
    assert!(matches!(result, Err(ChatError::MlsRestore(_))));
}

#[test]
fn restore_fails_when_pending_operation_target_is_inconsistent() {
    let result = assert_restore_fails_with_record_mutation(|record| {
        let outsider = Identity::generate().expect("outsider");
        record.pending_operation = PersistedPendingOperation::Detail(PersistedPendingDetail {
            transaction_id: [64u8; 16],
            operation: GroupOperation::Add.code(),
            target: Some(outsider.peer_id().to_bytes().to_vec()),
            commit: vec![1, 2, 3],
            awaited: Vec::new(),
            welcome_target: Some(outsider.peer_id().to_bytes().to_vec()),
            welcome: Some(vec![4, 5, 6]),
            welcome_acked: false,
        });
    });
    assert!(matches!(result, Err(ChatError::MlsRestore(_))));
}

#[test]
fn restore_fails_when_v1_record_had_a_pending_operation() {
    let result = assert_restore_fails_with_record_mutation(|record| {
        record.version = PERSISTED_CONVERSATION_V1;
        record.epoch = None;
        record.pending_operation = PersistedPendingOperation::Flag(true);
        record.outgoing.clear();
        record.receipts.clear();
        record.queued.clear();
    });
    assert!(matches!(result, Err(ChatError::MlsRestore(_))));
}

#[test]
fn restore_fails_when_queued_envelope_signature_is_tampered() {
    let directory = tempfile::tempdir().expect("temp dir");
    let (identity, vault, mut session) = vault_session(directory.path());
    let peer = Identity::generate().expect("peer");
    let conversation_id = [65u8; 16];
    let conversation = group_with_peer(
        &identity,
        &peer,
        conversation_id,
        session.try_clone().unwrap(),
    );
    let mut state = ConversationState::new(
        conversation,
        identity.peer_id(),
        BTreeSet::from([identity.peer_id(), peer.peer_id()]),
    );
    let mut queued = queued_message(&identity, &mut state, peer.peer_id(), "ciphertext");
    let last = queued.envelope_bytes.len() - 1;
    queued.envelope_bytes[last] ^= 0x01;
    let message_id = queued.message_id;
    let mut pending_receipts = HashMap::new();
    pending_receipts.insert(message_id, BTreeSet::from([peer.peer_id()]));
    let mut message_conversations = HashMap::new();
    message_conversations.insert(message_id, conversation_id);
    let mut offline_queue = VecDeque::new();
    offline_queue.push_back(queued);
    persist_full_state(
        &identity,
        &mut session,
        conversation_id,
        &state,
        None,
        &pending_receipts,
        &message_conversations,
        &HashMap::new(),
        &offline_queue,
    );
    drop(session);

    let storage = vault
        .unlock("phase4-password")
        .expect("unlock after restart");
    assert!(matches!(
        MessengerController::start_with_control_log(&identity, NetworkConfig::direct(), storage),
        Err(ChatError::MlsRestore(_))
    ));
}

#[test]
fn restart_fails_when_restored_active_channel_is_unknown() {
    let directory = tempfile::tempdir().expect("temp dir");
    let (identity, vault, mut session) = vault_session(directory.path());
    let peer = Identity::generate().expect("peer");
    let conversation_id = [47u8; 16];
    let conversation = group_with_peer(
        &identity,
        &peer,
        conversation_id,
        session.try_clone().unwrap(),
    );
    let state = ConversationState::new(
        conversation,
        identity.peer_id(),
        BTreeSet::from([identity.peer_id(), peer.peer_id()]),
    );
    persist_state(
        &identity,
        &mut session,
        conversation_id,
        state,
        Some([48u8; 16]),
    );
    drop(session);

    let storage = vault
        .unlock("phase4-password")
        .expect("unlock after restart");
    assert!(matches!(
        MessengerController::start_with_control_log(&identity, NetworkConfig::direct(), storage),
        Err(ChatError::MlsRestore(_))
    ));
}
