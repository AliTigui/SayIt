use super::*;
use p2p_groups::GroupError;
use p2p_identity::IdentityRole;
use p2p_messaging::MessageError;
use p2p_storage::Vault;

fn mls_public_key(identity: &Identity) -> Vec<u8> {
    identity
        .pq_role_public_bytes(IdentityRole::Mls)
        .expect("certified ML-DSA-65 MLS role key")
}

#[test]
fn pq_pins_come_only_from_verified_contact_records() {
    use p2p_identity::{accept_verification_offer, verify_verification_response};

    let alice = Identity::generate().expect("alice");
    let bob = Identity::generate().expect("bob");
    let now = unix_time_seconds();
    let offer = new_verification_offer(&alice, bob.peer_id(), now).expect("offer");
    let response = accept_verification_offer(&bob, &offer, now).expect("response");
    let summary =
        verify_verification_response(&offer, &response, now).expect("verification summary");
    let mut record =
        TrustedContactRecord::new_unverified(bob.peer_id(), bob.public_key_bytes(), None)
            .expect("unverified record");

    assert!(
        MessengerController::verified_pq_pins(&[record.clone()])
            .expect("unverified table")
            .application_keys
            .is_empty()
    );

    record
        .apply_verified(&summary, now)
        .expect("verified record");
    let pins = MessengerController::verified_pq_pins(&[record.clone()]).expect("verified table");
    assert_eq!(
        pins.application_keys
            .get(&bob.peer_id())
            .expect("pinned peer")
            .as_slice(),
        summary.pq_application_key()
    );

    record.mark_changed(TrustChangeReason::SasMismatch);
    assert!(
        MessengerController::verified_pq_pins(&[record])
            .expect("changed table")
            .application_keys
            .is_empty(),
        "a changed contact must not retain a transport pin"
    );
}

#[test]
fn offline_queue_prunes_only_locally_expired_entries() {
    let alice = Identity::generate().expect("alice");
    let bob = Identity::generate().expect("bob");
    let expired_id = [1u8; 16];
    let live_id = [2u8; 16];
    let legacy_id = [3u8; 16];
    let mut queue = VecDeque::from([
        QueuedMessage {
            peer: alice.peer_id(),
            conversation_id: [9u8; 16],
            channel_id: DEFAULT_CHANNEL_ID,
            message_id: expired_id,
            queued_at: 90,
            expires_at: 100,
            envelope_bytes: vec![1],
        },
        QueuedMessage {
            peer: bob.peer_id(),
            conversation_id: [9u8; 16],
            channel_id: DEFAULT_CHANNEL_ID,
            message_id: live_id,
            queued_at: 90,
            expires_at: 101,
            envelope_bytes: vec![2],
        },
        QueuedMessage {
            peer: alice.peer_id(),
            conversation_id: [9u8; 16],
            channel_id: DEFAULT_CHANNEL_ID,
            message_id: legacy_id,
            queued_at: 0,
            expires_at: 0,
            envelope_bytes: vec![3],
        },
    ]);

    let changed = prune_expired_offline_queue(&mut queue, 100);
    assert!(changed.contains(&[9u8; 16]));
    assert_eq!(queue.len(), 2);
    assert_eq!(queue[0].message_id, live_id);
    assert_eq!(queue[1].message_id, legacy_id);
    assert!(!queue[1].is_expired(100));
    assert_eq!(
        restored_offline_expiry(queue[1].expires_at, 100),
        100 + OFFLINE_QUEUE_TTL_SECS
    );
}

#[test]
fn legacy_persisted_queue_records_default_to_a_fresh_local_expiry() {
    let peer = Identity::generate().expect("peer");
    let json = serde_json::json!({
        "peer": peer.peer_id().to_bytes(),
        "conversation_id": vec![1u8; 16],
        "message_id": vec![2u8; 16],
        "envelope_bytes": [3u8, 4u8],
    })
    .to_string();
    let decoded: PersistedQueuedMessage = serde_json::from_str(&json).expect("legacy queue record");
    assert_eq!(decoded.queued_at, 0);
    assert_eq!(decoded.expires_at, 0);
    assert_eq!(
        restored_offline_expiry(decoded.expires_at, 1_000),
        1_000 + OFFLINE_QUEUE_TTL_SECS
    );
}

#[test]
fn verified_receipt_deletes_only_the_exact_peer_and_message() {
    let alice = Identity::generate().expect("alice");
    let bob = Identity::generate().expect("bob");
    let target_id = [7u8; 16];
    let other_id = [8u8; 16];
    let mut queue = VecDeque::from([
        QueuedMessage {
            peer: alice.peer_id(),
            conversation_id: [9u8; 16],
            channel_id: DEFAULT_CHANNEL_ID,
            message_id: target_id,
            queued_at: 10,
            expires_at: u64::MAX,
            envelope_bytes: vec![1],
        },
        QueuedMessage {
            peer: bob.peer_id(),
            conversation_id: [9u8; 16],
            channel_id: DEFAULT_CHANNEL_ID,
            message_id: target_id,
            queued_at: 10,
            expires_at: u64::MAX,
            envelope_bytes: vec![2],
        },
        QueuedMessage {
            peer: alice.peer_id(),
            conversation_id: [9u8; 16],
            channel_id: DEFAULT_CHANNEL_ID,
            message_id: other_id,
            queued_at: 10,
            expires_at: u64::MAX,
            envelope_bytes: vec![3],
        },
    ]);

    assert!(remove_verified_receipt_from_queue(
        &mut queue,
        &alice.peer_id(),
        &target_id
    ));
    assert_eq!(queue.len(), 2);
    assert_eq!(queue[0].peer, bob.peer_id());
    assert_eq!(queue[1].message_id, other_id);
    assert!(!remove_verified_receipt_from_queue(
        &mut queue,
        &alice.peer_id(),
        &target_id
    ));
}

#[test]
fn legacy_v4_setup_frames_fail_the_controller_decode_gate() {
    let (_, controller) = test_controller();
    let sender = Identity::generate().expect("sender");
    let frame = SetupEnvelope::legacy_v4_frame_for_tests(
        &sender,
        SetupMessage::WelcomeAck {
            conversation_id: [7; 16],
            transaction_id: [8; 16],
            accepted: true,
        },
    )
    .expect("valid classical frame");
    frame
        .verify(&sender.peer_id())
        .expect("legacy codec still verifies as a frame");
    let bytes = frame.to_bytes().expect("encoded legacy setup frame");

    let error = controller
        .decode_setup(swarm_peer(&sender.peer_id()).expect("swarm peer"), &bytes)
        .expect_err("a classical v4 setup frame must never enter the controller");
    assert!(error.to_string().contains("post-quantum"));
}

#[test]
fn legacy_v2_file_frames_fail_the_controller_receive_gate() {
    let (_, mut controller) = test_controller();
    let sender = Identity::generate().expect("sender");
    let frame = FileEnvelope::legacy_v2_frame_for_tests(
        &sender,
        FileMessage::Accept {
            transfer_id: [7; 16],
            accepted: true,
        },
    )
    .expect("valid classical frame");
    frame
        .verify(&sender.peer_id())
        .expect("legacy codec still verifies as a frame");
    let bytes = frame.to_bytes().expect("encoded legacy file frame");

    let error = controller
        .handle_file_request(
            FileResponseId::for_tests(1),
            sender.peer_id(),
            sender.peer_id(),
            &bytes,
        )
        .expect_err("a classical v2 file frame must never enter the controller");
    assert!(error.to_string().contains("version"));
}

#[test]
fn legacy_v3_application_frames_fail_the_controller_receive_gate() {
    let parent = [0x75u8; 16];
    let channel = [0x76u8; 16];
    let (admin, allowed, binding, mut admin_group, allowed_group) =
        bound_channel_pair(parent, channel);
    let frame = ChannelFrame::text(channel, 1, "legacy v3 payload").expect("channel frame");
    let (envelope, _message_id) = admin_group
        .compose_v3(
            &admin,
            MessageKind::Channel,
            &frame.to_bytes().expect("frame bytes"),
        )
        .expect("legacy v3 compose");
    let bytes = envelope.to_bytes().expect("encoded v3");

    let mut controller = start_pq_controller(&allowed, NetworkConfig::direct());
    let members = [admin.peer_id(), allowed.peer_id()];
    controller.conversations.insert(
        parent,
        channel_parent_state(&allowed, admin.peer_id(), channel, &members),
    );
    controller.channel_groups.insert(
        binding.group_id(),
        ChannelGroupState {
            binding,
            group: allowed_group,
            awaited: BTreeSet::new(),
            ready: true,
        },
    );

    let error = controller
        .receive_message(admin.peer_id(), &bytes)
        .expect_err("v3 wire must not enter the v4 controller receive gate");
    assert!(matches!(
        error,
        ChatError::Message(MessageError::BadProtocol)
    ));
    assert!(controller.messages.is_empty());
}

#[test]
fn v4_receive_gate_rejects_malformed_wrong_mac_and_cross_conversation_frames() {
    let sender = Identity::generate().expect("sender");
    let local = Identity::generate().expect("local");
    let mut source = MlsConversation::new(&sender).expect("source group");
    let (envelope, _message_id) = source
        .compose_v4(&sender, MessageKind::Text, b"cross-conversation probe")
        .expect("compose source frame");
    let bytes = envelope.to_bytes().expect("encode source frame");

    let receiver = MlsConversation::new(&local).expect("unrelated local group");
    let mut controller = start_pq_controller(&local, NetworkConfig::direct());
    controller.conversations.insert(
        receiver.id(),
        ConversationState::new(
            receiver,
            local.peer_id(),
            BTreeSet::from([local.peer_id(), sender.peer_id()]),
        ),
    );

    assert!(matches!(
        controller.receive_message(sender.peer_id(), &bytes[..12]),
        Err(ChatError::Message(_))
    ));

    let mut tampered = EnvelopeV4::from_bytes(&bytes).expect("decode source frame");
    tampered.mac[0] ^= 0x01;
    let tampered_bytes = tampered.to_bytes().expect("encode tampered frame");
    assert!(matches!(
        controller.receive_message(sender.peer_id(), &tampered_bytes),
        Err(ChatError::UnknownMessageRoute)
    ));

    assert!(matches!(
        controller.receive_message(sender.peer_id(), &bytes),
        Err(ChatError::UnknownMessageRoute)
    ));
    assert!(
        controller.messages.is_empty(),
        "an unauthenticated route must not create a displayed message"
    );
}

#[test]
fn two_groups_authenticating_one_v4_mac_are_ambiguous_and_fail_closed() {
    let directory = tempfile::tempdir().expect("temp dir");
    let (admin, vault, session) = vault_session(directory.path());
    let peer = Identity::generate().expect("peer");
    let source_id = [0xA1u8; 16];
    let mut source = group_with_peer(
        &admin,
        &peer,
        source_id,
        session.try_clone().expect("session clone"),
    );
    let first = MlsConversation::load_with_storage(
        &admin,
        source_id,
        session.try_clone().expect("session clone"),
    )
    .expect("first restored group");
    let second = MlsConversation::load_with_storage(
        &admin,
        source_id,
        session.try_clone().expect("session clone"),
    )
    .expect("second restored group");
    let (envelope, _message_id) = source
        .compose_v4(&admin, MessageKind::Text, b"ambiguous route probe")
        .expect("compose frame");
    let bytes = envelope.to_bytes().expect("encode frame");
    drop(vault);

    let mut controller = start_pq_controller(&admin, NetworkConfig::direct());
    for (alias, group) in [[0xB1u8; 16], [0xB2u8; 16]]
        .into_iter()
        .zip([first, second])
    {
        controller.conversations.insert(
            alias,
            ConversationState::new(
                group,
                admin.peer_id(),
                BTreeSet::from([admin.peer_id(), peer.peer_id()]),
            ),
        );
    }

    assert!(matches!(
        controller.receive_message(admin.peer_id(), &bytes),
        Err(ChatError::AmbiguousMessageRoute)
    ));
    assert!(controller.messages.is_empty());
}

#[test]
fn default_controller_privacy_status_is_all_off_and_unobserved() {
    let identity = Identity::generate().expect("identity");
    let controller = start_pq_controller(&identity, NetworkConfig::direct());
    let status = controller.network_privacy_status();

    assert!(!status.identify_enabled);
    assert!(!status.ping_enabled);
    assert!(!status.mdns_enabled);
    assert!(!status.kad_enabled);
    assert_eq!(status.kad_bootstrap_peers, 0);
    assert_eq!(status.relay_mode, p2p_network::RelayMode::Off);
    assert_eq!(status.relay_servers, 0);
    assert!(!status.autonat_enabled);
    assert!(!status.dcutr_enabled);
    assert_eq!(status.discovered_candidates, 0);
    assert_eq!(status.kad_routes, 0);
    assert_eq!(status.relay_reservations, 0);
    assert_eq!(status.relay_circuits, 0);
    assert_eq!(status.nat_status, "Unknown");
    assert_eq!(status.identified_peers, 0);
    assert_eq!(status.relayed_connections, 0);
    assert!(status.nat_description().contains("no AutoNAT observation"));
}

#[test]
fn key_refresh_policy_is_bounded_and_explicit() {
    assert!(KeyRefreshPolicy::new(Duration::ZERO).is_err());
    assert!(KeyRefreshPolicy::new(KeyRefreshPolicy::MIN - Duration::from_secs(1)).is_err());
    assert!(KeyRefreshPolicy::new(KeyRefreshPolicy::MAX + Duration::from_secs(1)).is_err());
    let bounded = KeyRefreshPolicy::new(KeyRefreshPolicy::MIN).expect("minimum policy");
    assert_eq!(bounded.max_key_age_secs(), 60 * 60);

    let (local, mut controller) = test_controller();
    assert_eq!(controller.key_refresh_policy(), KeyRefreshPolicy::default());
    let conversation = MlsConversation::new(&local).expect("joined group");
    let conversation_id = conversation.id();
    controller.conversations.insert(
        conversation_id,
        ConversationState::new(
            conversation,
            local.peer_id(),
            BTreeSet::from([local.peer_id()]),
        ),
    );
    assert!(controller.refresh_due_conversations().is_empty());

    controller.set_key_refresh_policy(bounded);
    controller
        .conversations
        .get_mut(&conversation_id)
        .expect("state")
        .last_key_refresh = unix_time_seconds().saturating_sub(bounded.max_key_age_secs());
    assert_eq!(
        controller.refresh_due_conversations(),
        vec![conversation_id]
    );
    let refreshed = controller.refresh_due_keys().expect("explicit refresh");
    assert_eq!(refreshed, vec![conversation_id]);
    assert!(
        controller.conversations[&conversation_id]
            .pending_operation
            .is_some()
    );
    assert!(controller.refresh_due_conversations().is_empty());
}

#[test]
fn key_refresh_never_forces_a_pending_or_non_admin_conversation() {
    let (local, mut controller) = test_controller();
    let other = Identity::generate().expect("other administrator");
    let policy = KeyRefreshPolicy::new(KeyRefreshPolicy::MIN).expect("minimum policy");
    controller.set_key_refresh_policy(policy);

    let admin_group = MlsConversation::new(&local).expect("admin group");
    let admin_id = admin_group.id();
    controller.conversations.insert(
        admin_id,
        ConversationState::new(
            admin_group,
            local.peer_id(),
            BTreeSet::from([local.peer_id()]),
        ),
    );
    let non_admin_group = MlsConversation::new(&local).expect("non-admin group");
    let non_admin_id = non_admin_group.id();
    controller.conversations.insert(
        non_admin_id,
        ConversationState::new(
            non_admin_group,
            other.peer_id(),
            BTreeSet::from([local.peer_id(), other.peer_id()]),
        ),
    );

    for state in controller.conversations.values_mut() {
        state.last_key_refresh = unix_time_seconds().saturating_sub(policy.max_key_age_secs());
    }
    assert_eq!(controller.refresh_due_conversations(), vec![admin_id]);

    controller
        .update_member_key(admin_id)
        .expect("first explicit update");
    controller
        .conversations
        .get_mut(&admin_id)
        .expect("admin state")
        .last_key_refresh = unix_time_seconds().saturating_sub(policy.max_key_age_secs());
    assert!(
        controller.refresh_due_conversations().is_empty(),
        "a pending MLS operation and a non-admin group must never be forced"
    );
}

#[test]
fn key_age_restarts_only_after_a_fully_acknowledged_update() {
    let (local, mut controller) = test_controller();
    let conversation = MlsConversation::new(&local).expect("joined group");
    let conversation_id = conversation.id();
    let old = unix_time_seconds().saturating_sub(10_000);
    let mut state = ConversationState::new(
        conversation,
        local.peer_id(),
        BTreeSet::from([local.peer_id()]),
    );
    state.last_key_refresh = old;
    controller.conversations.insert(conversation_id, state);

    controller
        .update_member_key(conversation_id)
        .expect("start update");
    assert_eq!(
        controller.conversations[&conversation_id].last_key_refresh, old,
        "starting an Update must not claim the new key is established"
    );

    for acked in controller
        .conversations
        .get_mut(&conversation_id)
        .expect("conversation")
        .pending_operation
        .as_mut()
        .expect("pending update")
        .awaited
        .values_mut()
    {
        *acked = true;
    }
    controller
        .finish_operation_if_ready(conversation_id)
        .expect("finish update");
    assert!(controller.conversations[&conversation_id].last_key_refresh > old);
    assert!(
        controller.conversations[&conversation_id]
            .pending_operation
            .is_none()
    );
}

#[test]
fn due_key_refresh_waits_for_every_member_to_connect() {
    let (local, mut controller) = test_controller();
    let peer = Identity::generate().expect("peer");
    let policy = KeyRefreshPolicy::new(KeyRefreshPolicy::MIN).expect("minimum policy");
    controller.set_key_refresh_policy(policy);
    let conversation = MlsConversation::new(&local).expect("joined group");
    let conversation_id = conversation.id();
    let mut state = ConversationState::new(
        conversation,
        local.peer_id(),
        BTreeSet::from([local.peer_id(), peer.peer_id()]),
    );
    state.last_key_refresh = unix_time_seconds().saturating_sub(policy.max_key_age_secs());
    controller.conversations.insert(conversation_id, state);

    assert!(
        controller.refresh_due_conversations().is_empty(),
        "an offline member must block an automatic MLS commit"
    );
    controller.connected_peers.insert(peer.peer_id());
    assert_eq!(
        controller.refresh_due_conversations(),
        vec![conversation_id]
    );
}

#[test]
fn poll_entry_point_refreshes_at_most_one_due_group() {
    let (local, mut controller) = test_controller();
    let policy = KeyRefreshPolicy::new(KeyRefreshPolicy::MIN).expect("minimum policy");
    controller.set_key_refresh_policy(policy);
    let mut ids = Vec::new();
    for _ in 0..2 {
        let conversation = MlsConversation::new(&local).expect("joined group");
        let id = conversation.id();
        let mut state = ConversationState::new(
            conversation,
            local.peer_id(),
            BTreeSet::from([local.peer_id()]),
        );
        state.last_key_refresh = unix_time_seconds().saturating_sub(policy.max_key_age_secs());
        controller.conversations.insert(id, state);
        ids.push(id);
    }
    ids.sort();

    let refreshed = controller.refresh_one_due_key().expect("one refresh");
    assert_eq!(refreshed, Some(ids[0]));
    assert_eq!(controller.refresh_due_conversations(), vec![ids[1]]);
}

#[test]
fn poll_throttles_automatic_refresh_and_never_starts_two_commits_per_tick() {
    let (local, mut controller) = test_controller();
    let policy = KeyRefreshPolicy::new(KeyRefreshPolicy::MIN).expect("minimum policy");
    controller.set_key_refresh_policy(policy);
    let mut ids = Vec::new();
    for _ in 0..2 {
        let conversation = MlsConversation::new(&local).expect("joined group");
        let id = conversation.id();
        let mut state = ConversationState::new(
            conversation,
            local.peer_id(),
            BTreeSet::from([local.peer_id()]),
        );
        state.last_key_refresh = unix_time_seconds().saturating_sub(policy.max_key_age_secs());
        controller.conversations.insert(id, state);
        ids.push(id);
    }
    ids.sort();

    // First controller tick starts exactly one signed Update commit.
    controller.poll();
    assert!(
        controller.conversations[&ids[0]]
            .pending_operation
            .is_some(),
        "the oldest due group must be refreshed by a controller tick"
    );
    assert!(
        controller.conversations[&ids[1]]
            .pending_operation
            .is_none(),
        "a single tick must never start two commits"
    );
    assert_eq!(controller.refresh_due_conversations(), vec![ids[1]]);

    // Event bursts inside the throttle interval cannot start another one.
    for _ in 0..8 {
        controller.poll();
    }
    assert!(
        controller.conversations[&ids[1]]
            .pending_operation
            .is_none(),
        "automatic refresh is bounded by the monotonic throttle"
    );

    // An elapsed throttle interval permits exactly one more commit.
    controller.next_refresh_check = Some(Instant::now() - Duration::from_secs(1));
    controller.poll();
    assert!(
        controller.conversations[&ids[1]]
            .pending_operation
            .is_some()
    );
    assert!(controller.refresh_due_conversations().is_empty());
}

fn seed_dummy_pq_pin(session: &p2p_storage::Session, identity: &Identity) {
    // Tests that only exercise controller/storage behavior still need a
    // verified PQ pin because PQ transport is mandatory at startup.
    if !session
        .trusted_contacts()
        .expect("trusted contacts")
        .is_empty()
    {
        return;
    }
    let peer = Identity::generate().expect("peer identity");
    let now = unix_time_seconds();
    let offer = new_verification_offer(identity, peer.peer_id(), now).expect("offer");
    let response = p2p_identity::accept_verification_offer(&peer, &offer, now).expect("response");
    let summary =
        p2p_identity::verify_verification_response(&offer, &response, now).expect("summary");
    let mut record =
        TrustedContactRecord::new_unverified(peer.peer_id(), peer.public_key_bytes(), None)
            .expect("record");
    record.apply_verified(&summary, now).expect("verified");
    session.store_trusted_contact(&record).expect("store");
}

fn start_pq_controller(identity: &Identity, config: NetworkConfig) -> MessengerController {
    let dir = tempfile::tempdir().expect("tempdir");
    let vault = p2p_storage::Vault::open(dir.path()).expect("vault");
    let session = vault
        .create("tester", "password", identity)
        .expect("session");
    seed_dummy_pq_pin(&session, identity);
    let controller =
        MessengerController::start_with_control_log(identity, config, session).expect("controller");
    std::mem::forget(dir);
    controller
}

fn test_controller() -> (Identity, MessengerController) {
    let identity = Identity::generate().expect("identity");
    let controller = start_pq_controller(&identity, NetworkConfig::direct());
    (identity, controller)
}

#[test]
fn offline_queue_rejects_a_full_queue_before_composing_ciphertext() {
    let (local, mut controller) = test_controller();
    let peer = Identity::generate().expect("peer");
    let conversation = MlsConversation::new(&local).expect("joined group");
    let conversation_id = conversation.id();
    let members = BTreeSet::from([local.peer_id(), peer.peer_id()]);
    let state = ConversationState::new(conversation, local.peer_id(), members);
    controller.conversations.insert(conversation_id, state);
    controller
        .peer_conversations
        .insert(peer.peer_id(), conversation_id);
    controller.active = Some(conversation_id);
    controller
        .active_channel
        .insert(conversation_id, DEFAULT_CHANNEL_ID);
    for index in 0..MAX_OFFLINE_QUEUE {
        controller.offline_queue.push_back(QueuedMessage {
            peer: peer.peer_id(),
            conversation_id,
            channel_id: DEFAULT_CHANNEL_ID,
            message_id: [index as u8; 16],
            queued_at: unix_time_seconds(),
            expires_at: u64::MAX,
            envelope_bytes: vec![0u8; 4],
        });
    }

    let before = controller.offline_queue.len();
    let error = controller
        .send_text(peer.peer_id(), "must not be queued")
        .expect_err("a full offline queue must fail closed");
    assert!(matches!(error, ChatError::OfflineQueueFull));
    assert_eq!(controller.offline_queue.len(), before);
    assert!(controller.messages.is_empty());
}

fn signed(identity: &Identity, message: SetupMessage) -> SetupEnvelope {
    SetupEnvelope::new(identity, message).expect("signed setup frame")
}

fn controller_with_restricted_channel(
    allowed: PeerId,
    excluded: PeerId,
) -> (
    Identity,
    MessengerController,
    [u8; 16],
    [u8; 16],
    ChannelScope,
) {
    let local = Identity::generate().expect("local identity");
    let conversation = MlsConversation::new(&local).expect("joined parent MLS group");
    let parent = conversation.id();
    let channel = [0x51u8; 16];
    let transaction_id = [0x52u8; 16];
    let mut members = BTreeSet::new();
    members.insert(local.peer_id());
    members.insert(allowed);
    members.insert(excluded);
    let mut state = ConversationState::new(conversation, local.peer_id(), members);
    let allowed_members = [local.peer_id(), allowed].into_iter().collect();
    state.channels.insert(
        channel,
        ChannelState {
            name: "private".to_owned(),
            creator: local.peer_id(),
            members: allowed_members,
            revision: 1,
            last_frame_id: None,
        },
    );
    let (_, mut controller) = test_controller();
    controller.conversations.insert(parent, state);
    (
        local,
        controller,
        parent,
        channel,
        ChannelScope {
            parent_conversation_id: parent,
            channel_id: channel,
            transaction_id,
        },
    )
}

#[test]
fn channel_setup_scope_binds_parent_channel_transaction_and_peer() {
    let allowed = Identity::generate().expect("allowed peer");
    let excluded = Identity::generate().expect("excluded peer");
    let (_local, controller, parent, channel, scope) =
        controller_with_restricted_channel(allowed.peer_id(), excluded.peer_id());
    let frame = signed(
        &allowed,
        SetupMessage::ChannelKeyPackageRequest {
            conversation_id: parent,
            channel_id: channel,
            transaction_id: scope.transaction_id,
        },
    );

    let binding = controller
        .validate_channel_setup_scope(&allowed.peer_id(), &frame, &scope)
        .expect("allowed member has a valid channel scope");
    assert_eq!(binding.parent_conversation_id(), parent);
    assert_eq!(binding.channel_id(), channel);
    assert_eq!(
        binding.group_id(),
        p2p_groups::channel_group_id(parent, channel)
    );

    let wrong_parent = ChannelScope {
        parent_conversation_id: [0x61u8; 16],
        ..scope
    };
    let wrong_channel = ChannelScope {
        channel_id: [0x62u8; 16],
        ..scope
    };
    let wrong_transaction = ChannelScope {
        transaction_id: [0x63u8; 16],
        ..scope
    };
    for wrong in [wrong_parent, wrong_channel, wrong_transaction] {
        assert!(matches!(
            controller.validate_channel_setup_scope(&allowed.peer_id(), &frame, &wrong),
            Err(ChatError::InvalidSetup(_))
        ));
    }
    assert!(matches!(
        controller.validate_channel_setup_scope(&excluded.peer_id(), &frame, &scope),
        Err(ChatError::UnexpectedSender)
    ));
}

#[test]
fn excluded_parent_member_cannot_validate_a_channel_setup_scope() {
    let allowed = Identity::generate().expect("allowed peer");
    let excluded = Identity::generate().expect("excluded parent member");
    let (_local, controller, parent, channel, scope) =
        controller_with_restricted_channel(allowed.peer_id(), excluded.peer_id());
    let frame = signed(
        &excluded,
        SetupMessage::ChannelWelcome {
            conversation_id: parent,
            channel_id: channel,
            transaction_id: scope.transaction_id,
            welcome: vec![1, 2, 3],
        },
    );

    let error = controller
        .validate_channel_setup_scope(&excluded.peer_id(), &frame, &scope)
        .expect_err("excluded parent member must not open channel setup");
    assert!(matches!(error, ChatError::NotChannelMember));
    let state = controller
        .conversations
        .get(&parent)
        .expect("parent conversation remains");
    assert!(
        !state
            .channels
            .get(&channel)
            .expect("restricted channel remains")
            .members
            .contains(&excluded.peer_id())
    );
}
