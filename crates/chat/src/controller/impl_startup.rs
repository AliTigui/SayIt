impl MessengerController {
    /// Start the direct-connect worker with the vault identity and default
    /// file quarantine/security policy. No peer is contacted until an explicit
    /// address is dialed. With no scanner configured, file scans report
    /// `Unavailable` and release is denied.
    pub fn start(identity: &Identity, config: NetworkConfig) -> Result<Self, ChatError> {
        Self::start_with_file_config(identity, config, FileConfig::default())
    }

    /// Start with an independent connection to the unlocked vault so already
    /// authenticated setup/group-control frames are rejected durably, including
    /// after an application restart. The vault identity must be this session's
    /// identity. This does not restore MLS group state.
    pub fn start_with_control_log(
        identity: &Identity,
        config: NetworkConfig,
        storage: Session,
    ) -> Result<Self, ChatError> {
        Self::build(
            identity,
            config,
            FileConfig::default(),
            SecurityConfig::default(),
            DEFAULT_FILE_TRANSFER_TIMEOUT,
            Some(storage),
        )
    }

    /// Start with an unlocked vault and explicit file-transfer/security policy.
    /// As with `start_with_control_log`, only verified vault contacts authorize
    /// transport connections. Caller-supplied pins are not trusted.
    pub fn start_with_vault_and_file_policy(
        identity: &Identity,
        config: NetworkConfig,
        storage: Session,
        file_config: FileConfig,
        security_config: SecurityConfig,
        transfer_timeout: Duration,
    ) -> Result<Self, ChatError> {
        Self::build(
            identity,
            config,
            file_config,
            security_config,
            transfer_timeout,
            Some(storage),
        )
    }

    /// Start with an explicit file-transfer inactivity timeout. Values below
    /// 1 ms or above [`MAX_FILE_TRANSFER_TIMEOUT`] are rejected so a caller
    /// cannot accidentally disable the lifetime bound or make it unusably
    /// short. Existing constructors use
    /// [`DEFAULT_FILE_TRANSFER_TIMEOUT`].
    pub fn start_with_transfer_timeout(
        identity: &Identity,
        config: NetworkConfig,
        file_config: FileConfig,
        security_config: SecurityConfig,
        transfer_timeout: Duration,
    ) -> Result<Self, ChatError> {
        Self::build(
            identity,
            config,
            file_config,
            security_config,
            transfer_timeout,
            None,
        )
    }

    /// Restore joined conversations and their authenticated pending state. Every
    /// restored item is bound to the loaded MLS group, epoch, membership, and
    /// encrypted record; anything inconsistent fails startup.
    fn restore_joined_conversations(
        identity: &Identity,
        storage: &Session,
    ) -> Result<RestoredConversations, ChatError> {
        let local = identity.peer_id();
        let now = unix_time_seconds();
        let mut restored = RestoredConversations::empty();
        let mut first_joined = None;
        let mut parent_ids = Vec::new();
        let mut channel_records = Vec::new();
        for group_id in storage.mls_group_ids()? {
            let parent_bytes = storage.load_mls_state(
                &group_id,
                PERSISTED_CONVERSATION_LABEL,
                PERSISTED_CONVERSATION_LABEL.as_bytes(),
            )?;
            let channel_bytes = storage.load_mls_state(
                &group_id,
                PERSISTED_CHANNEL_GROUP_LABEL,
                PERSISTED_CHANNEL_GROUP_LABEL.as_bytes(),
            )?;
            match (parent_bytes, channel_bytes) {
                (Some(_), Some(_)) => {
                    return Err(ChatError::MlsRestore(
                        "one MLS group has both parent and channel metadata",
                    ));
                }
                (Some(_), None) => parent_ids.push(group_id),
                (None, Some(bytes)) => {
                    channel_records.push((group_id, PersistedChannelGroup::decode(&bytes)?));
                }
                (None, None) => {
                    return Err(ChatError::MlsRestore(
                        "encrypted conversation metadata is missing",
                    ));
                }
            }
        }
        for conversation_id in parent_ids {
            let bytes = storage
                .load_mls_state(
                    &conversation_id,
                    PERSISTED_CONVERSATION_LABEL,
                    PERSISTED_CONVERSATION_LABEL.as_bytes(),
                )?
                .ok_or(ChatError::MlsRestore(
                    "encrypted conversation metadata is missing",
                ))?;
            let record = PersistedConversation::decode(&bytes)?;
            if record.conversation_id != conversation_id {
                return Err(ChatError::MlsRestore(
                    "restored conversation id does not match its group",
                ));
            }
            if record.version == PERSISTED_CONVERSATION_V1 && record.pending_operation.is_pending()
            {
                // A v1 record has no authenticated operation payload, so a
                // pending flag can only be cleared without lying.
                return Err(ChatError::MlsRestore(
                    "a group operation was pending at shutdown",
                ));
            }
            let status = status_from_code(record.status_code, record.status_reason)?;
            if status != ConversationStatus::Joined {
                // Setup and failed conversations remain encrypted but are not
                // reconstructed as joined groups.
                continue;
            }

            let peer = parse_persisted_peer(&record.peer)?;
            let admin = parse_persisted_peer(&record.admin)?;
            if peer == local {
                return Err(ChatError::MlsRestore(
                    "restored conversation has no remote peer",
                ));
            }
            let mut members = BTreeSet::new();
            for encoded in &record.members {
                if !members.insert(parse_persisted_peer(encoded)?) {
                    return Err(ChatError::MlsRestore(
                        "restored member list contains a duplicate",
                    ));
                }
            }
            if !members.contains(&local) || !members.contains(&admin) || !members.contains(&peer) {
                return Err(ChatError::MlsRestore(
                    "restored group policy is inconsistent",
                ));
            }

            let conversation = MlsConversation::load_with_storage(
                identity,
                conversation_id,
                storage.try_clone()?,
            )?;
            let group_members: BTreeSet<PeerId> = conversation.members()?.into_iter().collect();
            if group_members != members {
                return Err(ChatError::MlsRestore(
                    "restored membership does not match MLS group state",
                ));
            }
            let epoch = match record.epoch {
                Some(epoch) if epoch == conversation.epoch() => epoch,
                Some(_) => {
                    return Err(ChatError::MlsRestore(
                        "restored record epoch does not match MLS group state",
                    ));
                }
                None => conversation.epoch(),
            };

            let mut state = ConversationState::new(conversation, admin, members.clone());
            state.conversation.restore_epoch(epoch)?;
            // Every still-pending outgoing message consumed a distinct local
            // sequence, and a queued frame proves at least one compose. A
            // restored snapshot that understates the sequence could reuse it
            // after restart, so fail closed. Version 1 lacks authenticated
            // outgoing history and is checked by its legacy rules above.
            if record.version == PERSISTED_CONVERSATION_VERSION
                && (record.next_sequence < (record.outgoing.len() as u64).saturating_add(1)
                    || (!record.queued.is_empty() && record.next_sequence < 2))
            {
                return Err(ChatError::MlsRestore(
                    "restored conversation sequence predates its outgoing history",
                ));
            }
            state.conversation.restore_sequence(record.next_sequence)?;
            state.channels.clear();
            for channel in record.channels {
                let creator = parse_persisted_peer(&channel.creator)?;
                if !members.contains(&creator) {
                    return Err(ChatError::MlsRestore(
                        "restored channel creator is not a group member",
                    ));
                }
                let mut channel_members = BTreeSet::new();
                for encoded in &channel.members {
                    let member = parse_persisted_peer(encoded)?;
                    if !members.contains(&member) || !channel_members.insert(member) {
                        return Err(ChatError::MlsRestore(
                            "restored channel membership is inconsistent",
                        ));
                    }
                }
                if channel.id == DEFAULT_CHANNEL_ID && channel_members != members {
                    return Err(ChatError::MlsRestore(
                        "restored default channel membership is inconsistent",
                    ));
                }
                if channel.id != DEFAULT_CHANNEL_ID && channel.revision == 0 {
                    return Err(ChatError::MlsRestore(
                        "restored channel revision is invalid",
                    ));
                }
                state.channels.insert(
                    channel.id,
                    ChannelState {
                        name: channel.name,
                        creator,
                        members: channel_members,
                        revision: channel.revision,
                        last_frame_id: channel.last_frame_id,
                    },
                );
            }
            if !state.channels.contains_key(&DEFAULT_CHANNEL_ID) {
                return Err(ChatError::MlsRestore("restored default channel is missing"));
            }
            let selected = match record.active_channel {
                Some(id) if state.channels.contains_key(&id) => id,
                None => DEFAULT_CHANNEL_ID,
                Some(_) => {
                    return Err(ChatError::MlsRestore("restored active channel is unknown"));
                }
            };

            let mut receipt_expectations = HashMap::new();
            for item in &record.receipts {
                if item.peers.is_empty() || receipt_expectations.contains_key(&item.message_id) {
                    return Err(ChatError::MlsRestore(
                        "restored receipt expectation is invalid",
                    ));
                }
                let mut peers = BTreeSet::new();
                for encoded in &item.peers {
                    let expected = parse_persisted_peer(encoded)?;
                    if expected == local || !members.contains(&expected) || !peers.insert(expected)
                    {
                        return Err(ChatError::MlsRestore(
                            "restored receipt peer is inconsistent",
                        ));
                    }
                }
                receipt_expectations.insert(item.message_id, peers);
            }

            let mut queued_messages = VecDeque::new();
            let mut queued_ids = HashSet::new();
            for item in &record.queued {
                let queued_peer = parse_persisted_peer(&item.peer)?;
                if queued_peer == local
                    || !members.contains(&queued_peer)
                    || item.conversation_id != conversation_id
                    || !queued_ids.insert((queued_peer, item.message_id))
                {
                    return Err(ChatError::MlsRestore(
                        "restored queued message is inconsistent",
                    ));
                }
                let expires_at = restored_offline_expiry(item.expires_at, now);
                if offline_expiry_elapsed(expires_at, now) {
                    continue;
                }
                state
                    .conversation
                    .verify_queued_v4(&item.envelope_bytes)
                    .map_err(|_| {
                        ChatError::MlsRestore("restored v4 queue frame is not group-authenticated")
                    })?;
                queued_messages.push_back(QueuedMessage {
                    peer: queued_peer,
                    conversation_id,
                    channel_id: DEFAULT_CHANNEL_ID,
                    message_id: item.message_id,
                    queued_at: if item.queued_at == 0 {
                        now
                    } else {
                        item.queued_at
                    },
                    expires_at,
                    envelope_bytes: item.envelope_bytes.clone(),
                });
            }

            let queued_message_ids: HashSet<[u8; 16]> =
                queued_messages.iter().map(|item| item.message_id).collect();
            let mut restored_outgoing = HashSet::new();
            for item in &record.outgoing {
                if !restored_outgoing.insert(item.message_id)
                    || !receipt_expectations.contains_key(&item.message_id)
                {
                    return Err(ChatError::MlsRestore(
                        "restored outgoing state has no receipt expectation",
                    ));
                }
                let delivery = if queued_message_ids.contains(&item.message_id) {
                    match item.state_code {
                        OUTGOING_QUEUED_CODE => DeliveryState::Queued,
                        _ => {
                            return Err(ChatError::MlsRestore(
                                "restored queued message has an invalid state",
                            ));
                        }
                    }
                } else {
                    match item.state_code {
                        OUTGOING_SENT_CODE => DeliveryState::SentToPeer,
                        _ => {
                            return Err(ChatError::MlsRestore(
                                "restored receipt expectation has an invalid state",
                            ));
                        }
                    }
                };
                state
                    .conversation
                    .restore_outgoing(&item.message_id, delivery)?;
            }
            if receipt_expectations
                .keys()
                .any(|id| !restored_outgoing.contains(id))
                || queued_message_ids
                    .iter()
                    .any(|id| !receipt_expectations.contains_key(id))
            {
                return Err(ChatError::MlsRestore(
                    "restored pending state is incomplete",
                ));
            }

            state.last_key_refresh = record.last_key_refresh;
            state.pending_operation = match &record.pending_operation {
                PersistedPendingOperation::Flag(false) => None,
                PersistedPendingOperation::Flag(true) => {
                    return Err(ChatError::MlsRestore(
                        "a group operation was pending at shutdown",
                    ));
                }
                PersistedPendingOperation::Detail(detail) => {
                    Some(restore_pending_operation(detail, &members, &local)?)
                }
            };
            state.status = ConversationStatus::Joined;
            for member in &members {
                if *member != local {
                    restored.peer_conversations.insert(*member, conversation_id);
                }
            }
            for message_id in receipt_expectations.keys() {
                match restored.message_conversations.get(message_id) {
                    Some(existing) if existing != &conversation_id => {
                        return Err(ChatError::MlsRestore(
                            "restored message id is bound to two conversations",
                        ));
                    }
                    Some(_) => {}
                    None => {
                        restored
                            .message_conversations
                            .insert(*message_id, conversation_id);
                    }
                }
            }
            restored.pending_receipts.extend(receipt_expectations);
            restored.offline_queue.extend(queued_messages);
            restored.active_channel.insert(conversation_id, selected);
            restored.conversations.insert(conversation_id, state);
            if first_joined.is_none() {
                first_joined = Some(conversation_id);
            }
        }

        for (group_id, record) in channel_records {
            let binding =
                ChannelGroupBinding::new(record.parent_conversation_id, record.channel_id);
            if binding.group_id() != group_id
                || record.group_id != group_id
                || record.parent_conversation_id == group_id
                || record.channel_id == DEFAULT_CHANNEL_ID
            {
                return Err(ChatError::MlsRestore(
                    "restored channel group binding is inconsistent",
                ));
            }
            let allowed =
                {
                    let parent_state = restored
                        .conversations
                        .get(&record.parent_conversation_id)
                        .ok_or(ChatError::MlsRestore(
                        "restored channel group has no parent conversation",
                    ))?;
                    if parent_state.status != ConversationStatus::Joined {
                        return Err(ChatError::MlsRestore(
                            "restored channel group parent is not joined",
                        ));
                    }
                    let channel = parent_state.channels.get(&record.channel_id).ok_or(
                        ChatError::MlsRestore("restored channel group has no parent channel"),
                    )?;
                    let mut allowed = BTreeSet::new();
                    for encoded in &record.allowed_members {
                        let member = parse_persisted_peer(encoded)?;
                        if !parent_state.members.contains(&member) || !allowed.insert(member) {
                            return Err(ChatError::MlsRestore(
                                "restored channel allowed membership is inconsistent",
                            ));
                        }
                    }
                    if allowed != channel.members || channel.revision != record.channel_revision {
                        return Err(ChatError::MlsRestore(
                            "restored channel group does not match channel policy",
                        ));
                    }
                    allowed
                };
            // The local admin is always in the derived MLS group even when the
            // channel policy lists only remote peers.
            let mut expected_group_members = allowed.clone();
            expected_group_members.insert(local);
            let mut group_members = BTreeSet::new();
            for encoded in &record.members {
                let member = parse_persisted_peer(encoded)?;
                if !expected_group_members.contains(&member) || !group_members.insert(member) {
                    return Err(ChatError::MlsRestore(
                        "restored channel group membership is inconsistent",
                    ));
                }
            }
            if group_members != expected_group_members {
                return Err(ChatError::MlsRestore(
                    "restored channel group membership does not match policy",
                ));
            }
            let mut awaited = BTreeSet::new();
            for encoded in &record.awaited {
                if !awaited.insert(parse_persisted_peer(encoded)?) {
                    return Err(ChatError::MlsRestore(
                        "restored channel acknowledgement peer is duplicated",
                    ));
                }
            }
            if !record.ready || !awaited.is_empty() {
                return Err(ChatError::MlsRestore(
                    "a channel group setup was pending at shutdown",
                ));
            }
            let mut group =
                MlsChannelGroup::load_with_storage(identity, binding, storage.try_clone()?)?;
            if group.id() != group_id || group.epoch() != record.epoch {
                return Err(ChatError::MlsRestore(
                    "restored channel MLS epoch does not match its record",
                ));
            }
            group.restore_epoch(record.epoch)?;
            if record.next_sequence < (record.outgoing.len() as u64).saturating_add(1)
                || (!record.queued.is_empty() && record.next_sequence < 2)
            {
                return Err(ChatError::MlsRestore(
                    "restored channel sequence predates its outgoing history",
                ));
            }
            group.restore_sequence(record.next_sequence)?;
            let mls_members: BTreeSet<PeerId> = group.members()?.into_iter().collect();
            if mls_members != group_members {
                return Err(ChatError::MlsRestore(
                    "restored channel MLS membership does not match its record",
                ));
            }

            let mut receipt_expectations = HashMap::new();
            for item in &record.receipts {
                if item.peers.is_empty() || receipt_expectations.contains_key(&item.message_id) {
                    return Err(ChatError::MlsRestore(
                        "restored channel receipt expectation is invalid",
                    ));
                }
                let mut peers = BTreeSet::new();
                for encoded in &item.peers {
                    let expected = parse_persisted_peer(encoded)?;
                    if expected == local || !allowed.contains(&expected) || !peers.insert(expected)
                    {
                        return Err(ChatError::MlsRestore(
                            "restored channel receipt peer is inconsistent",
                        ));
                    }
                }
                receipt_expectations.insert(item.message_id, peers);
            }
            let mut queued_messages = VecDeque::new();
            let mut queued_ids = HashSet::new();
            for item in &record.queued {
                let queued_peer = parse_persisted_peer(&item.peer)?;
                if queued_peer == local
                    || !allowed.contains(&queued_peer)
                    || item.conversation_id != record.parent_conversation_id
                    || item.channel_id != record.channel_id
                    || !queued_ids.insert((queued_peer, item.message_id))
                {
                    return Err(ChatError::MlsRestore(
                        "restored channel queued message is inconsistent",
                    ));
                }
                let expires_at = restored_offline_expiry(item.expires_at, now);
                if offline_expiry_elapsed(expires_at, now) {
                    continue;
                }
                group.verify_queued_v4(&item.envelope_bytes).map_err(|_| {
                    ChatError::MlsRestore(
                        "restored channel v4 queue frame is not group-authenticated",
                    )
                })?;
                queued_messages.push_back(QueuedMessage {
                    peer: queued_peer,
                    conversation_id: record.parent_conversation_id,
                    channel_id: record.channel_id,
                    message_id: item.message_id,
                    queued_at: if item.queued_at == 0 {
                        now
                    } else {
                        item.queued_at
                    },
                    expires_at,
                    envelope_bytes: item.envelope_bytes.clone(),
                });
            }
            let queued_message_ids: HashSet<[u8; 16]> =
                queued_messages.iter().map(|item| item.message_id).collect();
            let mut restored_outgoing = HashSet::new();
            for item in &record.outgoing {
                if !restored_outgoing.insert(item.message_id)
                    || !receipt_expectations.contains_key(&item.message_id)
                {
                    return Err(ChatError::MlsRestore(
                        "restored channel outgoing state has no receipt expectation",
                    ));
                }
                let delivery = if queued_message_ids.contains(&item.message_id) {
                    match item.state_code {
                        OUTGOING_QUEUED_CODE => DeliveryState::Queued,
                        _ => {
                            return Err(ChatError::MlsRestore(
                                "restored queued channel message has an invalid state",
                            ));
                        }
                    }
                } else {
                    match item.state_code {
                        OUTGOING_SENT_CODE => DeliveryState::SentToPeer,
                        _ => {
                            return Err(ChatError::MlsRestore(
                                "restored channel receipt expectation has an invalid state",
                            ));
                        }
                    }
                };
                group.restore_outgoing(&item.message_id, delivery)?;
            }
            if receipt_expectations
                .keys()
                .any(|id| !restored_outgoing.contains(id))
                || queued_message_ids
                    .iter()
                    .any(|id| !receipt_expectations.contains_key(id))
            {
                return Err(ChatError::MlsRestore(
                    "restored channel pending state is incomplete",
                ));
            }
            if record
                .receipts
                .iter()
                .any(|item| queued_message_ids.contains(&item.message_id))
                && record.outgoing.iter().any(|item| {
                    queued_message_ids.contains(&item.message_id)
                        && item.state_code != OUTGOING_QUEUED_CODE
                })
            {
                return Err(ChatError::MlsRestore(
                    "restored channel queue state is inconsistent",
                ));
            }
            for message_id in receipt_expectations.keys() {
                match restored.message_conversations.get(message_id) {
                    Some(existing) if existing != &record.parent_conversation_id => {
                        return Err(ChatError::MlsRestore(
                            "restored message id is bound to two conversations",
                        ));
                    }
                    Some(_) => {}
                    None => {
                        restored
                            .message_conversations
                            .insert(*message_id, record.parent_conversation_id);
                    }
                }
                match restored.message_channel_routes.get(message_id) {
                    Some(existing) if existing != &record.channel_id => {
                        return Err(ChatError::MlsRestore(
                            "restored message id is bound to two channel groups",
                        ));
                    }
                    Some(_) => {}
                    None => {
                        restored
                            .message_channel_routes
                            .insert(*message_id, record.channel_id);
                    }
                }
            }
            restored.pending_receipts.extend(receipt_expectations);
            restored.offline_queue.extend(queued_messages);
            restored.channel_groups.insert(
                group_id,
                ChannelGroupState {
                    binding,
                    group,
                    awaited: BTreeSet::new(),
                    ready: true,
                },
            );
        }
        restored.active = first_joined;
        Ok(restored)
    }

    #[allow(clippy::too_many_arguments)]
    fn build(
        identity: &Identity,
        config: NetworkConfig,
        file_config: FileConfig,
        security_config: SecurityConfig,
        transfer_timeout: Duration,
        storage: Option<Session>,
    ) -> Result<Self, ChatError> {
        if transfer_timeout < Duration::from_millis(1)
            || transfer_timeout > MAX_FILE_TRANSFER_TIMEOUT
        {
            return Err(ChatError::InvalidTransferTimeout);
        }
        if storage
            .as_ref()
            .is_some_and(|vault| vault.identity().peer_id() != identity.peer_id())
        {
            return Err(ChatError::ControlLogIdentityMismatch);
        }
        let restored = match storage.as_ref() {
            Some(storage) => Self::restore_joined_conversations(identity, storage)?,
            None => RestoredConversations::empty(),
        };
        let config = Self::apply_trusted_pq_pins(config, storage.as_ref())?;
        let redial_config = RedialConfig::from(&config);
        let network = Network::start(identity, config)?;
        Ok(Self {
            identity: identity.clone(),
            network,
            conversations: restored.conversations,
            peer_conversations: restored.peer_conversations,
            pending_key_packages: HashMap::new(),
            pending_channel_key_packages: HashMap::new(),
            channel_groups: restored.channel_groups,
            pending_channel_setups: HashMap::new(),
            pending_channel_policy_acks: HashMap::new(),
            outstanding_setup: HashMap::new(),
            outstanding_pairwise_endpoint_announcements: HashMap::new(),
            group_requests: HashMap::new(),
            outstanding_messages: HashMap::new(),
            message_conversations: restored.message_conversations,
            message_channel_routes: restored.message_channel_routes,
            pending_receipts: restored.pending_receipts,
            applied_commits: HashMap::new(),
            setup_replay: SetupReplayCache::default(),
            offline_queue: restored.offline_queue,
            redial_config,
            dialed_addresses: HashMap::new(),
            redial: HashMap::new(),
            connected_peers: BTreeSet::new(),
            messages: Vec::new(),
            active: restored.active,
            active_channel: restored.active_channel,
            file_config,
            security_config,
            outgoing_files: HashMap::new(),
            incoming_files: HashMap::new(),
            file_requests: HashMap::new(),
            outgoing_file_routes: HashMap::new(),
            transfer_timeout,
            transfer_deadlines: HashMap::new(),
            storage,
            verification_offers: HashMap::new(),
            trust_policy: ContactTrustPolicy::default(),
            key_refresh_policy: KeyRefreshPolicy::default(),
            next_refresh_check: None,
            next_group_retry_check: None,
            last_group_retry: None,
            pairwise_routing_enabled: false,
            pairwise_route_owners: HashMap::new(),
            last_error: None,
        })
    }

    /// Start with an explicit quarantine directory. Tests and installers can
    /// place ciphertext-only quarantine outside any executable directory. The
    /// default security config has no scanner and denies every release.
    pub fn start_with_file_config(
        identity: &Identity,
        config: NetworkConfig,
        file_config: FileConfig,
    ) -> Result<Self, ChatError> {
        Self::start_with_security_config(identity, config, file_config, SecurityConfig::default())
    }

    /// Start with an explicit quarantine directory and an independent scanner
    /// plus release policy supplied by the application.
    pub fn start_with_security_config(
        identity: &Identity,
        config: NetworkConfig,
        file_config: FileConfig,
        security_config: SecurityConfig,
    ) -> Result<Self, ChatError> {
        Self::start_with_transfer_timeout(
            identity,
            config,
            file_config,
            security_config,
            DEFAULT_FILE_TRANSFER_TIMEOUT,
        )
    }

    pub fn identity(&self) -> &Identity {
        &self.identity
    }

    /// Local policy for allowing unverified contacts to begin MLS setup.
    pub fn trust_policy(&self) -> ContactTrustPolicy {
        self.trust_policy
    }

    /// Set the policy. RequireVerified blocks setup until a mutual SAS check
    /// completes; AllowUnverified never labels the peer as trusted.
    pub fn set_trust_policy(&mut self, policy: ContactTrustPolicy) {
        self.trust_policy = policy;
    }

    /// Local MLS leaf-key age bound. This controls which conversations
    /// [`Self::refresh_due_conversations`] reports as due to the throttled
    /// automatic check in [`Self::poll`]; it never changes a key itself.
    pub fn key_refresh_policy(&self) -> KeyRefreshPolicy {
        self.key_refresh_policy
    }

    /// Replace the local refresh policy. The policy is bounded by
    /// [`KeyRefreshPolicy::new`] and never changes an existing MLS key itself.
    pub fn set_key_refresh_policy(&mut self, policy: KeyRefreshPolicy) {
        self.key_refresh_policy = policy;
    }

    /// Build the pinned PQ transport table only from locally verified contacts.
    /// Unverified, changed, and compromised records contribute no pin, and a
    /// verified record without a certified application key fails closed rather
    /// than falling back to a self-contained peer proof.
    pub fn verified_pq_pins(
        records: &[TrustedContactRecord],
    ) -> Result<PqTransportConfig, ChatError> {
        let mut pins = PqTransportConfig::default();
        for record in records {
            if record.state() != ContactTrustState::Verified {
                continue;
            }
            let key = record.pinned_pq_application_key().ok_or_else(|| {
                ChatError::TrustedContact(
                    "verified contact has no certified PQ application pin".to_owned(),
                )
            })?;
            pins.insert(record.peer(), key)
                .map_err(ChatError::TrustedContact)?;
        }
        Ok(pins)
    }

    /// Replace caller-supplied pins with the verified-contact table. PQ
    /// transport is mandatory, so caller pins are never trusted directly: only
    /// a verified contact record, stored in the encrypted vault, can authorize
    /// a peer. An empty table is valid before the first contact is verified and
    /// authorizes no peer; every connection then fails closed.
    fn apply_trusted_pq_pins(
        mut config: NetworkConfig,
        storage: Option<&Session>,
    ) -> Result<NetworkConfig, ChatError> {
        let trusted = match storage {
            Some(storage) => Self::verified_pq_pins(&storage.trusted_contacts()?)?,
            None => PqTransportConfig::default(),
        };
        config.pq_transport = trusted;
        Ok(config)
    }

    fn stored_contact(&self, peer: &PeerId) -> Result<Option<TrustedContactRecord>, ChatError> {
        match &self.storage {
            Some(storage) => Ok(storage.trusted_contact(peer)?),
            None => Ok(None),
        }
    }

    fn stored_contact_state(&self, peer: &PeerId) -> Result<ContactTrustState, ChatError> {
        Ok(self
            .stored_contact(peer)?
            .map(|record| record.state())
            .unwrap_or(ContactTrustState::Unverified))
    }

    /// Import a v1 contact URI as an unverified record. A verified, changed, or
    /// compromised record is never silently downgraded by a re-import.
    pub fn import_contact_uri(&mut self, uri: &str) -> Result<TrustedContactRecord, ChatError> {
        let contact = ContactPayload::parse(uri)?;
        if contact.peer_id == self.identity.peer_id() {
            return Err(ChatError::Verification("cannot import yourself"));
        }
        let storage = self
            .storage
            .as_ref()
            .ok_or_else(|| ChatError::TrustedContact("vault required".to_owned()))?;
        match storage.trusted_contact(&contact.peer_id)? {
            Some(existing)
                if matches!(
                    existing.state(),
                    ContactTrustState::Verified
                        | ContactTrustState::Changed
                        | ContactTrustState::Compromised
                ) =>
            {
                return Err(ChatError::ContactRequiresReverification);
            }
            Some(_) => {}
            None => {}
        }
        let record = TrustedContactRecord::from_contact(&contact)?;
        storage.store_trusted_contact(&record)?;
        Ok(record)
    }

    /// Snapshot of one locally stored contact record.
    pub fn trusted_contact(&self, peer: PeerId) -> Result<Option<TrustedContactRecord>, ChatError> {
        self.stored_contact(&peer)
    }

    /// Snapshot of all locally stored contact records.
    pub fn trusted_contacts(&self) -> Result<Vec<TrustedContactRecord>, ChatError> {
        match &self.storage {
            Some(storage) => Ok(storage.trusted_contacts()?),
            None => Ok(Vec::new()),
        }
    }

    fn pairwise_storage(&self) -> Result<&Session, ChatError> {
        self.storage
            .as_ref()
            .ok_or_else(|| ChatError::PairwiseIdentity("vault required".to_owned()))
    }
}
