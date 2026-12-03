impl MessengerController {
    fn mark_message_group(
        &mut self,
        conversation_id: [u8; 16],
        channel_id: Option<[u8; 16]>,
        message_id: [u8; 16],
        delivery: DeliveryState,
    ) -> Result<(), ChatError> {
        match channel_id {
            Some(channel_id) => {
                let state = self
                    .channel_groups
                    .get_mut(&channel_group_id(conversation_id, channel_id))
                    .ok_or(ChatError::ChannelGroupNotReady)?;
                match delivery {
                    DeliveryState::Queued => state.group.mark_queued(&message_id)?,
                    DeliveryState::SentToPeer => state.group.mark_sent_to_peer(&message_id)?,
                    DeliveryState::Failed => state.group.mark_failed(&message_id)?,
                    _ => return Err(ChatError::InvalidSetup("invalid message transition")),
                }
            }
            None => {
                let state = self
                    .conversations
                    .get_mut(&conversation_id)
                    .ok_or(ChatError::UnknownConversation)?;
                match delivery {
                    DeliveryState::Queued => state.conversation.mark_queued(&message_id)?,
                    DeliveryState::SentToPeer => {
                        state.conversation.mark_sent_to_peer(&message_id)?
                    }
                    DeliveryState::Failed => state.conversation.mark_failed(&message_id)?,
                    _ => return Err(ChatError::InvalidSetup("invalid message transition")),
                }
            }
        }
        Ok(())
    }

    /// Register the signed channel KeyPackage request. The exact scope is the
    /// map key, so an exact retry returns the same bytes and a different
    /// channel or transaction cannot reach this provider.
    fn register_pending_channel_key_package(
        &mut self,
        peer: PeerId,
        frame: &SetupEnvelope,
        scope: ChannelScope,
    ) -> Result<RequestOutcome, ChatError> {
        let binding = self.validate_channel_setup_scope(&peer, frame, &scope)?;
        if let Some(pending) = self.pending_channel_key_packages.get(&scope) {
            if pending.peer != peer {
                return Err(ChatError::UnexpectedSender);
            }
            return Ok(RequestOutcome::respond(
                SetupMessage::ChannelKeyPackageResponse {
                    conversation_id: scope.parent_conversation_id,
                    channel_id: scope.channel_id,
                    transaction_id: scope.transaction_id,
                    key_package: pending.response_bytes.clone(),
                },
            ));
        }
        let key_package = match self.storage.as_ref() {
            Some(storage) => MlsChannelGroup::key_package_with_storage(
                &self.identity,
                binding,
                storage.try_clone()?,
            )?,
            None => MlsChannelGroup::key_package(&self.identity, binding)?,
        };
        let bytes = key_package.bytes().to_vec();
        self.pending_channel_key_packages.insert(
            scope,
            PendingChannelKeyPackage {
                peer,
                key_package,
                response_bytes: bytes.clone(),
            },
        );
        Ok(RequestOutcome::respond(
            SetupMessage::ChannelKeyPackageResponse {
                conversation_id: scope.parent_conversation_id,
                channel_id: scope.channel_id,
                transaction_id: scope.transaction_id,
                key_package: bytes,
            },
        ))
    }

    /// Join a bound channel group from a signed Welcome and acknowledge the
    /// exact scope that produced the KeyPackage.
    fn join_channel_from_welcome(
        &mut self,
        peer: PeerId,
        frame: &SetupEnvelope,
        scope: ChannelScope,
        welcome: Vec<u8>,
    ) -> Result<SetupMessage, ChatError> {
        let binding = self.validate_channel_setup_scope(&peer, frame, &scope)?;
        let pending = self
            .pending_channel_key_packages
            .remove(&scope)
            .ok_or(ChatError::PendingKeyPackageMissing)?;
        if pending.peer != peer {
            return Err(ChatError::UnexpectedSender);
        }
        let ack = |accepted| SetupMessage::ChannelWelcomeAck {
            conversation_id: scope.parent_conversation_id,
            channel_id: scope.channel_id,
            transaction_id: scope.transaction_id,
            accepted,
        };
        let channel_welcome = ChannelWelcome::from_bytes(binding, welcome);
        match MlsChannelGroup::join(
            &self.identity,
            binding,
            pending.key_package,
            &channel_welcome,
        ) {
            Ok(group) => {
                self.channel_groups.insert(
                    binding.group_id(),
                    ChannelGroupState {
                        binding,
                        group,
                        awaited: BTreeSet::new(),
                        ready: true,
                    },
                );
                self.persist_conversation(scope.parent_conversation_id)?;
                Ok(ack(true))
            }
            Err(error) => {
                self.last_error = Some(error.to_string());
                Ok(ack(false))
            }
        }
    }

    /// Apply a signed channel commit in the derived group. Only the parent
    /// administrator may drive channel membership transitions.
    fn process_channel_commit_request(
        &mut self,
        peer: PeerId,
        frame: &SetupEnvelope,
        scope: ChannelScope,
        operation: GroupOperation,
        target: Option<PeerId>,
        commit: Vec<u8>,
    ) -> Result<RequestOutcome, ChatError> {
        let binding = self.validate_channel_setup_scope(&peer, frame, &scope)?;
        let admin = self
            .conversations
            .get(&scope.parent_conversation_id)
            .ok_or(ChatError::UnknownConversation)?
            .admin;
        if peer != admin {
            return Err(ChatError::NotAdmin);
        }
        let applied = {
            let Some(state) = self.channel_groups.get_mut(&binding.group_id()) else {
                return Err(ChatError::ChannelGroupNotReady);
            };
            let mls_key = frame.sender_mls_public_key()?;
            state
                .group
                .process_commit(&commit, &peer, &mls_key, operation, target)
        };
        let ack = SetupMessage::ChannelCommitAck {
            conversation_id: scope.parent_conversation_id,
            channel_id: scope.channel_id,
            transaction_id: scope.transaction_id,
            operation,
            accepted: applied.is_ok(),
        };
        match applied {
            Ok(outcome) => {
                if outcome.self_removed {
                    self.drop_channel_group(scope.parent_conversation_id, scope.channel_id)?;
                }
                self.persist_conversation(scope.parent_conversation_id)?;
                Ok(RequestOutcome::respond(ack))
            }
            Err(error) => {
                self.last_error = Some(error.to_string());
                Ok(RequestOutcome::respond_and_reject(
                    ack,
                    ChatError::GroupOperationRejected,
                ))
            }
        }
    }

    /// Create or recreate the derived MLS group and start the first allowed
    /// peer's setup. Called only after the parent-group policy is acknowledged.
    fn start_channel_setup_for_channel(
        &mut self,
        conversation_id: [u8; 16],
        channel_id: [u8; 16],
        recreate: bool,
    ) -> Result<(), ChatError> {
        let binding = ChannelGroupBinding::new(conversation_id, channel_id);
        if recreate {
            self.drop_channel_group(conversation_id, channel_id)?;
        }
        if !self.channel_groups.contains_key(&binding.group_id()) {
            let group = match self.storage.as_ref() {
                Some(storage) => MlsChannelGroup::create_with_storage(
                    &self.identity,
                    binding,
                    storage.try_clone()?,
                )?,
                None => MlsChannelGroup::create(&self.identity, binding)?,
            };
            self.channel_groups.insert(
                binding.group_id(),
                ChannelGroupState {
                    binding,
                    group,
                    awaited: BTreeSet::new(),
                    ready: false,
                },
            );
        }
        self.advance_channel_setup(conversation_id, channel_id)
    }

    /// Start the next not-yet-added allowed peer, or mark the channel group
    /// ready when every allowed peer has converged on the same epoch.
    fn advance_channel_setup(
        &mut self,
        conversation_id: [u8; 16],
        channel_id: [u8; 16],
    ) -> Result<(), ChatError> {
        let binding = ChannelGroupBinding::new(conversation_id, channel_id);
        if self
            .pending_channel_setups
            .values()
            .any(|setup| setup.channel_id == channel_id)
        {
            return Ok(());
        }
        let (allowed, group_members) = {
            let state = self
                .conversations
                .get(&conversation_id)
                .ok_or(ChatError::UnknownConversation)?;
            let channel = state
                .channels
                .get(&channel_id)
                .ok_or(ChatError::ChannelNotFound)?;
            let members = self
                .channel_groups
                .get(&binding.group_id())
                .ok_or(ChatError::ChannelGroupNotReady)?
                .group
                .members()?;
            (
                channel.members.clone(),
                members.into_iter().collect::<BTreeSet<_>>(),
            )
        };
        let local = self.identity.peer_id();
        let Some(peer) = allowed
            .iter()
            .copied()
            .find(|peer| *peer != local && !group_members.contains(peer))
        else {
            if let Some(state) = self.channel_groups.get_mut(&binding.group_id()) {
                state.ready = true;
                state.awaited.clear();
            }
            return Ok(());
        };
        if !self.is_connected(&peer) {
            self.last_error =
                Some("channel setup is pending until every member reconnects".to_owned());
            return Ok(());
        }
        let transaction_id = random_id()?;
        let scope = ChannelScope {
            parent_conversation_id: conversation_id,
            channel_id,
            transaction_id,
        };
        self.send_setup(
            &peer,
            SetupMessage::ChannelKeyPackageRequest {
                conversation_id,
                channel_id,
                transaction_id,
            },
            conversation_id,
            transaction_id,
        )?;
        self.pending_channel_setups.insert(
            scope,
            PendingChannelMemberSetup {
                channel_id,
                peer,
                scope,
                stage: ChannelMemberSetupStage::KeyPackageRequested,
                welcome: Vec::new(),
                commit: Vec::new(),
                welcome_acked: false,
                commit_acks: BTreeSet::new(),
                required_commit_acks: BTreeSet::new(),
            },
        );
        if let Some(state) = self.channel_groups.get_mut(&binding.group_id()) {
            state.ready = false;
            state.awaited.insert(peer);
        }
        Ok(())
    }

    /// Complete one peer's setup and advance to the next allowed peer. A
    /// rejected acknowledgement fails the whole channel group closed.
    fn finish_channel_member_setup(
        &mut self,
        scope: ChannelScope,
        accepted: bool,
    ) -> Result<(), ChatError> {
        let pending = self
            .pending_channel_setups
            .remove(&scope)
            .ok_or(ChatError::InvalidSetup("no channel setup is pending"))?;
        if !accepted {
            self.drop_channel_group(scope.parent_conversation_id, scope.channel_id)?;
            self.last_error = Some("channel setup was rejected by a member".to_owned());
            return Ok(());
        }
        let group_id = channel_group_id(scope.parent_conversation_id, scope.channel_id);
        if let Some(state) = self.channel_groups.get_mut(&group_id) {
            state.awaited.remove(&pending.peer);
        }
        self.advance_channel_setup(scope.parent_conversation_id, scope.channel_id)?;
        // Persist only when setup actually converged. `advance_channel_setup`
        // leaves `ready=false` while another peer or commit ack is missing, so
        // an incomplete group still has no authenticated application record.
        let ready = self
            .channel_groups
            .get(&group_id)
            .is_some_and(|state| state.ready);
        if ready {
            self.persist_conversation(scope.parent_conversation_id)?;
        }
        Ok(())
    }

    /// Add one allowed peer to the derived group after its signed KeyPackage
    /// response. Existing members receive the matching channel commit; the new
    /// member receives the Welcome. No channel text is sent until both acks.
    #[allow(clippy::too_many_arguments)]
    fn process_channel_key_package_response(
        &mut self,
        peer: PeerId,
        frame: &SetupEnvelope,
        scope: ChannelScope,
        public_key: Vec<u8>,
        key_package: Vec<u8>,
        outgoing: Option<OutgoingSetup>,
    ) -> Result<(), ChatError> {
        let outgoing = outgoing.ok_or(ChatError::InvalidSetup("untracked setup response"))?;
        if outgoing.kind != OutgoingSetupKind::ChannelKeyPackageRequest
            || outgoing.conversation_id != scope.parent_conversation_id
            || outgoing.transaction_id != scope.transaction_id
            || outgoing.scope != Some(scope)
        {
            return Err(ChatError::InvalidSetup(
                "unexpected channel KeyPackage response transaction",
            ));
        }
        let binding = self.validate_channel_setup_scope(&peer, frame, &scope)?;
        {
            let pending = self
                .pending_channel_setups
                .get_mut(&scope)
                .ok_or(ChatError::InvalidSetup("no channel setup is pending"))?;
            if pending.peer != peer || pending.stage != ChannelMemberSetupStage::KeyPackageRequested
            {
                return Err(ChatError::InvalidSetup(
                    "channel KeyPackage response does not match pending member",
                ));
            }
        }
        let required_commit_acks = {
            let state = self
                .conversations
                .get(&scope.parent_conversation_id)
                .ok_or(ChatError::UnknownConversation)?;
            let allowed = &state
                .channels
                .get(&scope.channel_id)
                .ok_or(ChatError::ChannelNotFound)?
                .members;
            let group_members = self
                .channel_groups
                .get(&binding.group_id())
                .ok_or(ChatError::ChannelGroupNotReady)?
                .group
                .members()?
                .into_iter()
                .collect::<BTreeSet<_>>();
            allowed
                .iter()
                .copied()
                .filter(|member| {
                    *member != self.identity.peer_id()
                        && *member != peer
                        && group_members.contains(member)
                })
                .collect::<BTreeSet<_>>()
        };
        let (welcome, commit) = {
            let state = self
                .channel_groups
                .get_mut(&binding.group_id())
                .ok_or(ChatError::ChannelGroupNotReady)?;
            let key_package = ChannelKeyPackage::from_public_bytes(binding, key_package);
            state
                .group
                .add_member_parts(&key_package, peer, &public_key)?
        };
        let welcome_bytes = welcome.bytes().to_vec();
        self.send_setup(
            &peer,
            SetupMessage::ChannelWelcome {
                conversation_id: scope.parent_conversation_id,
                channel_id: scope.channel_id,
                transaction_id: scope.transaction_id,
                welcome: welcome_bytes.clone(),
            },
            scope.parent_conversation_id,
            scope.transaction_id,
        )?;
        for member in required_commit_acks.iter().copied() {
            if !self.is_connected(&member) {
                self.last_error =
                    Some("channel commit is pending until every member reconnects".to_owned());
                continue;
            }
            let request = GroupRequest {
                conversation_id: scope.parent_conversation_id,
                channel_scope: Some(scope),
                transaction_id: scope.transaction_id,
                peer: member,
                operation: GroupOperation::Add,
                kind: GroupRequestKind::Commit,
            };
            if let Err(error) = self.send_group_request(
                &member,
                SetupMessage::ChannelCommit {
                    conversation_id: scope.parent_conversation_id,
                    channel_id: scope.channel_id,
                    transaction_id: scope.transaction_id,
                    operation: GroupOperation::Add,
                    target: Some(peer),
                    commit: commit.clone(),
                },
                request,
            ) {
                self.last_error = Some(error.to_string());
            }
        }
        let pending = self
            .pending_channel_setups
            .get_mut(&scope)
            .ok_or(ChatError::InvalidSetup("no channel setup is pending"))?;
        pending.stage = ChannelMemberSetupStage::WelcomeSent;
        pending.welcome = welcome_bytes;
        pending.commit = commit;
        pending.required_commit_acks = required_commit_acks.clone();
        if let Some(state) = self.channel_groups.get_mut(&binding.group_id()) {
            for member in required_commit_acks {
                state.awaited.insert(member);
            }
        }
        Ok(())
    }

    /// Mark a bound Welcome acknowledgement and advance when every required
    /// commit acknowledgement has also arrived.
    fn process_channel_welcome_ack(
        &mut self,
        peer: PeerId,
        frame: &SetupEnvelope,
        scope: ChannelScope,
        accepted: bool,
        outgoing: Option<OutgoingSetup>,
    ) -> Result<(), ChatError> {
        let outgoing = outgoing.ok_or(ChatError::InvalidSetup("untracked setup response"))?;
        if outgoing.kind != OutgoingSetupKind::ChannelWelcome
            || outgoing.conversation_id != scope.parent_conversation_id
            || outgoing.transaction_id != scope.transaction_id
            || outgoing.scope != Some(scope)
        {
            return Err(ChatError::InvalidSetup(
                "unexpected channel Welcome acknowledgement",
            ));
        }
        self.validate_channel_setup_scope(&peer, frame, &scope)?;
        if !accepted {
            return self.finish_channel_member_setup(scope, false);
        }
        let complete = {
            let pending = self
                .pending_channel_setups
                .get_mut(&scope)
                .ok_or(ChatError::InvalidSetup("no channel setup is pending"))?;
            if pending.peer != peer || pending.stage != ChannelMemberSetupStage::WelcomeSent {
                return Err(ChatError::InvalidSetup(
                    "channel Welcome acknowledgement does not match pending member",
                ));
            }
            pending.welcome_acked = true;
            pending.commit_acks == pending.required_commit_acks
        };
        if complete {
            self.finish_channel_member_setup(scope, true)?;
        }
        Ok(())
    }

    /// Handle a channel commit acknowledgement routed through the existing
    /// group-request correlation map.
    fn handle_channel_group_ack(
        &mut self,
        peer: PeerId,
        frame: &SetupEnvelope,
        request: GroupRequest,
    ) -> Result<(), ChatError> {
        let (conversation_id, channel_id, transaction_id, operation, accepted) =
            match &frame.message {
                SetupMessage::ChannelCommitAck {
                    conversation_id,
                    channel_id,
                    transaction_id,
                    operation,
                    accepted,
                } => (
                    *conversation_id,
                    *channel_id,
                    *transaction_id,
                    *operation,
                    *accepted,
                ),
                _ => {
                    return Err(ChatError::InvalidSetup(
                        "unexpected channel acknowledgement",
                    ));
                }
            };
        if peer != request.peer {
            return Err(ChatError::UnexpectedSender);
        }
        let scope = ChannelScope {
            parent_conversation_id: conversation_id,
            channel_id,
            transaction_id,
        };
        if request.channel_scope != Some(scope)
            || request.transaction_id != transaction_id
            || request.operation != operation
        {
            return Err(ChatError::InvalidSetup(
                "channel acknowledgement does not match its request",
            ));
        }
        self.validate_channel_setup_scope(&peer, frame, &scope)?;
        if !accepted {
            return self.finish_channel_member_setup(scope, false);
        }
        let complete = {
            let pending = self
                .pending_channel_setups
                .get_mut(&scope)
                .ok_or(ChatError::InvalidSetup("no channel setup is pending"))?;
            if !pending.required_commit_acks.contains(&peer) || !pending.commit_acks.insert(peer) {
                return Err(ChatError::UnexpectedSender);
            }
            pending.welcome_acked && pending.commit_acks == pending.required_commit_acks
        };
        if complete {
            self.finish_channel_member_setup(scope, true)?;
        }
        Ok(())
    }

    fn process_setup_response(
        &mut self,
        peer: PeerId,
        frame: SetupEnvelope,
        outgoing: Option<OutgoingSetup>,
    ) -> Result<(), ChatError> {
        let public_key = frame.sender_mls_public_key()?.to_vec();
        let channel_scope = frame.message.channel_scope();
        if let Some(scope) = channel_scope {
            match &frame.message {
                SetupMessage::ChannelKeyPackageResponse { key_package, .. } => {
                    return self.process_channel_key_package_response(
                        peer,
                        &frame,
                        scope,
                        public_key,
                        key_package.clone(),
                        outgoing,
                    );
                }
                SetupMessage::ChannelWelcomeAck { accepted, .. } => {
                    return self
                        .process_channel_welcome_ack(peer, &frame, scope, *accepted, outgoing);
                }
                _ => {}
            }
        }
        match frame.message {
            SetupMessage::KeyPackageResponse {
                conversation_id,
                transaction_id,
                key_package,
            } => {
                let outgoing =
                    outgoing.ok_or(ChatError::InvalidSetup("untracked setup response"))?;
                if outgoing.kind != OutgoingSetupKind::KeyPackageRequest
                    || outgoing.conversation_id != conversation_id
                    || outgoing.transaction_id != transaction_id
                {
                    return Err(ChatError::InvalidSetup(
                        "unexpected KeyPackage response transaction",
                    ));
                }
                let welcome = {
                    let state = self
                        .conversations
                        .get_mut(&conversation_id)
                        .ok_or(ChatError::UnknownConversation)?;
                    if !state.members.contains(&peer)
                        || state.status != ConversationStatus::KeyPackageRequested
                    {
                        return Err(ChatError::UnexpectedSender);
                    }
                    let welcome = state
                        .conversation
                        .add_member(&key_package, peer, &public_key)?;
                    state.status = ConversationStatus::WelcomeSent;
                    welcome
                };
                self.persist_conversation(conversation_id)?;
                self.send_setup(
                    &peer,
                    SetupMessage::Welcome {
                        conversation_id,
                        transaction_id,
                        welcome,
                    },
                    conversation_id,
                    transaction_id,
                )
            }
            SetupMessage::GroupKeyPackageResponse {
                conversation_id,
                transaction_id,
                key_package,
            } => {
                let outgoing =
                    outgoing.ok_or(ChatError::InvalidSetup("untracked setup response"))?;
                if outgoing.kind != OutgoingSetupKind::GroupJoinRequest
                    || outgoing.conversation_id != conversation_id
                    || outgoing.transaction_id != transaction_id
                {
                    return Err(ChatError::InvalidSetup(
                        "unexpected group KeyPackage response transaction",
                    ));
                }
                let local = self.identity.peer_id();
                {
                    let state = self
                        .conversations
                        .get_mut(&conversation_id)
                        .ok_or(ChatError::UnknownConversation)?;
                    Self::check_admin(
                        state.admin,
                        local,
                        &state.status,
                        state.pending_operation.is_some(),
                    )?;
                    if state.members.contains(&peer) {
                        return Err(ChatError::AlreadyEstablished);
                    }
                    let (welcome, commit) =
                        state
                            .conversation
                            .add_member_parts(&key_package, peer, &public_key)?;
                    // The new member joins at the commit's new epoch through
                    // the Welcome; it must not also apply that commit.
                    let mut awaited = BTreeMap::new();
                    for member in state.members.iter().copied() {
                        if member != local && member != peer {
                            awaited.insert(member, false);
                        }
                    }
                    state.members.insert(peer);
                    state.sync_default_channel();
                    state.pending_operation = Some(PendingOperation {
                        transaction_id,
                        operation: GroupOperation::Add,
                        target: Some(peer),
                        commit,
                        awaited,
                        welcome_target: Some(peer),
                        welcome: Some(welcome),
                        welcome_acked: false,
                    });
                }
                self.persist_conversation(conversation_id)?;
                self.refresh_peer_conversations(conversation_id, &local);
                self.dispatch_group_operation(conversation_id)
            }
            SetupMessage::WelcomeAck {
                conversation_id,
                transaction_id,
                accepted,
            } => {
                let outgoing =
                    outgoing.ok_or(ChatError::InvalidSetup("untracked setup response"))?;
                if outgoing.kind != OutgoingSetupKind::Welcome
                    || outgoing.conversation_id != conversation_id
                    || outgoing.transaction_id != transaction_id
                {
                    return Err(ChatError::InvalidSetup(
                        "unexpected welcome acknowledgement transaction",
                    ));
                }
                let state = self
                    .conversations
                    .get_mut(&conversation_id)
                    .ok_or(ChatError::UnknownConversation)?;
                if !state.members.contains(&peer) {
                    return Err(ChatError::UnexpectedSender);
                }
                // A late or duplicate acknowledgement from an older setup
                // must not overwrite a terminal setup result.
                if state.status != ConversationStatus::WelcomeSent {
                    return Err(ChatError::InvalidSetup(
                        "unexpected welcome acknowledgement",
                    ));
                }
                state.status = if accepted {
                    ConversationStatus::Joined
                } else {
                    ConversationStatus::Failed("setup rejected by peer".to_owned())
                };
                self.persist_conversation(conversation_id)?;
                Ok(())
            }
            _ => Err(ChatError::InvalidSetup("unexpected setup response type")),
        }
    }

    fn handle_group_ack(
        &mut self,
        peer: PeerId,
        message: SetupMessage,
        request: GroupRequest,
    ) -> Result<(), ChatError> {
        if peer != request.peer {
            return Err(ChatError::UnexpectedSender);
        }
        let conversation_id = request.conversation_id;
        let transaction_id = request.transaction_id;
        match (message, request.kind) {
            (
                SetupMessage::GroupWelcomeAck {
                    conversation_id: ack_id,
                    transaction_id: ack_transaction,
                    accepted,
                },
                GroupRequestKind::Welcome,
            ) => {
                if ack_id != conversation_id
                    || ack_transaction != transaction_id
                    || request.operation != GroupOperation::Add
                {
                    return Err(ChatError::InvalidSetup(
                        "unexpected group Welcome acknowledgement",
                    ));
                }
                let Some(operation) = self
                    .conversations
                    .get(&conversation_id)
                    .and_then(|state| state.pending_operation.as_ref())
                else {
                    return Err(ChatError::InvalidSetup("no group operation is pending"));
                };
                if operation.transaction_id != transaction_id {
                    return Err(ChatError::InvalidSetup(
                        "group Welcome acknowledgement belongs to a different transaction",
                    ));
                }
                if !accepted {
                    self.last_error = Some("group Welcome was rejected".to_owned());
                    return Ok(());
                }
                self.conversations
                    .get_mut(&conversation_id)
                    .and_then(|state| state.pending_operation.as_mut())
                    .ok_or(ChatError::InvalidSetup("no group operation is pending"))?
                    .welcome_acked = true;
                self.persist_conversation(conversation_id)?;
                self.finish_operation_if_ready(conversation_id)?;
                Ok(())
            }
            (
                SetupMessage::GroupCommitAck {
                    conversation_id: ack_id,
                    transaction_id: ack_transaction,
                    operation: acked_operation,
                    accepted,
                },
                GroupRequestKind::Commit,
            ) => {
                if ack_id != conversation_id
                    || ack_transaction != transaction_id
                    || acked_operation != request.operation
                {
                    return Err(ChatError::InvalidSetup(
                        "unexpected group commit acknowledgement",
                    ));
                }
                let Some(operation) = self
                    .conversations
                    .get(&conversation_id)
                    .and_then(|state| state.pending_operation.as_ref())
                else {
                    return Err(ChatError::InvalidSetup("no group operation is pending"));
                };
                if operation.transaction_id != transaction_id {
                    return Err(ChatError::InvalidSetup(
                        "group commit acknowledgement belongs to a different transaction",
                    ));
                }
                if !accepted {
                    self.last_error = Some("group commit was rejected by a member".to_owned());
                    return Err(ChatError::GroupOperationRejected);
                }
                let awaited = self
                    .conversations
                    .get_mut(&conversation_id)
                    .and_then(|state| state.pending_operation.as_mut())
                    .ok_or(ChatError::InvalidSetup("no group operation is pending"))?
                    .awaited
                    .get_mut(&peer)
                    .ok_or(ChatError::UnexpectedSender)?;
                *awaited = true;
                self.persist_conversation(conversation_id)?;
                self.finish_operation_if_ready(conversation_id)?;
                Ok(())
            }
            _ => Err(ChatError::InvalidSetup("unexpected group acknowledgement")),
        }
    }
}
