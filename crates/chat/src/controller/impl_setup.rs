impl MessengerController {
    fn send_setup(
        &mut self,
        peer: &PeerId,
        message: SetupMessage,
        conversation_id: [u8; 16],
        transaction_id: TransactionId,
    ) -> Result<(), ChatError> {
        if message.conversation_id() != &conversation_id
            || message.transaction_id() != &transaction_id
        {
            return Err(ChatError::InvalidSetup("outbound setup IDs mismatch"));
        }
        let kind = OutgoingSetupKind::from_message(&message)?;
        let scope = message.channel_scope();
        let frame = SetupEnvelope::new(&self.identity, message)?;
        let (owner, transport_peer) = self.resolve_pairwise_send(peer)?;
        let request_id =
            self.network
                .send_setup_with_owner(owner, transport_peer, frame.to_bytes()?)?;
        self.outstanding_setup.insert(
            request_id,
            OutgoingSetup {
                conversation_id,
                transaction_id,
                kind,
                scope,
            },
        );
        Ok(())
    }

    fn respond_setup(
        &self,
        response_id: SetupResponseId,
        peer: PeerId,
        message: SetupMessage,
    ) -> Result<(), ChatError> {
        let frame = SetupEnvelope::new(&self.identity, message)?;
        let owner = self.resolve_pairwise_owner(&peer)?;
        Ok(self
            .network
            .respond_to_setup_with_owner(owner, response_id, frame.to_bytes()?)?)
    }

    fn decode_setup(
        &self,
        swarm_peer: SwarmPeerId,
        bytes: &[u8],
    ) -> Result<(PeerId, SetupEnvelope), ChatError> {
        let peer = self.application_peer_for_transport(swarm_peer)?;
        let frame = SetupEnvelope::from_bytes(bytes)?;
        frame.require_pq()?;
        frame.verify(&peer)?;
        Ok((peer, frame))
    }

    /// Validate the exact `(parent conversation, channel, transaction, peer)`
    /// scope of an inbound channel setup frame before any KeyPackage, Welcome,
    /// or commit bytes are used. P1d drives the bound `MlsChannelGroup` through
    /// this gate; it does not make the GUI's default-channel traffic special.
    pub fn validate_channel_setup_scope(
        &self,
        expected_peer: &PeerId,
        frame: &SetupEnvelope,
        expected_scope: &ChannelScope,
    ) -> Result<ChannelGroupBinding, ChatError> {
        frame.verify_channel_scope(expected_peer, expected_scope)?;
        let state = self
            .conversations
            .get(&expected_scope.parent_conversation_id)
            .ok_or(ChatError::UnknownConversation)?;
        if state.status != ConversationStatus::Joined {
            return Err(ChatError::ConversationNotReady);
        }
        let channel = state
            .channels
            .get(&expected_scope.channel_id)
            .ok_or(ChatError::ChannelNotFound)?;
        if !state.members.contains(expected_peer) || !channel.members.contains(expected_peer) {
            return Err(ChatError::NotChannelMember);
        }
        Ok(ChannelGroupBinding::new(
            expected_scope.parent_conversation_id,
            expected_scope.channel_id,
        ))
    }

    /// Only requests that can be retried after a lost response remain
    /// idempotent. Terminal frames and every acknowledgement are one-shot.
    fn is_repeatable_setup_message(message: &SetupMessage) -> bool {
        matches!(
            message,
            SetupMessage::KeyPackageRequest { .. }
                | SetupMessage::GroupJoinRequest { .. }
                | SetupMessage::ChannelKeyPackageRequest { .. }
        )
    }

    /// Bind a replay response to the exact group request, including its peer,
    /// transaction, target, and MLS payload. Re-signing the same message does
    /// not change this key; changing any payload byte does.
    fn group_request_outcome_key(peer: &PeerId, message: &SetupMessage) -> Option<[u8; 32]> {
        let mut hasher = Sha256::new();
        match message {
            SetupMessage::GroupCommit {
                conversation_id,
                transaction_id,
                operation,
                target,
                commit,
            } => {
                hasher.update(b"p2p.app.group-commit-outcome/v1");
                hasher.update(peer.to_bytes());
                hasher.update(conversation_id);
                hasher.update(transaction_id);
                hasher.update([operation.code()]);
                hasher.update([u8::from(target.is_some())]);
                if let Some(target) = target {
                    hasher.update(target.to_bytes());
                }
                hasher.update(commit);
            }
            SetupMessage::GroupWelcome {
                conversation_id,
                transaction_id,
                welcome,
            } => {
                hasher.update(b"p2p.app.group-welcome-outcome/v1");
                hasher.update(peer.to_bytes());
                hasher.update(conversation_id);
                hasher.update(transaction_id);
                hasher.update(welcome);
            }
            SetupMessage::ChannelCommit {
                conversation_id,
                channel_id,
                transaction_id,
                operation,
                target,
                commit,
            } => {
                hasher.update(b"p2p.app.channel-commit-outcome/v2");
                hasher.update(peer.to_bytes());
                hasher.update(conversation_id);
                hasher.update(channel_id);
                hasher.update(transaction_id);
                hasher.update([operation.code()]);
                hasher.update([u8::from(target.is_some())]);
                if let Some(target) = target {
                    hasher.update(target.to_bytes());
                }
                hasher.update(commit);
            }
            SetupMessage::ChannelWelcome {
                conversation_id,
                channel_id,
                transaction_id,
                welcome,
            } => {
                hasher.update(b"p2p.app.channel-welcome-outcome/v2");
                hasher.update(peer.to_bytes());
                hasher.update(conversation_id);
                hasher.update(channel_id);
                hasher.update(transaction_id);
                hasher.update(welcome);
            }
            _ => return None,
        }
        Some(hasher.finalize().into())
    }

    /// Look up a previously applied group request. Only an exact payload match
    /// can produce a stored ack, so this never re-applies an epoch transition.
    fn durable_group_ack(&self, key: &[u8; 32]) -> Result<Option<SetupMessage>, ChatError> {
        let Some(storage) = self.storage.as_ref() else {
            return Ok(None);
        };
        let Some(bytes) =
            storage.load_mls_state(&GLOBAL_PROVIDER_GROUP, PERSISTED_GROUP_ACK_LABEL, key)?
        else {
            return Ok(None);
        };
        let record: PersistedGroupAck = serde_json::from_slice(&bytes)
            .map_err(|_| ChatError::MlsRestore("stored group ack is invalid"))?;
        if record.version == 0 || record.version > GROUP_ACK_VERSION {
            return Err(ChatError::MlsRestore(
                "stored group ack version is unsupported",
            ));
        }
        match record.response {
            GROUP_ACK_COMMIT_CODE if record.channel_id.is_none() => {
                let operation = GroupOperation::from_code(record.operation).ok_or(
                    ChatError::MlsRestore("stored group ack operation is invalid"),
                )?;
                Ok(Some(SetupMessage::GroupCommitAck {
                    conversation_id: record.conversation_id,
                    transaction_id: record.transaction_id,
                    operation,
                    accepted: record.accepted,
                }))
            }
            GROUP_ACK_WELCOME_CODE if record.channel_id.is_none() => {
                Ok(Some(SetupMessage::GroupWelcomeAck {
                    conversation_id: record.conversation_id,
                    transaction_id: record.transaction_id,
                    accepted: record.accepted,
                }))
            }
            GROUP_ACK_CHANNEL_COMMIT_CODE => {
                let operation = GroupOperation::from_code(record.operation).ok_or(
                    ChatError::MlsRestore("stored channel ack operation is invalid"),
                )?;
                let channel_id = record.channel_id.ok_or(ChatError::MlsRestore(
                    "stored channel ack has no channel binding",
                ))?;
                Ok(Some(SetupMessage::ChannelCommitAck {
                    conversation_id: record.conversation_id,
                    channel_id,
                    transaction_id: record.transaction_id,
                    operation,
                    accepted: record.accepted,
                }))
            }
            GROUP_ACK_CHANNEL_WELCOME_CODE => {
                let channel_id = record.channel_id.ok_or(ChatError::MlsRestore(
                    "stored channel ack has no channel binding",
                ))?;
                Ok(Some(SetupMessage::ChannelWelcomeAck {
                    conversation_id: record.conversation_id,
                    channel_id,
                    transaction_id: record.transaction_id,
                    accepted: record.accepted,
                }))
            }
            _ => Err(ChatError::MlsRestore("stored group ack type is invalid")),
        }
    }

    /// Save the first ack for a non-repeatable group request so a restart can
    /// answer an exact retry without replaying the request itself.
    fn persist_group_ack(
        &mut self,
        key: &[u8; 32],
        outcome: &RequestOutcome,
    ) -> Result<(), ChatError> {
        let (Some(storage), Some(response)) = (self.storage.as_mut(), &outcome.response) else {
            return Ok(());
        };
        let record = match response {
            SetupMessage::GroupCommitAck {
                conversation_id,
                transaction_id,
                operation,
                accepted,
            } => PersistedGroupAck {
                version: GROUP_ACK_VERSION,
                response: GROUP_ACK_COMMIT_CODE,
                conversation_id: *conversation_id,
                transaction_id: *transaction_id,
                operation: operation.code(),
                accepted: *accepted,
                channel_id: None,
            },
            SetupMessage::GroupWelcomeAck {
                conversation_id,
                transaction_id,
                accepted,
            } => PersistedGroupAck {
                version: GROUP_ACK_VERSION,
                response: GROUP_ACK_WELCOME_CODE,
                conversation_id: *conversation_id,
                transaction_id: *transaction_id,
                operation: GroupOperation::Add.code(),
                accepted: *accepted,
                channel_id: None,
            },
            SetupMessage::ChannelCommitAck {
                conversation_id,
                channel_id,
                transaction_id,
                operation,
                accepted,
            } => PersistedGroupAck {
                version: GROUP_ACK_VERSION,
                response: GROUP_ACK_CHANNEL_COMMIT_CODE,
                conversation_id: *conversation_id,
                transaction_id: *transaction_id,
                operation: operation.code(),
                accepted: *accepted,
                channel_id: Some(*channel_id),
            },
            SetupMessage::ChannelWelcomeAck {
                conversation_id,
                channel_id,
                transaction_id,
                accepted,
            } => PersistedGroupAck {
                version: GROUP_ACK_VERSION,
                response: GROUP_ACK_CHANNEL_WELCOME_CODE,
                conversation_id: *conversation_id,
                transaction_id: *transaction_id,
                operation: GroupOperation::Add.code(),
                accepted: *accepted,
                channel_id: Some(*channel_id),
            },
            _ => return Ok(()),
        };
        let bytes = serde_json::to_vec(&record)
            .map_err(|_| ChatError::MlsRestore("group ack encoding failed"))?;
        storage.store_mls_state(
            &GLOBAL_PROVIDER_GROUP,
            PERSISTED_GROUP_ACK_LABEL,
            key,
            0,
            &bytes,
        )?;
        Ok(())
    }

    /// Consult the durable control log before mutating any controller state.
    /// Without an attached vault the existing in-memory cache remains the only
    /// replay boundary; with one, a non-repeatable replay is ignored before it
    /// can clear correlation or enter the in-memory cache.
    fn durable_control_allows(
        &mut self,
        peer: PeerId,
        bytes: &[u8],
        repeatable: bool,
    ) -> Result<bool, ChatError> {
        let Some(storage) = self.storage.as_mut() else {
            return Ok(true);
        };
        let digest: [u8; 32] = Sha256::digest(bytes).into();
        Ok(
            match storage.record_control_frame(&peer.to_bytes(), &digest, repeatable)? {
                ControlRecordOutcome::Appended(_) | ControlRecordOutcome::Idempotent(_) => true,
                ControlRecordOutcome::Replay(_) => false,
            },
        )
    }

    fn handle_pairwise_endpoint_announcement_request(
        &mut self,
        response_id: SetupResponseId,
        transport_peer: SwarmPeerId,
        bytes: &[u8],
    ) -> Result<(), ChatError> {
        let announcement = PairwiseEndpointAnnouncement::from_bytes(bytes)?;
        let logical_peer = self.logical_peer_for_transport(transport_peer)?;
        // Bootstrap announcements are sent over the verified global contact
        // channel. Requiring that transport here makes the response ID's
        // Global request owner unambiguous; pairwise worker events are not
        // tagged with their owner in the public event type yet.
        if identity_peer(transport_peer)? != logical_peer {
            return Err(ChatError::PairwiseIdentity(
                "endpoint announcement must arrive over the verified contact channel".to_owned(),
            ));
        }
        let credential = self
            .pairwise_storage()?
            .select_active_pairwise_identity(&logical_peer, unix_time_seconds())?
            .ok_or_else(|| {
                ChatError::PairwiseIdentity(
                    "no active pairwise relationship for contact".to_owned(),
                )
            })?;
        self.accept_pairwise_endpoint_announcement(credential.relationship_id(), &announcement)?;
        self.network.respond_to_setup_with_owner(
            RequestOwner::Global,
            response_id,
            p2p_identity::PAIRWISE_ENDPOINT_ACK_MAGIC.to_vec(),
        )?;
        Ok(())
    }

    fn handle_setup_event(&mut self, event: SetupEvent) -> Result<(), ChatError> {
        match event {
            SetupEvent::RequestReceived {
                response_id,
                peer,
                bytes,
            } => {
                if PairwiseEndpointAnnouncement::is_frame(&bytes) {
                    return self.handle_pairwise_endpoint_announcement_request(
                        response_id,
                        peer,
                        &bytes,
                    );
                }
                let (peer, frame) = self.decode_setup(peer, &bytes)?;
                // A non-repeatable group request that was already applied has a
                // durable ack. Answer the exact retry without re-applying the
                // epoch transition or asking the control log to record it again.
                if let Some(key) = Self::group_request_outcome_key(&peer, &frame.message)
                    && let Some(response) = self.durable_group_ack(&key)?
                {
                    return self.respond_setup(response_id, peer, response);
                }
                let repeatable = Self::is_repeatable_setup_message(&frame.message);
                if !self.durable_control_allows(peer, &bytes, repeatable)? {
                    return Ok(());
                }
                let duplicate = !self.setup_replay.remember(peer, &bytes);
                // KeyPackage requests intentionally answer an exact repeat
                // idempotently from retained response bytes; all other exact
                // replays are terminal state transitions or acknowledgements
                // and must not be re-applied.
                if duplicate && !repeatable {
                    return Ok(());
                }
                self.handle_setup_request(response_id, peer, frame)
            }
            SetupEvent::ResponseReceived {
                request_id,
                peer,
                bytes,
            } => {
                if bytes == p2p_identity::PAIRWISE_ENDPOINT_ACK_MAGIC {
                    let expected_contact = self
                        .outstanding_pairwise_endpoint_announcements
                        .remove(&request_id)
                        .ok_or_else(|| {
                            ChatError::PairwiseIdentity(
                                "untracked pairwise endpoint acknowledgement".to_owned(),
                            )
                        })?;
                    if identity_peer(peer)? != expected_contact {
                        return Err(ChatError::PairwiseIdentity(
                            "pairwise endpoint acknowledgement came from another contact"
                                .to_owned(),
                        ));
                    }
                    return Ok(());
                }
                // Decode and verify before removing correlation state, so a
                // malformed or replayed response cannot clear a live request.
                let (peer, frame) = self.decode_setup(peer, &bytes)?;
                // Parent group ACKs are idempotent only for a currently
                // correlated, authenticated operation. A deterministic signed
                // ACK can recur after a transport retry or interrupted write.
                let repeatable_group_ack = if let Some(request) = self.group_requests.get(&request_id) {
                    if request.peer != peer
                        || frame.message.conversation_id() != &request.conversation_id
                        || frame.message.transaction_id() != &request.transaction_id
                        || frame.message.channel_scope() != request.channel_scope
                    {
                        return Err(ChatError::InvalidSetup("group response correlation mismatch"));
                    }
                    if request.channel_scope.is_none() {
                        let matches_kind = match (&frame.message, request.kind) {
                            (SetupMessage::GroupCommitAck { operation, .. }, GroupRequestKind::Commit) =>
                                *operation == request.operation,
                            (SetupMessage::GroupWelcomeAck { .. }, GroupRequestKind::Welcome) =>
                                request.operation == GroupOperation::Add,
                            _ => false,
                        };
                        if !matches_kind {
                            return Err(ChatError::InvalidSetup("group response kind mismatch"));
                        }
                        true
                    } else {
                        false
                    }
                } else {
                    false
                };
                if !self.durable_control_allows(peer, &bytes, repeatable_group_ack)? {
                    return Ok(());
                }
                if !repeatable_group_ack && !self.setup_replay.remember(peer, &bytes) {
                    return Ok(());
                }
                let group_request = self.group_requests.remove(&request_id);
                let outgoing_setup = self.outstanding_setup.remove(&request_id);
                if let Some(request) = group_request {
                    if request.channel_scope.is_some() {
                        return self.handle_channel_group_ack(peer, &frame, request);
                    }
                    return self.handle_group_ack(peer, frame.message, request);
                }
                self.process_setup_response(peer, frame, outgoing_setup)
            }
            SetupEvent::Failed { request_id, .. } => {
                if let Some(request_id) = request_id {
                    self.outstanding_pairwise_endpoint_announcements
                        .remove(&request_id);
                    if let Some(request) = self.group_requests.remove(&request_id) {
                        self.last_error = Some(match request.kind {
                            GroupRequestKind::Welcome => {
                                "group Welcome request failed (operation still pending)".to_owned()
                            }
                            GroupRequestKind::Commit => {
                                "group commit request failed (operation still pending)".to_owned()
                            }
                        });
                    } else if let Some(setup) = self.outstanding_setup.remove(&request_id) {
                        self.set_status(
                            setup.conversation_id,
                            ConversationStatus::Failed("setup request failed".to_owned()),
                        )?;
                    }
                }
                Ok(())
            }
            SetupEvent::SentToPeer { .. } => Ok(()),
        }
    }

    fn handle_setup_request(
        &mut self,
        response_id: SetupResponseId,
        peer: PeerId,
        frame: SetupEnvelope,
    ) -> Result<(), ChatError> {
        let outcome = self.process_setup_request(peer, frame)?;
        if let Some(message) = outcome.response {
            self.respond_setup(response_id, peer, message)?;
        }
        match outcome.rejection {
            Some(error) => Err(error),
            None => Ok(()),
        }
    }

    /// Validate and apply one inbound setup request. Every state change is
    /// gated on the signed transaction ID matching the locally owned pending
    /// state for that conversation and peer.
    fn process_setup_request(
        &mut self,
        peer: PeerId,
        frame: SetupEnvelope,
    ) -> Result<RequestOutcome, ChatError> {
        let public_key = frame.sender_mls_public_key()?.to_vec();
        let outcome_key = Self::group_request_outcome_key(&peer, &frame.message);
        if let Some(scope) = frame.message.channel_scope() {
            match &frame.message {
                SetupMessage::ChannelKeyPackageRequest { .. } => {
                    return self.register_pending_channel_key_package(peer, &frame, scope);
                }
                SetupMessage::ChannelWelcome { welcome, .. } => {
                    let ack =
                        self.join_channel_from_welcome(peer, &frame, scope, welcome.clone())?;
                    let outcome = RequestOutcome::respond(ack);
                    if let Some(key) = &outcome_key {
                        self.persist_group_ack(key, &outcome)?;
                    }
                    return Ok(outcome);
                }
                SetupMessage::ChannelCommit {
                    operation,
                    target,
                    commit,
                    ..
                } => {
                    let outcome = self.process_channel_commit_request(
                        peer,
                        &frame,
                        scope,
                        *operation,
                        *target,
                        commit.clone(),
                    )?;
                    if let Some(key) = &outcome_key {
                        self.persist_group_ack(key, &outcome)?;
                    }
                    return Ok(outcome);
                }
                _ => {}
            }
        }
        match frame.message {
            SetupMessage::KeyPackageRequest {
                conversation_id,
                transaction_id,
            } => self.register_pending_key_package(
                peer,
                conversation_id,
                transaction_id,
                PendingKeyPackageKind::Conversation,
            ),
            SetupMessage::Welcome {
                conversation_id,
                transaction_id,
                welcome,
            } => {
                let ack =
                    self.join_from_welcome(peer, conversation_id, transaction_id, welcome, false)?;
                Ok(RequestOutcome::respond(ack))
            }
            SetupMessage::GroupJoinRequest {
                conversation_id,
                transaction_id,
            } => self.register_pending_key_package(
                peer,
                conversation_id,
                transaction_id,
                PendingKeyPackageKind::GroupJoin,
            ),
            SetupMessage::GroupWelcome {
                conversation_id,
                transaction_id,
                welcome,
            } => {
                let ack =
                    self.join_from_welcome(peer, conversation_id, transaction_id, welcome, true)?;
                let outcome = RequestOutcome::respond(ack);
                if let Some(key) = &outcome_key {
                    self.persist_group_ack(key, &outcome)?;
                }
                Ok(outcome)
            }
            SetupMessage::GroupCommit {
                conversation_id,
                transaction_id,
                operation,
                target,
                commit,
            } => {
                // A peer with its own pending operation must not accept a
                // commit from a different transaction.
                if self
                    .conversations
                    .get(&conversation_id)
                    .and_then(|state| state.pending_operation.as_ref())
                    .is_some_and(|pending| pending.transaction_id != transaction_id)
                {
                    return Err(ChatError::InvalidSetup(
                        "group commit transaction does not match pending operation",
                    ));
                }
                let (accepted, self_removed, refresh_members, removed_members) = {
                    let state = self
                        .conversations
                        .get_mut(&conversation_id)
                        .ok_or(ChatError::UnknownConversation)?;
                    if state.status != ConversationStatus::Joined {
                        return Err(ChatError::ConversationNotReady);
                    }
                    if !state.members.contains(&peer) {
                        return Err(ChatError::NotGroupMember);
                    }
                    if peer != state.admin {
                        return Err(ChatError::NotAdmin);
                    }
                    let already_applied = self
                        .applied_commits
                        .get(&conversation_id)
                        .is_some_and(|applied| applied.contains(&commit));
                    if already_applied {
                        (true, false, false, Vec::new())
                    } else {
                        let previous_members = state.members.clone();
                        match state.conversation.process_commit(
                            &commit,
                            &peer,
                            &public_key,
                            operation,
                            target,
                        ) {
                            Ok(outcome) => {
                                let applied =
                                    self.applied_commits.entry(conversation_id).or_default();
                                if applied.len() >= 32 && !applied.contains(&commit) {
                                    applied.clear();
                                }
                                applied.insert(commit.clone());
                                if outcome.self_removed {
                                    (true, true, false, Vec::new())
                                } else {
                                    let members = state.conversation.members()?;
                                    let removed = previous_members
                                        .iter()
                                        .copied()
                                        .filter(|member| !members.contains(member))
                                        .collect::<Vec<_>>();
                                    state.members = members.into_iter().collect();
                                    state.sync_default_channel();
                                    state.prune_removed_members();
                                    (true, false, true, removed)
                                }
                            }
                            Err(error) => {
                                self.last_error = Some(error.to_string());
                                (false, false, false, Vec::new())
                            }
                        }
                    }
                };
                if self_removed {
                    self.remove_local_conversation(conversation_id);
                } else if refresh_members {
                    let local = self.identity.peer_id();
                    self.refresh_peer_conversations(conversation_id, &local);
                    for removed in removed_members {
                        self.drop_all_channel_groups(conversation_id)?;
                        self.prune_removed_peer_state(conversation_id, &removed);
                    }
                    self.persist_conversation(conversation_id)?;
                }
                let ack = SetupMessage::GroupCommitAck {
                    conversation_id,
                    transaction_id,
                    operation,
                    accepted,
                };
                let outcome = if accepted {
                    RequestOutcome::respond(ack)
                } else {
                    RequestOutcome::respond_and_reject(ack, ChatError::GroupOperationRejected)
                };
                if let Some(key) = &outcome_key {
                    self.persist_group_ack(key, &outcome)?;
                }
                Ok(outcome)
            }
            _ => Err(ChatError::InvalidSetup("unexpected setup request type")),
        }
    }

    /// Retain one KeyPackage provider per `(conversation, transaction)`. An
    /// identical duplicate from the same peer is answered with the same
    /// response; a different transaction for a pending conversation is rejected
    /// instead of displacing the original provider.
    fn register_pending_key_package(
        &mut self,
        peer: PeerId,
        conversation_id: [u8; 16],
        transaction_id: TransactionId,
        kind: PendingKeyPackageKind,
    ) -> Result<RequestOutcome, ChatError> {
        if self.conversations.contains_key(&conversation_id) {
            return Err(ChatError::AlreadyEstablished);
        }
        let key = (conversation_id, transaction_id);
        if let Some(pending) = self.pending_key_packages.get(&key) {
            if pending.peer != peer {
                return Err(ChatError::UnexpectedSender);
            }
            if pending.kind != kind {
                return Err(ChatError::InvalidSetup(
                    "setup request kind does not match pending KeyPackage",
                ));
            }
            let response = match kind {
                PendingKeyPackageKind::Conversation => SetupMessage::KeyPackageResponse {
                    conversation_id,
                    transaction_id,
                    key_package: pending.response_bytes.clone(),
                },
                PendingKeyPackageKind::GroupJoin => SetupMessage::GroupKeyPackageResponse {
                    conversation_id,
                    transaction_id,
                    key_package: pending.response_bytes.clone(),
                },
            };
            return Ok(RequestOutcome::respond(response));
        }
        if self
            .pending_key_packages
            .keys()
            .any(|(id, _)| *id == conversation_id)
        {
            return Err(ChatError::InvalidSetup(
                "another setup transaction is already pending for this conversation",
            ));
        }
        let key_package = match self.storage.as_ref() {
            Some(storage) => {
                MlsConversation::key_package_with_storage(&self.identity, storage.try_clone()?)?
            }
            None => MlsConversation::key_package(&self.identity)?,
        };
        let bytes = key_package.bytes().to_vec();
        self.pending_key_packages.insert(
            key,
            PendingKeyPackage {
                peer,
                kind,
                key_package,
                response_bytes: bytes.clone(),
            },
        );
        let response = match kind {
            PendingKeyPackageKind::Conversation => SetupMessage::KeyPackageResponse {
                conversation_id,
                transaction_id,
                key_package: bytes,
            },
            PendingKeyPackageKind::GroupJoin => SetupMessage::GroupKeyPackageResponse {
                conversation_id,
                transaction_id,
                key_package: bytes,
            },
        };
        Ok(RequestOutcome::respond(response))
    }

    /// Join a conversation from a Welcome bound to the pending transaction and
    /// return the acknowledgement carrying that same transaction ID.
    fn join_from_welcome(
        &mut self,
        peer: PeerId,
        conversation_id: [u8; 16],
        transaction_id: TransactionId,
        welcome: Vec<u8>,
        group_control: bool,
    ) -> Result<SetupMessage, ChatError> {
        if self.conversations.contains_key(&conversation_id) {
            return Err(ChatError::AlreadyEstablished);
        }
        let key = (conversation_id, transaction_id);
        let Some(pending) = self.pending_key_packages.get(&key) else {
            return Err(ChatError::PendingKeyPackageMissing);
        };
        if pending.peer != peer {
            return Err(ChatError::UnexpectedSender);
        }
        let expected_kind = if group_control {
            PendingKeyPackageKind::GroupJoin
        } else {
            PendingKeyPackageKind::Conversation
        };
        if pending.kind != expected_kind {
            return Err(ChatError::InvalidSetup(
                "welcome type does not match pending KeyPackage",
            ));
        }
        let pending = self
            .pending_key_packages
            .remove(&key)
            .ok_or(ChatError::PendingKeyPackageMissing)?;
        let ack = |accepted: bool| {
            if group_control {
                SetupMessage::GroupWelcomeAck {
                    conversation_id,
                    transaction_id,
                    accepted,
                }
            } else {
                SetupMessage::WelcomeAck {
                    conversation_id,
                    transaction_id,
                    accepted,
                }
            }
        };
        match MlsConversation::join(
            &self.identity,
            conversation_id,
            pending.key_package,
            &welcome,
        ) {
            Ok(conversation) => {
                let members = conversation.members()?.into_iter().collect();
                let state = ConversationState::new(conversation, peer, members);
                self.conversations.insert(conversation_id, state);
                self.active_channel
                    .insert(conversation_id, DEFAULT_CHANNEL_ID);
                self.refresh_peer_conversations(conversation_id, &self.identity.peer_id());
                self.active = Some(conversation_id);
                self.persist_conversation(conversation_id)?;
                Ok(ack(true))
            }
            Err(error) => {
                self.last_error = Some(error.to_string());
                Ok(ack(false))
            }
        }
    }

    /// Drop the independent group for one channel, including its authenticated
    /// encrypted record. This is the conservative response to a changed channel
    /// member set: ciphertext from an older group is never reused with a newer
    /// policy, and restart cannot revive the older group.
    fn drop_channel_group(
        &mut self,
        conversation_id: [u8; 16],
        channel_id: [u8; 16],
    ) -> Result<(), ChatError> {
        let group_id = channel_group_id(conversation_id, channel_id);
        self.channel_groups.remove(&group_id);
        self.pending_channel_setups
            .retain(|_, setup| setup.channel_id != channel_id);
        self.pending_channel_key_packages.retain(|scope, _| {
            scope.parent_conversation_id != conversation_id || scope.channel_id != channel_id
        });
        self.pending_channel_policy_acks.retain(|_, trigger| {
            trigger.conversation_id != conversation_id || trigger.channel_id != channel_id
        });
        let affected: Vec<[u8; 16]> = self
            .message_channel_routes
            .iter()
            .filter_map(|(message_id, routed)| {
                (*routed == channel_id
                    && self.message_conversations.get(message_id) == Some(&conversation_id))
                .then_some(*message_id)
            })
            .collect();
        for message_id in affected {
            self.pending_receipts.remove(&message_id);
            self.message_conversations.remove(&message_id);
            self.message_channel_routes.remove(&message_id);
        }
        self.offline_queue.retain(|item| {
            item.conversation_id != conversation_id || item.channel_id != channel_id
        });
        if let Some(storage) = self.storage.as_mut() {
            storage.delete_mls_state_group(&group_id)?;
        }
        Ok(())
    }

    /// A parent-group removal invalidates every channel group in that
    /// conversation. No removed peer can remain in an active channel group.
    fn drop_all_channel_groups(&mut self, conversation_id: [u8; 16]) -> Result<(), ChatError> {
        let channels: Vec<[u8; 16]> = self
            .conversations
            .get(&conversation_id)
            .map(|state| state.channels.keys().copied().collect())
            .unwrap_or_default();
        for channel_id in channels {
            self.drop_channel_group(conversation_id, channel_id)?;
        }
        // Also drop any persisted derived group whose parent policy has already
        // been removed from the in-memory conversation list.
        let group_ids: Vec<[u8; 16]> = self
            .channel_groups
            .values()
            .filter(|state| state.binding.parent_conversation_id() == conversation_id)
            .map(|state| state.binding.group_id())
            .collect();
        for group_id in group_ids {
            if let Some(storage) = self.storage.as_mut() {
                storage.delete_mls_state_group(&group_id)?;
            }
        }
        self.channel_groups
            .retain(|_, state| state.binding.parent_conversation_id() != conversation_id);
        self.message_channel_routes
            .retain(|_, routed| self.message_conversations.get(routed) != Some(&conversation_id));
        Ok(())
    }

    /// Delivery state for one composed frame lives in the group that produced
    /// its ciphertext: the parent for policy/default traffic, the derived group
    /// for non-default channel text.
    fn message_group_delivery_state(
        &self,
        conversation_id: [u8; 16],
        channel_id: Option<[u8; 16]>,
        message_id: &[u8; 16],
    ) -> Option<DeliveryState> {
        match channel_id {
            Some(channel_id) => self
                .channel_groups
                .get(&channel_group_id(conversation_id, channel_id))
                .and_then(|state| state.group.delivery_state(message_id)),
            None => self
                .conversations
                .get(&conversation_id)
                .and_then(|state| state.conversation.delivery_state(message_id)),
        }
    }
}
