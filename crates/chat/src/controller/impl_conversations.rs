impl MessengerController {
    /// Begin a 1:1 MLS setup with an already connected peer. The returned
    /// status remains unjoined until the signed Welcome exchange completes.
    pub fn start_conversation(&mut self, peer: PeerId) -> Result<[u8; 16], ChatError> {
        if peer == self.identity.peer_id() {
            return Err(ChatError::InvalidPeerId(
                "cannot start a conversation with yourself".to_owned(),
            ));
        }
        let trust_state = self.stored_contact_state(&peer)?;
        if matches!(
            trust_state,
            ContactTrustState::Changed | ContactTrustState::Compromised
        ) {
            return Err(ChatError::ContactRequiresReverification);
        }
        if self.trust_policy == ContactTrustPolicy::RequireVerified
            && trust_state != ContactTrustState::Verified
        {
            return Err(ChatError::ContactNotVerified);
        }
        if !self.is_connected(&peer) {
            return Err(ChatError::PeerNotConnected);
        }
        if self.peer_conversations.contains_key(&peer) {
            return Err(ChatError::AlreadyEstablished);
        }

        let conversation = match self.storage.as_ref() {
            Some(storage) => {
                MlsConversation::new_with_storage(&self.identity, storage.try_clone()?)?
            }
            None => MlsConversation::new(&self.identity)?,
        };
        let conversation_id = conversation.id();
        let transaction_id = random_id()?;
        self.send_setup(
            &peer,
            SetupMessage::KeyPackageRequest {
                conversation_id,
                transaction_id,
            },
            conversation_id,
            transaction_id,
        )?;
        let members = BTreeSet::from([self.identity.peer_id(), peer]);
        let mut state = ConversationState::new(conversation, self.identity.peer_id(), members);
        state.status = ConversationStatus::KeyPackageRequested;
        self.conversations.insert(conversation_id, state);
        self.peer_conversations.insert(peer, conversation_id);
        self.active = Some(conversation_id);
        self.active_channel
            .insert(conversation_id, DEFAULT_CHANNEL_ID);
        self.persist_conversation(conversation_id)?;
        Ok(conversation_id)
    }

    /// Compose, encrypt, and sign text in the default channel. This remains the
    /// compatibility entry point; all channel text uses the same signed MLS
    /// envelope path.
    pub fn send_text(&mut self, peer: PeerId, text: &str) -> Result<[u8; 16], ChatError> {
        self.send_channel_text(peer, DEFAULT_CHANNEL_ID, text)
    }

    /// Compose, encrypt, and sign text in one channel of the peer's MLS group.
    /// `channel_id` is inside the MLS application plaintext, not the envelope
    /// header. While a recipient is disconnected, only signed MLS ciphertext
    /// enters the in-memory queue; delivery still requires every expected
    /// verified receipt.
    pub fn send_channel_text(
        &mut self,
        peer: PeerId,
        channel_id: [u8; 16],
        text: &str,
    ) -> Result<[u8; 16], ChatError> {
        if text.trim().is_empty() {
            return Err(ChatError::EmptyMessage);
        }
        let conversation_id = *self
            .peer_conversations
            .get(&peer)
            .ok_or(ChatError::NoActiveConversation)?;
        let local = self.identity.peer_id();
        let (frame, recipients) = {
            let state = self
                .conversations
                .get(&conversation_id)
                .ok_or(ChatError::UnknownConversation)?;
            if state.status != ConversationStatus::Joined {
                return Err(ChatError::ConversationNotReady);
            }
            if state.pending_operation.is_some() {
                return Err(ChatError::GroupOperationPending);
            }
            let channel = state
                .channels
                .get(&channel_id)
                .ok_or(ChatError::ChannelNotFound)?;
            if !state.members.contains(&peer)
                || !state.members.contains(&local)
                || !channel.members.contains(&peer)
                || !channel.members.contains(&local)
            {
                return Err(ChatError::NotChannelMember);
            }
            (
                ChannelFrame::text(channel_id, channel.revision, text)?,
                channel
                    .members
                    .iter()
                    .copied()
                    .filter(|member| *member != local)
                    .collect::<Vec<_>>(),
            )
        };
        if channel_id != DEFAULT_CHANNEL_ID
            && !self
                .channel_groups
                .get(&channel_group_id(conversation_id, channel_id))
                .is_some_and(|state| state.ready)
        {
            return Err(ChatError::ChannelGroupNotReady);
        }
        self.broadcast_channel_frame(
            conversation_id,
            channel_id,
            frame,
            recipients,
            Some(text.to_owned()),
        )
    }

    /// Create a channel in a joined MLS group. Only the group admin may do this,
    /// and every listed member must already be in the MLS group. An empty
    /// member list means all current group members. The returned ID is random;
    /// the name is held only in memory and sent inside MLS ciphertext.
    pub fn create_channel(
        &mut self,
        conversation_id: [u8; 16],
        name: &str,
        members: Vec<PeerId>,
    ) -> Result<[u8; 16], ChatError> {
        let local = self.identity.peer_id();
        let (channel_id, frame, recipients) = {
            let state = self
                .conversations
                .get(&conversation_id)
                .ok_or(ChatError::UnknownConversation)?;
            Self::check_admin(
                state.admin,
                local,
                &state.status,
                state.pending_operation.is_some(),
            )?;
            if state.channels.len() >= MAX_CHANNELS_PER_GROUP {
                return Err(ChatError::ChannelLimit);
            }
            let members = if members.is_empty() {
                state.members.iter().copied().collect::<Vec<_>>()
            } else {
                members
            };
            let mut channel_id = random_id()?;
            let mut attempts = 0;
            while state.channels.contains_key(&channel_id) {
                channel_id = random_id()?;
                attempts += 1;
                if attempts >= 8 {
                    return Err(ChatError::ChannelLimit);
                }
            }
            let frame = ChannelFrame::create(channel_id, name, &members)?;
            if !members.iter().all(|peer| state.members.contains(peer)) {
                return Err(ChatError::NotChannelMember);
            }
            let recipients = state
                .members
                .iter()
                .copied()
                .filter(|member| *member != local)
                .collect::<Vec<_>>();
            (channel_id, frame, recipients)
        };
        let no_policy_recipients = recipients.is_empty();
        let message_id = self.broadcast_channel_frame(
            conversation_id,
            channel_id,
            frame.clone(),
            recipients,
            None,
        )?;
        let state = self
            .conversations
            .get_mut(&conversation_id)
            .ok_or(ChatError::UnknownConversation)?;
        state.channels.insert(
            channel_id,
            ChannelState {
                name: name.trim().to_owned(),
                creator: local,
                members: frame_members(&frame)?,
                revision: frame.revision,
                last_frame_id: Some(message_id),
            },
        );
        self.pending_channel_policy_acks.insert(
            message_id,
            PendingChannelPolicyAck {
                conversation_id,
                channel_id,
                recreate: false,
            },
        );
        if no_policy_recipients
            && let Some(trigger) = self.pending_channel_policy_acks.remove(&message_id)
        {
            self.start_channel_setup_for_channel(
                trigger.conversation_id,
                trigger.channel_id,
                trigger.recreate,
            )?;
        }
        self.persist_conversation(conversation_id)?;
        Ok(channel_id)
    }

    /// Rename a channel. Only the group admin may change channel metadata.
    pub fn rename_channel(
        &mut self,
        conversation_id: [u8; 16],
        channel_id: [u8; 16],
        name: &str,
    ) -> Result<(), ChatError> {
        let local = self.identity.peer_id();
        let (frame, recipients) = {
            let state = self
                .conversations
                .get(&conversation_id)
                .ok_or(ChatError::UnknownConversation)?;
            Self::check_admin(
                state.admin,
                local,
                &state.status,
                state.pending_operation.is_some(),
            )?;
            let channel = state
                .channels
                .get(&channel_id)
                .ok_or(ChatError::ChannelNotFound)?;
            let frame = ChannelFrame::rename(channel_id, channel.revision.saturating_add(1), name)?;
            let recipients = state
                .members
                .iter()
                .copied()
                .filter(|member| *member != local)
                .collect::<Vec<_>>();
            (frame, recipients)
        };
        let message_id = self.broadcast_channel_frame(
            conversation_id,
            channel_id,
            frame.clone(),
            recipients,
            None,
        )?;
        if let Some(state) = self.conversations.get_mut(&conversation_id)
            && let Some(channel) = state.channels.get_mut(&channel_id)
        {
            channel.name = name.trim().to_owned();
            channel.revision = frame.revision;
            channel.last_frame_id = Some(message_id);
        }
        self.persist_conversation(conversation_id)?;
        Ok(())
    }

    /// Replace a channel's allowed-member set. Only the group admin may do this
    /// and every listed peer must be an active MLS group member.
    pub fn set_channel_members(
        &mut self,
        conversation_id: [u8; 16],
        channel_id: [u8; 16],
        members: Vec<PeerId>,
    ) -> Result<(), ChatError> {
        let local = self.identity.peer_id();
        let (frame, recipients, members_changed) = {
            let state = self
                .conversations
                .get(&conversation_id)
                .ok_or(ChatError::UnknownConversation)?;
            Self::check_admin(
                state.admin,
                local,
                &state.status,
                state.pending_operation.is_some(),
            )?;
            let channel = state
                .channels
                .get(&channel_id)
                .ok_or(ChatError::ChannelNotFound)?;
            let frame = ChannelFrame::set_members(
                channel_id,
                channel.revision.saturating_add(1),
                &members,
            )?;
            if !members.iter().all(|peer| state.members.contains(peer)) {
                return Err(ChatError::NotChannelMember);
            }
            let recipients = state
                .members
                .iter()
                .copied()
                .filter(|member| *member != local)
                .collect::<Vec<_>>();
            let next_members = members.iter().copied().collect::<BTreeSet<_>>();
            let members_changed = channel.members != next_members;
            (frame, recipients, members_changed)
        };
        let no_policy_recipients = recipients.is_empty();
        let message_id = self.broadcast_channel_frame(
            conversation_id,
            channel_id,
            frame.clone(),
            recipients,
            None,
        )?;
        if let Some(state) = self.conversations.get_mut(&conversation_id)
            && let Some(channel) = state.channels.get_mut(&channel_id)
        {
            channel.members = members.into_iter().collect();
            channel.revision = frame.revision;
            channel.last_frame_id = Some(message_id);
        }
        if members_changed {
            // Fail closed immediately: no ciphertext from the old group is
            // reused under the new policy. Setup resumes after the policy is
            // acknowledged by every parent-group member.
            self.drop_channel_group(conversation_id, channel_id)?;
            self.pending_channel_policy_acks.insert(
                message_id,
                PendingChannelPolicyAck {
                    conversation_id,
                    channel_id,
                    recreate: true,
                },
            );
            if no_policy_recipients
                && let Some(trigger) = self.pending_channel_policy_acks.remove(&message_id)
            {
                self.start_channel_setup_for_channel(
                    trigger.conversation_id,
                    trigger.channel_id,
                    trigger.recreate,
                )?;
            }
        }
        self.persist_conversation(conversation_id)?;
        Ok(())
    }

    /// Ask a connected peer to join an existing MLS group. Only the group
    /// administrator may start this exchange, and no other operation may be
    /// pending. The group changes only after a signed KeyPackage response.
    pub fn add_member(&mut self, conversation_id: [u8; 16], peer: PeerId) -> Result<(), ChatError> {
        let local = self.identity.peer_id();
        if peer == local {
            return Err(ChatError::InvalidGroupTarget("cannot add the local peer"));
        }
        if !self.is_connected(&peer) {
            return Err(ChatError::PeerNotConnected);
        }
        let state = self
            .conversations
            .get(&conversation_id)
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
        let transaction_id = random_id()?;
        self.send_setup(
            &peer,
            SetupMessage::GroupJoinRequest {
                conversation_id,
                transaction_id,
            },
            conversation_id,
            transaction_id,
        )
    }

    /// Remove one member with a signed MLS commit. Only the administrator may
    /// do this, self-removal is denied, and remaining members must acknowledge
    /// the commit before the operation is considered complete.
    pub fn remove_member(
        &mut self,
        conversation_id: [u8; 16],
        peer: PeerId,
    ) -> Result<(), ChatError> {
        let local = self.identity.peer_id();
        let transaction_id = random_id()?;
        if peer == local {
            return Err(ChatError::InvalidGroupTarget("self-removal is not allowed"));
        }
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
            if !state.members.contains(&peer) {
                return Err(ChatError::NotGroupMember);
            }
            let commit = state.conversation.remove_member(&peer)?;
            state.members.remove(&peer);
            state.prune_removed_members();
            state.sync_default_channel();
            self.peer_conversations.remove(&peer);
            let awaited = state
                .members
                .iter()
                .copied()
                .filter(|member| *member != local)
                .map(|member| (member, false))
                .collect();
            state.pending_operation = Some(PendingOperation {
                transaction_id,
                operation: GroupOperation::Remove,
                target: Some(peer),
                commit,
                awaited,
                welcome_target: None,
                welcome: None,
                welcome_acked: true,
            });
        }
        self.drop_all_channel_groups(conversation_id)?;
        self.prune_removed_peer_state(conversation_id, &peer);
        self.finish_operation_if_ready(conversation_id)?;
        self.dispatch_group_operation(conversation_id)
    }

    /// Check local delivery state before advancing a parent MLS epoch.
    /// Remote buffers are not observable, so this is a conservative local guard.
    fn refresh_delivery_clear(&self, conversation_id: [u8; 16]) -> bool {
        !self
            .offline_queue
            .iter()
            .any(|item| item.conversation_id == conversation_id)
            && !self.pending_receipts.iter().any(|(message_id, peers)| {
                !peers.is_empty()
                    && self.message_conversations.get(message_id) == Some(&conversation_id)
            })
    }

    fn refresh_connectivity_allows(&self, state: &ConversationState) -> bool {
        let local = self.identity.peer_id();
        state
            .members
            .iter()
            .all(|member| *member == local || self.is_connected(member))
            || (self.key_refresh_policy.allows_offline_start()
                && state
                    .members
                    .iter()
                    .any(|member| *member != local && self.is_connected(member)))
    }

    /// Refresh the administrator's MLS leaf key with a signed Update commit.
    /// Every other member must acknowledge before normal sends resume. The
    /// local key age starts at commit generation, not at a delayed final ACK.
    pub fn update_member_key(&mut self, conversation_id: [u8; 16]) -> Result<(), ChatError> {
        let local = self.identity.peer_id();
        let transaction_id = random_id()?;
        {
            let state = self
                .conversations
                .get(&conversation_id)
                .ok_or(ChatError::UnknownConversation)?;
            Self::check_admin(
                state.admin,
                local,
                &state.status,
                state.pending_operation.is_some(),
            )?;
            if !state.members.contains(&local) {
                return Err(ChatError::NotGroupMember);
            }
            if !self.refresh_delivery_clear(conversation_id) {
                return Err(ChatError::KeyRefreshDeliveryPending);
            }
            if !self.refresh_connectivity_allows(state) {
                return Err(ChatError::PeerNotConnected);
            }
        }
        {
            let state = self
                .conversations
                .get_mut(&conversation_id)
                .ok_or(ChatError::UnknownConversation)?;
            let commit = state.conversation.self_update_commit()?;
            state.last_key_refresh = unix_time_seconds();
            let awaited = state
                .members
                .iter()
                .copied()
                .filter(|member| *member != local)
                .map(|member| (member, false))
                .collect();
            state.pending_operation = Some(PendingOperation {
                transaction_id,
                operation: GroupOperation::Update,
                target: None,
                commit,
                awaited,
                welcome_target: None,
                welcome: None,
                welcome_acked: true,
            });
        }
        // A singleton has no remote ACKs to wait for. Clear its operation
        // before persisting, or it would remain blocked indefinitely.
        self.finish_operation_if_ready(conversation_id)?;
        self.dispatch_group_operation(conversation_id)
    }

    /// Retry the existing signed operation on already-connected routes. Never
    /// generate a second commit for the same epoch or ignore an absent ACK.
    /// Useful when transport failure occurs without a disconnect event.
    pub fn retry_pending_group_operation(
        &mut self,
        conversation_id: [u8; 16],
    ) -> Result<(), ChatError> {
        let state = self
            .conversations
            .get(&conversation_id)
            .ok_or(ChatError::UnknownConversation)?;
        if state.admin != self.identity.peer_id() {
            return Err(ChatError::NotAdmin);
        }
        if state.status != ConversationStatus::Joined {
            return Err(ChatError::ConversationNotReady);
        }
        if state.pending_operation.is_none() {
            return Ok(());
        }
        self.finish_operation_if_ready(conversation_id)?;
        self.dispatch_group_operation(conversation_id)
    }

    /// Select a pending Update with actionable work. Round-robin ordering
    /// prevents one unreachable or rejecting group from monopolizing retries.
    fn pending_update_retry_candidate(&self) -> Option<[u8; 16]> {
        let local = self.identity.peer_id();
        let eligible: BTreeSet<[u8; 16]> = self
            .conversations
            .iter()
            .filter_map(|(id, state)| {
                let operation = state.pending_operation.as_ref()?;
                if state.admin != local
                    || state.status != ConversationStatus::Joined
                    || operation.operation != GroupOperation::Update
                {
                    return None;
                }
                let complete =
                    operation.welcome_acked && operation.awaited.values().all(|acked| *acked);
                let actionable = operation.awaited.iter().any(|(peer, acked)| {
                    !*acked
                        && self.is_connected(peer)
                        && !self.group_requests.values().any(|request| {
                            request.conversation_id == *id
                                && request.channel_scope.is_none()
                                && request.transaction_id == operation.transaction_id
                                && request.peer == *peer
                                && request.kind == GroupRequestKind::Commit
                        })
                });
                (complete || actionable).then_some(*id)
            })
            .collect();
        eligible
            .iter()
            .copied()
            .find(|id| self.last_group_retry.is_none_or(|last| *id > last))
            .or_else(|| eligible.iter().next().copied())
    }

    /// At most one pending Update is retried per ten seconds, independently
    /// of the due-key check. Existing in-flight requests are not duplicated.
    fn maybe_retry_pending_update(&mut self) {
        let now = Instant::now();
        if self
            .next_group_retry_check
            .is_some_and(|deadline| now < deadline)
        {
            return;
        }
        self.next_group_retry_check = Some(now + Duration::from_secs(10));
        if let Some(id) = self.pending_update_retry_candidate() {
            self.last_group_retry = Some(id);
            if let Err(error) = self.retry_pending_group_operation(id) {
                self.last_error = Some(error.to_string());
            }
        }
    }

    /// Locally due refreshes. Pending operations and local deliveries always
    /// block epoch advancement, including when every member is connected.
    pub fn refresh_due_conversations(&self) -> Vec<[u8; 16]> {
        let local = self.identity.peer_id();
        let now = unix_time_seconds();
        let max_age = self.key_refresh_policy.max_key_age_secs();
        self.conversations
            .iter()
            .filter(|(conversation_id, state)| {
                state.status == ConversationStatus::Joined
                    && state.admin == local
                    && state.members.contains(&local)
                    && state.pending_operation.is_none()
                    && (state.last_key_refresh == 0
                        || state.last_key_refresh > now
                        || now.saturating_sub(state.last_key_refresh) >= max_age)
                    && self.refresh_delivery_clear(**conversation_id)
                    && self.refresh_connectivity_allows(state)
            })
            .map(|(conversation_id, _)| *conversation_id)
            .collect::<BTreeSet<_>>()
            .into_iter()
            .collect()
    }

    /// Apply every currently due refresh. Refreshes are applied in the sorted
    /// order returned by [`Self::refresh_due_conversations`]; if an update
    /// fails, earlier updates remain applied and the error is returned. Callers
    /// that poll should normally use [`Self::refresh_one_due_key`] so one busy
    /// UI tick cannot start a burst of group operations.
    pub fn refresh_due_keys(&mut self) -> Result<Vec<[u8; 16]>, ChatError> {
        let due = self.refresh_due_conversations();
        for conversation_id in &due {
            self.update_member_key(*conversation_id)?;
        }
        Ok(due)
    }

    /// Refresh at most one due conversation. Callers that poll should normally
    /// use [`Self::maybe_refresh_due_key`] so a burst of transport events cannot
    /// start a burst of commits; offline starts require explicit policy opt-in.
    pub fn refresh_one_due_key(&mut self) -> Result<Option<[u8; 16]>, ChatError> {
        let Some(conversation_id) = self.refresh_due_conversations().into_iter().next() else {
            return Ok(None);
        };
        self.update_member_key(conversation_id)?;
        Ok(Some(conversation_id))
    }

    /// Throttled automatic refresh check, called once from [`Self::poll`].
    ///
    /// The age, admin, membership, pending-operation, and connectivity guards
    /// remain in [`Self::refresh_due_conversations`]. This helper only bounds
    /// scheduling: at most one refresh starts per check interval, and a failed
    /// check does not retry on every subsequent event. Errors are surfaced via
    /// [`Self::last_error`] rather than aborting event processing.
    fn maybe_refresh_due_key(&mut self) {
        let now = Instant::now();
        if self
            .next_refresh_check
            .is_some_and(|deadline| now < deadline)
        {
            return;
        }
        // Advance the throttle before doing work so a synchronous failure or a
        // burst of events cannot turn this into a per-event retry loop.
        self.next_refresh_check = Some(now + REFRESH_CHECK_INTERVAL);
        if let Err(error) = self.refresh_one_due_key()
            && self.last_error.is_none()
        {
            self.last_error = Some(format!("Automatic MLS key refresh skipped: {error}"));
        }
    }

    /// Select a conversation for the GUI. This changes only local view state;
    /// an unavailable channel selection falls back to the default channel.
    pub fn select_conversation(&mut self, conversation_id: [u8; 16]) -> Result<(), ChatError> {
        let state = self
            .conversations
            .get(&conversation_id)
            .ok_or(ChatError::UnknownConversation)?;
        let selected = self
            .active_channel
            .get(&conversation_id)
            .copied()
            .unwrap_or(DEFAULT_CHANNEL_ID);
        if !state.channels.contains_key(&selected) {
            self.active_channel
                .insert(conversation_id, DEFAULT_CHANNEL_ID);
        }
        self.active = Some(conversation_id);
        Ok(())
    }

    /// Select one channel in a joined conversation for the local GUI. This
    /// changes only view state and never sends a frame or changes MLS state.
    pub fn select_channel(
        &mut self,
        conversation_id: [u8; 16],
        channel_id: [u8; 16],
    ) -> Result<(), ChatError> {
        let state = self
            .conversations
            .get(&conversation_id)
            .ok_or(ChatError::UnknownConversation)?;
        if !state.channels.contains_key(&channel_id) {
            return Err(ChatError::ChannelNotFound);
        }
        self.active = Some(conversation_id);
        self.active_channel.insert(conversation_id, channel_id);
        self.persist_conversation(conversation_id)?;
        Ok(())
    }
}
