impl MessengerController {
    pub fn active_info(&self) -> Option<ConversationInfo> {
        self.active.and_then(|id| self.info(id))
    }

    pub fn conversation_infos(&self) -> Vec<ConversationInfo> {
        self.conversations
            .keys()
            .filter_map(|id| self.info(*id))
            .collect()
    }

    pub fn active_peer(&self) -> Option<PeerId> {
        self.active
            .and_then(|id| self.conversations.get(&id))
            .and_then(|state| Self::display_peer(state, &self.identity.peer_id()))
    }

    /// Decrypted text for the active conversation and channel, in
    /// receive/compose order. Other channels remain in memory but are hidden.
    pub fn active_messages(&self) -> Vec<ChatMessage> {
        let Some(active) = self.active else {
            return Vec::new();
        };
        let channel = self
            .active_channel
            .get(&active)
            .copied()
            .unwrap_or(DEFAULT_CHANNEL_ID);
        self.messages
            .iter()
            .filter(|message| {
                message.channel_id == channel
                    && self.message_conversations.get(&message.message_id) == Some(&active)
            })
            .cloned()
            .collect()
    }

    fn info(&self, conversation_id: [u8; 16]) -> Option<ConversationInfo> {
        let state = self.conversations.get(&conversation_id)?;
        let channels = state
            .channels
            .iter()
            .map(|(id, channel)| {
                let policy_acknowledged = channel
                    .last_frame_id
                    .is_none_or(|message_id| !self.pending_receipts.contains_key(&message_id));
                let group_status = if *id == DEFAULT_CHANNEL_ID {
                    ChannelGroupStatus::DefaultOnParent
                } else {
                    match self
                        .channel_groups
                        .get(&channel_group_id(conversation_id, *id))
                    {
                        Some(state) if state.ready => ChannelGroupStatus::DerivedReady,
                        Some(state) => ChannelGroupStatus::DerivedSettingUp {
                            awaited: state.awaited.len(),
                        },
                        None => ChannelGroupStatus::Missing,
                    }
                };
                ChannelInfo {
                    channel_id: *id,
                    name: channel.name.clone(),
                    creator: channel.creator,
                    members: channel.members.iter().copied().collect(),
                    revision: channel.revision,
                    policy_acknowledged,
                    group_status,
                }
            })
            .collect();
        let active_channel = self
            .active_channel
            .get(&conversation_id)
            .copied()
            .filter(|id| state.channels.contains_key(id));
        Some(ConversationInfo {
            conversation_id,
            peer: Self::display_peer(state, &self.identity.peer_id())?,
            admin: state.admin,
            members: state.members.iter().copied().collect(),
            epoch: state.conversation.epoch(),
            status: state.status.clone(),
            pending_operation: state.pending_operation.as_ref().map(|op| op.operation),
            channels,
            active_channel,
        })
    }

    fn display_peer(state: &ConversationState, local: &PeerId) -> Option<PeerId> {
        state
            .members
            .iter()
            .copied()
            .find(|member| member != local)
            .or_else(|| state.members.iter().copied().next())
    }

    fn is_connected(&self, peer: &PeerId) -> bool {
        // Use the controller's own projection of observed Connected events.
        // A transient peerless transport failure is advisory and must not make
        // already-authenticated peers look offline.
        self.connected_peers.contains(peer)
    }

    /// Persist the encrypted application-policy snapshot for one conversation.
    /// Memory-only controllers are a no-op; vault-backed controllers write the
    /// snapshot under the group blind index at the group's current epoch.
    fn persist_conversation(&mut self, conversation_id: [u8; 16]) -> Result<(), ChatError> {
        let (epoch, bytes) = {
            let Some(state) = self.conversations.get(&conversation_id) else {
                return Ok(());
            };
            let peer = Self::display_peer(state, &self.identity.peer_id())
                .ok_or(ChatError::MlsRestore("conversation has no display peer"))?;
            let active_channel = self.active_channel.get(&conversation_id).copied();
            let record = PersistedConversation::from_state(
                state,
                peer,
                active_channel,
                &self.pending_receipts,
                &self.message_conversations,
                &self.message_channel_routes,
                &self.offline_queue,
            );
            let bytes = serde_json::to_vec(&record)
                .map_err(|_| ChatError::MlsRestore("conversation metadata encoding failed"))?;
            (state.conversation.epoch(), bytes)
        };
        // A not-yet-ready channel group has no authenticated application
        // record. Its MLS provider state may already be staged or flushed, so
        // restart fails closed instead of reviving an incomplete setup.
        let mut channel_records: Vec<([u8; 16], u64, Vec<u8>)> = Vec::new();
        {
            let groups: Vec<&ChannelGroupState> = self
                .channel_groups
                .values()
                .filter(|group| {
                    group.ready
                        && group.binding.parent_conversation_id() == conversation_id
                        && self
                            .conversations
                            .get(&conversation_id)
                            .is_some_and(|state| {
                                state.channels.contains_key(&group.binding.channel_id())
                            })
                })
                .collect();
            let Some(state) = self.conversations.get(&conversation_id) else {
                return Ok(());
            };
            for group in groups {
                let record = PersistedChannelGroup::from_state(
                    state,
                    group,
                    &self.pending_receipts,
                    &self.message_conversations,
                    &self.message_channel_routes,
                    &self.offline_queue,
                )?;
                let bytes = serde_json::to_vec(&record)
                    .map_err(|_| ChatError::MlsRestore("channel group metadata encoding failed"))?;
                channel_records.push((group.binding.group_id(), group.group.epoch(), bytes));
            }
        }
        if let Some(storage) = self.storage.as_mut() {
            storage.store_mls_state(
                &conversation_id,
                PERSISTED_CONVERSATION_LABEL,
                PERSISTED_CONVERSATION_LABEL.as_bytes(),
                epoch,
                &bytes,
            )?;
            for (group_id, group_epoch, bytes) in channel_records {
                storage.store_mls_state(
                    &group_id,
                    PERSISTED_CHANNEL_GROUP_LABEL,
                    PERSISTED_CHANNEL_GROUP_LABEL.as_bytes(),
                    group_epoch,
                    &bytes,
                )?;
            }
        }
        Ok(())
    }

    fn set_status(
        &mut self,
        conversation_id: [u8; 16],
        status: ConversationStatus,
    ) -> Result<(), ChatError> {
        if let Some(state) = self.conversations.get_mut(&conversation_id) {
            state.status = status;
            self.persist_conversation(conversation_id)?;
        }
        Ok(())
    }

    fn check_admin(
        admin: PeerId,
        local: PeerId,
        status: &ConversationStatus,
        pending: bool,
    ) -> Result<(), ChatError> {
        if admin != local {
            return Err(ChatError::NotAdmin);
        }
        if *status != ConversationStatus::Joined {
            return Err(ChatError::ConversationNotReady);
        }
        if pending {
            return Err(ChatError::GroupOperationPending);
        }
        Ok(())
    }

    fn send_group_request(
        &mut self,
        peer: &PeerId,
        message: SetupMessage,
        request: GroupRequest,
    ) -> Result<(), ChatError> {
        if message.transaction_id() != &request.transaction_id
            || message.conversation_id() != &request.conversation_id
            || message.channel_scope() != request.channel_scope
        {
            return Err(ChatError::InvalidSetup(
                "group request scope mismatch",
            ));
        }
        if *peer != request.peer {
            return Err(ChatError::UnexpectedSender);
        }
        // A retry must not bypass sticky pairwise enrollment or create a
        // second outstanding request for the same operation and recipient.
        let (owner, transport_peer) = self.resolve_pairwise_send(peer)?;
        if self.group_requests.values().any(|existing| {
            existing.conversation_id == request.conversation_id
                && existing.channel_scope == request.channel_scope
                && existing.transaction_id == request.transaction_id
                && existing.peer == request.peer
                && existing.operation == request.operation
                && existing.kind == request.kind
        }) {
            return Ok(());
        }
        let frame = SetupEnvelope::new(&self.identity, message)?;
        let request_id = self.network.send_setup_with_owner(
            owner, transport_peer, frame.to_bytes()?,
        )?;
        self.group_requests.insert(request_id, request);
        Ok(())
    }

    fn dispatch_group_operation(&mut self, conversation_id: [u8; 16]) -> Result<(), ChatError> {
        let Some(state) = self.conversations.get(&conversation_id) else {
            return Err(ChatError::UnknownConversation);
        };
        let Some(operation) = state.pending_operation.as_ref() else {
            return Ok(());
        };
        let (transaction_id, op, target, commit, awaited, welcome_target, welcome, welcome_acked) = (
            operation.transaction_id,
            operation.operation,
            operation.target,
            operation.commit.clone(),
            operation.awaited.clone(),
            operation.welcome_target,
            operation.welcome.clone(),
            operation.welcome_acked,
        );

        if let Some(joiner) = welcome_target.filter(|_| !welcome_acked) {
            if let Some(welcome) = welcome {
                if self.is_connected(&joiner) {
                    let request = GroupRequest {
                        conversation_id,
                        channel_scope: None,
                        transaction_id,
                        peer: joiner,
                        operation: GroupOperation::Add,
                        kind: GroupRequestKind::Welcome,
                    };
                    if let Err(error) = self.send_group_request(
                        &joiner,
                        SetupMessage::GroupWelcome {
                            conversation_id,
                            transaction_id,
                            welcome,
                        },
                        request,
                    ) {
                        self.last_error = Some(error.to_string());
                    }
                } else {
                    self.last_error =
                        Some("group join is pending until the new member reconnects".to_owned());
                }
            } else {
                self.last_error = Some("group Welcome is missing".to_owned());
            }
        }

        for (peer, acked) in awaited {
            if acked || peer == self.identity.peer_id() {
                continue;
            }
            if !self.is_connected(&peer) {
                self.last_error =
                    Some("group operation is pending until every member reconnects".to_owned());
                continue;
            }
            let request = GroupRequest {
                conversation_id,
                channel_scope: None,
                transaction_id,
                peer,
                operation: op,
                kind: GroupRequestKind::Commit,
            };
            if let Err(error) = self.send_group_request(
                &peer,
                SetupMessage::GroupCommit {
                    conversation_id,
                    transaction_id,
                    operation: op,
                    target,
                    commit: commit.clone(),
                },
                request,
            ) {
                self.last_error = Some(error.to_string());
            }
        }
        Ok(())
    }

    fn retry_group_requests(&mut self, peer: &PeerId) {
        let conversations: Vec<[u8; 16]> = self.conversations.keys().copied().collect();
        for conversation_id in conversations {
            let snapshot = {
                let Some(state) = self.conversations.get(&conversation_id) else {
                    continue;
                };
                let Some(operation) = state.pending_operation.as_ref() else {
                    continue;
                };
                (
                    operation.transaction_id,
                    operation.operation,
                    operation.target,
                    operation.commit.clone(),
                    operation.awaited.get(peer).copied(),
                    operation.welcome_target,
                    operation.welcome.clone(),
                    operation.welcome_acked,
                )
            };
            let (
                transaction_id,
                op,
                target,
                commit,
                awaited,
                welcome_target,
                welcome,
                welcome_acked,
            ) = snapshot;
            if welcome_target == Some(*peer)
                && !welcome_acked
                && let Some(welcome) = welcome
            {
                let request = GroupRequest {
                    conversation_id,
                    channel_scope: None,
                    transaction_id,
                    peer: *peer,
                    operation: GroupOperation::Add,
                    kind: GroupRequestKind::Welcome,
                };
                if let Err(error) = self.send_group_request(
                    peer,
                    SetupMessage::GroupWelcome {
                        conversation_id,
                        transaction_id,
                        welcome,
                    },
                    request,
                ) {
                    self.last_error = Some(error.to_string());
                }
            }
            if awaited == Some(false) {
                let request = GroupRequest {
                    conversation_id,
                    channel_scope: None,
                    transaction_id,
                    peer: *peer,
                    operation: op,
                    kind: GroupRequestKind::Commit,
                };
                if let Err(error) = self.send_group_request(
                    peer,
                    SetupMessage::GroupCommit {
                        conversation_id,
                        transaction_id,
                        operation: op,
                        target,
                        commit,
                    },
                    request,
                ) {
                    self.last_error = Some(error.to_string());
                }
            }
        }
    }

    fn finish_operation_if_ready(&mut self, conversation_id: [u8; 16]) -> Result<(), ChatError> {
        let ready = self
            .conversations
            .get(&conversation_id)
            .and_then(|state| state.pending_operation.as_ref())
            .is_some_and(|operation| {
                operation.welcome_acked && operation.awaited.values().all(|acked| *acked)
            });
        // Persist either a still-pending operation or a completed one, never
        // an all-acknowledged pending record that the restore path rejects.
        // Restore the in-memory barrier on a persistence failure.
        let completed = if ready {
            self.conversations.get_mut(&conversation_id)
                .and_then(|state| state.pending_operation.take())
        } else {
            None
        };
        if let Err(error) = self.persist_conversation(conversation_id) {
            if let Some(operation) = completed {
                // A failed write must not allow application sends. Retain the
                // barrier; explicit retry can attempt to persist it again.
                if let Some(state) = self.conversations.get_mut(&conversation_id) {
                    state.pending_operation = Some(operation);
                }
            }
            return Err(error);
        }
        Ok(())
    }

    fn refresh_peer_conversations(&mut self, conversation_id: [u8; 16], local: &PeerId) {
        self.peer_conversations
            .retain(|peer, id| *id != conversation_id || peer == local);
        let members: Vec<PeerId> = self
            .conversations
            .get(&conversation_id)
            .map(|state| state.members.iter().copied().collect())
            .unwrap_or_default();
        for member in members {
            if member != *local {
                self.peer_conversations.insert(member, conversation_id);
            }
        }
    }

    /// Drop controller state that is no longer meaningful once a peer leaves
    /// the MLS group. Without this, a receipt expectation or offline queue item
    /// for the removed member would be persisted and then rejected as
    /// inconsistent when the vault is restored.
    fn prune_removed_peer_state(&mut self, conversation_id: [u8; 16], removed: &PeerId) {
        let mut empty_messages = Vec::new();
        for (message_id, peers) in &mut self.pending_receipts {
            if self.message_conversations.get(message_id) != Some(&conversation_id) {
                continue;
            }
            peers.remove(removed);
            if peers.is_empty() {
                empty_messages.push(*message_id);
            }
        }
        for message_id in empty_messages {
            self.pending_receipts.remove(&message_id);
            self.message_conversations.remove(&message_id);
            self.message_channel_routes.remove(&message_id);
        }
        self.offline_queue
            .retain(|item| item.conversation_id != conversation_id || item.peer != *removed);
    }

    fn remove_local_conversation(&mut self, conversation_id: [u8; 16]) {
        // Collect every derived group before dropping in-memory state so the
        // encrypted records are deleted too. A removed parent must never be
        // restored with stale channel ciphertext. Storage is authoritative
        // here: a persisted group that is not currently loaded still belongs
        // to this parent.
        let mut derived_group_ids: BTreeSet<[u8; 16]> = self
            .channel_groups
            .values()
            .filter(|state| state.binding.parent_conversation_id() == conversation_id)
            .map(|state| state.binding.group_id())
            .collect();
        let mut derivation_error = None;
        if let Some(storage) = self.storage.as_ref() {
            match storage.mls_group_ids() {
                Ok(group_ids) => {
                    for group_id in group_ids {
                        match storage.load_mls_state(
                            &group_id,
                            PERSISTED_CHANNEL_GROUP_LABEL,
                            PERSISTED_CHANNEL_GROUP_LABEL.as_bytes(),
                        ) {
                            Ok(Some(bytes)) => match PersistedChannelGroup::decode(&bytes) {
                                Ok(record) if record.parent_conversation_id == conversation_id => {
                                    derived_group_ids.insert(group_id);
                                }
                                Ok(_) => {}
                                Err(error) => derivation_error = Some(error.to_string()),
                            },
                            Ok(None) => {}
                            Err(error) => derivation_error = Some(error.to_string()),
                        }
                    }
                }
                Err(error) => derivation_error = Some(error.to_string()),
            }
        }
        let derived_group_ids: Vec<[u8; 16]> = derived_group_ids.into_iter().collect();
        self.conversations.remove(&conversation_id);
        self.pending_key_packages
            .retain(|(id, _), _| *id != conversation_id);
        self.pending_channel_key_packages
            .retain(|scope, _| scope.parent_conversation_id != conversation_id);
        self.channel_groups
            .retain(|_, state| state.binding.parent_conversation_id() != conversation_id);
        self.pending_channel_setups
            .retain(|_, setup| setup.scope.parent_conversation_id != conversation_id);
        self.pending_channel_policy_acks
            .retain(|_, trigger| trigger.conversation_id != conversation_id);
        self.outstanding_setup
            .retain(|_, setup| setup.conversation_id != conversation_id);
        self.group_requests
            .retain(|_, request| request.conversation_id != conversation_id);
        self.applied_commits.remove(&conversation_id);
        self.active_channel.remove(&conversation_id);
        self.peer_conversations
            .retain(|_, id| *id != conversation_id);
        self.offline_queue
            .retain(|item| item.conversation_id != conversation_id);
        let affected: Vec<[u8; 16]> = self
            .message_conversations
            .iter()
            .filter_map(|(message_id, id)| (*id == conversation_id).then_some(*message_id))
            .collect();
        for message_id in affected {
            self.message_conversations.remove(&message_id);
            self.message_channel_routes.remove(&message_id);
            self.pending_receipts.remove(&message_id);
        }
        if self.active == Some(conversation_id) {
            self.active = None;
        }
        if let Some(error) = derivation_error {
            self.last_error = Some(error);
        }
        let deletions = self
            .storage
            .as_mut()
            .map(|storage| storage.delete_mls_state_group(&conversation_id));
        if let Some(Err(error)) = deletions {
            self.last_error = Some(error.to_string());
        }
        if let Some(storage) = self.storage.as_mut() {
            for group_id in derived_group_ids {
                if let Err(error) = storage.delete_mls_state_group(&group_id) {
                    self.last_error = Some(error.to_string());
                    break;
                }
            }
        }
    }
}
