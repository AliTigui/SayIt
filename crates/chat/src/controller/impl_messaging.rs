impl MessengerController {
    fn handle_message_event(&mut self, event: MessageEvent) -> Result<(), ChatError> {
        match event {
            MessageEvent::SentToPeer { request_id, .. } => {
                self.mark_outgoing(request_id, DeliveryState::SentToPeer)
            }
            MessageEvent::Failed {
                request_id: Some(request_id),
                ..
            } => self.mark_outgoing(request_id, DeliveryState::Failed),
            MessageEvent::Failed { .. } => Ok(()),
            MessageEvent::RequestReceived {
                response_id,
                peer,
                bytes,
            } => self.handle_message_request(response_id, peer, &bytes),
            MessageEvent::ResponseReceived {
                request_id,
                peer,
                bytes,
            } => self.handle_message_response(request_id, peer, &bytes),
        }
    }

    fn mark_outgoing(
        &mut self,
        request_id: MessageRequestId,
        delivery: DeliveryState,
    ) -> Result<(), ChatError> {
        // Keep the request-id mapping after SentToPeer: the same identifier is
        // needed to match the later response and apply its verified receipt.
        let Some(message_id) = (match delivery {
            DeliveryState::SentToPeer => self.outstanding_messages.get(&request_id).copied(),
            DeliveryState::Failed => {
                let message_id = self.outstanding_messages.remove(&request_id);
                // A group broadcast has one transport request per recipient;
                // one failure must not be shown as a failed message while other
                // recipients are still pending.
                if message_id
                    .is_some_and(|id| self.outstanding_messages.values().any(|other| *other == id))
                {
                    None
                } else {
                    message_id
                }
            }
            _ => None,
        }) else {
            return Ok(());
        };
        let mut persist_conversation = None;
        if let Some(conversation_id) = self.message_conversations.get(&message_id).copied() {
            let channel_id = self.message_channel_routes.get(&message_id).copied();
            match delivery {
                DeliveryState::SentToPeer => {
                    if self.message_group_delivery_state(conversation_id, channel_id, &message_id)
                        != Some(DeliveryState::SentToPeer)
                    {
                        self.mark_message_group(
                            conversation_id,
                            channel_id,
                            message_id,
                            DeliveryState::SentToPeer,
                        )?;
                    }
                    persist_conversation = Some(conversation_id);
                }
                DeliveryState::Failed => self.mark_message_group(
                    conversation_id,
                    channel_id,
                    message_id,
                    DeliveryState::Failed,
                )?,
                _ => return Err(ChatError::InvalidSetup("invalid outgoing transition")),
            }
        }
        self.set_line_delivery(message_id, delivery);
        if let Some(conversation_id) = persist_conversation {
            self.persist_conversation(conversation_id)?;
        }
        Ok(())
    }

    fn set_line_delivery(&mut self, message_id: [u8; 16], delivery: DeliveryState) {
        if let Some(line) = self
            .messages
            .iter_mut()
            .find(|line| line.message_id == message_id && line.origin == MessageOrigin::Local)
        {
            line.delivery = Some(delivery);
        }
    }

    /// Compose one MLS-encrypted channel frame, send it to every listed
    /// recipient, and track its receipts. Text also adds a local display line;
    /// metadata is represented only by channel state and acknowledgement.
    fn broadcast_channel_frame(
        &mut self,
        conversation_id: [u8; 16],
        channel_id: [u8; 16],
        frame: ChannelFrame,
        recipients: Vec<PeerId>,
        display_text: Option<String>,
    ) -> Result<[u8; 16], ChatError> {
        let body = frame.to_bytes()?;
        let derived =
            channel_id != DEFAULT_CHANNEL_ID && matches!(frame.kind, ChannelFrameKind::Text { .. });
        let channel_route = derived.then_some(channel_id);
        {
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
        }
        // Only ciphertext is queued, and the queue must stay bounded even for
        // a hostile peer that never reconnects. Check before composing so a
        // rejected send cannot leave a half-tracked message behind.
        let would_queue = recipients
            .iter()
            .filter(|peer| !self.is_connected(peer))
            .count();
        if self.offline_queue.len().saturating_add(would_queue) > MAX_OFFLINE_QUEUE {
            return Err(ChatError::OfflineQueueFull);
        }
        let (message_id, envelope_bytes) = if derived {
            let state = self
                .channel_groups
                .get_mut(&channel_group_id(conversation_id, channel_id))
                .ok_or(ChatError::ChannelGroupNotReady)?;
            if !state.ready {
                return Err(ChatError::ChannelGroupNotReady);
            }
            let (envelope, message_id) =
                state
                    .group
                    .compose_v4(&self.identity, MessageKind::Channel, &body)?;
            (message_id, envelope.to_bytes()?)
        } else {
            let state = self
                .conversations
                .get_mut(&conversation_id)
                .ok_or(ChatError::UnknownConversation)?;
            let (envelope, message_id) =
                state
                    .conversation
                    .compose_v4(&self.identity, MessageKind::Channel, &body)?;
            (message_id, envelope.to_bytes()?)
        };

        let has_offline = recipients
            .iter()
            .any(|recipient| !self.is_connected(recipient));
        if has_offline {
            self.mark_message_group(
                conversation_id,
                channel_route,
                message_id,
                DeliveryState::Queued,
            )?;
        }

        let mut sent_error = None;
        for recipient in &recipients {
            if self.is_connected(recipient) {
                let (owner, transport_peer) = match self.resolve_pairwise_send(recipient) {
                    Ok(route) => route,
                    Err(error) => {
                        sent_error = Some(error);
                        continue;
                    }
                };
                match self.network.send_message_with_owner(
                    owner,
                    transport_peer,
                    envelope_bytes.clone(),
                ) {
                    Ok(request_id) => {
                        self.outstanding_messages.insert(request_id, message_id);
                    }
                    Err(error) => sent_error = Some(ChatError::Network(error)),
                }
            } else {
                let queued_at = unix_time_seconds();
                self.offline_queue.push_back(QueuedMessage {
                    peer: *recipient,
                    conversation_id,
                    channel_id: channel_route.unwrap_or(DEFAULT_CHANNEL_ID),
                    message_id,
                    queued_at,
                    expires_at: queued_at.saturating_add(OFFLINE_QUEUE_TTL_SECS),
                    envelope_bytes: envelope_bytes.clone(),
                });
            }
        }
        if let Some(error) = sent_error {
            let _ = self.mark_message_group(
                conversation_id,
                channel_route,
                message_id,
                DeliveryState::Failed,
            );
            return Err(error);
        }

        if derived {
            self.message_channel_routes.insert(message_id, channel_id);
        }
        self.message_conversations
            .insert(message_id, conversation_id);
        self.pending_receipts
            .insert(message_id, recipients.into_iter().collect());
        if let Some(text) = display_text {
            self.messages.push(ChatMessage {
                message_id,
                channel_id,
                peer: self.identity.peer_id(),
                text,
                origin: MessageOrigin::Local,
                delivery: Some(if has_offline {
                    DeliveryState::Queued
                } else {
                    DeliveryState::Composed
                }),
            });
        }
        self.persist_conversation(conversation_id)?;
        Ok(message_id)
    }

    fn handle_message_request(
        &mut self,
        response_id: p2p_network::MessageResponseId,
        swarm_peer: SwarmPeerId,
        bytes: &[u8],
    ) -> Result<(), ChatError> {
        let peer = self.application_peer_for_transport(swarm_peer)?;
        let owner = self.resolve_pairwise_owner(&peer)?;
        let receipt_bytes = self.receive_message(peer, bytes)?;
        if let Some(receipt_bytes) = receipt_bytes {
            self.network
                .respond_to_message_with_owner(owner, response_id, receipt_bytes)?;
        }
        Ok(())
    }

    /// Verify, decrypt, and apply one inbound application envelope. The
    /// returned receipt bytes belong to the same MLS group as the ciphertext;
    /// the transport wrapper sends them after this function has finished.
    fn receive_message(
        &mut self,
        peer: PeerId,
        bytes: &[u8],
    ) -> Result<Option<Vec<u8>>, ChatError> {
        let envelope = EnvelopeV4::from_bytes(bytes)?;

        // The outer tag is random per frame and is never matched as a stable
        // route value. Every current parent and derived group is offered the
        // frame; only a group whose exporter key verifies the MAC is a route.
        // Ambiguity or absence fails closed rather than guessing a group.
        let mut routes = Vec::new();
        for (id, state) in &self.conversations {
            if state.conversation.verify_v4_route(&envelope).is_ok() {
                if !state.members.contains(&peer) {
                    return Err(ChatError::NotGroupMember);
                }
                routes.push((*id, None, *id));
            }
        }
        for (group_id, state) in &self.channel_groups {
            if state.group.verify_v4_route(&envelope).is_ok() {
                let parent = state.binding.parent_conversation_id();
                let channel = state.binding.channel_id();
                let parent_state = self
                    .conversations
                    .get(&parent)
                    .ok_or(ChatError::UnknownConversation)?;
                if !parent_state.members.contains(&peer) {
                    return Err(ChatError::NotGroupMember);
                }
                if !parent_state
                    .channels
                    .get(&channel)
                    .is_some_and(|channel_state| channel_state.members.contains(&peer))
                {
                    return Err(ChatError::NotChannelMember);
                }
                routes.push((parent, Some(channel), *group_id));
            }
        }
        let (parent_conversation_id, derived_channel, group_id) = match routes.as_slice() {
            [] => return Err(ChatError::UnknownMessageRoute),
            [route] => *route,
            _ => return Err(ChatError::AmbiguousMessageRoute),
        };

        let (message_id, plaintext, receipt_bytes, channel_text, apply_error, kind) = {
            if let Some(channel_id) = derived_channel {
                let received = self
                    .channel_groups
                    .get_mut(&group_id)
                    .ok_or(ChatError::ChannelGroupNotReady)?
                    .group
                    .receive_v4(envelope)?;
                if received.metadata.sender != peer {
                    return Err(ChatError::UnexpectedSender);
                }
                if received.metadata.kind != MessageKind::Channel {
                    return Err(ChatError::InvalidChannelFrame(
                        "derived channel group accepted a non-channel frame",
                    ));
                }
                let kind = received.metadata.kind;
                let message_id = received.metadata.message_id;
                let plaintext = received.plaintext.to_vec();
                let mut channel_text = None;
                let mut apply_error = None;
                match ChannelFrame::from_bytes(&plaintext) {
                    Ok(frame) => {
                        if frame.channel_id != channel_id {
                            apply_error = Some(
                                "channel frame ID does not match the derived MLS group".to_owned(),
                            );
                        } else if !matches!(frame.kind, ChannelFrameKind::Text { .. }) {
                            apply_error =
                                Some("derived channel group accepted a policy frame".to_owned());
                        } else {
                            let applied = self
                                .conversations
                                .get_mut(&parent_conversation_id)
                                .ok_or(ChatError::UnknownConversation)?
                                .apply_channel_frame(peer, frame);
                            match applied {
                                Ok(text) => channel_text = text,
                                Err(error) => apply_error = Some(error.to_string()),
                            }
                        }
                    }
                    Err(error) => apply_error = Some(error.to_string()),
                }
                let receipt_bytes = if apply_error.is_some() {
                    None
                } else {
                    let receipt = self
                        .channel_groups
                        .get_mut(&group_id)
                        .ok_or(ChatError::ChannelGroupNotReady)?
                        .group
                        .receipt_v4(&self.identity, ReceiptStatus::Delivered, message_id)?
                        .0;
                    Some(receipt.to_bytes()?)
                };
                (
                    message_id,
                    plaintext,
                    receipt_bytes,
                    channel_text,
                    apply_error,
                    kind,
                )
            } else {
                let state = self
                    .conversations
                    .get_mut(&parent_conversation_id)
                    .ok_or(ChatError::UnknownConversation)?;
                let received = state.conversation.receive_v4(envelope)?;
                if received.metadata.sender != peer {
                    return Err(ChatError::UnexpectedSender);
                }
                let kind = received.metadata.kind;
                let message_id = received.metadata.message_id;
                let plaintext = received.plaintext.to_vec();
                if kind == MessageKind::Receipt {
                    (message_id, plaintext, None, None, None, kind)
                } else {
                    let mut channel_text = None;
                    let mut apply_error = None;
                    if kind == MessageKind::Channel {
                        match ChannelFrame::from_bytes(&plaintext) {
                            Ok(frame) => {
                                if matches!(frame.kind, ChannelFrameKind::Text { .. })
                                    && frame.channel_id != DEFAULT_CHANNEL_ID
                                {
                                    apply_error = Some(
                                        "non-default channel text must use a derived MLS group"
                                            .to_owned(),
                                    );
                                } else {
                                    match state.apply_channel_frame(peer, frame) {
                                        Ok(text) => channel_text = text,
                                        Err(error) => apply_error = Some(error.to_string()),
                                    }
                                }
                            }
                            Err(error) => apply_error = Some(error.to_string()),
                        }
                    }
                    if apply_error.is_some() {
                        (message_id, plaintext, None, None, apply_error, kind)
                    } else {
                        let receipt = state
                            .conversation
                            .receipt_v4(&self.identity, ReceiptStatus::Delivered, message_id)?
                            .0;
                        (
                            message_id,
                            plaintext,
                            Some(receipt.to_bytes()?),
                            channel_text,
                            None,
                            kind,
                        )
                    }
                }
            }
        };

        if let Some(reason) = apply_error {
            // An unauthorised or malformed channel frame gets no delivery
            // receipt: that would falsely acknowledge a policy change.
            self.last_error = Some(reason);
            return Ok(None);
        }

        if kind == MessageKind::Text {
            match String::from_utf8(plaintext) {
                Ok(text) => {
                    self.message_conversations
                        .insert(message_id, parent_conversation_id);
                    self.messages.push(ChatMessage {
                        message_id,
                        channel_id: DEFAULT_CHANNEL_ID,
                        peer,
                        text,
                        origin: MessageOrigin::Remote,
                        delivery: None,
                    });
                }
                Err(_) => {
                    self.last_error = Some("received text was not valid UTF-8".to_owned());
                }
            }
        } else if let Some((channel_id, text)) = channel_text {
            self.message_conversations
                .insert(message_id, parent_conversation_id);
            self.messages.push(ChatMessage {
                message_id,
                channel_id,
                peer,
                text,
                origin: MessageOrigin::Remote,
                delivery: None,
            });
        }
        if kind == MessageKind::Channel {
            self.persist_conversation(parent_conversation_id)?;
        }
        Ok(receipt_bytes)
    }

    /// Only a recipient recorded when the message was composed may acknowledge
    /// it. The check runs before the receipt body is decrypted or applied.
    fn ensure_expected_receipt_sender(
        &self,
        message_id: [u8; 16],
        peer: PeerId,
    ) -> Result<(), ChatError> {
        if self
            .pending_receipts
            .get(&message_id)
            .is_some_and(|expected| expected.contains(&peer))
        {
            Ok(())
        } else {
            Err(ChatError::UnexpectedSender)
        }
    }

    fn handle_message_response(
        &mut self,
        request_id: MessageRequestId,
        swarm_peer: SwarmPeerId,
        bytes: &[u8],
    ) -> Result<(), ChatError> {
        let peer = self.application_peer_for_transport(swarm_peer)?;
        let Some(local_message_id) = self.outstanding_messages.remove(&request_id) else {
            return Ok(());
        };
        // A response is only meaningful from a recipient we actually sent this
        // message to. Check before MLS decryption so an unexpected group member
        // cannot change local delivery state with a valid group receipt.
        self.ensure_expected_receipt_sender(local_message_id, peer)?;
        let envelope = EnvelopeV4::from_bytes(bytes)?;
        let parent_conversation_id = *self
            .message_conversations
            .get(&local_message_id)
            .ok_or(ChatError::UnknownConversation)?;
        let channel_id = self.message_channel_routes.get(&local_message_id).copied();
        let expected_group_id = match channel_id {
            Some(channel_id) => channel_group_id(parent_conversation_id, channel_id),
            None => parent_conversation_id,
        };
        // `receive_v4` verifies the group-keyed MAC over the random tag,
        // MLS-decrypts the body in the expected group, and binds the inner
        // sender before the receipt body is parsed.
        let received = if let Some(channel_id) = channel_id {
            let parent_state = self
                .conversations
                .get(&parent_conversation_id)
                .ok_or(ChatError::UnknownConversation)?;
            if !parent_state.members.contains(&peer) {
                return Err(ChatError::NotGroupMember);
            }
            if !parent_state
                .channels
                .get(&channel_id)
                .is_some_and(|state| state.members.contains(&peer))
            {
                return Err(ChatError::NotChannelMember);
            }
            let Some(state) = self.channel_groups.get_mut(&expected_group_id) else {
                return Ok(());
            };
            state.group.receive_v4(envelope)?
        } else {
            let state = self
                .conversations
                .get_mut(&parent_conversation_id)
                .ok_or(ChatError::UnknownConversation)?;
            if !state.members.contains(&peer) {
                return Err(ChatError::NotGroupMember);
            }
            state.conversation.receive_v4(envelope)?
        };
        if received.metadata.sender != peer {
            return Err(ChatError::UnexpectedSender);
        }
        if received.metadata.kind != MessageKind::Receipt {
            return Err(ChatError::InvalidChannelFrame(
                "v4 response was not an MLS-protected receipt",
            ));
        }
        let mut setup_trigger = None;
        if let Some(receipt) = received.metadata.receipt {
            if receipt.message_id != local_message_id {
                return Err(ChatError::InvalidChannelFrame(
                    "receipt message ID does not match the request",
                ));
            }
            let complete = {
                let expected = self
                    .pending_receipts
                    .get_mut(&receipt.message_id)
                    .ok_or(ChatError::UnexpectedSender)?;
                if !expected.remove(&peer) {
                    return Err(ChatError::UnexpectedSender);
                }
                expected.is_empty()
            };
            if complete {
                self.pending_receipts.remove(&receipt.message_id);
            }
            if complete {
                setup_trigger = self.pending_channel_policy_acks.remove(&receipt.message_id);
            }
            let _removed_queued = remove_verified_receipt_from_queue(
                &mut self.offline_queue,
                &peer,
                &receipt.message_id,
            );
            self.set_line_delivery(
                receipt.message_id,
                if complete {
                    DeliveryState::Delivered
                } else {
                    DeliveryState::SentToPeer
                },
            );
        }
        if let Some(trigger) = setup_trigger {
            self.start_channel_setup_for_channel(
                trigger.conversation_id,
                trigger.channel_id,
                trigger.recreate,
            )?;
        }
        self.persist_conversation(parent_conversation_id)?;
        Ok(())
    }
}
