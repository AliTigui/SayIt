/// Opaque scanner result bound to the exact incoming transfer. It cannot be
/// constructed by a UI or used to approve a replacement transfer.
pub struct FileScanResult {
    peer: PeerId,
    transfer_id: [u8; 16],
    outcome: p2p_security::ScanOutcome,
}

impl MessengerController {
    /// Prepare a bounded scan for a worker thread; plaintext is zeroized when
    /// the returned job is dropped or completes.
    pub fn file_scan_task(
        &self,
        peer: PeerId,
    ) -> Result<impl FnOnce() -> FileScanResult + Send + 'static, ChatError> {
        let incoming = self
            .incoming_files
            .get(&peer)
            .ok_or(ChatError::FileTransferMissing)?;
        let bytes = incoming.plaintext_for_scan()?;
        let name = incoming.name().to_owned();
        let transfer_id = *incoming.transfer_id();
        let config = self.security_config.clone();
        Ok(move || FileScanResult {
            peer,
            transfer_id,
            outcome: config.scan(&ScanRequest {
                name: &name,
                bytes: &bytes,
            }),
        })
    }

    pub fn apply_file_scan(&mut self, result: FileScanResult) -> Result<ScanStatus, ChatError> {
        let incoming = self
            .incoming_files
            .get_mut(&result.peer)
            .ok_or(ChatError::FileTransferMissing)?;
        if incoming.transfer_id() != &result.transfer_id {
            return Err(ChatError::FileTransferMissing);
        }
        incoming.apply_scan(result.outcome)?;
        incoming.refresh_approval(self.security_config.release_policy());
        Ok(incoming.scan_status())
    }

    /// Number of outbound file frames whose transport responses are still
    /// being tracked. This is a public count only; no file bytes or keys are
    /// exposed. It returns to zero on completion, failure, timeout, or abort.
    pub fn pending_file_requests(&self) -> usize {
        self.file_requests.len()
    }

    /// Number of signed ciphertext envelopes waiting for a reconnect with the
    /// given peer. This count is public metadata; no text or ciphertext is
    /// exposed through this accessor.
    pub fn queued_count(&self, peer: &PeerId) -> usize {
        self.offline_queue
            .iter()
            .filter(|item| item.peer == *peer)
            .count()
    }

    /// Offer one local file to a connected peer with a joined MLS conversation.
    /// The file is encrypted with a fresh content key and chunked before any
    /// frame is sent. This does not claim that the peer received or accepted it.
    pub fn send_file(&mut self, peer: PeerId, path: &Path) -> Result<[u8; 16], ChatError> {
        if !self.is_connected(&peer) {
            return Err(ChatError::PeerNotConnected);
        }
        if !self.conversation_ready(&peer) {
            return Err(ChatError::ConversationNotReady);
        }
        if self
            .outgoing_files
            .get(&peer)
            .is_some_and(|transfer| transfer.status().active())
            || self
                .incoming_files
                .get(&peer)
                .is_some_and(|transfer| transfer.status().active())
        {
            return Err(ChatError::FileTransferLimit);
        }
        self.outgoing_files.remove(&peer);
        self.incoming_files.remove(&peer);

        let outgoing = OutgoingFile::new(path)?;
        let transfer_id = *outgoing.transfer_id();
        let route = self.pairwise_file_route_for_peer(&peer)?;
        let frame = outgoing.offer_frame(&route.local_identity)?;
        let request_id = self.network.send_file_with_owner(
            route.owner,
            swarm_peer(&route.transport_peer)?,
            frame.to_bytes()?,
        )?;
        self.file_requests.insert(
            request_id,
            FileRequestKind::Offer {
                peer,
                transfer_id,
                owner: route.owner,
                transport_peer: route.transport_peer,
            },
        );
        self.outgoing_file_routes
            .insert((peer, transfer_id), (route.owner, route.transport_peer));
        self.outgoing_files.insert(peer, outgoing);
        self.start_transfer_deadline(peer, transfer_id);
        Ok(transfer_id)
    }

    /// Public status for every file transfer tracked in this session. A
    /// completed integrity check starts as `Unavailable` until an independent
    /// scanner is invoked, and `released` only becomes true after policy-gated
    /// release.
    pub fn file_transfers(&self) -> Vec<FileTransferInfo> {
        let mut transfers =
            Vec::with_capacity(self.outgoing_files.len() + self.incoming_files.len());
        for (peer, outgoing) in &self.outgoing_files {
            transfers.push(FileTransferInfo {
                transfer_id: *outgoing.transfer_id(),
                peer: *peer,
                direction: TransferDirection::Outgoing,
                name: outgoing.name().to_owned(),
                size: outgoing.size(),
                chunks_done: match outgoing.status() {
                    p2p_files::TransferStatus::Sending { acked } => acked,
                    p2p_files::TransferStatus::IntegrityVerified => outgoing.chunk_count(),
                    _ => 0,
                },
                chunks_total: outgoing.chunk_count(),
                status: outgoing.status(),
                scan: outgoing.scan_status(),
                approval: ReleaseApproval::NotApplicable,
                format: None,
                released: false,
                quarantine_deleted: false,
            });
        }
        for (peer, incoming) in &self.incoming_files {
            transfers.push(FileTransferInfo {
                transfer_id: *incoming.transfer_id(),
                peer: *peer,
                direction: TransferDirection::Incoming,
                name: incoming.name().to_owned(),
                size: incoming.size(),
                chunks_done: match incoming.status() {
                    p2p_files::TransferStatus::Receiving { received } => received,
                    p2p_files::TransferStatus::IntegrityVerified => incoming.chunk_count(),
                    _ => 0,
                },
                chunks_total: incoming.chunk_count(),
                status: incoming.status(),
                scan: incoming.scan_status(),
                approval: incoming.approval(),
                format: incoming.format(),
                released: incoming.released(),
                quarantine_deleted: incoming.quarantine_deleted(),
            });
        }
        transfers
    }

    /// The scanner/release policy attached to this controller. The default
    /// reports no scanner and denies every release.
    pub fn security_config(&self) -> &SecurityConfig {
        &self.security_config
    }

    /// Whether this controller permits explicit quarantine deletion. The
    /// default is `Retain`, so no deletion action is offered by the UI.
    pub fn quarantine_deletion_policy(&self) -> p2p_files::QuarantineDeletionPolicy {
        self.file_config.quarantine_deletion
    }

    /// Ask the configured independent scanner to inspect one integrity-verified
    /// incoming transfer. Plaintext exists only in a zeroizing memory buffer
    /// for the duration of this call. With no scanner configured this records
    /// `Unavailable`; it never records a clean result.
    pub fn scan_file(&mut self, peer: PeerId) -> Result<ScanStatus, ChatError> {
        let config = self.security_config.clone();
        let outcome = {
            let incoming = self
                .incoming_files
                .get(&peer)
                .ok_or(ChatError::FileTransferMissing)?;
            let bytes = incoming.plaintext_for_scan()?;
            config.scan(&ScanRequest {
                name: incoming.name(),
                bytes: bytes.as_slice(),
            })
        };
        let policy = config.release_policy().clone();
        let incoming = self
            .incoming_files
            .get_mut(&peer)
            .ok_or(ChatError::FileTransferMissing)?;
        incoming.apply_scan(outcome)?;
        incoming.refresh_approval(&policy);
        Ok(incoming.scan_status())
    }

    /// Record explicit user approval for one incoming transfer. Approval is
    /// available only after a clean independent scan, validated format, and
    /// policy check; cancellation is terminal for that transfer.
    pub fn approve_file(&mut self, peer: PeerId) -> Result<(), ChatError> {
        let policy = self.security_config.release_policy().clone();
        let incoming = self
            .incoming_files
            .get_mut(&peer)
            .ok_or(ChatError::FileTransferMissing)?;
        Ok(incoming.approve(&policy)?)
    }

    /// Cancel a pending or approved in-memory release for a completed transfer.
    /// This is deliberately separate from aborting a transfer: it does not
    /// delete quarantine ciphertext and does not affect an active transfer.
    pub fn cancel_file(&mut self, peer: PeerId) -> Result<(), ChatError> {
        let incoming = self
            .incoming_files
            .get_mut(&peer)
            .ok_or(ChatError::FileTransferMissing)?;
        if !incoming.status().completed() {
            return Err(ChatError::FileTransferNotComplete);
        }
        Ok(incoming.cancel()?)
    }

    /// Abort the active transfer with one peer. This stops new file frames,
    /// drops pending response bookkeeping, clears the in-memory key, and
    /// removes incomplete quarantine ciphertext. A transport request already
    /// queued in the worker cannot be withdrawn through the pinned
    /// request-response API, so any late response is ignored rather than
    /// applied. A completed transfer is not abortable; use `cancel_file` for
    /// its release decision.
    pub fn abort_file(&mut self, peer: PeerId) -> Result<(), ChatError> {
        let deadline = self
            .transfer_deadlines
            .get(&peer)
            .copied()
            .ok_or(ChatError::FileTransferNotActive)?;
        self.abort_transfer(peer, deadline.transfer_id, "Transfer aborted by user")
    }

    /// Explicitly delete one incoming transfer's quarantine ciphertext after a
    /// verified transfer has been released or its release was cancelled. This
    /// is denied under the default `Retain` policy and never deletes plaintext
    /// or aborts an active transfer. Filesystem deletion is not secure erasure
    /// on SSD/CoW storage.
    pub fn delete_file_quarantine(&mut self, peer: PeerId) -> Result<(), ChatError> {
        let incoming = self
            .incoming_files
            .get_mut(&peer)
            .ok_or(ChatError::FileTransferMissing)?;
        Ok(incoming.delete_quarantine()?)
    }

    /// Explicit user approval followed immediately by in-memory release. The
    /// returned buffer is zeroized when dropped; no plaintext file is written.
    pub fn approve_and_release_file(&mut self, peer: PeerId) -> Result<ReleasedFile, ChatError> {
        self.approve_file(peer)?;
        self.release_file(peer)
    }

    /// Release an incoming transfer into a zeroizing in-memory buffer after a
    /// clean independent scan, validated format, policy check, and explicit
    /// user approval. This deliberately does not write plaintext to disk.
    pub fn release_file(&mut self, peer: PeerId) -> Result<ReleasedFile, ChatError> {
        let policy = self.security_config.release_policy().clone();
        let incoming = self
            .incoming_files
            .get_mut(&peer)
            .ok_or(ChatError::FileTransferMissing)?;
        Ok(incoming.release(&policy)?)
    }

    fn conversation_ready(&self, peer: &PeerId) -> bool {
        self.peer_conversations
            .get(peer)
            .and_then(|id| self.conversations.get(id))
            .is_some_and(|state| {
                state.status == ConversationStatus::Joined && state.members.contains(peer)
            })
    }

    /// Resend queued ciphertext only after the caller has observed a Connected
    /// event for this peer. Queue entries stay untouched on transport errors so
    /// they can be tried on the next observed reconnect.
    fn retry_queued(&mut self, peer: &PeerId) -> Result<(), ChatError> {
        let mut remaining = VecDeque::new();
        let mut last_error = None;
        let mut changed = prune_expired_offline_queue(&mut self.offline_queue, unix_time_seconds());
        while let Some(item) = self.offline_queue.pop_front() {
            if item.peer != *peer {
                remaining.push_back(item);
                continue;
            }
            match self.try_send_queued(&item) {
                Ok(()) => {
                    changed.insert(item.conversation_id);
                }
                Err(error) => {
                    remaining.push_back(item);
                    last_error = Some(error);
                }
            }
        }
        self.offline_queue = remaining;
        for conversation_id in changed {
            self.persist_conversation(conversation_id)?;
        }
        match last_error {
            Some(error) => Err(error),
            None => Ok(()),
        }
    }

    fn try_send_queued(&mut self, item: &QueuedMessage) -> Result<(), ChatError> {
        if !self.is_connected(&item.peer) {
            return Err(ChatError::PeerNotConnected);
        }
        let ready = self
            .conversations
            .get(&item.conversation_id)
            .is_some_and(|state| {
                state.members.contains(&item.peer)
                    && state.status == ConversationStatus::Joined
                    && state.pending_operation.is_none()
            })
            && (item.channel_id == DEFAULT_CHANNEL_ID
                || self
                    .channel_groups
                    .get(&channel_group_id(item.conversation_id, item.channel_id))
                    .is_some_and(|state| state.ready));
        if !ready {
            return Err(ChatError::ConversationNotReady);
        }

        let (owner, transport_peer) = self.resolve_pairwise_send(&item.peer)?;
        let request_id = self.network.send_message_with_owner(
            owner,
            transport_peer,
            item.envelope_bytes.clone(),
        )?;
        let channel_route = (item.channel_id != DEFAULT_CHANNEL_ID).then_some(item.channel_id);
        let transition = match self.message_group_delivery_state(
            item.conversation_id,
            channel_route,
            &item.message_id,
        ) {
            Some(DeliveryState::SentToPeer)
            | Some(DeliveryState::Delivered)
            | Some(DeliveryState::Read)
            | Some(DeliveryState::Failed) => Ok(()),
            _ => self.mark_message_group(
                item.conversation_id,
                channel_route,
                item.message_id,
                DeliveryState::SentToPeer,
            ),
        };
        if let Err(error) = transition {
            let _ = self.outstanding_messages.remove(&request_id);
            let _ = self.mark_message_group(
                item.conversation_id,
                channel_route,
                item.message_id,
                DeliveryState::Failed,
            );
            self.set_line_delivery(item.message_id, DeliveryState::Failed);
            self.last_error = Some(error.to_string());
            self.persist_conversation(item.conversation_id)?;
            return Ok(());
        }

        self.outstanding_messages
            .insert(request_id, item.message_id);
        self.set_line_delivery(item.message_id, DeliveryState::SentToPeer);
        Ok(())
    }
}
