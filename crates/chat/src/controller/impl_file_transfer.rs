impl MessengerController {
    fn handle_file_event(&mut self, event: FileEvent) -> Result<(), ChatError> {
        match event {
            FileEvent::SentToPeer { .. } => Ok(()),
            FileEvent::RequestReceived {
                response_id,
                peer: transport_peer,
                bytes,
            } => {
                let peer = self.application_peer_for_transport(transport_peer)?;
                self.handle_file_request(response_id, peer, transport_peer, &bytes)
            }
            FileEvent::ResponseReceived {
                request_id,
                peer: transport_peer,
                bytes,
            } => {
                let peer = self.application_peer_for_transport(transport_peer)?;
                self.handle_file_response(request_id, peer, transport_peer, &bytes)
            }
            FileEvent::Failed {
                request_id: Some(request_id),
                ..
            } => {
                if let Some(kind) = self.file_requests.remove(&request_id) {
                    match kind {
                        FileRequestKind::Offer {
                            peer, transfer_id, ..
                        }
                        | FileRequestKind::Chunk {
                            peer, transfer_id, ..
                        }
                        | FileRequestKind::Manifest {
                            peer, transfer_id, ..
                        } => {
                            self.fail_file_transfer(&peer, &transfer_id, "File request failed");
                        }
                    }
                }
                Ok(())
            }
            FileEvent::Failed {
                response_id: Some(_),
                ..
            } => {
                self.last_error = Some("file response could not be sent".to_owned());
                Ok(())
            }
            FileEvent::Failed { .. } => Ok(()),
        }
    }

    fn pairwise_file_route_for_peer(
        &self,
        logical_peer: &PeerId,
    ) -> Result<PairwiseFileRoute, ChatError> {
        let (owner, transport_peer) = self.resolve_pairwise_send(logical_peer)?;
        let RequestOwner::Pairwise {
            relationship_id,
            generation,
        } = owner
        else {
            return Ok(PairwiseFileRoute {
                owner: RequestOwner::Global,
                transport_peer,
                local_identity: self.identity.clone(),
                remote_application_key: None,
            });
        };
        let storage = self.pairwise_storage()?;
        let now = unix_time_seconds();
        let credential = storage
            .pairwise_identity(&relationship_id)?
            .ok_or_else(|| {
                ChatError::PairwiseIdentity("unknown pairwise file credential".to_owned())
            })?;
        credential
            .validate_active_at(now)
            .map_err(|error| ChatError::PairwiseIdentity(error.to_string()))?;
        if credential.generation() != generation || credential.peer() != *logical_peer {
            return Err(ChatError::PairwiseIdentity(
                "pairwise file credential is stale or mismatched".to_owned(),
            ));
        }
        let remote = storage
            .pairwise_remote_peer(&relationship_id, now)?
            .ok_or_else(|| {
                ChatError::PairwiseIdentity(
                    "remote pairwise file identity has not been bound".to_owned(),
                )
            })?;
        let remote_application_key = remote.remote_pq_application_key().ok_or_else(|| {
            ChatError::PairwiseIdentity(
                "remote pairwise file identity has no authenticated PQ application pin".to_owned(),
            )
        })?;
        if remote.remote_transport_peer() != transport_peer {
            return Err(ChatError::PairwiseIdentity(
                "pairwise file transport does not match the authenticated endpoint".to_owned(),
            ));
        }
        Ok(PairwiseFileRoute {
            owner,
            transport_peer,
            local_identity: credential.identity().clone(),
            remote_application_key: Some(remote_application_key.to_vec()),
        })
    }

    fn pairwise_file_route_for_transport(
        &self,
        logical_peer: PeerId,
        transport_peer: PeerId,
    ) -> Result<PairwiseFileRoute, ChatError> {
        let route = self.pairwise_file_route_for_peer(&logical_peer)?;
        if route.transport_peer != transport_peer {
            return Err(ChatError::PairwiseIdentity(
                "file frame arrived over an unexpected transport peer".to_owned(),
            ));
        }
        if !route.is_global() && !self.network.pairwise_worker_registered(route.owner) {
            return Err(ChatError::PairwiseIdentity(
                "file frame arrived over an inactive or unrelated pairwise transport".to_owned(),
            ));
        }
        Ok(route)
    }

    fn handle_file_request(
        &mut self,
        response_id: FileResponseId,
        peer: PeerId,
        transport_peer: PeerId,
        bytes: &[u8],
    ) -> Result<(), ChatError> {
        let frame = FileEnvelope::from_bytes(bytes)?;
        frame.require_pq()?;
        let route = self.pairwise_file_route_for_transport(peer, transport_peer)?;
        if let Some(key) = route.remote_application_key.as_deref() {
            frame.verify_pairwise(&transport_peer, key)?;
        } else {
            frame.verify(&peer)?;
        }
        let transfer_id = *frame.transfer_id();

        match &frame.message {
            FileMessage::Offer { .. } => {
                if peer == self.identity.peer_id() {
                    self.respond_file(
                        response_id,
                        peer,
                        &route,
                        FileMessage::Reject { transfer_id },
                    )?;
                    return Err(ChatError::UnexpectedSender);
                }
                if !self.conversation_ready(&peer) {
                    self.respond_file(
                        response_id,
                        peer,
                        &route,
                        FileMessage::Reject { transfer_id },
                    )?;
                    return Err(ChatError::ConversationNotReady);
                }
                if self
                    .incoming_files
                    .get(&peer)
                    .is_some_and(|transfer| transfer.status().active())
                    || self
                        .outgoing_files
                        .get(&peer)
                        .is_some_and(|transfer| transfer.status().active())
                {
                    self.respond_file(
                        response_id,
                        peer,
                        &route,
                        FileMessage::Reject { transfer_id },
                    )?;
                    return Err(ChatError::FileTransferLimit);
                }
                self.incoming_files.remove(&peer);
                self.outgoing_files.remove(&peer);
                let incoming = if let Some(key) = route.remote_application_key.as_deref() {
                    IncomingFile::new_pairwise(
                        &frame,
                        peer,
                        transport_peer,
                        key,
                        &self.file_config,
                    )?
                } else {
                    IncomingFile::new(&frame, peer, &self.file_config)?
                };
                self.respond_file(
                    response_id,
                    peer,
                    &route,
                    FileMessage::Accept {
                        transfer_id,
                        accepted: true,
                    },
                )?;
                self.incoming_files.insert(peer, incoming);
                self.start_transfer_deadline(peer, transfer_id);
                Ok(())
            }
            FileMessage::Chunk { index, .. } => {
                let (accepted, error, progressed) = match self.incoming_files.get_mut(&peer) {
                    Some(incoming)
                        if *incoming.transfer_id() == transfer_id && incoming.status().active() =>
                    {
                        match incoming.accept_chunk(&frame) {
                            Ok(()) => (true, None, true),
                            Err(p2p_files::FileError::DuplicateChunk) => (true, None, false),
                            Err(error) => {
                                incoming.mark_failed("Incoming chunk failed");
                                (false, Some(error.to_string()), false)
                            }
                        }
                    }
                    _ => (false, Some("inactive file chunk".to_owned()), false),
                };
                self.respond_file(
                    response_id,
                    peer,
                    &route,
                    FileMessage::ChunkAck {
                        transfer_id,
                        index: *index,
                        accepted,
                    },
                )?;
                if progressed {
                    self.touch_transfer_deadline(peer, transfer_id);
                } else if error.is_some() {
                    self.clear_transfer_deadline(peer, transfer_id);
                }
                if let Some(error) = error {
                    self.last_error = Some(error);
                }
                Ok(())
            }
            FileMessage::Manifest { .. } => {
                let (accepted, error) = match self.incoming_files.get_mut(&peer) {
                    Some(incoming)
                        if *incoming.transfer_id() == transfer_id && incoming.status().active() =>
                    {
                        match incoming.verify_manifest(&frame) {
                            Ok(_) => (true, None),
                            Err(error) => (false, Some(error.to_string())),
                        }
                    }
                    _ => (false, Some("inactive file manifest".to_owned())),
                };
                self.respond_file(
                    response_id,
                    peer,
                    &route,
                    FileMessage::ManifestAck {
                        transfer_id,
                        accepted,
                    },
                )?;
                self.clear_transfer_deadline(peer, transfer_id);
                if let Some(error) = error {
                    self.last_error = Some(error);
                }
                Ok(())
            }
            FileMessage::Reject { .. } => {
                self.fail_file_transfer(&peer, &transfer_id, "File transfer rejected by peer");
                self.respond_file(
                    response_id,
                    peer,
                    &route,
                    FileMessage::Reject { transfer_id },
                )
            }
            FileMessage::Accept { .. }
            | FileMessage::ChunkAck { .. }
            | FileMessage::ManifestAck { .. } => {
                self.respond_file(
                    response_id,
                    peer,
                    &route,
                    FileMessage::Reject { transfer_id },
                )?;
                Err(ChatError::InvalidFileFrame("unexpected file request type"))
            }
        }
    }

    fn handle_file_response(
        &mut self,
        request_id: FileRequestId,
        peer: PeerId,
        transport_peer: PeerId,
        bytes: &[u8],
    ) -> Result<(), ChatError> {
        let Some(kind) = self.file_requests.get(&request_id).copied() else {
            return Ok(());
        };
        if kind.peer() != peer || kind.route().1 != transport_peer {
            return Err(ChatError::UnexpectedSender);
        }
        let route = self.pairwise_file_route_for_transport(peer, transport_peer)?;
        if kind.route().0 != route.owner {
            return Err(ChatError::UnexpectedSender);
        }
        let frame = FileEnvelope::from_bytes(bytes)?;
        frame.require_pq()?;
        if let Some(key) = route.remote_application_key.as_deref() {
            frame.verify_pairwise(&transport_peer, key)?;
        } else {
            frame.verify(&peer)?;
        }
        self.file_requests.remove(&request_id);

        if let FileMessage::Reject { transfer_id } = &frame.message {
            self.fail_file_transfer(&peer, transfer_id, "File transfer rejected by peer");
            return Ok(());
        }

        match (kind, &frame.message) {
            (
                FileRequestKind::Offer {
                    peer: expected,
                    transfer_id: expected_id,
                    ..
                },
                FileMessage::Accept {
                    transfer_id,
                    accepted,
                },
            ) => {
                if peer != expected || *transfer_id != expected_id {
                    return Err(ChatError::UnexpectedSender);
                }
                if !accepted {
                    self.fail_file_transfer(&peer, &expected_id, "File offer rejected by peer");
                    return Ok(());
                }
                if let Some(outgoing) = self.outgoing_files.get_mut(&peer)
                    && *outgoing.transfer_id() == expected_id
                {
                    outgoing.mark_accepted();
                }
                self.touch_transfer_deadline(peer, expected_id);
                self.send_next_outgoing_frame(peer, expected_id)
            }
            (
                FileRequestKind::Chunk {
                    peer: expected,
                    transfer_id: expected_id,
                    index,
                    ..
                },
                FileMessage::ChunkAck {
                    transfer_id,
                    index: ack_index,
                    accepted,
                },
            ) => {
                if peer != expected || *transfer_id != expected_id || *ack_index != index {
                    return Err(ChatError::UnexpectedSender);
                }
                if !accepted {
                    self.fail_file_transfer(&peer, &expected_id, "Chunk rejected by peer");
                    return Ok(());
                }
                let should_continue = {
                    let Some(outgoing) = self.outgoing_files.get_mut(&peer) else {
                        return Err(ChatError::FileTransferMissing);
                    };
                    if *outgoing.transfer_id() != expected_id {
                        return Err(ChatError::UnexpectedSender);
                    }
                    outgoing.mark_acked(index, true)?;
                    outgoing.has_more_chunks()
                        || (outgoing.all_chunks_acked() && !outgoing.manifest_sent())
                };
                self.touch_transfer_deadline(peer, expected_id);
                if should_continue {
                    self.send_next_outgoing_frame(peer, expected_id)?;
                }
                Ok(())
            }
            (
                FileRequestKind::Manifest {
                    peer: expected,
                    transfer_id: expected_id,
                    ..
                },
                FileMessage::ManifestAck {
                    transfer_id,
                    accepted,
                },
            ) => {
                if peer != expected || *transfer_id != expected_id {
                    return Err(ChatError::UnexpectedSender);
                }
                if let Some(outgoing) = self.outgoing_files.get_mut(&peer)
                    && *outgoing.transfer_id() == expected_id
                {
                    outgoing.mark_manifest_ack(*accepted);
                }
                if *accepted {
                    self.clear_transfer_deadline(peer, expected_id);
                    self.outgoing_file_routes.remove(&(peer, expected_id));
                } else {
                    self.fail_file_transfer(&peer, &expected_id, "Manifest rejected by peer");
                }
                Ok(())
            }
            _ => Err(ChatError::InvalidFileFrame("unexpected file response type")),
        }
    }

    fn respond_file(
        &self,
        response_id: FileResponseId,
        _peer: PeerId,
        route: &PairwiseFileRoute,
        message: FileMessage,
    ) -> Result<(), ChatError> {
        let frame = FileEnvelope::new(&route.local_identity, message)?;
        Ok(self
            .network
            .respond_to_file_with_owner(route.owner, response_id, frame.to_bytes()?)?)
    }

    fn send_next_outgoing_frame(
        &mut self,
        peer: PeerId,
        transfer_id: [u8; 16],
    ) -> Result<(), ChatError> {
        let route = match self.pairwise_file_route_for_peer(&peer) {
            Ok(route) => route,
            Err(error) => {
                self.fail_file_transfer(&peer, &transfer_id, "Pairwise file route unavailable");
                return Err(error);
            }
        };
        let expected_route = self
            .outgoing_file_routes
            .get(&(peer, transfer_id))
            .copied()
            .ok_or(ChatError::FileTransferMissing)?;
        if expected_route != (route.owner, route.transport_peer) {
            self.fail_file_transfer(&peer, &transfer_id, "Pairwise file route changed");
            return Err(ChatError::UnexpectedSender);
        }
        let step: Option<(Vec<u8>, FileRequestKind)> = {
            let Some(outgoing) = self.outgoing_files.get_mut(&peer) else {
                return Err(ChatError::FileTransferMissing);
            };
            if *outgoing.transfer_id() != transfer_id
                || matches!(
                    outgoing.status(),
                    p2p_files::TransferStatus::Failed(_)
                        | p2p_files::TransferStatus::IntegrityVerified
                )
            {
                return Ok(());
            }
            if let Some(chunk) = outgoing.next_chunk_frame(&route.local_identity)? {
                let index = match &chunk.message {
                    FileMessage::Chunk { index, .. } => *index,
                    _ => return Err(ChatError::InvalidFileFrame("expected a chunk frame")),
                };
                Some((
                    chunk.to_bytes()?,
                    FileRequestKind::Chunk {
                        peer,
                        transfer_id,
                        index,
                        owner: route.owner,
                        transport_peer: route.transport_peer,
                    },
                ))
            } else if outgoing.all_chunks_acked() && !outgoing.manifest_sent() {
                let manifest = outgoing.manifest_frame(&route.local_identity)?;
                outgoing.mark_manifest_sent();
                Some((
                    manifest.to_bytes()?,
                    FileRequestKind::Manifest {
                        peer,
                        transfer_id,
                        owner: route.owner,
                        transport_peer: route.transport_peer,
                    },
                ))
            } else {
                None
            }
        };
        if let Some((bytes, kind)) = step {
            let (owner, transport_peer) = self.resolve_pairwise_send(&peer)?;
            if (owner, transport_peer) != (route.owner, route.transport_peer) {
                self.fail_file_transfer(&peer, &transfer_id, "Pairwise file route changed");
                return Err(ChatError::UnexpectedSender);
            }
            let request_id = self.network.send_file_with_owner(
                route.owner,
                swarm_peer(&route.transport_peer)?,
                bytes,
            )?;
            self.file_requests.insert(request_id, kind);
        }
        Ok(())
    }

    fn fail_file_transfer(&mut self, peer: &PeerId, transfer_id: &[u8; 16], reason: &'static str) {
        if let Some(outgoing) = self.outgoing_files.get_mut(peer)
            && outgoing.transfer_id() == transfer_id
        {
            outgoing.mark_failed(reason);
        }
        if let Some(incoming) = self.incoming_files.get_mut(peer)
            && incoming.transfer_id() == transfer_id
        {
            incoming.mark_failed(reason);
        }
        self.clear_transfer_deadline(*peer, *transfer_id);
        self.outgoing_file_routes.remove(&(*peer, *transfer_id));
    }

    fn start_transfer_deadline(&mut self, peer: PeerId, transfer_id: [u8; 16]) {
        self.transfer_deadlines.insert(
            peer,
            TransferDeadline {
                transfer_id,
                expires_at: Instant::now() + self.transfer_timeout,
            },
        );
    }

    fn touch_transfer_deadline(&mut self, peer: PeerId, transfer_id: [u8; 16]) {
        if let Some(deadline) = self.transfer_deadlines.get_mut(&peer)
            && deadline.transfer_id == transfer_id
        {
            deadline.expires_at = Instant::now() + self.transfer_timeout;
        }
    }

    fn clear_transfer_deadline(&mut self, peer: PeerId, transfer_id: [u8; 16]) {
        if self
            .transfer_deadlines
            .get(&peer)
            .is_some_and(|deadline| deadline.transfer_id == transfer_id)
        {
            self.transfer_deadlines.remove(&peer);
        }
    }

    fn sweep_transfer_timeouts(&mut self) {
        let now = Instant::now();
        let expired: Vec<(PeerId, [u8; 16])> = self
            .transfer_deadlines
            .iter()
            .filter(|(_, deadline)| deadline.expires_at <= now)
            .map(|(peer, deadline)| (*peer, deadline.transfer_id))
            .collect();
        for (peer, transfer_id) in expired {
            let _ = self.abort_transfer(peer, transfer_id, "Transfer timed out");
        }
    }

    fn abort_transfer(
        &mut self,
        peer: PeerId,
        transfer_id: [u8; 16],
        reason: &'static str,
    ) -> Result<(), ChatError> {
        let Some(deadline) = self.transfer_deadlines.get(&peer).copied() else {
            return Err(ChatError::FileTransferNotActive);
        };
        if deadline.transfer_id != transfer_id {
            return Err(ChatError::FileTransferNotActive);
        }
        let outgoing_active = self.outgoing_files.get(&peer).is_some_and(|transfer| {
            *transfer.transfer_id() == transfer_id && transfer.status().active()
        });
        let incoming_active = self.incoming_files.get(&peer).is_some_and(|transfer| {
            *transfer.transfer_id() == transfer_id && transfer.status().active()
        });
        if !outgoing_active && !incoming_active {
            self.transfer_deadlines.remove(&peer);
            return Err(ChatError::FileTransferNotActive);
        }

        self.file_requests.retain(|_, kind| match kind {
            FileRequestKind::Offer {
                peer: p,
                transfer_id: id,
                ..
            }
            | FileRequestKind::Chunk {
                peer: p,
                transfer_id: id,
                ..
            }
            | FileRequestKind::Manifest {
                peer: p,
                transfer_id: id,
                ..
            } => *p != peer || *id != transfer_id,
        });
        if outgoing_active {
            self.outgoing_files
                .get_mut(&peer)
                .expect("checked outgoing transfer")
                .abort(reason)?;
        }
        if incoming_active {
            self.incoming_files
                .get_mut(&peer)
                .expect("checked incoming transfer")
                .abort(reason)?;
        }
        self.transfer_deadlines.remove(&peer);
        self.outgoing_file_routes.remove(&(peer, transfer_id));
        Ok(())
    }
}
