impl MessengerController {
    /// Explicitly derive a new pairwise credential for one peer. This is an
    /// identity-local operation only: it does not change contact trust state,
    /// SAS history, MLS membership, onion routes, or the transport `PeerId`.
    /// An existing active credential must be rotated or revoked explicitly.
    pub fn create_pairwise_identity(
        &self,
        peer: PeerId,
    ) -> Result<PairwiseIdentityRecord, ChatError> {
        if peer == self.identity.peer_id() {
            return Err(ChatError::PairwiseIdentity(
                "cannot derive a pairwise identity for yourself".to_owned(),
            ));
        }
        let storage = self.pairwise_storage()?;
        if storage.select_active_pairwise_identity(&peer, unix_time_seconds())?.is_some() {
            return Err(ChatError::PairwiseIdentity(
                "peer already has an active pairwise identity; rotate or revoke it explicitly"
                    .to_owned(),
            ));
        }
        let record = PairwiseIdentityRecord::new_random(&self.identity, peer, unix_time_seconds())?;
        storage.store_pairwise_identity(&record)?;
        Ok(record)
    }

    /// Snapshot of one pairwise credential by relationship id.
    pub fn pairwise_identity(
        &self,
        id: &PairwiseRelationshipId,
    ) -> Result<Option<PairwiseIdentityRecord>, ChatError> {
        Ok(self.pairwise_storage()?.pairwise_identity(id)?)
    }

    /// Snapshot of all pairwise credentials, including revoked and superseded
    /// generations. Callers must inspect `state()` before authenticating.
    pub fn pairwise_identities(&self) -> Result<Vec<PairwiseIdentityRecord>, ChatError> {
        Ok(self.pairwise_storage()?.pairwise_identities()?)
    }

    /// Snapshot of the active pairwise credential for one peer, if any.
    pub fn active_pairwise_identity(
        &self,
        peer: PeerId,
    ) -> Result<Option<PairwiseIdentityRecord>, ChatError> {
        Ok(self.pairwise_storage()?.active_pairwise_identity(&peer)?)
    }

    /// Explicitly rotate one relationship to its next generation. No retry,
    /// reconnect, restart, bootstrap failure, or transport error rotates a
    /// credential implicitly.
    pub fn rotate_pairwise_identity(
        &mut self,
        id: &PairwiseRelationshipId,
    ) -> Result<PairwiseIdentityRecord, ChatError> {
        let current = self
            .pairwise_storage()?
            .pairwise_identity(id)?
            .ok_or_else(|| {
                ChatError::PairwiseIdentity("unknown pairwise relationship".to_owned())
            })?;
        current.validate_active_at(unix_time_seconds())?;
        let next = current.rotate(&self.identity, unix_time_seconds())?;
        self.stop_pairwise_route_for_peer(current.peer());
        self.pairwise_storage()?.store_pairwise_identity(&next)?;
        Ok(next)
    }

    /// Explicitly revoke one generation. A revoked credential can never be
    /// reactivated or rotated in place.
    pub fn revoke_pairwise_identity(
        &mut self,
        id: &PairwiseRelationshipId,
    ) -> Result<PairwiseIdentityRecord, ChatError> {
        let current = self
            .pairwise_storage()?
            .pairwise_identity(id)?
            .ok_or_else(|| {
                ChatError::PairwiseIdentity("unknown pairwise relationship".to_owned())
            })?;
        if current.state() == PairwiseIdentityState::Revoked {
            return Err(ChatError::PairwiseIdentity(
                "pairwise identity is already revoked".to_owned(),
            ));
        }
        let peer = current.peer();
        let revoked = current.revoke()?;
        self.stop_pairwise_route_for_peer(peer);
        self.pairwise_storage()?.store_pairwise_identity(&revoked)?;
        Ok(revoked)
    }

    /// Delete a revoked credential without reverting its contact to global routing.
    pub fn delete_pairwise_identity(&mut self, id: &PairwiseRelationshipId) -> Result<(), ChatError> {
        let record = self.pairwise_storage()?.pairwise_identity(id)?.ok_or_else(|| {
            ChatError::PairwiseIdentity("unknown pairwise relationship".to_owned())
        })?;
        if record.state() != PairwiseIdentityState::Revoked {
            return Err(ChatError::PairwiseIdentity("revoke the credential before deletion".to_owned()));
        }
        // Stop only the matching worker; a newer relationship for the contact
        // must not be affected by deletion of an older revoked relationship.
        if self.pairwise_route_owners.get(&record.peer()).is_some_and(|(owner, _)| *owner == (RequestOwner::Pairwise {
            relationship_id: *id, generation: record.generation(),
        })) {
            self.stop_pairwise_route_for_peer(record.peer());
        }
        self.pairwise_storage()?.delete_pairwise_identity(id)?;
        Ok(())
    }

    /// Bind an Arti-generated service identity to one active pairwise
    /// credential. This stores signed metadata only; it does not start Arti,
    /// publish a descriptor, change trust/SAS/MLS state, or claim reachability.
    pub fn create_pairwise_route(
        &self,
        id: &PairwiseRelationshipId,
        service_nickname: String,
        hsid: [u8; 32],
        onion_address: String,
        continuity_pin: Option<[u8; 32]>,
    ) -> Result<PairwiseRouteRecord, ChatError> {
        let storage = self.pairwise_storage()?;
        let now = unix_time_seconds();
        let credential = storage.pairwise_identity(id)?.ok_or_else(|| {
            ChatError::PairwiseIdentity("unknown pairwise relationship".to_owned())
        })?;
        let route = PairwiseRouteRecord::new(
            &credential,
            service_nickname,
            hsid,
            onion_address,
            continuity_pin,
            now,
        )?;
        storage.store_pairwise_route(&route, &credential, now)?;
        Ok(route)
    }

    /// Read one signed pairwise route binding.
    pub fn pairwise_route(
        &self,
        id: &PairwiseRelationshipId,
    ) -> Result<Option<PairwiseRouteRecord>, ChatError> {
        Ok(self
            .pairwise_storage()?
            .pairwise_route(id, unix_time_seconds())?)
    }

    /// Snapshot all pairwise route bindings, including revoked ones.
    pub fn pairwise_routes(&self) -> Result<Vec<PairwiseRouteRecord>, ChatError> {
        Ok(self
            .pairwise_storage()?
            .pairwise_routes(unix_time_seconds())?)
    }

    /// Create an endpoint offer for the contact bound to this local pairwise
    /// credential. Deliver it only inside the authenticated channel for that
    /// contact; it contains the pairwise transport identity and PQ pin but no
    /// sender root identity or public root proof.
    pub fn create_pairwise_endpoint_announcement(
        &self,
        id: &PairwiseRelationshipId,
        address: Option<String>,
    ) -> Result<PairwiseEndpointAnnouncement, ChatError> {
        let storage = self.pairwise_storage()?;
        let now = unix_time_seconds();
        let credential = storage.pairwise_identity(id)?.ok_or_else(|| {
            ChatError::PairwiseIdentity("unknown pairwise relationship".to_owned())
        })?;
        credential
            .validate_active_at(now)
            .map_err(|error| ChatError::PairwiseIdentity(error.to_string()))?;
        if self.stored_contact_state(&credential.peer())? != ContactTrustState::Verified {
            return Err(ChatError::PairwiseIdentity(
                "pairwise endpoint announcements require an out-of-band verified contact"
                    .to_owned(),
            ));
        }
        Ok(PairwiseEndpointAnnouncement::new(
            &self.identity,
            &credential,
            address,
            now,
        )?)
    }

    /// Send a recipient-bound pairwise endpoint offer over the currently
    /// authenticated global contact channel. This is the bootstrap exchange
    /// that lets both contacts move later traffic onto independent workers.
    pub fn send_pairwise_endpoint_announcement(
        &mut self,
        id: &PairwiseRelationshipId,
        address: Option<String>,
    ) -> Result<p2p_network::SetupRequestId, ChatError> {
        let storage = self.pairwise_storage()?;
        let credential = storage.pairwise_identity(id)?.ok_or_else(|| {
            ChatError::PairwiseIdentity("unknown pairwise relationship".to_owned())
        })?;
        let announcement = self.create_pairwise_endpoint_announcement(id, address)?;
        let recipient = credential.peer();
        let request_id = self
            .network
            .send_setup(swarm_peer(&recipient)?, announcement.to_bytes()?)?;
        self.outstanding_pairwise_endpoint_announcements
            .insert(request_id, recipient);
        Ok(request_id)
    }

    /// Verify a contact's recipient-specific endpoint offer against its
    /// previously verified root and PQ pin, then persist a local encrypted
    /// binding. Unsigned or merely locally asserted remote PeerIds cannot
    /// activate a pairwise worker.
    pub fn accept_pairwise_endpoint_announcement(
        &self,
        id: &PairwiseRelationshipId,
        announcement: &PairwiseEndpointAnnouncement,
    ) -> Result<PairwiseRemotePeerRecord, ChatError> {
        let storage = self.pairwise_storage()?;
        let now = unix_time_seconds();
        let credential = storage.pairwise_identity(id)?.ok_or_else(|| {
            ChatError::PairwiseIdentity("unknown pairwise relationship".to_owned())
        })?;
        credential
            .validate_active_at(now)
            .map_err(|error| ChatError::PairwiseIdentity(error.to_string()))?;
        let trusted = storage
            .trusted_contact(&credential.peer())?
            .ok_or_else(|| {
                ChatError::PairwiseIdentity("pairwise contact is not verified".to_owned())
            })?;
        announcement.verify_for_contact(&trusted, &self.identity.peer_id(), now)?;
        let record = PairwiseRemotePeerRecord::new(
            &credential,
            announcement.generation(),
            announcement.pairwise_peer(),
            Some(*announcement.pq_application_key()),
            announcement.address().map(str::to_owned),
            now,
        )?;
        storage.store_pairwise_remote_peer(&record, &credential, now)?;
        Ok(record)
    }

    /// Read the locally authenticated remote endpoint binding for a
    /// relationship.
    pub fn pairwise_remote_peer(
        &self,
        id: &PairwiseRelationshipId,
    ) -> Result<Option<PairwiseRemotePeerRecord>, ChatError> {
        Ok(self
            .pairwise_storage()?
            .pairwise_remote_peer(id, unix_time_seconds())?)
    }

    /// Require pairwise routing for every contact when enabled. Even when
    /// disabled, a persisted pairwise enrollment never falls back to global
    /// application traffic. Changing this policy does not stop workers.
    pub fn set_pairwise_routing_enabled(&mut self, enabled: bool) {
        self.pairwise_routing_enabled = enabled;
    }

    pub fn pairwise_routing_enabled(&self) -> bool {
        self.pairwise_routing_enabled
    }

    /// Controller-driven pairwise lifecycle: activate a stored pairwise route by
    /// registering a pairwise worker and caching its owner mapping. Fail-closed:
    /// requires storage, active credential, active signed unexpired route,
    /// and no duplicate owner registration. The caller supplies a safe
    /// `NetworkConfig` for the worker (Tor/transport isolation, PQ pins, ports).
    /// No pairwise-derived Arti HSID is generated here.
    pub fn activate_pairwise_route(
        &mut self,
        relationship_id: &PairwiseRelationshipId,
        worker_config: NetworkConfig,
    ) -> Result<PairwiseRouteRecord, ChatError> {
        let now = unix_time_seconds();
        let storage = self.pairwise_storage()?;
        let credential = storage.pairwise_identity(relationship_id)?.ok_or_else(|| {
            ChatError::PairwiseIdentity("unknown pairwise relationship".to_owned())
        })?;
        credential
            .validate_active_at(now)
            .map_err(|error| ChatError::PairwiseIdentity(error.to_string()))?;
        let route = storage
            .pairwise_route(relationship_id, now)?
            .ok_or_else(|| ChatError::PairwiseIdentity("unknown pairwise route".to_owned()))?;
        if route.state() != p2p_identity::PairwiseRouteState::Active {
            return Err(ChatError::PairwiseIdentity(
                "pairwise route is not active".to_owned(),
            ));
        }
        if route.pairwise_peer() != credential.pairwise_peer() {
            return Err(ChatError::PairwiseIdentity(
                "pairwise route does not match the active credential".to_owned(),
            ));
        }
        let owner = RequestOwner::Pairwise {
            relationship_id: *relationship_id,
            generation: credential.generation(),
        };
        if self
            .pairwise_route_owners
            .get(&route.peer())
            .is_some_and(|(registered, _)| *registered != owner)
        {
            return Err(ChatError::PairwiseIdentity(
                "another pairwise route is already active for this contact".to_owned(),
            ));
        }

        let remote = storage
            .pairwise_remote_peer(relationship_id, now)?
            .ok_or_else(|| {
                ChatError::PairwiseIdentity(
                    "remote pairwise transport identity has not been bound".to_owned(),
                )
            })?;
        let expected_pq_key = remote.remote_pq_application_key().ok_or_else(|| {
            ChatError::PairwiseIdentity(
                "pairwise route has no root-authenticated PQ application pin".to_owned(),
            )
        })?;
        let pq = &worker_config.pq_transport;
        if pq.application_keys.len() != 1 {
            return Err(ChatError::PairwiseIdentity(
                "pairwise route requires exactly one post-quantum application pin".to_owned(),
            ));
        }
        if pq.application_keys.get(&remote.remote_transport_peer()) != Some(&expected_pq_key) {
            return Err(ChatError::PairwiseIdentity(
                "worker PQ pin does not match the bound remote application key".to_owned(),
            ));
        }

        if self.stored_contact_state(&credential.peer())? != ContactTrustState::Verified {
            return Err(ChatError::PairwiseIdentity("pairwise route requires a currently verified contact".to_owned()));
        }
        if self.network.privacy_status().transport_mode.is_managed_tor() && !worker_config.transport_mode.is_managed_tor() {
            return Err(ChatError::PairwiseIdentity("managed-Tor pairwise route cannot downgrade transport".to_owned()));
        }
        if worker_config.transport_mode.is_managed_tor() {
            let hsid = hsid_from_onion_address(route.onion_address())?;
            if &hsid != route.hsid()
                || route.continuity_pin().is_some_and(|pin| pin != &hsid)
                || worker_config.tor.expected_onion_address.as_deref() != Some(route.onion_address())
                || worker_config.tor.service_nickname != route.service_nickname()
                || worker_config.tor.data_dir.is_none()
                || !worker_config.tor.additional_services.is_empty()
                || pq.application_keys.len() != 1 {
                return Err(ChatError::PairwiseIdentity("worker configuration does not match signed pairwise route".to_owned()));
            }
        }

        let transport = PairwiseTransportKeypair::from_record_at(&credential, now)
            .map_err(ChatError::Network)?;
        let worker_identity = credential.identity().clone();
        if self.network.pairwise_worker_registered(owner) {
            if !self
                .network
                .pairwise_worker_matches(owner, transport.peer_id(), &worker_config)
            {
                return Err(ChatError::PairwiseIdentity(
                    "an existing pairwise worker has a different identity or route policy"
                        .to_owned(),
                ));
            }
        } else {
            self.network
                .register_pairwise_worker(
                    owner,
                    transport.keypair().clone(),
                    worker_identity,
                    worker_config,
                )
                .map_err(ChatError::Network)?;
        }
        self.pairwise_route_owners
            .insert(route.peer(), (owner, remote.remote_transport_peer()));
        Ok(route)
    }

    /// Restore an already provisioned managed-Tor relationship. The caller
    /// must supply the original dedicated Arti state directory and port; a
    /// missing or replaced keystore must fail the onion continuity check.
    /// This is explicit restoration, not automatic onboarding or publication.
    pub fn restore_managed_pairwise_route(
        &mut self,
        relationship_id: &PairwiseRelationshipId,
        mut config: NetworkConfig,
    ) -> Result<PairwiseRouteRecord, ChatError> {
        let storage = self.pairwise_storage()?;
        let now = unix_time_seconds();
        let route = storage.pairwise_route(relationship_id, now)?.ok_or_else(|| {
            ChatError::PairwiseIdentity("unknown pairwise route".to_owned())
        })?;
        let remote = storage.pairwise_remote_peer(relationship_id, now)?.ok_or_else(|| {
            ChatError::PairwiseIdentity("remote pairwise route not bound".to_owned())
        })?;
        if !config.transport_mode.is_managed_tor() || config.tor.data_dir.is_none()
            || !config.tor.additional_services.is_empty() {
            return Err(ChatError::PairwiseIdentity("restoration requires a dedicated managed-Tor state directory".to_owned()));
        }
        let hsid = hsid_from_onion_address(route.onion_address())?;
        if &hsid != route.hsid() || route.continuity_pin().is_some_and(|pin| pin != &hsid) {
            return Err(ChatError::PairwiseIdentity("stored onion continuity binding mismatch".to_owned()));
        }
        config.tor.service_nickname = route.service_nickname().to_owned();
        config.tor.expected_onion_address = Some(route.onion_address().to_owned());
        config.pq_transport.application_keys.clear();
        let pin = remote.remote_pq_application_key().ok_or_else(|| {
            ChatError::PairwiseIdentity("missing pairwise PQ pin".to_owned())
        })?;
        config.pq_transport.insert(remote.remote_transport_peer(), &pin)
            .map_err(ChatError::PairwiseIdentity)?;
        self.connect_pairwise_route(relationship_id, config)
    }

    /// Activate and dial one pairwise route using the remote address bound to
    /// that relationship. The address and PeerId are checked against the
    /// worker's own route policy before the dial is queued.
    pub fn connect_pairwise_route(
        &mut self,
        relationship_id: &PairwiseRelationshipId,
        worker_config: NetworkConfig,
    ) -> Result<PairwiseRouteRecord, ChatError> {
        let storage = self.pairwise_storage()?;
        let now = unix_time_seconds();
        let remote = storage
            .pairwise_remote_peer(relationship_id, now)?
            .ok_or_else(|| {
                ChatError::PairwiseIdentity(
                    "remote pairwise transport identity has not been bound".to_owned(),
                )
            })?;
        let address = remote.remote_address().ok_or_else(|| {
            ChatError::PairwiseIdentity(
                "remote pairwise transport address has not been bound".to_owned(),
            )
        })?;
        let address = Network::parse_address_for_config(address, &worker_config)?;
        if address.iter().find_map(|protocol| match protocol {
            libp2p::multiaddr::Protocol::P2p(peer) => Some(peer),
            _ => None,
        }) != Some(remote.remote_transport_peer())
        {
            return Err(ChatError::PairwiseIdentity(
                "remote address does not match the bound pairwise transport identity".to_owned(),
            ));
        }
        let route = self.activate_pairwise_route(relationship_id, worker_config)?;
        let owner = RequestOwner::Pairwise {
            relationship_id: *relationship_id,
            generation: route.generation(),
        };
        self.network.dial_with_owner(owner, address)?;
        Ok(route)
    }

    /// Remove a cached pairwise owner mapping and stop its dedicated worker.
    pub fn deactivate_pairwise_route(&mut self, logical_peer: &PeerId) {
        self.stop_pairwise_route_for_peer(*logical_peer);
    }

    fn stop_pairwise_route_for_peer(&mut self, logical_peer: PeerId) {
        if let Some((owner, _)) = self.pairwise_route_owners.remove(&logical_peer) {
            self.network.unregister_pairwise_worker(owner);
        }
    }

    /// A stored credential is an enrollment marker, even if revoked,
    /// expired or superseded. Storage errors must not enable global routing.
    fn requires_pairwise_route(&self, logical_peer: &PeerId) -> Result<bool, ChatError> {
        if self.pairwise_routing_enabled || self.pairwise_route_owners.contains_key(logical_peer) {
            return Ok(true);
        }
        match &self.storage {
            Some(storage) => Ok(storage.pairwise_enrolled(logical_peer)?),
            None => Ok(false),
        }
    }

    fn resolve_pairwise_send(
        &self,
        logical_peer: &PeerId,
    ) -> Result<(RequestOwner, PeerId), ChatError> {
        if !self.requires_pairwise_route(logical_peer)? {
            return Ok((RequestOwner::Global, *logical_peer));
        }
        let route = self
            .pairwise_route_owners
            .get(logical_peer)
            .copied()
            .ok_or_else(|| {
                ChatError::PairwiseIdentity(
                    "pairwise contact has no active pairwise route; global fallback forbidden"
                        .to_owned(),
                )
            })?;
        self.validate_pairwise_route_owner(*logical_peer, route.0, route.1)?;
        if !self.network.pairwise_worker_registered(route.0) {
            return Err(ChatError::PairwiseIdentity(
                "pairwise worker not registered; global fallback forbidden".to_owned(),
            ));
        }
        Ok(route)
    }

    fn resolve_pairwise_owner(&self, logical_peer: &PeerId) -> Result<RequestOwner, ChatError> {
        Ok(self.resolve_pairwise_send(logical_peer)?.0)
    }

    /// Ordinary inbound application traffic must match the selected route.
    /// The separately handled authenticated endpoint bootstrap is exempt.
    fn application_peer_for_transport(&self, transport: SwarmPeerId) -> Result<PeerId, ChatError> {
        let logical = self.logical_peer_for_transport(transport)?;
        let (_, expected) = self.resolve_pairwise_send(&logical)?;
        if identity_peer(transport)? != expected {
            return Err(ChatError::PairwiseIdentity(
                "application frame arrived on the wrong contact route".to_owned(),
            ));
        }
        Ok(logical)
    }

    fn validate_pairwise_route_owner(
        &self,
        logical_peer: PeerId,
        owner: RequestOwner,
        remote_transport_peer: PeerId,
    ) -> Result<(), ChatError> {
        let RequestOwner::Pairwise {
            relationship_id,
            generation,
        } = owner
        else {
            return Err(ChatError::PairwiseIdentity(
                "global worker cannot own a pairwise route".to_owned(),
            ));
        };
        if self.stored_contact_state(&logical_peer)? != ContactTrustState::Verified {
            return Err(ChatError::PairwiseIdentity("pairwise contact trust is no longer verified".to_owned()));
        }
        let storage = self.pairwise_storage()?;
        let now = unix_time_seconds();
        let credential = storage
            .pairwise_identity(&relationship_id)?
            .ok_or_else(|| {
                ChatError::PairwiseIdentity("unknown pairwise relationship".to_owned())
            })?;
        credential
            .validate_active_at(now)
            .map_err(|error| ChatError::PairwiseIdentity(error.to_string()))?;
        if credential.generation() != generation || credential.peer() != logical_peer {
            return Err(ChatError::PairwiseIdentity(
                "pairwise route no longer matches the active credential".to_owned(),
            ));
        }
        let route = storage
            .pairwise_route(&relationship_id, now)?
            .ok_or_else(|| ChatError::PairwiseIdentity("unknown pairwise route".to_owned()))?;
        if route.state() != p2p_identity::PairwiseRouteState::Active
            || route.peer() != logical_peer
            || route.generation() != generation
            || route.pairwise_peer() != credential.pairwise_peer()
        {
            return Err(ChatError::PairwiseIdentity(
                "pairwise route is stale, revoked, or mismatched".to_owned(),
            ));
        }
        let remote = storage
            .pairwise_remote_peer(&relationship_id, now)?
            .ok_or_else(|| {
                ChatError::PairwiseIdentity("remote pairwise identity is not bound".to_owned())
            })?;
        if remote.remote_transport_peer() != remote_transport_peer
            || remote.logical_peer() != logical_peer
            || remote.generation() != generation
        {
            return Err(ChatError::PairwiseIdentity(
                "remote pairwise route binding is stale or mismatched".to_owned(),
            ));
        }
        Ok(())
    }

    fn logical_peer_for_transport(&self, transport: SwarmPeerId) -> Result<PeerId, ChatError> {
        if let Some(storage) = self.storage.as_ref()
            && let Some(record) = storage
                .select_active_pairwise_remote_peer_by_transport(&transport, unix_time_seconds())?
        {
            return Ok(record.logical_peer());
        }
        identity_peer(transport)
    }

    /// Strict active route lookup from an authenticated pairwise transport
    /// `PeerId` to the full signed record containing the logical contact peer.
    pub fn active_pairwise_route_for_transport(
        &self,
        transport: PeerId,
    ) -> Result<Option<PairwiseRouteRecord>, ChatError> {
        let storage = self.pairwise_storage()?;
        let now = unix_time_seconds();
        if let Some(remote) =
            storage.select_active_pairwise_remote_peer_by_transport(&transport, now)?
        {
            let route = storage.pairwise_route(remote.relationship_id(), now)?;
            return Ok(
                route.filter(|route| route.state() == p2p_identity::PairwiseRouteState::Active)
            );
        }
        // Preserve the local-credential lookup for callers that inspect their
        // own published route by the local pairwise transport id.
        Ok(storage.active_pairwise_route_for_transport(&transport, now)?)
    }

    /// Translate an authenticated pairwise transport `PeerId` to its logical
    /// contact record before applying existing trust/SAS/MLS/frame checks.
    /// Ambiguous, stale, revoked, or mismatched records fail closed.
    pub fn translate_pairwise_transport_peer(
        &self,
        transport: PeerId,
    ) -> Result<Option<PairwiseIdentityRecord>, ChatError> {
        let storage = self.pairwise_storage()?;
        let Some(remote) = storage
            .select_active_pairwise_remote_peer_by_transport(&transport, unix_time_seconds())?
        else {
            // Preserve the identity-local lookup for callers that inspect a
            // locally generated pairwise credential by its own transport id.
            return Ok(storage
                .select_active_pairwise_identity_by_transport(&transport, unix_time_seconds())?);
        };
        Ok(storage.pairwise_identity(remote.relationship_id())?)
    }

    /// Logical contact `PeerId` for an authenticated pairwise transport peer.
    /// This preserves the existing global contact identity for trust and wire
    /// continuity; it is not a transport identity replacement.
    pub fn logical_peer_for_pairwise_transport(
        &self,
        transport: PeerId,
    ) -> Result<Option<PeerId>, ChatError> {
        Ok(self
            .translate_pairwise_transport_peer(transport)?
            .map(|record| record.peer()))
    }
}
