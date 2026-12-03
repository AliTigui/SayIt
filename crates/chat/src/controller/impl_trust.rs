impl MessengerController {
    /// Revoke runtime authorization before changing the durable trust record.
    /// If storage subsequently fails, this running controller stays fail closed.
    fn revoke_contact_authorization(&mut self, peer: PeerId) -> Result<(), ChatError> {
        self.network.set_verified_application_pin(peer, None)?;
        self.stop_pairwise_route_for_peer(peer);
        self.connected_peers.remove(&peer);
        self.dialed_addresses.remove(&peer);
        self.redial.insert(peer, RedialSlot::Suppressed);
        self.verification_offers.remove(&peer);
        Ok(())
    }

    fn persist_revoked_contact(&mut self, record: &TrustedContactRecord) -> Result<(), ChatError> {
        self.revoke_contact_authorization(record.peer())?;
        let storage = self
            .storage
            .as_ref()
            .ok_or_else(|| ChatError::TrustedContact("vault required".to_owned()))?;
        storage.store_trusted_contact(record)?;
        Ok(())
    }

    /// Local trust state for a peer. No connection or discovery event can
    /// promote this value.
    pub fn contact_trust_state(&self, peer: PeerId) -> Result<ContactTrustState, ChatError> {
        self.stored_contact_state(&peer)
    }

    /// Explicitly return a changed or compromised record to unverified before
    /// a fresh verification attempt. The old trusted root is discarded only by
    /// this deliberate user action.
    pub fn reset_contact_trust(&mut self, peer: PeerId) -> Result<(), ChatError> {
        let storage = self
            .storage
            .as_ref()
            .ok_or_else(|| ChatError::TrustedContact("vault required".to_owned()))?;
        let mut record = storage
            .trusted_contact(&peer)?
            .ok_or(ChatError::ContactNotVerified)?;
        let contact = ContactPayload::new(peer, record.transport_public_key()?, None)?;
        record.reset_unverified(&contact)?;
        self.persist_revoked_contact(&record)
    }

    /// Mark a known contact compromised from a local user decision.
    pub fn mark_contact_compromised(&mut self, peer: PeerId) -> Result<(), ChatError> {
        let storage = self
            .storage
            .as_ref()
            .ok_or_else(|| ChatError::TrustedContact("vault required".to_owned()))?;
        let mut record = storage
            .trusted_contact(&peer)?
            .ok_or(ChatError::ContactNotVerified)?;
        record.mark_compromised();
        self.persist_revoked_contact(&record)
    }

    /// Snapshot of one contact's encrypted routing state. This is separate
    /// from trust state and never changes SAS verification history.
    pub fn contact_onion_route(
        &self,
        peer: PeerId,
    ) -> Result<Option<ContactOnionRoute>, ChatError> {
        match &self.storage {
            Some(storage) => Ok(storage.contact_onion_route(&peer)?),
            None => Ok(None),
        }
    }

    /// Snapshot of all encrypted contact routing states.
    pub fn contact_onion_routes(&self) -> Result<Vec<ContactOnionRoute>, ChatError> {
        match &self.storage {
            Some(storage) => Ok(storage.contact_onion_routes()?),
            None => Ok(Vec::new()),
        }
    }

    /// Record the first signed onion binding for an already imported contact.
    /// A second binding is rejected: later changes must use explicit rotation.
    pub fn record_contact_onion_binding(
        &self,
        peer: PeerId,
        proof_text: &str,
    ) -> Result<ContactOnionRoute, ChatError> {
        let storage = self
            .storage
            .as_ref()
            .ok_or_else(|| ChatError::TrustedContact("vault required".to_owned()))?;
        let record = storage
            .trusted_contact(&peer)?
            .ok_or(ChatError::ContactNotVerified)?;
        if storage.contact_onion_route(&peer)?.is_some() {
            return Err(ChatError::TrustedContact(
                "contact already has routing state; use explicit rotation".to_owned(),
            ));
        }
        let binding = decode_onion_binding_proof(proof_text)?;
        let route = ContactOnionRoute::from_binding(
            &binding,
            record.pq_proof(),
            &peer,
            unix_time_seconds(),
        )?;
        storage.store_contact_onion_route(&route)?;
        Ok(route)
    }

    /// Stage a signed successor route for one contact. Trust state and local
    /// SAS verification time are untouched.
    pub fn propose_contact_onion_rotation(
        &self,
        peer: PeerId,
        proof_text: &str,
    ) -> Result<ContactOnionRoute, ChatError> {
        let storage = self
            .storage
            .as_ref()
            .ok_or_else(|| ChatError::TrustedContact("vault required".to_owned()))?;
        let record = storage
            .trusted_contact(&peer)?
            .ok_or(ChatError::ContactNotVerified)?;
        let mut route = storage
            .contact_onion_route(&peer)?
            .ok_or_else(|| ChatError::TrustedContact("contact has no routing state".to_owned()))?;
        let proof = decode_onion_rotation_proof(proof_text)?;
        route.propose_rotation(&proof, record.pq_proof(), unix_time_seconds())?;
        storage.store_contact_onion_route(&route)?;
        Ok(route)
    }

    /// Activate a staged successor route after revalidating its signed proof.
    pub fn activate_contact_onion_rotation(
        &self,
        peer: PeerId,
    ) -> Result<ContactOnionRoute, ChatError> {
        let storage = self
            .storage
            .as_ref()
            .ok_or_else(|| ChatError::TrustedContact("vault required".to_owned()))?;
        let record = storage
            .trusted_contact(&peer)?
            .ok_or(ChatError::ContactNotVerified)?;
        let mut route = storage
            .contact_onion_route(&peer)?
            .ok_or_else(|| ChatError::TrustedContact("contact has no routing state".to_owned()))?;
        route.activate_proposed(record.pq_proof(), unix_time_seconds())?;
        storage.store_contact_onion_route(&route)?;
        Ok(route)
    }

    /// Cancel a staged contact route change without downgrading the accepted
    /// route.
    pub fn reject_contact_onion_rotation(
        &self,
        peer: PeerId,
    ) -> Result<ContactOnionRoute, ChatError> {
        let storage = self
            .storage
            .as_ref()
            .ok_or_else(|| ChatError::TrustedContact("vault required".to_owned()))?;
        let mut route = storage
            .contact_onion_route(&peer)?
            .ok_or_else(|| ChatError::TrustedContact("contact has no routing state".to_owned()))?;
        route.reject_proposal()?;
        storage.store_contact_onion_route(&route)?;
        Ok(route)
    }

    /// Explicitly retire a contact route. No silent fallback is permitted.
    pub fn retire_contact_onion_route(&self, peer: PeerId) -> Result<ContactOnionRoute, ChatError> {
        let storage = self
            .storage
            .as_ref()
            .ok_or_else(|| ChatError::TrustedContact("vault required".to_owned()))?;
        let mut route = storage
            .contact_onion_route(&peer)?
            .ok_or_else(|| ChatError::TrustedContact("contact has no routing state".to_owned()))?;
        route.retire_active()?;
        storage.store_contact_onion_route(&route)?;
        Ok(route)
    }

    fn local_onion_rotation_or_initial(&self, now: u64) -> Result<LocalOnionRotation, ChatError> {
        let storage = self
            .storage
            .as_ref()
            .ok_or_else(|| ChatError::TrustedContact("vault required".to_owned()))?;
        if let Some(rotation) = storage.local_onion_rotation()? {
            return Ok(rotation);
        }
        let hsid = self.network.tor_status().local_hsid.ok_or_else(|| {
            ChatError::TrustedContact(
                "managed Tor has not reported a local onion identity; no route is assumed"
                    .to_owned(),
            )
        })?;
        LocalOnionRotation::new(hsid, now).map_err(ChatError::Identity)
    }

    /// Snapshot of explicit local rotation state, if one has been recorded.
    pub fn local_onion_rotation(&self) -> Result<Option<LocalOnionRotation>, ChatError> {
        match &self.storage {
            Some(storage) => Ok(storage.local_onion_rotation()?),
            None => Ok(None),
        }
    }

    /// Sign an opt-in proposal to move from the recorded local onion identity
    /// to the supplied validated `.onion` address. This does not reconfigure
    /// Arti, change `service_nickname`, create a keystore, or publish anything.
    pub fn begin_local_onion_rotation(
        &self,
        next_onion_address: &str,
    ) -> Result<String, ChatError> {
        let storage = self
            .storage
            .as_ref()
            .ok_or_else(|| ChatError::TrustedContact("vault required".to_owned()))?;
        let next_hsid = hsid_from_onion_address(next_onion_address.trim())
            .map_err(|_| ChatError::TrustedContact("invalid next onion address".to_owned()))?;
        let now = unix_time_seconds();
        let mut rotation = self.local_onion_rotation_or_initial(now)?;
        let proof = rotation.propose(&self.identity, next_hsid, now)?;
        storage.store_local_onion_rotation(&rotation)?;
        encode_onion_rotation_proof(&proof).map_err(ChatError::Identity)
    }

    /// Activate a staged local successor in encrypted routing state only.
    ///
    /// This does **not** reconfigure the running Arti service, change
    /// `ManagedTorConfig::service_nickname`, create or select a different
    /// keystore, or publish a descriptor. The observed `TorStatus` remains the
    /// authority for what Arti actually publishes. An operator must separately
    /// provision the successor and restart with a configuration that selects it
    /// before this state can describe a reachable route.
    pub fn activate_local_onion_rotation(&self) -> Result<LocalOnionRotation, ChatError> {
        let storage = self
            .storage
            .as_ref()
            .ok_or_else(|| ChatError::TrustedContact("vault required".to_owned()))?;
        let mut rotation = self.local_onion_rotation_or_initial(unix_time_seconds())?;
        rotation.activate(
            &self.identity.peer_id(),
            &self.identity.pq_proof_bytes(),
            unix_time_seconds(),
        )?;
        storage.store_local_onion_rotation(&rotation)?;
        Ok(rotation)
    }

    /// Cancel a staged local successor; the published route is unchanged.
    pub fn cancel_local_onion_rotation(&self) -> Result<LocalOnionRotation, ChatError> {
        let storage = self
            .storage
            .as_ref()
            .ok_or_else(|| ChatError::TrustedContact("vault required".to_owned()))?;
        let mut rotation = self.local_onion_rotation_or_initial(unix_time_seconds())?;
        rotation.reject_proposal(unix_time_seconds())?;
        storage.store_local_onion_rotation(&rotation)?;
        Ok(rotation)
    }

    /// Explicitly retire the previous local onion identity. No automatic
    /// fallback is retained.
    pub fn retire_local_onion_rotation(&self) -> Result<LocalOnionRotation, ChatError> {
        let storage = self
            .storage
            .as_ref()
            .ok_or_else(|| ChatError::TrustedContact("vault required".to_owned()))?;
        let mut rotation = self.local_onion_rotation_or_initial(unix_time_seconds())?;
        rotation.retire(unix_time_seconds())?;
        storage.store_local_onion_rotation(&rotation)?;
        Ok(rotation)
    }

    /// Create a fresh signed onion binding proof for the onion identity Arti
    /// actually reports. This ignores staged or activated routing state, so a
    /// state-only activation can never invent a published address. The proof is
    /// routing data only and never changes trust.
    pub fn local_onion_binding_proof(&self) -> Result<String, ChatError> {
        let hsid = self.network.tor_status().local_hsid.ok_or_else(|| {
            ChatError::TrustedContact(
                "managed Tor has not reported a local onion identity; no route is assumed"
                    .to_owned(),
            )
        })?;
        let binding = self
            .identity
            .sign_onion_binding(hsid, unix_time_seconds())?;
        encode_onion_binding_proof(&binding).map_err(ChatError::Identity)
    }

    /// Create a fresh signed offer for an already imported contact. The text is
    /// public and is transferred out of band together with the displayed SAS.
    pub fn begin_contact_verification(&mut self, peer: PeerId) -> Result<String, ChatError> {
        let record = self
            .stored_contact(&peer)?
            .ok_or(ChatError::ContactNotVerified)?;
        let state = record.state();
        if matches!(
            state,
            ContactTrustState::Changed | ContactTrustState::Compromised
        ) {
            return Err(ChatError::ContactRequiresReverification);
        }
        if self.verification_offers.len() >= p2p_storage::MAX_TRUSTED_CONTACTS {
            return Err(ChatError::Verification("too many pending offers"));
        }
        let offer = new_verification_offer(&self.identity, peer, unix_time_seconds())?;
        let text = encode_verification_offer(&offer)?;
        self.verification_offers.insert(peer, offer);
        Ok(text)
    }

    /// Validate a peer's offer and return this user's signed response.
    pub fn respond_to_contact_verification(&self, offer_text: &str) -> Result<String, ChatError> {
        let offer = decode_verification_offer(offer_text)?;
        if offer.responder != self.identity.peer_id() {
            return Err(ChatError::Verification(
                "offer is addressed to another peer",
            ));
        }
        let record = self
            .stored_contact(&offer.initiator)?
            .ok_or(ChatError::ContactNotVerified)?;
        if record.state() == ContactTrustState::Compromised {
            return Err(ChatError::ContactRequiresReverification);
        }
        let response =
            p2p_identity::accept_verification_offer(&self.identity, &offer, unix_time_seconds())?;
        Ok(encode_verification_response(&response)?)
    }

    fn record_trust_failure(
        &mut self,
        peer: PeerId,
        error: &p2p_identity::IdentityError,
    ) -> Result<(), ChatError> {
        // Only an actual identity-continuity failure changes stored trust.
        // Malformed payloads, expiry, and transport errors are retryable and
        // must not force a human re-verification cycle.
        let compromised = match error {
            p2p_identity::IdentityError::RevokedIdentity => true,
            p2p_identity::IdentityError::PeerIdMismatch
            | p2p_identity::IdentityError::InvalidRotation(_) => false,
            p2p_identity::IdentityError::VerificationRejected(reason)
                if reason.contains("root")
                    || reason.contains("pinned")
                    || reason.contains("summary") =>
            {
                false
            }
            _ => return Ok(()),
        };
        self.revoke_contact_authorization(peer)?;
        if let Some(mut record) = self.stored_contact(&peer)? {
            if compromised {
                record.mark_compromised();
            } else {
                record.mark_changed(TrustChangeReason::RootChanged);
            }
            self.storage
                .as_ref()
                .ok_or_else(|| ChatError::TrustedContact("vault required".to_owned()))?
                .store_trusted_contact(&record)?;
        }
        Ok(())
    }

    fn record_sas_failure(&mut self, peer: PeerId) -> Result<(), ChatError> {
        self.revoke_contact_authorization(peer)?;
        if let Some(mut record) = self.stored_contact(&peer)? {
            record.mark_changed(TrustChangeReason::SasMismatch);
            self.storage
                .as_ref()
                .ok_or_else(|| ChatError::TrustedContact("vault required".to_owned()))?
                .store_trusted_contact(&record)?;
        }
        Ok(())
    }

    /// Derive the SAS both parties should compare out of band. This does not
    /// change trust state and never accepts a verification by itself.
    pub fn contact_verification_sas(
        &self,
        offer_text: &str,
        response_text: &str,
    ) -> Result<String, ChatError> {
        let offer = decode_verification_offer(offer_text)?;
        let response = decode_verification_response(response_text)?;
        Ok(
            verify_verification_response(&offer, &response, unix_time_seconds())?
                .sas()
                .to_owned(),
        )
    }

    /// Validate a response, require explicit SAS confirmation, and only then
    /// promote the contact to Verified in the encrypted vault.
    pub fn complete_contact_verification(
        &mut self,
        response_text: &str,
        entered_sas: &str,
    ) -> Result<VerificationSummary, ChatError> {
        let response = decode_verification_response(response_text)?;
        let offer = self
            .verification_offers
            .values()
            .find(|candidate| {
                candidate.initiator == response.initiator
                    && candidate.responder == response.responder
            })
            .cloned()
            .ok_or(ChatError::Verification("no matching local offer"))?;
        if response.responder != offer.responder {
            return Err(ChatError::Verification("response peer mismatch"));
        }
        let now = unix_time_seconds();
        let summary = match verify_verification_response(&offer, &response, now) {
            Ok(summary) => summary,
            Err(error) => {
                self.record_trust_failure(response.responder, &error)?;
                return Err(ChatError::Verification("response verification failed"));
            }
        };
        if !sas_matches(summary.sas(), entered_sas) {
            self.record_sas_failure(response.responder)?;
            return Err(ChatError::Verification("SAS mismatch"));
        }
        let storage = self
            .storage
            .as_ref()
            .ok_or_else(|| ChatError::TrustedContact("vault required".to_owned()))?;
        let mut record = storage
            .trusted_contact(&response.responder)?
            .ok_or(ChatError::ContactNotVerified)?;
        if let Err(error) =
            evaluate_contact_proof(&record, summary.classical_proof(), summary.pq_proof(), now)
        {
            self.record_trust_failure(response.responder, &error)?;
            return Err(ChatError::Verification(
                "proof does not continue trusted root",
            ));
        }
        let previous_key = (record.state() == ContactTrustState::Verified)
            .then(|| record.pinned_pq_application_key().map(|key| key.to_vec()))
            .flatten();
        if let Err(error) = record.apply_verified(&summary, now) {
            self.record_trust_failure(response.responder, &error)?;
            return Err(ChatError::Verification("verified record was rejected"));
        }
        // Validate the pin before persisting. A changed key must invalidate
        // old connection leases (and relationship workers) before publication.
        let key = record.pinned_pq_application_key().ok_or_else(|| {
            ChatError::TrustedContact("verified contact has no certified PQ application pin".to_owned())
        })?;
        let mut validated = PqTransportConfig::default();
        validated
            .insert(response.responder, key)
            .map_err(ChatError::TrustedContact)?;
        if previous_key.as_deref().is_some_and(|old| old != key) {
            self.revoke_contact_authorization(response.responder)?;
        }
        self.storage
            .as_ref()
            .ok_or_else(|| ChatError::TrustedContact("vault required".to_owned()))?
            .store_trusted_contact(&record)?;
        self.network.set_verified_application_pin(response.responder, Some(key))?;
        self.verification_offers.remove(&response.responder);
        Ok(summary)
    }
}
