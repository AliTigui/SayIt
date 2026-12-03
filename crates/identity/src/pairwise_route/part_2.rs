impl PairwiseRemotePeerRecord {
    pub fn new(
        credential: &PairwiseIdentityRecord,
        remote_generation: u64,
        remote_transport_peer: PeerId,
        remote_pq_application_key: Option<[u8; PQ_PUBLIC_KEY_BYTES]>,
        remote_address: Option<String>,
        now: u64,
    ) -> Result<Self, IdentityError> {
        credential.validate_active_at(now)?;
        if remote_generation == 0 {
            return Err(invalid("remote pairwise generation starts at one"));
        }
        if remote_transport_peer == credential.pairwise_peer() {
            return Err(invalid(
                "remote pairwise transport peer cannot equal the local pairwise peer",
            ));
        }
        if remote_transport_peer == credential.peer() {
            return Err(invalid(
                "remote pairwise transport peer cannot equal the contact's global peer",
            ));
        }
        if let Some(addr) = remote_address.as_deref() {
            validate_remote_address(addr)?;
        }
        if remote_pq_application_key
            .as_ref()
            .is_some_and(|key| key.iter().all(|byte| *byte == 0))
        {
            return Err(invalid("remote pairwise PQ application key is invalid"));
        }
        let mut record = Self {
            relationship_id: *credential.relationship_id(),
            generation: credential.generation(),
            remote_generation,
            logical_peer: credential.peer(),
            remote_transport_peer,
            remote_pq_application_key,
            remote_address,
            updated_at: now,
            binding_signature: [0u8; SIGNATURE_BYTES],
        };
        record.binding_signature = sign_remote_binding(&record, credential)?;
        Ok(record)
    }

    pub fn relationship_id(&self) -> &PairwiseRelationshipId {
        &self.relationship_id
    }

    pub fn generation(&self) -> u64 {
        self.generation
    }

    pub fn remote_generation(&self) -> u64 {
        self.remote_generation
    }

    pub fn logical_peer(&self) -> PeerId {
        self.logical_peer
    }

    pub fn remote_transport_peer(&self) -> PeerId {
        self.remote_transport_peer
    }

    pub fn remote_pq_application_key(&self) -> Option<[u8; PQ_PUBLIC_KEY_BYTES]> {
        self.remote_pq_application_key
    }

    pub fn remote_address(&self) -> Option<&str> {
        self.remote_address.as_deref()
    }

    pub fn updated_at(&self) -> u64 {
        self.updated_at
    }

    pub fn binding_bytes(&self) -> Result<Vec<u8>, IdentityError> {
        let mut bytes = Vec::with_capacity(
            PAIRWISE_REMOTE_PEER_DOMAIN.len() + RELATIONSHIP_ID_BYTES + 24 + 128,
        );
        bytes.extend_from_slice(PAIRWISE_REMOTE_PEER_DOMAIN);
        bytes.extend_from_slice(self.relationship_id.as_bytes());
        bytes.extend_from_slice(&self.generation.to_le_bytes());
        bytes.extend_from_slice(&self.remote_generation.to_le_bytes());
        write_raw_string(&mut bytes, &self.logical_peer.to_bytes())?;
        write_raw_string(&mut bytes, &self.remote_transport_peer.to_bytes())?;
        bytes.push(u8::from(self.remote_pq_application_key.is_some()));
        if let Some(key) = self.remote_pq_application_key.as_ref() {
            bytes.extend_from_slice(key);
        }
        bytes.push(u8::from(self.remote_address.is_some()));
        if let Some(addr) = self.remote_address.as_deref() {
            write_string(&mut bytes, addr)?;
        }
        bytes.extend_from_slice(&self.updated_at.to_le_bytes());
        Ok(bytes)
    }

    pub fn validate_with_identity(
        &self,
        credential: &PairwiseIdentityRecord,
        now: u64,
    ) -> Result<(), IdentityError> {
        if self.generation == 0 || self.remote_generation == 0 {
            return Err(invalid("pairwise remote peer generations start at one"));
        }
        if self.relationship_id != *credential.relationship_id()
            || self.generation != credential.generation()
            || self.logical_peer != credential.peer()
        {
            return Err(invalid(
                "pairwise remote peer is bound to another credential or generation",
            ));
        }
        if self.remote_transport_peer == credential.pairwise_peer() {
            return Err(invalid(
                "remote pairwise transport peer cannot equal the local pairwise peer",
            ));
        }
        if self.remote_transport_peer == credential.peer() {
            return Err(invalid(
                "remote pairwise transport peer cannot equal the contact's global peer",
            ));
        }
        if self.updated_at > now {
            return Err(invalid("pairwise remote peer binding is not yet valid"));
        }
        if let Some(addr) = self.remote_address.as_deref() {
            validate_remote_address(addr)?;
        }
        if self
            .remote_pq_application_key
            .as_ref()
            .is_some_and(|key| key.iter().all(|byte| *byte == 0))
        {
            return Err(invalid("remote pairwise PQ application key is invalid"));
        }
        credential.validate_at(now)?;
        if !credential.identity().verify_with_role(
            IdentityRole::Application,
            &self.binding_bytes()?,
            &self.binding_signature,
        )? {
            return Err(IdentityError::InvalidSignature);
        }
        Ok(())
    }

    pub fn to_bytes(&self) -> Result<Vec<u8>, IdentityError> {
        if self.generation == 0 || self.remote_generation == 0 {
            return Err(invalid("pairwise remote peer generations start at one"));
        }
        if let Some(addr) = self.remote_address.as_deref() {
            validate_remote_address(addr)?;
        }
        let mut out = Vec::with_capacity(512);
        out.extend_from_slice(REMOTE_RECORD_MAGIC);
        out.push(REMOTE_RECORD_VERSION);
        out.extend_from_slice(&self.generation.to_le_bytes());
        out.extend_from_slice(&self.remote_generation.to_le_bytes());
        out.extend_from_slice(&self.updated_at.to_le_bytes());
        out.extend_from_slice(self.relationship_id.as_bytes());
        write_raw_string(&mut out, &self.logical_peer.to_bytes())?;
        write_raw_string(&mut out, &self.remote_transport_peer.to_bytes())?;
        out.push(u8::from(self.remote_pq_application_key.is_some()));
        if let Some(key) = self.remote_pq_application_key.as_ref() {
            out.extend_from_slice(key);
        }
        out.push(u8::from(self.remote_address.is_some()));
        if let Some(addr) = self.remote_address.as_deref() {
            write_string(&mut out, addr)?;
        }
        out.extend_from_slice(&self.binding_signature);
        if out.len() > MAX_PAIRWISE_REMOTE_PEER_BYTES {
            return Err(invalid("pairwise remote peer exceeds storage bound"));
        }
        Ok(out)
    }

    pub fn from_bytes(bytes: &[u8]) -> Result<Self, IdentityError> {
        if bytes.is_empty() || bytes.len() > MAX_PAIRWISE_REMOTE_PEER_BYTES {
            return Err(invalid("pairwise remote peer has an invalid length"));
        }
        let header = REMOTE_RECORD_MAGIC.len() + 1 + 8 + 8 + 8 + RELATIONSHIP_ID_BYTES;
        if bytes.len() < header {
            return Err(invalid("pairwise remote peer is truncated"));
        }
        if !bytes.starts_with(REMOTE_RECORD_MAGIC) {
            return Err(invalid("pairwise remote peer has the wrong magic"));
        }
        let mut cursor = REMOTE_RECORD_MAGIC.len();
        if bytes[cursor] != REMOTE_RECORD_VERSION {
            return Err(invalid("unsupported pairwise remote peer version"));
        }
        cursor += 1;
        let generation = read_u64(bytes, &mut cursor)?;
        if generation == 0 {
            return Err(invalid("pairwise remote peer generation starts at one"));
        }
        let remote_generation = read_u64(bytes, &mut cursor)?;
        if remote_generation == 0 {
            return Err(invalid("remote pairwise generation starts at one"));
        }
        let updated_at = read_u64(bytes, &mut cursor)?;
        let relationship_id = PairwiseRelationshipId::from_bytes(read_fixed(
            bytes,
            &mut cursor,
            RELATIONSHIP_ID_BYTES,
            "relationship id",
        )?)?;
        let logical_peer = read_peer(bytes, &mut cursor)?;
        let remote_transport_peer = read_peer(bytes, &mut cursor)?;
        let pq_flag = *bytes
            .get(cursor)
            .ok_or_else(|| invalid("truncated remote PQ key flag"))?;
        cursor += 1;
        if pq_flag > 1 {
            return Err(invalid("invalid remote PQ key flag"));
        }
        let remote_pq_application_key = if pq_flag == 1 {
            let key: [u8; PQ_PUBLIC_KEY_BYTES] =
                read_fixed(bytes, &mut cursor, PQ_PUBLIC_KEY_BYTES, "remote PQ key")?
                    .try_into()
                    .expect("fixed PQ public key length");
            if key.iter().all(|byte| *byte == 0) {
                return Err(invalid("remote pairwise PQ application key is invalid"));
            }
            Some(key)
        } else {
            None
        };
        let addr_flag = *bytes
            .get(cursor)
            .ok_or_else(|| invalid("truncated remote address flag"))?;
        cursor += 1;
        if addr_flag > 1 {
            return Err(invalid("invalid remote address flag"));
        }
        let remote_address = if addr_flag == 1 {
            let addr = read_string(bytes, &mut cursor, "remote address")?;
            validate_remote_address(&addr)?;
            Some(addr)
        } else {
            None
        };
        let binding_signature: [u8; SIGNATURE_BYTES] =
            read_fixed(bytes, &mut cursor, SIGNATURE_BYTES, "binding signature")?
                .try_into()
                .expect("fixed signature length");
        if cursor != bytes.len() {
            return Err(invalid("pairwise remote peer has trailing bytes"));
        }
        Ok(Self {
            relationship_id,
            generation,
            remote_generation,
            logical_peer,
            remote_transport_peer,
            remote_pq_application_key,
            remote_address,
            updated_at,
            binding_signature,
        })
    }
}

impl fmt::Debug for PairwiseRemotePeerRecord {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PairwiseRemotePeerRecord")
            .field("relationship_id", &self.relationship_id)
            .field("generation", &self.generation)
            .field("remote_generation", &self.remote_generation)
            .field("logical_peer", &self.logical_peer)
            .field("remote_transport_peer", &self.remote_transport_peer)
            .field(
                "has_remote_pq_application_key",
                &self.remote_pq_application_key.is_some(),
            )
            .field("has_remote_address", &self.remote_address.is_some())
            .field("updated_at", &self.updated_at)
            .field("binding_signature", &"<redacted>")
            .finish_non_exhaustive()
    }
}

fn validate_remote_address(addr: &str) -> Result<(), IdentityError> {
    if addr.is_empty() || addr.len() > MAX_REMOTE_ADDRESS_BYTES || addr.contains('\0') {
        return Err(invalid("invalid remote pairwise address"));
    }
    Ok(())
}

fn sign_remote_binding(
    record: &PairwiseRemotePeerRecord,
    credential: &PairwiseIdentityRecord,
) -> Result<[u8; SIGNATURE_BYTES], IdentityError> {
    let signature = credential
        .identity()
        .sign_with_role(IdentityRole::Application, &record.binding_bytes()?)?;
    signature
        .try_into()
        .map_err(|_| invalid("pairwise remote peer signature has an unexpected length"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{Identity, PairwiseIdentityRecord, unix_time_seconds};

    fn make_credential(now: u64) -> PairwiseIdentityRecord {
        let root = Identity::generate().expect("root identity");
        let contact = Identity::generate().expect("contact identity");
        PairwiseIdentityRecord::new_random(&root, contact.peer_id(), now)
            .expect("pairwise credential")
    }

    fn onion_address(byte: u8) -> String {
        let mut address = String::with_capacity(62);
        for index in 0..56 {
            let alphabet = b"abcdefghijklmnopqrstuvwxyz234567";
            address.push(alphabet[(byte.wrapping_add(index) as usize) % alphabet.len()] as char);
        }
        address.push_str(".onion");
        address
    }

    #[test]
    fn route_binding_verifies_only_with_its_pairwise_credential() {
        let now = unix_time_seconds();
        let credential = make_credential(now);
        let route = PairwiseRouteRecord::new(
            &credential,
            "pairwise-7",
            [7u8; HSID_BYTES],
            onion_address(1),
            Some([9u8; HSID_BYTES]),
            now,
        )
        .expect("route record");
        route
            .validate_active_with_identity(&credential, now + 1)
            .expect("valid route");

        let other = make_credential(now);
        assert!(
            route
                .validate_active_with_identity(&other, now + 1)
                .is_err()
        );
    }

    #[test]
    fn encoded_route_rejects_tampering_and_trailing_bytes() {
        let now = unix_time_seconds();
        let credential = make_credential(now);
        let route = PairwiseRouteRecord::new(
            &credential,
            "pairwise-route",
            [3u8; HSID_BYTES],
            onion_address(2),
            None,
            now,
        )
        .expect("route record");
        let bytes = route.to_bytes().expect("encoded route");
        let decoded = PairwiseRouteRecord::from_bytes(&bytes).expect("decoded route");
        decoded
            .validate_active_with_identity(&credential, now + 1)
            .expect("valid decoded route");

        let mut trailing = bytes.clone();
        trailing.push(0);
        assert!(PairwiseRouteRecord::from_bytes(&trailing).is_err());

        let mut shortened = bytes;
        shortened.pop();
        assert!(PairwiseRouteRecord::from_bytes(&shortened).is_err());
    }

    #[test]
    fn revoked_credential_or_route_state_cannot_authenticate() {
        let now = unix_time_seconds();
        let credential = make_credential(now);
        let route = PairwiseRouteRecord::new(
            &credential,
            "pairwise-route",
            [4u8; HSID_BYTES],
            onion_address(3),
            None,
            now,
        )
        .expect("route record");
        let revoked_route = route
            .clone()
            .revoke(&credential, now + 1)
            .expect("explicit revocation");
        assert!(
            revoked_route
                .validate_active_with_identity(&credential, now + 2)
                .is_err()
        );

        let revoked_credential = credential.clone().revoke().expect("revoke credential");
        assert!(
            route
                .validate_active_with_identity(&revoked_credential, now + 2)
                .is_err()
        );
    }

    #[test]
    fn future_dated_route_fails_before_the_route_is_used() {
        let now = unix_time_seconds();
        let credential = make_credential(now);
        let future = now + 3_600;
        let route = PairwiseRouteRecord::new(
            &credential,
            "pairwise-route",
            [6u8; HSID_BYTES],
            onion_address(5),
            None,
            future,
        )
        .expect("route record");
        assert!(
            route
                .validate_active_with_identity(&credential, now)
                .is_err()
        );
        route
            .validate_active_with_identity(&credential, future + 1)
            .expect("valid after issuance");
    }

    #[test]
    fn route_record_does_not_contain_the_global_root_secret() {
        let now = unix_time_seconds();
        let root = Identity::generate().expect("root identity");
        let contact = Identity::generate().expect("contact identity");
        let credential = PairwiseIdentityRecord::new_random(&root, contact.peer_id(), now)
            .expect("pairwise credential");
        let route = PairwiseRouteRecord::new(
            &credential,
            "pairwise-route",
            [5u8; HSID_BYTES],
            onion_address(4),
            None,
            now,
        )
        .expect("route record");
        let encoded = route.to_bytes().expect("encoded route");
        let secret = root.root_secret_bytes().expect("root secret");
        assert!(
            !encoded
                .windows(secret.len())
                .any(|window| window == &secret[..])
        );
    }

    #[test]
    fn remote_peer_record_round_trips_and_rejects_tamper_and_wrong_credential() {
        let now = unix_time_seconds();
        let root = Identity::generate().expect("root identity");
        let contact = Identity::generate().expect("contact identity");
        let remote_pairwise = Identity::generate().expect("remote pairwise identity");
        let other = Identity::generate().expect("other identity");
        let credential = PairwiseIdentityRecord::new_random(&root, contact.peer_id(), now)
            .expect("pairwise credential");
        let other_credential = PairwiseIdentityRecord::new_random(&root, other.peer_id(), now)
            .expect("other credential");

        let record = PairwiseRemotePeerRecord::new(
            &credential,
            1,
            remote_pairwise.peer_id(),
            Some([9u8; PQ_PUBLIC_KEY_BYTES]),
            Some(format!(
                "/ip4/127.0.0.1/tcp/4001/p2p/{}",
                remote_pairwise.peer_id()
            )),
            now,
        )
        .expect("remote peer record");
        record
            .validate_with_identity(&credential, now)
            .expect("valid remote peer");
        assert!(
            record
                .validate_with_identity(&other_credential, now)
                .is_err()
        );

        let mut encoded = record.to_bytes().expect("encoded");
        let decoded = PairwiseRemotePeerRecord::from_bytes(&encoded).expect("decoded");
        assert_eq!(decoded, record);
        decoded
            .validate_with_identity(&credential, now)
            .expect("valid decoded");

        let last = encoded.len() - 1;
        encoded[last] ^= 0x01;
        let tampered = PairwiseRemotePeerRecord::from_bytes(&encoded).expect("tampered decode");
        assert!(tampered.validate_with_identity(&credential, now).is_err());

        let mut trailing = record.to_bytes().expect("encoded");
        trailing.push(0);
        assert!(PairwiseRemotePeerRecord::from_bytes(&trailing).is_err());
    }

    #[test]
    fn endpoint_announcement_is_recipient_scoped_and_dual_signed() {
        use crate::{
            TrustedContactRecord, accept_verification_offer, new_verification_offer,
            verify_verification_response,
        };

        let alice = Identity::generate().expect("recipient identity");
        let bob = Identity::generate().expect("contact identity");
        let now = unix_time_seconds();
        let offer = new_verification_offer(&alice, bob.peer_id(), now).expect("offer");
        let response = accept_verification_offer(&bob, &offer, now).expect("response");
        let summary = verify_verification_response(&offer, &response, now).expect("summary");
        let mut trusted = TrustedContactRecord::new_unverified(
            bob.peer_id(),
            bob.public_key_bytes(),
            Some("bob".to_owned()),
        )
        .expect("trusted contact record");
        let unverified = trusted.clone();
        trusted
            .apply_verified(&summary, now)
            .expect("verified contact");

        let credential = PairwiseIdentityRecord::new_random(&bob, alice.peer_id(), now)
            .expect("pairwise credential for Alice");
        let announcement = PairwiseEndpointAnnouncement::new(&bob, &credential, None, now)
            .expect("endpoint announcement");
        let encoded = announcement.to_bytes().expect("encoded announcement");
        let decoded = PairwiseEndpointAnnouncement::from_bytes(&encoded).expect("decoded offer");
        decoded
            .verify_for_contact(&trusted, &alice.peer_id(), now)
            .expect("root signatures and recipient binding verify");
        assert!(
            decoded
                .verify_for_contact(&unverified, &alice.peer_id(), now)
                .is_err()
        );

        assert_eq!(decoded.pairwise_peer(), credential.pairwise_peer());
        assert_eq!(decoded.generation(), credential.generation());
        let global_peer_bytes = bob.peer_id().to_bytes();
        assert!(
            !encoded
                .windows(global_peer_bytes.len())
                .any(|window| window == global_peer_bytes),
            "the sender's global PeerId must not appear in the offer"
        );
        let root_secret = bob.root_secret_bytes().expect("root secret");
        assert!(
            !encoded
                .windows(root_secret.len())
                .any(|window| window == &root_secret[..]),
            "the account root secret must not appear in the offer"
        );

        let mut wrong_recipient = decoded.clone();
        wrong_recipient.recipient = Identity::generate().expect("other recipient").peer_id();
        assert!(
            wrong_recipient
                .verify_for_contact(&trusted, &wrong_recipient.recipient, now)
                .is_err()
        );
        assert!(
            decoded
                .verify_for_contact(&trusted, &bob.peer_id(), now)
                .is_err()
        );
        assert!(
            decoded
                .verify_for_contact(
                    &trusted,
                    &alice.peer_id(),
                    now + DEFAULT_CERT_VALIDITY_SECONDS + 1
                )
                .is_err()
        );

        let mut tampered = encoded;
        let last = tampered.len() - 1;
        tampered[last] ^= 1;
        let tampered = PairwiseEndpointAnnouncement::from_bytes(&tampered).expect("decode");
        assert!(
            tampered
                .verify_for_contact(&trusted, &alice.peer_id(), now)
                .is_err()
        );
    }
}
