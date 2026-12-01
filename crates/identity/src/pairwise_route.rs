//! Signed metadata for relationship-scoped routes and transport endpoints.
//!
//! This module does not construct a Tor service or publish a descriptor. It
//! records an Arti-generated service identity and binds it to one already
//! derived pairwise credential. The local storage binding is made by that
//! pairwise identity's `Application` role. A remote endpoint offer is separately
//! authenticated by the verified contact root and scoped to one recipient; it
//! omits the sender's global `PeerId` and public root from the offer.

use std::fmt;

use libp2p_identity::PeerId;

use crate::{
    ContactTrustState, DEFAULT_CERT_VALIDITY_SECONDS, Identity, IdentityError, IdentityRole,
    PairwiseIdentityRecord, PairwiseRelationshipId, TrustedContactRecord, evaluate_contact_proof,
    verify_application_signature, verify_pq_application_signature,
};

/// Signature domain for a pairwise onion-route binding.
pub const PAIRWISE_ROUTE_BINDING_DOMAIN: &[u8] = b"p2p-messenger/pairwise/route-binding/v1";
/// Signature domain for a bound remote pairwise transport endpoint.
pub const PAIRWISE_REMOTE_PEER_DOMAIN: &[u8] = b"p2p-messenger/pairwise/remote-peer/v2";
/// Signature domain for a root-authenticated, recipient-specific endpoint offer.
pub const PAIRWISE_ENDPOINT_ANNOUNCEMENT_DOMAIN: &[u8] =
    b"p2p-messenger/pairwise/endpoint-announcement/v1";
/// Fixed frame prefix for endpoint announcements carried by the setup protocol.
pub const PAIRWISE_ENDPOINT_ANNOUNCEMENT_MAGIC: &[u8] = b"P2PMSGR-PAIRWISE-ENDPOINT";
/// Response marker for an accepted endpoint announcement.
pub const PAIRWISE_ENDPOINT_ACK_MAGIC: &[u8] = b"P2PMSGR-PAIRWISE-ENDPOINT-ACK/v1";
/// Upper bound for one encoded pairwise route record.
pub const MAX_PAIRWISE_ROUTE_RECORD_BYTES: usize = 16 * 1024;
/// Upper bound for one encoded remote pairwise peer binding.
pub const MAX_PAIRWISE_REMOTE_PEER_BYTES: usize = 8 * 1024;
/// Maximum encoded endpoint announcement, including its two signatures.
pub const MAX_PAIRWISE_ENDPOINT_ANNOUNCEMENT_BYTES: usize = 72 * 1024;
const MAX_REMOTE_ADDRESS_BYTES: usize = 256;
const PQ_PUBLIC_KEY_BYTES: usize = crate::PQ_PUBLIC_KEY_BYTES;

const RECORD_MAGIC: &[u8] = b"P2PMSGR-PAIRWISE-ROUTE";
const REMOTE_RECORD_MAGIC: &[u8] = b"P2PMSGR-PAIRWISE-REMOTE";
const RECORD_VERSION: u8 = 1;
const REMOTE_RECORD_VERSION: u8 = 2;
const ENDPOINT_ANNOUNCEMENT_VERSION: u8 = 1;
const RELATIONSHIP_ID_BYTES: usize = 16;
const SIGNATURE_BYTES: usize = 64;
const HSID_BYTES: usize = 32;
const MAX_SERVICE_NICKNAME_BYTES: usize = 64;
const MAX_ONION_ADDRESS_BYTES: usize = 128;

/// Lifecycle state of one pairwise route binding.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum PairwiseRouteState {
    Active = 0,
    Superseded = 1,
    Revoked = 2,
}

impl PairwiseRouteState {
    fn from_code(code: u8) -> Result<Self, IdentityError> {
        match code {
            0 => Ok(Self::Active),
            1 => Ok(Self::Superseded),
            2 => Ok(Self::Revoked),
            _ => Err(invalid("unknown pairwise route state")),
        }
    }

    /// Honest description that makes no reachability or anonymity claim.
    pub fn description(self) -> &'static str {
        match self {
            Self::Active => "Active pairwise route binding",
            Self::Superseded => "Superseded pairwise route binding",
            Self::Revoked => "Revoked pairwise route binding",
        }
    }
}

/// A signed binding between one pairwise transport credential and one
/// Arti-generated onion service identity.
#[derive(Clone, PartialEq, Eq)]
pub struct PairwiseRouteRecord {
    relationship_id: PairwiseRelationshipId,
    generation: u64,
    peer: PeerId,
    pairwise_peer: PeerId,
    service_nickname: String,
    hsid: [u8; HSID_BYTES],
    onion_address: String,
    continuity_pin: Option<[u8; HSID_BYTES]>,
    created_at: u64,
    state: PairwiseRouteState,
    binding_signature: [u8; SIGNATURE_BYTES],
}

impl PairwiseRouteRecord {
    /// Bind a locally generated Arti service identity to one active pairwise
    /// credential. This stores metadata only; it does not start Arti or publish
    /// a descriptor.
    pub fn new(
        credential: &PairwiseIdentityRecord,
        service_nickname: impl Into<String>,
        hsid: [u8; HSID_BYTES],
        onion_address: impl Into<String>,
        continuity_pin: Option<[u8; HSID_BYTES]>,
        now: u64,
    ) -> Result<Self, IdentityError> {
        credential.validate_active_at(now)?;
        let service_nickname = service_nickname.into();
        let onion_address = onion_address.into();
        validate_service_nickname(&service_nickname)?;
        validate_onion_address(&onion_address)?;
        let mut record = Self {
            relationship_id: *credential.relationship_id(),
            generation: credential.generation(),
            peer: credential.peer(),
            pairwise_peer: credential.pairwise_peer(),
            service_nickname,
            hsid,
            onion_address,
            continuity_pin,
            created_at: now,
            state: PairwiseRouteState::Active,
            binding_signature: [0u8; SIGNATURE_BYTES],
        };
        record.binding_signature = sign_binding(&record, credential)?;
        Ok(record)
    }

    /// Relationship handle that remains stable across generation rotations.
    pub fn relationship_id(&self) -> &PairwiseRelationshipId {
        &self.relationship_id
    }

    /// Pairwise generation whose application key signed this binding.
    pub fn generation(&self) -> u64 {
        self.generation
    }

    /// Logical contact peer retained for trust, SAS, MLS, and frame continuity.
    pub fn peer(&self) -> PeerId {
        self.peer
    }

    /// Authenticated pairwise transport peer for this generation.
    pub fn pairwise_peer(&self) -> PeerId {
        self.pairwise_peer
    }

    pub fn service_nickname(&self) -> &str {
        &self.service_nickname
    }

    pub fn hsid(&self) -> &[u8; HSID_BYTES] {
        &self.hsid
    }

    pub fn onion_address(&self) -> &str {
        &self.onion_address
    }

    pub fn continuity_pin(&self) -> Option<&[u8; HSID_BYTES]> {
        self.continuity_pin.as_ref()
    }

    pub fn created_at(&self) -> u64 {
        self.created_at
    }

    pub fn state(&self) -> PairwiseRouteState {
        self.state
    }

    /// Exact bytes covered by the pairwise application-role signature.
    pub fn binding_bytes(&self) -> Result<Vec<u8>, IdentityError> {
        let mut bytes = Vec::with_capacity(
            PAIRWISE_ROUTE_BINDING_DOMAIN.len()
                + RELATIONSHIP_ID_BYTES
                + 8
                + 8
                + 8
                + HSID_BYTES
                + HSID_BYTES
                + self.service_nickname.len()
                + self.onion_address.len()
                + 16,
        );
        bytes.extend_from_slice(PAIRWISE_ROUTE_BINDING_DOMAIN);
        bytes.extend_from_slice(self.relationship_id.as_bytes());
        bytes.extend_from_slice(&self.generation.to_le_bytes());
        bytes.extend_from_slice(&self.peer.to_bytes());
        bytes.extend_from_slice(&self.pairwise_peer.to_bytes());
        bytes.extend_from_slice(&self.hsid);
        write_string(&mut bytes, &self.service_nickname)?;
        write_string(&mut bytes, &self.onion_address)?;
        bytes.push(u8::from(self.continuity_pin.is_some()));
        if let Some(pin) = self.continuity_pin.as_ref() {
            bytes.extend_from_slice(pin);
        }
        bytes.extend_from_slice(&self.created_at.to_le_bytes());
        bytes.push(self.state as u8);
        Ok(bytes)
    }

    /// Verify structure, time, binding to the supplied credential, and the
    /// pairwise application-role signature.
    pub fn validate_with_identity(
        &self,
        credential: &PairwiseIdentityRecord,
        now: u64,
    ) -> Result<(), IdentityError> {
        if self.relationship_id != *credential.relationship_id()
            || self.generation != credential.generation()
            || self.peer != credential.peer()
            || self.pairwise_peer != credential.pairwise_peer()
        {
            return Err(invalid(
                "pairwise route is bound to another credential or generation",
            ));
        }
        if self.created_at > now {
            return Err(invalid("pairwise route is not yet valid"));
        }
        validate_service_nickname(&self.service_nickname)?;
        validate_onion_address(&self.onion_address)?;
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

    /// Verify that this exact route may be used at `now`.
    pub fn validate_active_with_identity(
        &self,
        credential: &PairwiseIdentityRecord,
        now: u64,
    ) -> Result<(), IdentityError> {
        self.validate_with_identity(credential, now)?;
        credential.validate_active_at(now)?;
        match self.state {
            PairwiseRouteState::Active => Ok(()),
            PairwiseRouteState::Superseded => Err(IdentityError::PairwiseDowngrade),
            PairwiseRouteState::Revoked => Err(IdentityError::PairwiseRevoked),
        }
    }

    /// Explicitly mark this binding superseded. Never called automatically.
    pub fn supersede(
        mut self,
        credential: &PairwiseIdentityRecord,
        now: u64,
    ) -> Result<Self, IdentityError> {
        self.validate_with_identity(credential, now)?;
        self.state = PairwiseRouteState::Superseded;
        self.binding_signature = sign_binding(&self, credential)?;
        Ok(self)
    }

    /// Explicitly revoke this binding. Never called automatically.
    pub fn revoke(
        mut self,
        credential: &PairwiseIdentityRecord,
        now: u64,
    ) -> Result<Self, IdentityError> {
        self.validate_with_identity(credential, now)?;
        self.state = PairwiseRouteState::Revoked;
        self.binding_signature = sign_binding(&self, credential)?;
        Ok(self)
    }

    /// Encode with strict bounds. Signature verification requires the paired
    /// credential and is deliberately performed by `validate_with_identity`.
    pub fn to_bytes(&self) -> Result<Vec<u8>, IdentityError> {
        if self.generation == 0 {
            return Err(invalid("pairwise route generation starts at one"));
        }
        validate_service_nickname(&self.service_nickname)?;
        validate_onion_address(&self.onion_address)?;
        let peer = self.peer.to_bytes();
        let pairwise_peer = self.pairwise_peer.to_bytes();
        let mut out = Vec::with_capacity(MAX_PAIRWISE_ROUTE_RECORD_BYTES.min(1024));
        out.extend_from_slice(RECORD_MAGIC);
        out.push(RECORD_VERSION);
        out.push(self.state as u8);
        out.extend_from_slice(&self.generation.to_le_bytes());
        out.extend_from_slice(&self.created_at.to_le_bytes());
        out.extend_from_slice(self.relationship_id.as_bytes());
        write_raw_string(&mut out, &peer)?;
        write_raw_string(&mut out, &pairwise_peer)?;
        out.extend_from_slice(&self.hsid);
        write_raw_string(&mut out, self.service_nickname.as_bytes())?;
        write_raw_string(&mut out, self.onion_address.as_bytes())?;
        out.push(u8::from(self.continuity_pin.is_some()));
        if let Some(pin) = self.continuity_pin.as_ref() {
            out.extend_from_slice(pin);
        }
        out.extend_from_slice(&self.binding_signature);
        if out.len() > MAX_PAIRWISE_ROUTE_RECORD_BYTES {
            return Err(invalid("pairwise route exceeds storage bound"));
        }
        Ok(out)
    }

    /// Strict decode with no trailing-byte tolerance. Time and signature checks
    /// require the paired credential and happen after decoding.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, IdentityError> {
        if bytes.is_empty() || bytes.len() > MAX_PAIRWISE_ROUTE_RECORD_BYTES {
            return Err(invalid("pairwise route has an invalid length"));
        }
        let header = RECORD_MAGIC.len() + 1 + 1 + 8 + 8 + RELATIONSHIP_ID_BYTES;
        if bytes.len() < header {
            return Err(invalid("pairwise route is truncated"));
        }
        if !bytes.starts_with(RECORD_MAGIC) {
            return Err(invalid("pairwise route has the wrong magic"));
        }
        let mut cursor = RECORD_MAGIC.len();
        if bytes[cursor] != RECORD_VERSION {
            return Err(invalid("unsupported pairwise route version"));
        }
        cursor += 1;
        let state = PairwiseRouteState::from_code(bytes[cursor])?;
        cursor += 1;
        let generation = read_u64(bytes, &mut cursor)?;
        let created_at = read_u64(bytes, &mut cursor)?;
        let relationship_id = PairwiseRelationshipId::from_bytes(read_fixed(
            bytes,
            &mut cursor,
            RELATIONSHIP_ID_BYTES,
            "relationship id",
        )?)?;
        let peer = read_peer(bytes, &mut cursor)?;
        let pairwise_peer = read_peer(bytes, &mut cursor)?;
        let hsid: [u8; HSID_BYTES] = read_fixed(bytes, &mut cursor, HSID_BYTES, "hsid")?
            .try_into()
            .expect("fixed hsid length");
        let service_nickname = read_string(bytes, &mut cursor, "service nickname")?;
        let onion_address = read_string(bytes, &mut cursor, "onion address")?;
        let continuity_flag = *bytes
            .get(cursor)
            .ok_or_else(|| invalid("truncated continuity flag"))?;
        cursor += 1;
        if continuity_flag > 1 {
            return Err(invalid("invalid continuity flag"));
        }
        let continuity_pin = if continuity_flag == 1 {
            Some(
                read_fixed(bytes, &mut cursor, HSID_BYTES, "continuity pin")?
                    .try_into()
                    .expect("fixed continuity pin length"),
            )
        } else {
            None
        };
        let binding_signature: [u8; SIGNATURE_BYTES] =
            read_fixed(bytes, &mut cursor, SIGNATURE_BYTES, "binding signature")?
                .try_into()
                .expect("fixed signature length");
        if cursor != bytes.len() {
            return Err(invalid("pairwise route has trailing bytes"));
        }
        let record = Self {
            relationship_id,
            generation,
            peer,
            pairwise_peer,
            service_nickname,
            hsid,
            onion_address,
            continuity_pin,
            created_at,
            state,
            binding_signature,
        };
        record.check_structure()?;
        Ok(record)
    }
}

impl fmt::Debug for PairwiseRouteRecord {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PairwiseRouteRecord")
            .field("relationship_id", &self.relationship_id)
            .field("generation", &self.generation)
            .field("peer", &self.peer)
            .field("pairwise_peer", &self.pairwise_peer)
            .field("service_nickname", &self.service_nickname)
            .field("hsid", &"<redacted>")
            .field("onion_address", &self.onion_address)
            .field("continuity_pin", &self.continuity_pin.is_some())
            .field("created_at", &self.created_at)
            .field("state", &self.state)
            .field("binding_signature", &"<redacted>")
            .finish_non_exhaustive()
    }
}

impl PairwiseRouteRecord {
    fn check_structure(&self) -> Result<(), IdentityError> {
        if self.generation == 0 {
            return Err(invalid("pairwise route generation starts at one"));
        }
        validate_service_nickname(&self.service_nickname)?;
        validate_onion_address(&self.onion_address)?;
        Ok(())
    }
}

/// Recipient-specific attestation for one pairwise transport endpoint.
///
/// The sender's global PeerId and public root are deliberately omitted. The
/// receiver selects the already verified contact record from the encrypted
/// authenticated channel and verifies both signatures against that record.
/// The signed recipient prevents forwarding this offer to a different contact.
#[derive(Clone, PartialEq, Eq)]
pub struct PairwiseEndpointAnnouncement {
    recipient: PeerId,
    generation: u64,
    pairwise_peer: PeerId,
    pq_application_key: [u8; PQ_PUBLIC_KEY_BYTES],
    address: Option<String>,
    issued_at: u64,
    classical_signature: Vec<u8>,
    pq_signature: Vec<u8>,
}

impl PairwiseEndpointAnnouncement {
    pub fn is_frame(bytes: &[u8]) -> bool {
        bytes.starts_with(PAIRWISE_ENDPOINT_ANNOUNCEMENT_MAGIC)
    }

    /// Create an endpoint offer for exactly the contact to which this local
    /// pairwise credential is bound. Signatures use the account's certified
    /// application keys; the offer itself carries no global identity proof.
    pub fn new(
        root: &Identity,
        credential: &PairwiseIdentityRecord,
        address: Option<String>,
        now: u64,
    ) -> Result<Self, IdentityError> {
        credential.validate_active_at(now)?;
        if credential.peer() == root.peer_id() {
            return Err(invalid("cannot announce a pairwise endpoint to yourself"));
        }
        if credential.pairwise_peer() == root.peer_id() {
            return Err(invalid(
                "pairwise endpoint reuses the global transport identity",
            ));
        }
        if let Some(address) = address.as_deref() {
            validate_remote_address(address)?;
        }
        let pq_application_key: [u8; PQ_PUBLIC_KEY_BYTES] = credential
            .identity()
            .pq_role_public_bytes(IdentityRole::Application)?
            .try_into()
            .map_err(|_| invalid("pairwise PQ application key has an invalid length"))?;
        let mut announcement = Self {
            recipient: credential.peer(),
            generation: credential.generation(),
            pairwise_peer: credential.pairwise_peer(),
            pq_application_key,
            address,
            issued_at: now,
            classical_signature: Vec::new(),
            pq_signature: Vec::new(),
        };
        let payload = announcement.signing_bytes()?;
        announcement.classical_signature =
            root.sign_with_role(IdentityRole::Application, &payload)?;
        announcement.pq_signature = root.pq_sign_with_role(IdentityRole::Application, &payload)?;
        Ok(announcement)
    }

    pub fn recipient(&self) -> PeerId {
        self.recipient
    }

    pub fn generation(&self) -> u64 {
        self.generation
    }

    pub fn pairwise_peer(&self) -> PeerId {
        self.pairwise_peer
    }

    pub fn pq_application_key(&self) -> &[u8; PQ_PUBLIC_KEY_BYTES] {
        &self.pq_application_key
    }

    pub fn address(&self) -> Option<&str> {
        self.address.as_deref()
    }

    pub fn issued_at(&self) -> u64 {
        self.issued_at
    }

    fn signing_bytes(&self) -> Result<Vec<u8>, IdentityError> {
        if self.generation == 0 {
            return Err(invalid("pairwise endpoint generation starts at one"));
        }
        if self.pq_application_key.iter().all(|byte| *byte == 0) {
            return Err(invalid("pairwise PQ application key is invalid"));
        }
        if self.pairwise_peer == self.recipient {
            return Err(invalid(
                "pairwise endpoint must not expose the global contact PeerId",
            ));
        }
        let mut bytes = Vec::with_capacity(
            PAIRWISE_ENDPOINT_ANNOUNCEMENT_DOMAIN.len()
                + 8
                + 16
                + PQ_PUBLIC_KEY_BYTES
                + MAX_REMOTE_ADDRESS_BYTES,
        );
        bytes.extend_from_slice(PAIRWISE_ENDPOINT_ANNOUNCEMENT_DOMAIN);
        bytes.extend_from_slice(&self.generation.to_le_bytes());
        bytes.extend_from_slice(&self.issued_at.to_le_bytes());
        write_raw_string(&mut bytes, &self.recipient.to_bytes())?;
        write_raw_string(&mut bytes, &self.pairwise_peer.to_bytes())?;
        bytes.extend_from_slice(&self.pq_application_key);
        match self.address.as_deref() {
            Some(address) => {
                validate_remote_address(address)?;
                bytes.push(1);
                write_string(&mut bytes, address)?;
            }
            None => bytes.push(0),
        }
        Ok(bytes)
    }

    /// Check recipient, freshness, the previously verified trust anchor, and
    /// classical plus ML-DSA application signatures. A valid signature alone
    /// never promotes contact trust.
    pub fn verify_for_contact(
        &self,
        contact: &TrustedContactRecord,
        expected_recipient: &PeerId,
        now: u64,
    ) -> Result<(), IdentityError> {
        if contact.state() != ContactTrustState::Verified {
            return Err(invalid(
                "pairwise endpoint signer is not a verified contact",
            ));
        }
        if self.recipient != *expected_recipient || self.recipient == contact.peer() {
            return Err(invalid(
                "pairwise endpoint announcement targets another contact",
            ));
        }
        if self.pairwise_peer == contact.peer() || self.generation == 0 {
            return Err(invalid(
                "pairwise endpoint announcement has invalid identity fields",
            ));
        }
        if self.issued_at > now
            || now.saturating_sub(self.issued_at) > DEFAULT_CERT_VALIDITY_SECONDS
        {
            return Err(invalid(
                "pairwise endpoint announcement is outside its validity window",
            ));
        }
        if self.pq_application_key.iter().all(|byte| *byte == 0) {
            return Err(invalid("pairwise endpoint PQ pin is invalid"));
        }
        if let Some(address) = self.address.as_deref() {
            validate_remote_address(address)?;
        }

        // Recheck the persisted proof against the verified root and PQ pin;
        // then use those certified public role keys for this offer.
        evaluate_contact_proof(contact, contact.classical_proof(), contact.pq_proof(), now)?;
        let payload = self.signing_bytes()?;
        verify_application_signature(
            contact.classical_proof(),
            IdentityRole::Application,
            &contact.peer(),
            &payload,
            &self.classical_signature,
            now,
        )?;
        let verified_pq_key = verify_pq_application_signature(
            contact.pq_proof(),
            IdentityRole::Application,
            &contact.peer(),
            &payload,
            &self.pq_signature,
            now,
        )?;
        if contact.pinned_pq_application_key() != Some(verified_pq_key.as_slice()) {
            return Err(invalid(
                "pairwise endpoint signer PQ key is not the verified pin",
            ));
        }
        Ok(())
    }

    /// Strict binary encoding for delivery inside the authenticated,
    /// recipient-specific channel.
    pub fn to_bytes(&self) -> Result<Vec<u8>, IdentityError> {
        self.signing_bytes()?;
        if self.classical_signature.len() != SIGNATURE_BYTES
            || self.pq_signature.len() != crate::PQ_SIGNATURE_BYTES
        {
            return Err(invalid("pairwise endpoint signatures have invalid lengths"));
        }
        let mut out = Vec::with_capacity(PAIRWISE_ENDPOINT_ANNOUNCEMENT_MAGIC.len() + 3400);
        out.extend_from_slice(PAIRWISE_ENDPOINT_ANNOUNCEMENT_MAGIC);
        out.push(ENDPOINT_ANNOUNCEMENT_VERSION);
        out.extend_from_slice(&self.generation.to_le_bytes());
        out.extend_from_slice(&self.issued_at.to_le_bytes());
        write_raw_string(&mut out, &self.recipient.to_bytes())?;
        write_raw_string(&mut out, &self.pairwise_peer.to_bytes())?;
        out.extend_from_slice(&self.pq_application_key);
        match self.address.as_deref() {
            Some(address) => {
                out.push(1);
                write_string(&mut out, address)?;
            }
            None => out.push(0),
        }
        out.extend_from_slice(&(self.classical_signature.len() as u16).to_le_bytes());
        out.extend_from_slice(&self.classical_signature);
        out.extend_from_slice(&(self.pq_signature.len() as u16).to_le_bytes());
        out.extend_from_slice(&self.pq_signature);
        if out.len() > MAX_PAIRWISE_ENDPOINT_ANNOUNCEMENT_BYTES {
            return Err(invalid("pairwise endpoint announcement exceeds its bound"));
        }
        Ok(out)
    }

    pub fn from_bytes(bytes: &[u8]) -> Result<Self, IdentityError> {
        if bytes.is_empty() || bytes.len() > MAX_PAIRWISE_ENDPOINT_ANNOUNCEMENT_BYTES {
            return Err(invalid(
                "pairwise endpoint announcement has an invalid length",
            ));
        }
        if !bytes.starts_with(PAIRWISE_ENDPOINT_ANNOUNCEMENT_MAGIC) {
            return Err(invalid(
                "pairwise endpoint announcement has the wrong magic",
            ));
        }
        let mut cursor = PAIRWISE_ENDPOINT_ANNOUNCEMENT_MAGIC.len();
        if read_fixed(bytes, &mut cursor, 1, "version")?[0] != ENDPOINT_ANNOUNCEMENT_VERSION {
            return Err(invalid(
                "unsupported pairwise endpoint announcement version",
            ));
        }
        let generation = read_u64(bytes, &mut cursor)?;
        let issued_at = read_u64(bytes, &mut cursor)?;
        let recipient = read_peer(bytes, &mut cursor)?;
        let pairwise_peer = read_peer(bytes, &mut cursor)?;
        let pq_application_key = read_fixed(
            bytes,
            &mut cursor,
            PQ_PUBLIC_KEY_BYTES,
            "pairwise PQ application key",
        )?
        .try_into()
        .expect("fixed PQ public key length");
        let address_flag = read_fixed(bytes, &mut cursor, 1, "address flag")?[0];
        let address = match address_flag {
            0 => None,
            1 => Some(read_string(bytes, &mut cursor, "remote address")?),
            _ => return Err(invalid("invalid pairwise endpoint address flag")),
        };
        let classical_signature = read_signature(bytes, &mut cursor, SIGNATURE_BYTES)?;
        let pq_signature = read_signature(bytes, &mut cursor, crate::PQ_SIGNATURE_BYTES)?;
        if cursor != bytes.len() {
            return Err(invalid("pairwise endpoint announcement has trailing bytes"));
        }
        let announcement = Self {
            recipient,
            generation,
            pairwise_peer,
            pq_application_key,
            address,
            issued_at,
            classical_signature,
            pq_signature,
        };
        announcement.signing_bytes()?;
        Ok(announcement)
    }
}

impl fmt::Debug for PairwiseEndpointAnnouncement {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PairwiseEndpointAnnouncement")
            .field("recipient", &self.recipient)
            .field("generation", &self.generation)
            .field("pairwise_peer", &self.pairwise_peer)
            .field("pq_application_key", &"<redacted>")
            .field("address", &self.address)
            .field("issued_at", &self.issued_at)
            .field("signatures", &"<redacted>")
            .finish_non_exhaustive()
    }
}

fn read_signature(
    bytes: &[u8],
    cursor: &mut usize,
    expected: usize,
) -> Result<Vec<u8>, IdentityError> {
    let len = u16::from_le_bytes(
        read_fixed(bytes, cursor, 2, "signature length")?
            .try_into()
            .expect("fixed signature length"),
    ) as usize;
    if len != expected {
        return Err(invalid("pairwise endpoint signature has an invalid length"));
    }
    Ok(read_fixed(bytes, cursor, len, "signature")?.to_vec())
}

fn invalid(message: &str) -> IdentityError {
    IdentityError::InvalidPairwiseIdentity(message.to_owned())
}

fn write_string(bytes: &mut Vec<u8>, value: &str) -> Result<(), IdentityError> {
    if value.len() > u16::MAX as usize {
        return Err(invalid("pairwise route string is too long"));
    }
    bytes.extend_from_slice(&(value.len() as u16).to_le_bytes());
    bytes.extend_from_slice(value.as_bytes());
    Ok(())
}

fn write_raw_string(bytes: &mut Vec<u8>, value: &[u8]) -> Result<(), IdentityError> {
    if value.len() > u16::MAX as usize {
        return Err(invalid("pairwise route field is too long"));
    }
    bytes.extend_from_slice(&(value.len() as u16).to_le_bytes());
    bytes.extend_from_slice(value);
    Ok(())
}

fn read_u64(bytes: &[u8], cursor: &mut usize) -> Result<u64, IdentityError> {
    let value = read_fixed(bytes, cursor, 8, "u64")?;
    Ok(u64::from_le_bytes(
        value.try_into().expect("fixed u64 length"),
    ))
}

fn read_fixed<'a>(
    bytes: &'a [u8],
    cursor: &mut usize,
    len: usize,
    label: &str,
) -> Result<&'a [u8], IdentityError> {
    let value = bytes
        .get(*cursor..*cursor + len)
        .ok_or_else(|| invalid(&format!("truncated pairwise route {label}")))?;
    *cursor += len;
    Ok(value)
}

fn read_string(bytes: &[u8], cursor: &mut usize, label: &str) -> Result<String, IdentityError> {
    let len = u16::from_le_bytes(
        read_fixed(bytes, cursor, 2, "string length")?
            .try_into()
            .expect("fixed string length"),
    ) as usize;
    let value = read_fixed(bytes, cursor, len, label)?;
    String::from_utf8(value.to_vec()).map_err(|_| invalid("pairwise route string is not UTF-8"))
}

fn read_peer(bytes: &[u8], cursor: &mut usize) -> Result<PeerId, IdentityError> {
    let len = u16::from_le_bytes(
        read_fixed(bytes, cursor, 2, "peer id length")?
            .try_into()
            .expect("fixed peer id length"),
    ) as usize;
    let raw = read_fixed(bytes, cursor, len, "peer id")?;
    PeerId::from_bytes(raw).map_err(|_| invalid("pairwise route peer id is invalid"))
}

fn sign_binding(
    record: &PairwiseRouteRecord,
    credential: &PairwiseIdentityRecord,
) -> Result<[u8; SIGNATURE_BYTES], IdentityError> {
    let signature = credential
        .identity()
        .sign_with_role(IdentityRole::Application, &record.binding_bytes()?)?;
    signature
        .try_into()
        .map_err(|_| invalid("pairwise route binding signature has an unexpected length"))
}

fn validate_service_nickname(value: &str) -> Result<(), IdentityError> {
    if value.is_empty()
        || value.len() > MAX_SERVICE_NICKNAME_BYTES
        || !value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-' || byte == b'_')
    {
        return Err(invalid("invalid pairwise route service nickname"));
    }
    Ok(())
}

fn validate_onion_address(value: &str) -> Result<(), IdentityError> {
    if value.len() != 62 || value.len() > MAX_ONION_ADDRESS_BYTES {
        return Err(invalid("invalid pairwise route onion address"));
    }
    let (address, suffix) = value.split_at(56);
    if suffix != ".onion"
        || !address
            .bytes()
            .all(|byte| byte.is_ascii_lowercase() || (b'2'..=b'7').contains(&byte))
    {
        return Err(invalid("invalid pairwise route onion address"));
    }
    Ok(())
}

/// Signed local binding between an active pairwise relationship and a remote
/// endpoint previously authenticated by the verified contact's root keys.
///
/// The binding is signed by the local pairwise `Application` role so storage
/// tampering or cross-relationship relocation fails closed. `remote_generation`
/// is the generation from that contact's recipient-scoped announcement.
#[derive(Clone, PartialEq, Eq)]
pub struct PairwiseRemotePeerRecord {
    relationship_id: PairwiseRelationshipId,
    /// Local credential generation this binding was accepted under.
    generation: u64,
    /// Remote sender generation from the root-authenticated announcement.
    remote_generation: u64,
    logical_peer: PeerId,
    remote_transport_peer: PeerId,
    remote_pq_application_key: Option<[u8; PQ_PUBLIC_KEY_BYTES]>,
    remote_address: Option<String>,
    updated_at: u64,
    binding_signature: [u8; SIGNATURE_BYTES],
}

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
