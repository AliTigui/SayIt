//! Signed metadata for one relationship-scoped onion route.
//!
//! This module does not construct a Tor service or publish a descriptor. It
//! records an Arti-generated service identity and binds it to one already
//! derived pairwise credential. The binding signature is made by that pairwise
//! identity's `Application` role, so the global account root and global
//! `PeerId` are never substituted for the relationship credential.

use std::fmt;

use libp2p_identity::PeerId;

use crate::{IdentityError, IdentityRole, PairwiseIdentityRecord, PairwiseRelationshipId};

/// Signature domain for a pairwise onion-route binding.
pub const PAIRWISE_ROUTE_BINDING_DOMAIN: &[u8] = b"p2p-messenger/pairwise/route-binding/v1";
/// Upper bound for one encoded pairwise route record.
pub const MAX_PAIRWISE_ROUTE_RECORD_BYTES: usize = 16 * 1024;

const RECORD_MAGIC: &[u8] = b"P2PMSGR-PAIRWISE-ROUTE";
const RECORD_VERSION: u8 = 1;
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
}
