//! Pairwise pseudonymous identities owned by the local root identity.
//!
//! This module does not invent a primitive. It uses HKDF-SHA256 to derive
//! independent Ed25519 and ML-DSA-65 key material from the local root secret,
//! then reuses the existing certificate/proof machinery with a derived root.
//! Each relationship therefore receives a different public root and PeerId.
//! The global account root and transport PeerId are never included in a
//! pairwise proof or record.
//!
//! The layer is deliberately identity-local. It does not change libp2p
//! transport authentication, MLS membership, SAS verification, or onion
//! routing by itself; those integrations are tracked as later phases.

use std::fmt;

use libp2p_identity::PeerId;
use sha2::{Digest, Sha256};

use crate::{Identity, IdentityError, IdentityRole, MAX_IDENTITY_BUNDLE_BYTES, unix_time_seconds};

/// HKDF context domain for one pairwise identity derivation.
pub const PAIRWISE_CONTEXT_DOMAIN: &[u8] = b"p2p-messenger/pairwise/context/v1";
/// Signature domain for the self-contained pairwise binding proof.
pub const PAIRWISE_BINDING_DOMAIN: &[u8] = b"p2p-messenger/pairwise/binding/v1";
/// Upper bound for one encoded pairwise identity record.
pub const MAX_PAIRWISE_IDENTITY_RECORD_BYTES: usize = 128 * 1024;

const RECORD_MAGIC: &[u8] = b"P2PMSGR-PAIRWISE-IDENTITY";
const RECORD_VERSION: u8 = 1;
const RELATIONSHIP_ID_BYTES: usize = 16;
const SIGNATURE_BYTES: usize = 64;
const HASH_BYTES: usize = 32;

/// A local, random relationship handle. It is used only as HKDF context and as
/// an authenticated record field; it is not a routable address.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct PairwiseRelationshipId([u8; RELATIONSHIP_ID_BYTES]);

impl PairwiseRelationshipId {
    /// Generate a fresh relationship id from the OS randomness source.
    pub fn generate() -> Result<Self, IdentityError> {
        let mut bytes = [0u8; RELATIONSHIP_ID_BYTES];
        getrandom::fill(&mut bytes).map_err(|_| IdentityError::Randomness)?;
        Ok(Self(bytes))
    }

    /// Parse a fixed-size relationship id.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, IdentityError> {
        let bytes: [u8; RELATIONSHIP_ID_BYTES] = bytes.try_into().map_err(|_| {
            IdentityError::InvalidPairwiseIdentity(
                "relationship id has the wrong length".to_owned(),
            )
        })?;
        Ok(Self(bytes))
    }

    pub fn as_bytes(&self) -> &[u8; RELATIONSHIP_ID_BYTES] {
        &self.0
    }

    fn hex(&self) -> String {
        self.0
            .iter()
            .take(4)
            .map(|byte| format!("{byte:02x}"))
            .collect::<Vec<_>>()
            .join("")
    }
}

impl fmt::Debug for PairwiseRelationshipId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("PairwiseRelationshipId(")?;
        f.write_str(&self.hex())?;
        f.write_str(")")
    }
}

/// Lifecycle state of one pairwise credential.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum PairwiseIdentityState {
    Active = 0,
    Superseded = 1,
    Revoked = 2,
}

impl PairwiseIdentityState {
    fn from_code(code: u8) -> Result<Self, IdentityError> {
        match code {
            0 => Ok(Self::Active),
            1 => Ok(Self::Superseded),
            2 => Ok(Self::Revoked),
            _ => Err(IdentityError::InvalidPairwiseIdentity(
                "unknown pairwise identity state".to_owned(),
            )),
        }
    }

    /// Honest description that never implies anonymity or transport privacy.
    pub fn description(self) -> &'static str {
        match self {
            Self::Active => "Active pairwise credential",
            Self::Superseded => "Superseded by a newer generation",
            Self::Revoked => "Revoked; do not authenticate",
        }
    }
}

/// A signed, encrypted-at-rest pairwise identity record.
///
/// The public root, transport identity, and role keys inside `identity` are all
/// relationship-specific. The record's binding signature is made by the
/// pairwise `Application` role and covers the relationship id, peer binding,
/// generation, state, and exact encoded private bundle digest.
#[derive(Clone)]
pub struct PairwiseIdentityRecord {
    relationship_id: PairwiseRelationshipId,
    peer: PeerId,
    generation: u64,
    issued_at: u64,
    state: PairwiseIdentityState,
    identity: Identity,
    binding_signature: [u8; SIGNATURE_BYTES],
}

impl PairwiseIdentityRecord {
    /// Derive a fresh pairwise credential for one peer and generate a new
    /// relationship id. This never modifies the global identity.
    pub fn new_random(root: &Identity, peer: PeerId, now: u64) -> Result<Self, IdentityError> {
        Self::derive(root, peer, PairwiseRelationshipId::generate()?, 1, now)
    }

    /// Derive or re-derive one generation of a pairwise credential.
    pub fn derive(
        root: &Identity,
        peer: PeerId,
        relationship_id: PairwiseRelationshipId,
        generation: u64,
        now: u64,
    ) -> Result<Self, IdentityError> {
        if peer == root.peer_id() {
            return Err(IdentityError::InvalidPairwiseIdentity(
                "cannot derive a pairwise identity for the local root".to_owned(),
            ));
        }
        let identity = root.derive_pairwise(&relationship_id, generation, now)?;
        let record = Self {
            relationship_id,
            peer,
            generation,
            issued_at: now,
            state: PairwiseIdentityState::Active,
            identity,
            binding_signature: [0u8; SIGNATURE_BYTES],
        };
        let binding_signature = sign_binding(&record)?;
        Ok(Self {
            binding_signature,
            ..record
        })
    }

    /// Explicitly rotate to the next generation. The relationship id is
    /// retained so a contact can recognize the successor without learning the
    /// root identity. Revoked credentials cannot be rotated in place.
    pub fn rotate(&self, root: &Identity, now: u64) -> Result<Self, IdentityError> {
        if self.state != PairwiseIdentityState::Active {
            return Err(IdentityError::PairwiseRevoked);
        }
        Self::derive(
            root,
            self.peer,
            self.relationship_id,
            self.generation.checked_add(1).ok_or_else(|| {
                IdentityError::InvalidPairwiseIdentity("pairwise generation overflow".to_owned())
            })?,
            now,
        )
    }

    /// Mark this generation revoked. The state transition is signed by the
    /// pairwise `Application` role so a vault row cannot be downgraded without
    /// the pairwise private key. The record remains inspectable, but active
    /// authentication must fail.
    pub fn revoke(mut self) -> Result<Self, IdentityError> {
        self.state = PairwiseIdentityState::Revoked;
        self.binding_signature = sign_binding(&self)?;
        Ok(self)
    }

    /// Mark this generation superseded. This is used only by an explicit
    /// migration path and never happens automatically.
    pub fn supersede(mut self) -> Result<Self, IdentityError> {
        self.state = PairwiseIdentityState::Superseded;
        self.binding_signature = sign_binding(&self)?;
        Ok(self)
    }

    pub fn relationship_id(&self) -> &PairwiseRelationshipId {
        &self.relationship_id
    }

    pub fn peer(&self) -> PeerId {
        self.peer
    }

    pub fn pairwise_peer(&self) -> PeerId {
        self.identity.peer_id()
    }

    pub fn generation(&self) -> u64 {
        self.generation
    }

    pub fn issued_at(&self) -> u64 {
        self.issued_at
    }

    pub fn state(&self) -> PairwiseIdentityState {
        self.state
    }

    pub fn identity(&self) -> &Identity {
        &self.identity
    }

    /// Exact bytes covered by the pairwise application-role signature.
    pub fn binding_bytes(&self) -> Result<Vec<u8>, IdentityError> {
        let bundle = self.identity.export_bundle_bytes()?;
        let digest = Sha256::digest(&bundle[..]);
        let mut bytes = Vec::with_capacity(
            PAIRWISE_BINDING_DOMAIN.len() + RELATIONSHIP_ID_BYTES + 8 + 8 + 1 + 32 + HASH_BYTES,
        );
        bytes.extend_from_slice(PAIRWISE_BINDING_DOMAIN);
        bytes.extend_from_slice(self.relationship_id.as_bytes());
        bytes.extend_from_slice(&self.peer.to_bytes());
        bytes.extend_from_slice(&self.generation.to_le_bytes());
        bytes.extend_from_slice(&self.issued_at.to_le_bytes());
        bytes.push(self.state as u8);
        bytes.extend_from_slice(&self.identity.peer_id().to_bytes());
        bytes.extend_from_slice(&digest);
        Ok(bytes)
    }

    /// Validate structure, proof chain, time window, and binding signature.
    pub fn validate_at(&self, now: u64) -> Result<(), IdentityError> {
        if self.generation == 0 {
            return Err(IdentityError::InvalidPairwiseIdentity(
                "pairwise generation starts at one".to_owned(),
            ));
        }
        if self.issued_at > now {
            return Err(IdentityError::InvalidPairwiseIdentity(
                "pairwise identity is not yet valid".to_owned(),
            ));
        }
        self.identity.validate_certificates_at(now)?;
        if !self.identity.verify_with_role(
            IdentityRole::Application,
            &self.binding_bytes()?,
            &self.binding_signature,
        )? {
            return Err(IdentityError::InvalidSignature);
        }
        Ok(())
    }

    /// Validate that this exact credential may authenticate at `now`.
    pub fn validate_active_at(&self, now: u64) -> Result<(), IdentityError> {
        self.validate_at(now)?;
        match self.state {
            PairwiseIdentityState::Active => Ok(()),
            PairwiseIdentityState::Superseded => Err(IdentityError::PairwiseDowngrade),
            PairwiseIdentityState::Revoked => Err(IdentityError::PairwiseRevoked),
        }
    }

    /// Reject a stale or downgraded generation before any signature check.
    pub fn check_generation(&self, observed: u64) -> Result<(), IdentityError> {
        if observed < self.generation || observed == 0 {
            Err(IdentityError::PairwiseDowngrade)
        } else {
            Ok(())
        }
    }

    /// Encode the authenticated record. It is public-safe only in the sense
    /// that it contains no global root secret; it still carries private pairwise
    /// keys and must be stored only through the encrypted vault.
    pub fn to_bytes(&self) -> Result<Vec<u8>, IdentityError> {
        self.validate_at(unix_time_seconds())?;
        let bundle = self.identity.export_bundle_bytes()?;
        if bundle.len() > MAX_IDENTITY_BUNDLE_BYTES || bundle.len() > u32::MAX as usize {
            return Err(IdentityError::InvalidPairwiseIdentity(
                "pairwise bundle is too large".to_owned(),
            ));
        }
        let peer = self.peer.to_bytes();
        let mut out = Vec::with_capacity(
            RECORD_MAGIC.len()
                + 1
                + 1
                + 8
                + 8
                + RELATIONSHIP_ID_BYTES
                + 2
                + peer.len()
                + 64
                + 4
                + bundle.len(),
        );
        out.extend_from_slice(RECORD_MAGIC);
        out.push(RECORD_VERSION);
        out.push(self.state as u8);
        out.extend_from_slice(&self.generation.to_le_bytes());
        out.extend_from_slice(&self.issued_at.to_le_bytes());
        out.extend_from_slice(self.relationship_id.as_bytes());
        out.extend_from_slice(&(peer.len() as u16).to_le_bytes());
        out.extend_from_slice(&peer);
        out.extend_from_slice(&self.binding_signature);
        out.extend_from_slice(&(bundle.len() as u32).to_le_bytes());
        out.extend_from_slice(bundle.as_ref());
        if out.len() > MAX_PAIRWISE_IDENTITY_RECORD_BYTES {
            return Err(IdentityError::InvalidPairwiseIdentity(
                "pairwise record exceeds storage bound".to_owned(),
            ));
        }
        Ok(out)
    }

    /// Decode a record with strict bounds and no trailing-byte tolerance.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, IdentityError> {
        if bytes.is_empty() || bytes.len() > MAX_PAIRWISE_IDENTITY_RECORD_BYTES {
            return Err(IdentityError::InvalidPairwiseIdentity(
                "pairwise record has an invalid length".to_owned(),
            ));
        }
        let header = RECORD_MAGIC.len() + 1 + 1 + 8 + 8 + RELATIONSHIP_ID_BYTES + 2;
        if bytes.len() < header + SIGNATURE_BYTES + 4 {
            return Err(IdentityError::InvalidPairwiseIdentity(
                "pairwise record is truncated".to_owned(),
            ));
        }
        if !bytes.starts_with(RECORD_MAGIC) {
            return Err(IdentityError::InvalidPairwiseIdentity(
                "pairwise record has the wrong magic".to_owned(),
            ));
        }
        let mut cursor = RECORD_MAGIC.len();
        if bytes[cursor] != RECORD_VERSION {
            return Err(IdentityError::InvalidPairwiseIdentity(
                "unsupported pairwise record version".to_owned(),
            ));
        }
        cursor += 1;
        let state = PairwiseIdentityState::from_code(bytes[cursor])?;
        cursor += 1;
        let generation = read_u64(bytes, &mut cursor)?;
        let issued_at = read_u64(bytes, &mut cursor)?;
        let relationship_id = PairwiseRelationshipId::from_bytes(
            bytes
                .get(cursor..cursor + RELATIONSHIP_ID_BYTES)
                .ok_or_else(|| {
                    IdentityError::InvalidPairwiseIdentity("truncated relationship id".to_owned())
                })?,
        )?;
        cursor += RELATIONSHIP_ID_BYTES;
        let peer_len = u16::from_le_bytes(
            bytes[cursor..cursor + 2]
                .try_into()
                .expect("fixed peer length slice"),
        ) as usize;
        cursor += 2;
        if peer_len == 0 || peer_len > 128 {
            return Err(IdentityError::InvalidPairwiseIdentity(
                "invalid peer id length".to_owned(),
            ));
        }
        let peer_bytes = bytes.get(cursor..cursor + peer_len).ok_or_else(|| {
            IdentityError::InvalidPairwiseIdentity("truncated peer id".to_owned())
        })?;
        let peer = PeerId::from_bytes(peer_bytes).map_err(|_| {
            IdentityError::InvalidPairwiseIdentity("pairwise peer id is invalid".to_owned())
        })?;
        cursor += peer_len;
        let mut binding_signature = [0u8; SIGNATURE_BYTES];
        binding_signature.copy_from_slice(bytes.get(cursor..cursor + SIGNATURE_BYTES).ok_or_else(
            || IdentityError::InvalidPairwiseIdentity("truncated binding signature".to_owned()),
        )?);
        cursor += SIGNATURE_BYTES;
        let bundle_len = u32::from_le_bytes(
            bytes
                .get(cursor..cursor + 4)
                .ok_or_else(|| {
                    IdentityError::InvalidPairwiseIdentity("truncated bundle length".to_owned())
                })?
                .try_into()
                .expect("fixed bundle length slice"),
        ) as usize;
        cursor += 4;
        if bundle_len == 0 || bundle_len > MAX_IDENTITY_BUNDLE_BYTES {
            return Err(IdentityError::InvalidPairwiseIdentity(
                "invalid pairwise bundle length".to_owned(),
            ));
        }
        let bundle_end = cursor.checked_add(bundle_len).ok_or_else(|| {
            IdentityError::InvalidPairwiseIdentity("pairwise record offsets overflow".to_owned())
        })?;
        let bundle = bytes.get(cursor..bundle_end).ok_or_else(|| {
            IdentityError::InvalidPairwiseIdentity("pairwise record is truncated".to_owned())
        })?;
        if bundle_end != bytes.len() {
            return Err(IdentityError::InvalidPairwiseIdentity(
                "pairwise record has trailing bytes".to_owned(),
            ));
        }
        let identity = Identity::import_bundle_bytes(bundle)?;
        let record = Self {
            relationship_id,
            peer,
            generation,
            issued_at,
            state,
            identity,
            binding_signature,
        };
        record.validate_at(unix_time_seconds())?;
        Ok(record)
    }
}

fn sign_binding(record: &PairwiseIdentityRecord) -> Result<[u8; SIGNATURE_BYTES], IdentityError> {
    let signature = record
        .identity
        .sign_with_role(IdentityRole::Application, &record.binding_bytes()?)?;
    signature.try_into().map_err(|_| {
        IdentityError::InvalidPairwiseIdentity(
            "pairwise binding signature has an unexpected length".to_owned(),
        )
    })
}

fn read_u64(bytes: &[u8], cursor: &mut usize) -> Result<u64, IdentityError> {
    let value = bytes
        .get(*cursor..*cursor + 8)
        .ok_or_else(|| IdentityError::InvalidPairwiseIdentity("truncated u64 field".to_owned()))?;
    *cursor += 8;
    Ok(u64::from_le_bytes(
        value.try_into().expect("fixed u64 slice"),
    ))
}

impl fmt::Debug for PairwiseIdentityRecord {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PairwiseIdentityRecord")
            .field("relationship_id", &self.relationship_id)
            .field("peer", &self.peer)
            .field("pairwise_peer", &self.identity.peer_id())
            .field("generation", &self.generation)
            .field("issued_at", &self.issued_at)
            .field("state", &self.state)
            .field("binding_signature", &"<redacted>")
            .finish_non_exhaustive()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{Identity, RootKey};

    fn root() -> Identity {
        Identity::generate().expect("root identity")
    }

    fn to_hex(bytes: &[u8]) -> String {
        bytes.iter().map(|byte| format!("{byte:02x}")).collect()
    }

    #[test]
    fn truncated_bundle_length_is_rejected_without_panic() {
        let peer = Identity::generate()
            .expect("synthetic peer")
            .peer_id()
            .to_bytes();
        let mut frame = RECORD_MAGIC.to_vec();
        frame.extend_from_slice(&[RECORD_VERSION, 0]);
        frame.extend_from_slice(&1u64.to_le_bytes());
        frame.extend_from_slice(&0u64.to_le_bytes());
        frame.extend_from_slice(&[0; RELATIONSHIP_ID_BYTES]);
        frame.extend_from_slice(&(peer.len() as u16).to_le_bytes());
        frame.extend_from_slice(&peer);
        frame.extend_from_slice(&[0; SIGNATURE_BYTES]);
        for missing in 0..4 {
            let mut truncated = frame.clone();
            truncated.extend_from_slice(&[0; 4][..missing]);
            assert!(matches!(PairwiseIdentityRecord::from_bytes(&truncated),
                Err(IdentityError::InvalidPairwiseIdentity(ref message)) if message == "truncated bundle length"));
        }
    }

    #[test]
    fn ten_pairwise_identities_are_mutually_unlinkable() {
        let root = root();
        let peer = Identity::generate().expect("peer").peer_id();
        let now = unix_time_seconds();
        let mut peer_ids = Vec::new();
        let mut roots = Vec::new();
        let mut app_keys = Vec::new();
        let mut pq_apps = Vec::new();

        for index in 0..10u8 {
            let relationship =
                PairwiseRelationshipId::from_bytes(&[index + 1; 16]).expect("relationship id");
            let record = PairwiseIdentityRecord::derive(&root, peer, relationship, 1, now)
                .expect("pairwise identity");
            record.validate_at(now).expect("valid record");
            peer_ids.push(record.pairwise_peer());
            roots.push(record.identity().proof().root().public_key());
            app_keys.push(
                record
                    .identity()
                    .role_public_bytes(IdentityRole::Application)
                    .expect("application key"),
            );
            pq_apps.push(
                record
                    .identity()
                    .pq_role_public_bytes(IdentityRole::Application)
                    .expect("pq application key"),
            );
        }

        fn assert_unique<T: Eq>(values: &[T]) {
            for (index, first) in values.iter().enumerate() {
                assert!(
                    !values.iter().skip(index + 1).any(|other| other == first),
                    "pairwise identities reused a public value"
                );
            }
        }
        assert_unique(&peer_ids);
        assert_unique(&roots);
        assert_unique(&app_keys);
        assert_unique(&pq_apps);
        assert!(!peer_ids.contains(&root.peer_id()));
        assert!(!roots.contains(&root.initial_root()));
        assert_ne!(roots[0], roots[1]);
    }

    #[test]
    fn pairwise_record_does_not_contain_the_global_root_or_proof() {
        let root = root();
        let peer = Identity::generate().expect("peer").peer_id();
        let now = unix_time_seconds();
        let relationship = PairwiseRelationshipId::generate().expect("relationship id");
        let record = PairwiseIdentityRecord::derive(&root, peer, relationship, 1, now)
            .expect("pairwise identity");
        let encoded = record.to_bytes().expect("encoded record");
        let encoded_hex = to_hex(&encoded);
        let global_secret = to_hex(root.root_secret_bytes().expect("root secret").as_ref());
        let global_proof_hex = to_hex(&root.proof().to_bytes());
        let global_fingerprint = root.fingerprint().as_str();

        assert!(!encoded_hex.contains(&global_secret));
        assert!(!encoded_hex.contains(&global_proof_hex));
        assert!(!encoded_hex.contains(global_fingerprint));
        assert_ne!(
            record.identity().proof().root().public_key(),
            root.initial_root()
        );
    }

    #[test]
    fn record_round_trips_and_tampering_fails_closed() {
        let root = root();
        let peer = Identity::generate().expect("peer").peer_id();
        let now = unix_time_seconds();
        let record = PairwiseIdentityRecord::new_random(&root, peer, now).expect("pairwise record");
        let encoded = record.to_bytes().expect("encode");
        let decoded = PairwiseIdentityRecord::from_bytes(&encoded).expect("decode");
        assert_eq!(decoded.relationship_id(), record.relationship_id());
        assert_eq!(decoded.pairwise_peer(), record.pairwise_peer());
        assert_eq!(decoded.generation(), record.generation());

        let mut tampered = encoded.clone();
        let state_index = RECORD_MAGIC.len() + 2;
        tampered[state_index] = PairwiseIdentityState::Revoked as u8;
        assert!(PairwiseIdentityRecord::from_bytes(&tampered).is_err());

        let mut truncated = encoded;
        truncated.pop();
        assert!(PairwiseIdentityRecord::from_bytes(&truncated).is_err());
    }

    #[test]
    fn rotation_advances_generation_and_revocation_blocks_active_use() {
        let root = root();
        let peer = Identity::generate().expect("peer").peer_id();
        let now = unix_time_seconds();
        let first = PairwiseIdentityRecord::new_random(&root, peer, now).expect("first");
        let second = first.rotate(&root, now).expect("rotate");

        assert_eq!(first.relationship_id(), second.relationship_id());
        assert_eq!(second.generation(), first.generation() + 1);
        assert_ne!(first.pairwise_peer(), second.pairwise_peer());
        assert!(first.check_generation(second.generation()).is_ok());
        assert!(second.check_generation(first.generation()).is_err());

        let revoked = second.clone().revoke().expect("revoke");
        assert!(revoked.validate_at(now).is_ok());
        assert!(revoked.validate_active_at(now).is_err());
        assert!(revoked.rotate(&root, now).is_err());
    }

    #[test]
    fn a_record_cannot_be_relocated_to_another_peer_or_relationship() {
        let root = root();
        let peer = Identity::generate().expect("peer").peer_id();
        let other_peer = Identity::generate().expect("other peer").peer_id();
        let now = unix_time_seconds();
        let first = PairwiseIdentityRecord::new_random(&root, peer, now).expect("first");
        let other = PairwiseIdentityRecord::new_random(&root, other_peer, now).expect("other");

        let mut relocated = first.clone();
        relocated.peer = other_peer;
        assert!(relocated.validate_at(now).is_err());

        let mut wrong_relationship = first;
        wrong_relationship.relationship_id = other.relationship_id;
        assert!(wrong_relationship.validate_at(now).is_err());
    }

    #[test]
    fn root_rotation_does_not_invalidate_a_stored_pairwise_credential() {
        let mut root = root();
        let peer = Identity::generate().expect("peer").peer_id();
        let now = unix_time_seconds();
        let record = PairwiseIdentityRecord::new_random(&root, peer, now).expect("pairwise record");
        let encoded = record.to_bytes().expect("encoded record");

        root.rotate_root(RootKey::generate(), now)
            .expect("global root rotation");
        let restored = PairwiseIdentityRecord::from_bytes(&encoded).expect("stored record");
        restored.validate_active_at(now).expect("still active");
        assert_eq!(restored.pairwise_peer(), record.pairwise_peer());
    }
}
