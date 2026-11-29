//! Signed bindings between a Tor v3 onion identity and a libp2p `PeerId`.
//!
//! An onion address proves only that a stream arrived through a particular
//! rendezvous identity. It does not by itself prove which application identity
//! operates that service. This module defines a compact, domain-separated
//! ML-DSA-65 proof signed with the certified `Application` role key already
//! bound to the transport `PeerId` by the PQ identity proof.
//!
//! Verification succeeds only when the signature verifies against the same
//! self-contained PQ proof used by PQ admission, the `PeerId` matches the
//! authenticated transport peer, the raw 32-byte `HsId` matches the observed
//! onion address, and the validity window contains the current time. A valid
//! binding is an endpoint identifier claim, not contact-trust promotion.

use std::fmt;

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use libp2p_identity::PeerId;

use crate::{
    DEFAULT_CERT_VALIDITY_SECONDS, Identity, IdentityError, IdentityRole, PQ_SIGNATURE_BYTES,
    verify_pq_application_signature,
};

const DOMAIN: &[u8] = b"p2p-messenger/onion-binding/v1";
const VERSION: u8 = 1;
const MAGIC: [u8; 4] = *b"ONB1";
pub(crate) const HSID_BYTES: usize = 32;
/// Canonical bound on an encoded onion binding proof. The response transport
/// uses this so its codec cannot silently reject a valid ML-DSA-65 signature.
pub const MAX_ONION_BINDING_BYTES: usize = 4 + 1 + 2 + 128 + HSID_BYTES + 16 + PQ_SIGNATURE_BYTES;

const ROTATION_DOMAIN: &[u8] = b"p2p-messenger/onion-rotation/v1";
const ROTATION_VERSION: u8 = 1;
const ROTATION_MAGIC: [u8; 4] = *b"RTA1";
pub(crate) const NONCE_BYTES: usize = 32;
/// Canonical bound on an encoded rotation proof. It is distinct from
/// `MAX_ONION_BINDING_BYTES` so a rotation can never be parsed as a binding.
pub const MAX_ONION_ROTATION_BYTES: usize =
    4 + 1 + 2 + 128 + 1 + HSID_BYTES + HSID_BYTES + 8 + NONCE_BYTES + 16 + PQ_SIGNATURE_BYTES;

/// A signed claim binding a raw v3 `HsId` to a `PeerId`.
#[derive(Clone, PartialEq, Eq)]
pub struct OnionBindingProof {
    peer: PeerId,
    hsid: [u8; HSID_BYTES],
    issued_at: u64,
    expires_at: u64,
    signature: Vec<u8>,
}

impl fmt::Debug for OnionBindingProof {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("OnionBindingProof")
            .field("peer", &self.peer)
            .field("hsid", &"<redacted>")
            .field("issued_at", &self.issued_at)
            .field("expires_at", &self.expires_at)
            .field("signature", &"<redacted>")
            .finish_non_exhaustive()
    }
}

fn signing_bytes(
    peer: &PeerId,
    hsid: &[u8; HSID_BYTES],
    issued_at: u64,
    expires_at: u64,
) -> Vec<u8> {
    let mut bytes = Vec::with_capacity(DOMAIN.len() + 1 + 128 + HSID_BYTES + 16);
    bytes.extend_from_slice(DOMAIN);
    bytes.push(VERSION);
    bytes.extend_from_slice(&peer.to_bytes());
    bytes.extend_from_slice(hsid);
    bytes.extend_from_slice(&issued_at.to_le_bytes());
    bytes.extend_from_slice(&expires_at.to_le_bytes());
    bytes
}

fn put_len_prefixed(out: &mut Vec<u8>, value: &[u8]) -> Result<(), IdentityError> {
    let len = u16::try_from(value.len()).map_err(|_| {
        IdentityError::InvalidOnionBinding("length exceeds 16-bit field".to_owned())
    })?;
    out.extend_from_slice(&len.to_le_bytes());
    out.extend_from_slice(value);
    Ok(())
}

struct Cursor<'a> {
    bytes: &'a [u8],
    offset: usize,
}

impl<'a> Cursor<'a> {
    fn take_fixed<const N: usize>(&mut self) -> Result<[u8; N], IdentityError> {
        let end = self.offset.checked_add(N).ok_or_else(|| {
            IdentityError::InvalidOnionBinding("integer overflow while decoding".to_owned())
        })?;
        let slice = self.bytes.get(self.offset..end).ok_or_else(|| {
            IdentityError::InvalidOnionBinding("truncated onion binding".to_owned())
        })?;
        self.offset = end;
        let mut out = [0u8; N];
        out.copy_from_slice(slice);
        Ok(out)
    }

    fn take_u64(&mut self) -> Result<u64, IdentityError> {
        Ok(u64::from_le_bytes(self.take_fixed::<8>()?))
    }

    fn take_len_prefixed(&mut self, max: usize) -> Result<&'a [u8], IdentityError> {
        let len = u16::from_le_bytes(self.take_fixed::<2>()?) as usize;
        if len > max {
            return Err(IdentityError::InvalidOnionBinding(
                "length-prefixed field exceeds bound".to_owned(),
            ));
        }
        let end = self.offset.checked_add(len).ok_or_else(|| {
            IdentityError::InvalidOnionBinding("integer overflow while decoding".to_owned())
        })?;
        let slice = self.bytes.get(self.offset..end).ok_or_else(|| {
            IdentityError::InvalidOnionBinding("truncated onion binding field".to_owned())
        })?;
        self.offset = end;
        Ok(slice)
    }

    fn finish(self) -> Result<(), IdentityError> {
        if self.offset != self.bytes.len() {
            return Err(IdentityError::InvalidOnionBinding(
                "trailing bytes in onion binding".to_owned(),
            ));
        }
        Ok(())
    }
}

impl OnionBindingProof {
    /// Sign a canonical raw `HsId` with the certified `Application` role key.
    pub fn sign(
        identity: &Identity,
        hsid: [u8; HSID_BYTES],
        now: u64,
    ) -> Result<Self, IdentityError> {
        let issued_at = now;
        let expires_at = now.saturating_add(DEFAULT_CERT_VALIDITY_SECONDS);
        let peer = identity.peer_id();
        let signature = identity.pq_sign_with_role(
            IdentityRole::Application,
            &signing_bytes(&peer, &hsid, issued_at, expires_at),
        )?;
        Ok(Self {
            peer,
            hsid,
            issued_at,
            expires_at,
            signature,
        })
    }

    /// Strict, bounded encoding for transport transport and local storage.
    pub fn to_bytes(&self) -> Result<Vec<u8>, IdentityError> {
        let mut out = Vec::with_capacity(MAX_ONION_BINDING_BYTES);
        out.extend_from_slice(&MAGIC);
        out.push(VERSION);
        put_len_prefixed(&mut out, &self.peer.to_bytes())?;
        out.extend_from_slice(&self.hsid);
        out.extend_from_slice(&self.issued_at.to_le_bytes());
        out.extend_from_slice(&self.expires_at.to_le_bytes());
        if self.signature.len() != PQ_SIGNATURE_BYTES {
            return Err(IdentityError::InvalidOnionBinding(
                "signature has the wrong length".to_owned(),
            ));
        }
        out.extend_from_slice(&self.signature);
        if out.len() > MAX_ONION_BINDING_BYTES {
            return Err(IdentityError::InvalidOnionBinding(
                "encoded binding exceeds bound".to_owned(),
            ));
        }
        Ok(out)
    }

    /// Strict decoding that rejects truncation, unknown versions, trailing
    /// bytes, malformed PeerIds, and wrong signature lengths.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, IdentityError> {
        if bytes.len() > MAX_ONION_BINDING_BYTES {
            return Err(IdentityError::InvalidOnionBinding(
                "encoded binding exceeds bound".to_owned(),
            ));
        }
        let mut cursor = Cursor { bytes, offset: 0 };
        if cursor.take_fixed::<4>()? != MAGIC {
            return Err(IdentityError::InvalidOnionBinding(
                "bad onion binding magic".to_owned(),
            ));
        }
        if cursor.take_fixed::<1>()?[0] != VERSION {
            return Err(IdentityError::InvalidOnionBinding(
                "unsupported onion binding version".to_owned(),
            ));
        }
        let peer_bytes = cursor.take_len_prefixed(128)?;
        let peer = PeerId::from_bytes(peer_bytes).map_err(|_| {
            IdentityError::InvalidOnionBinding("invalid onion binding PeerId".to_owned())
        })?;
        let hsid = cursor.take_fixed::<HSID_BYTES>()?;
        let issued_at = cursor.take_u64()?;
        let expires_at = cursor.take_u64()?;
        if issued_at > expires_at {
            return Err(IdentityError::InvalidOnionBinding(
                "invalid onion binding validity window".to_owned(),
            ));
        }
        let signature = cursor.take_fixed::<PQ_SIGNATURE_BYTES>()?.to_vec();
        cursor.finish()?;
        Ok(Self {
            peer,
            hsid,
            issued_at,
            expires_at,
            signature,
        })
    }

    /// Verify the binding against a PQ proof already validated for `expected_peer`.
    pub fn verify(
        &self,
        pq_proof: &[u8],
        expected_peer: &PeerId,
        expected_hsid: &[u8; HSID_BYTES],
        now: u64,
    ) -> Result<(), IdentityError> {
        if &self.peer != expected_peer {
            return Err(IdentityError::PeerIdMismatch);
        }
        if &self.hsid != expected_hsid {
            return Err(IdentityError::InvalidOnionBinding(
                "onion binding HsId mismatch".to_owned(),
            ));
        }
        if now < self.issued_at || now > self.expires_at {
            return Err(IdentityError::ExpiredCertificate);
        }
        if self.signature.len() != PQ_SIGNATURE_BYTES {
            return Err(IdentityError::InvalidSignature);
        }
        verify_pq_application_signature(
            pq_proof,
            IdentityRole::Application,
            expected_peer,
            &signing_bytes(&self.peer, &self.hsid, self.issued_at, self.expires_at),
            &self.signature,
            now,
        )?;
        Ok(())
    }

    /// Bound `PeerId` claimed by this proof.
    pub fn peer(&self) -> PeerId {
        self.peer
    }

    /// Raw 32-byte v3 onion identity claimed by this proof.
    pub fn hsid(&self) -> [u8; HSID_BYTES] {
        self.hsid
    }

    /// Signature validity start, in Unix seconds.
    pub fn issued_at(&self) -> u64 {
        self.issued_at
    }

    /// Signature validity end, in Unix seconds.
    pub fn expires_at(&self) -> u64 {
        self.expires_at
    }
}

/// A signed, opt-in migration from one v3 onion identity to the next.
///
/// This proof is a routing-continuity claim signed by the long-term
/// `Application` key. It does not rotate the `PeerId`, promote contact trust,
/// reset a SAS verification time, or claim anonymity. The owning contact store
/// enforces monotonic generations; this type only authenticates one proposal.
#[derive(Clone, PartialEq, Eq)]
pub struct OnionRotationProof {
    peer: PeerId,
    previous_hsid: [u8; HSID_BYTES],
    next_hsid: [u8; HSID_BYTES],
    generation: u64,
    nonce: [u8; NONCE_BYTES],
    issued_at: u64,
    expires_at: u64,
    signature: Vec<u8>,
}

impl fmt::Debug for OnionRotationProof {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("OnionRotationProof")
            .field("peer", &self.peer)
            .field("previous_hsid", &"<redacted>")
            .field("next_hsid", &"<redacted>")
            .field("generation", &self.generation)
            .field("nonce", &"<redacted>")
            .field("issued_at", &self.issued_at)
            .field("expires_at", &self.expires_at)
            .field("signature", &"<redacted>")
            .finish_non_exhaustive()
    }
}

fn rotation_signing_bytes(
    peer: &PeerId,
    previous_hsid: &[u8; HSID_BYTES],
    next_hsid: &[u8; HSID_BYTES],
    generation: u64,
    nonce: &[u8; NONCE_BYTES],
    issued_at: u64,
    expires_at: u64,
) -> Result<Vec<u8>, IdentityError> {
    let peer_bytes = peer.to_bytes();
    let mut bytes = Vec::with_capacity(
        ROTATION_DOMAIN.len() + 1 + 2 + peer_bytes.len() + HSID_BYTES * 2 + NONCE_BYTES + 16,
    );
    bytes.extend_from_slice(ROTATION_DOMAIN);
    bytes.push(ROTATION_VERSION);
    put_len_prefixed(&mut bytes, &peer_bytes)?;
    bytes.extend_from_slice(previous_hsid);
    bytes.extend_from_slice(next_hsid);
    bytes.extend_from_slice(&generation.to_le_bytes());
    bytes.extend_from_slice(nonce);
    bytes.extend_from_slice(&issued_at.to_le_bytes());
    bytes.extend_from_slice(&expires_at.to_le_bytes());
    Ok(bytes)
}

impl OnionRotationProof {
    /// Sign one explicit rotation proposal. A fresh caller-supplied nonce makes
    /// two proposals with the same addresses and generation distinct.
    pub fn sign(
        identity: &Identity,
        previous_hsid: [u8; HSID_BYTES],
        next_hsid: [u8; HSID_BYTES],
        generation: u64,
        nonce: [u8; NONCE_BYTES],
        now: u64,
    ) -> Result<Self, IdentityError> {
        if generation == 0 {
            return Err(IdentityError::InvalidOnionBinding(
                "rotation generation must be positive".to_owned(),
            ));
        }
        if previous_hsid == next_hsid {
            return Err(IdentityError::InvalidOnionBinding(
                "rotation must change the onion identity".to_owned(),
            ));
        }
        let issued_at = now;
        let expires_at = now.saturating_add(DEFAULT_CERT_VALIDITY_SECONDS);
        let peer = identity.peer_id();
        let signature = identity.pq_sign_with_role(
            IdentityRole::Application,
            &rotation_signing_bytes(
                &peer,
                &previous_hsid,
                &next_hsid,
                generation,
                &nonce,
                issued_at,
                expires_at,
            )?,
        )?;
        Ok(Self {
            peer,
            previous_hsid,
            next_hsid,
            generation,
            nonce,
            issued_at,
            expires_at,
            signature,
        })
    }

    /// Strict encoding. Its magic and domain are different from the binding
    /// proof, so the two proof classes cannot be substituted for one another.
    pub fn to_bytes(&self) -> Result<Vec<u8>, IdentityError> {
        if self.generation == 0 || self.previous_hsid == self.next_hsid {
            return Err(IdentityError::InvalidOnionBinding(
                "rotation proof has invalid fields".to_owned(),
            ));
        }
        if self.signature.len() != PQ_SIGNATURE_BYTES {
            return Err(IdentityError::InvalidOnionBinding(
                "rotation signature has the wrong length".to_owned(),
            ));
        }
        let mut out = Vec::with_capacity(MAX_ONION_ROTATION_BYTES);
        out.extend_from_slice(&ROTATION_MAGIC);
        out.push(ROTATION_VERSION);
        put_len_prefixed(&mut out, &self.peer.to_bytes())?;
        out.push(1);
        out.extend_from_slice(&self.previous_hsid);
        out.extend_from_slice(&self.next_hsid);
        out.extend_from_slice(&self.generation.to_le_bytes());
        out.extend_from_slice(&self.nonce);
        out.extend_from_slice(&self.issued_at.to_le_bytes());
        out.extend_from_slice(&self.expires_at.to_le_bytes());
        out.extend_from_slice(&self.signature);
        if out.len() > MAX_ONION_ROTATION_BYTES {
            return Err(IdentityError::InvalidOnionBinding(
                "encoded rotation proof exceeds bound".to_owned(),
            ));
        }
        Ok(out)
    }

    /// Strict decoding that rejects truncation, unknown versions, trailing
    /// bytes, malformed PeerIds, absent previous onion identities, and wrong
    /// signature lengths.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, IdentityError> {
        if bytes.len() > MAX_ONION_ROTATION_BYTES {
            return Err(IdentityError::InvalidOnionBinding(
                "encoded rotation proof exceeds bound".to_owned(),
            ));
        }
        let mut cursor = Cursor { bytes, offset: 0 };
        if cursor.take_fixed::<4>()? != ROTATION_MAGIC {
            return Err(IdentityError::InvalidOnionBinding(
                "bad onion rotation magic".to_owned(),
            ));
        }
        if cursor.take_fixed::<1>()?[0] != ROTATION_VERSION {
            return Err(IdentityError::InvalidOnionBinding(
                "unsupported onion rotation version".to_owned(),
            ));
        }
        let peer_bytes = cursor.take_len_prefixed(128)?;
        let peer = PeerId::from_bytes(peer_bytes).map_err(|_| {
            IdentityError::InvalidOnionBinding("invalid rotation proof PeerId".to_owned())
        })?;
        if cursor.take_fixed::<1>()?[0] != 1 {
            return Err(IdentityError::InvalidOnionBinding(
                "rotation proof has no previous onion identity".to_owned(),
            ));
        }
        let previous_hsid = cursor.take_fixed::<HSID_BYTES>()?;
        let next_hsid = cursor.take_fixed::<HSID_BYTES>()?;
        let generation = cursor.take_u64()?;
        let nonce = cursor.take_fixed::<NONCE_BYTES>()?;
        let issued_at = cursor.take_u64()?;
        let expires_at = cursor.take_u64()?;
        let signature = cursor.take_fixed::<PQ_SIGNATURE_BYTES>()?.to_vec();
        cursor.finish()?;
        if generation == 0 || previous_hsid == next_hsid || issued_at > expires_at {
            return Err(IdentityError::InvalidOnionBinding(
                "rotation proof has invalid fields".to_owned(),
            ));
        }
        Ok(Self {
            peer,
            previous_hsid,
            next_hsid,
            generation,
            nonce,
            issued_at,
            expires_at,
            signature,
        })
    }

    /// Verify the proof against a PQ proof already validated for
    /// `expected_peer`, and require the declared previous onion identity to be
    /// the caller's currently accepted one.
    pub fn verify(
        &self,
        pq_proof: &[u8],
        expected_peer: &PeerId,
        expected_previous_hsid: &[u8; HSID_BYTES],
        now: u64,
    ) -> Result<(), IdentityError> {
        if &self.peer != expected_peer {
            return Err(IdentityError::PeerIdMismatch);
        }
        if &self.previous_hsid != expected_previous_hsid {
            return Err(IdentityError::InvalidOnionBinding(
                "rotation does not continue the accepted onion identity".to_owned(),
            ));
        }
        if self.generation == 0 || self.previous_hsid == self.next_hsid {
            return Err(IdentityError::InvalidOnionBinding(
                "rotation proof has invalid fields".to_owned(),
            ));
        }
        if now < self.issued_at || now > self.expires_at {
            return Err(IdentityError::ExpiredCertificate);
        }
        if self.signature.len() != PQ_SIGNATURE_BYTES {
            return Err(IdentityError::InvalidSignature);
        }
        verify_pq_application_signature(
            pq_proof,
            IdentityRole::Application,
            expected_peer,
            &rotation_signing_bytes(
                &self.peer,
                &self.previous_hsid,
                &self.next_hsid,
                self.generation,
                &self.nonce,
                self.issued_at,
                self.expires_at,
            )?,
            &self.signature,
            now,
        )?;
        Ok(())
    }

    /// Peer that signed the routing migration.
    pub fn peer(&self) -> PeerId {
        self.peer
    }

    /// Onion identity this proposal replaces.
    pub fn previous_hsid(&self) -> [u8; HSID_BYTES] {
        self.previous_hsid
    }

    /// Proposed onion identity.
    pub fn next_hsid(&self) -> [u8; HSID_BYTES] {
        self.next_hsid
    }

    /// Monotonic routing generation claimed by this proposal.
    pub fn generation(&self) -> u64 {
        self.generation
    }

    /// Fresh nonce that distinguishes otherwise identical proposals.
    pub fn nonce(&self) -> [u8; NONCE_BYTES] {
        self.nonce
    }

    /// Signature validity start, in Unix seconds.
    pub fn issued_at(&self) -> u64 {
        self.issued_at
    }

    /// Signature validity end, in Unix seconds.
    pub fn expires_at(&self) -> u64 {
        self.expires_at
    }
}

/// Encode an onion binding proof as bounded, URL-safe text for out-of-band
/// exchange. The text is a public routing claim, not a secret or a SAS input.
pub fn encode_onion_binding_proof(proof: &OnionBindingProof) -> Result<String, IdentityError> {
    let bytes = proof.to_bytes()?;
    Ok(URL_SAFE_NO_PAD.encode(bytes))
}

/// Decode an onion binding proof from bounded, URL-safe text.
pub fn decode_onion_binding_proof(text: &str) -> Result<OnionBindingProof, IdentityError> {
    if text.len() > MAX_ONION_BINDING_BYTES * 2 {
        return Err(IdentityError::InvalidOnionBinding(
            "encoded onion binding is too long".to_owned(),
        ));
    }
    let bytes = URL_SAFE_NO_PAD.decode(text.trim()).map_err(|_| {
        IdentityError::InvalidOnionBinding("encoded onion binding is not valid base64".to_owned())
    })?;
    OnionBindingProof::from_bytes(&bytes)
}

/// Encode an explicit rotation proof as bounded, URL-safe text.
pub fn encode_onion_rotation_proof(proof: &OnionRotationProof) -> Result<String, IdentityError> {
    let bytes = proof.to_bytes()?;
    Ok(URL_SAFE_NO_PAD.encode(bytes))
}

/// Decode an explicit rotation proof from bounded, URL-safe text.
pub fn decode_onion_rotation_proof(text: &str) -> Result<OnionRotationProof, IdentityError> {
    if text.len() > MAX_ONION_ROTATION_BYTES * 2 {
        return Err(IdentityError::InvalidOnionBinding(
            "encoded onion rotation is too long".to_owned(),
        ));
    }
    let bytes = URL_SAFE_NO_PAD.decode(text.trim()).map_err(|_| {
        IdentityError::InvalidOnionBinding("encoded onion rotation is not valid base64".to_owned())
    })?;
    OnionRotationProof::from_bytes(&bytes)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{Identity, unix_time_seconds};

    fn sample_hsid() -> [u8; HSID_BYTES] {
        [7u8; HSID_BYTES]
    }

    #[test]
    fn signed_binding_round_trips_and_verifies() {
        let identity = Identity::generate().expect("identity");
        let hsid = sample_hsid();
        let now = unix_time_seconds();
        let binding = OnionBindingProof::sign(&identity, hsid, now).expect("sign");
        let encoded = binding.to_bytes().expect("encode");
        let decoded = OnionBindingProof::from_bytes(&encoded).expect("decode");
        assert_eq!(decoded, binding);
        decoded
            .verify(&identity.pq_proof_bytes(), &identity.peer_id(), &hsid, now)
            .expect("verify");
    }

    #[test]
    fn binding_rejects_wrong_peer_and_wrong_onion() {
        let identity = Identity::generate().expect("identity");
        let other = Identity::generate().expect("other identity");
        let hsid = sample_hsid();
        let now = unix_time_seconds();
        let binding = OnionBindingProof::sign(&identity, hsid, now).expect("sign");
        assert!(
            binding
                .verify(&identity.pq_proof_bytes(), &other.peer_id(), &hsid, now,)
                .is_err()
        );
        let mut wrong_onion = hsid;
        wrong_onion[0] ^= 1;
        assert!(
            binding
                .verify(
                    &identity.pq_proof_bytes(),
                    &identity.peer_id(),
                    &wrong_onion,
                    now,
                )
                .is_err()
        );
    }

    #[test]
    fn binding_rejects_tampering_and_trailing_bytes() {
        let identity = Identity::generate().expect("identity");
        let now = unix_time_seconds();
        let binding = OnionBindingProof::sign(&identity, sample_hsid(), now).expect("sign");
        let mut encoded = binding.to_bytes().expect("encode");
        let signature_start = encoded.len() - PQ_SIGNATURE_BYTES;
        encoded[signature_start] ^= 1;
        assert!(OnionBindingProof::from_bytes(&encoded).is_ok());
        let decoded = OnionBindingProof::from_bytes(&encoded).expect("decode");
        assert!(
            decoded
                .verify(
                    &identity.pq_proof_bytes(),
                    &identity.peer_id(),
                    &sample_hsid(),
                    now,
                )
                .is_err()
        );

        let mut encoded = binding.to_bytes().expect("encode");
        encoded.push(0);
        assert!(OnionBindingProof::from_bytes(&encoded).is_err());
    }

    #[test]
    fn binding_rejects_expiry() {
        let identity = Identity::generate().expect("identity");
        let now = unix_time_seconds();
        let binding = OnionBindingProof::sign(&identity, sample_hsid(), now).expect("sign");
        assert!(
            binding
                .verify(
                    &identity.pq_proof_bytes(),
                    &identity.peer_id(),
                    &sample_hsid(),
                    binding.expires_at().saturating_add(1),
                )
                .is_err()
        );
    }

    fn sample_rotation() -> (Identity, OnionRotationProof, [u8; HSID_BYTES]) {
        let identity = Identity::generate().expect("identity");
        let previous = [7u8; HSID_BYTES];
        let next = [9u8; HSID_BYTES];
        let nonce = [11u8; NONCE_BYTES];
        let proof =
            OnionRotationProof::sign(&identity, previous, next, 2, nonce, unix_time_seconds())
                .expect("rotation proof");
        (identity, proof, previous)
    }

    #[test]
    fn rotation_proof_round_trips_and_verifies() {
        let (identity, proof, previous) = sample_rotation();
        let encoded = proof.to_bytes().expect("encode");
        let decoded = OnionRotationProof::from_bytes(&encoded).expect("decode");
        assert_eq!(decoded, proof);
        decoded
            .verify(
                &identity.pq_proof_bytes(),
                &identity.peer_id(),
                &previous,
                unix_time_seconds(),
            )
            .expect("verify");
        assert_eq!(decoded.generation(), 2);
        assert_eq!(decoded.previous_hsid(), previous);
        assert_eq!(decoded.next_hsid(), [9u8; HSID_BYTES]);
    }

    #[test]
    fn rotation_proof_rejects_changed_previous_peer_and_window() {
        let (identity, proof, previous) = sample_rotation();
        let other = Identity::generate().expect("other identity");
        let now = unix_time_seconds();
        let mut wrong_previous = previous;
        wrong_previous[0] ^= 1;
        assert!(
            proof
                .verify(
                    &identity.pq_proof_bytes(),
                    &identity.peer_id(),
                    &wrong_previous,
                    now
                )
                .is_err()
        );
        assert!(
            proof
                .verify(&identity.pq_proof_bytes(), &other.peer_id(), &previous, now)
                .is_err()
        );
        assert!(
            proof
                .verify(
                    &identity.pq_proof_bytes(),
                    &identity.peer_id(),
                    &previous,
                    proof.expires_at().saturating_add(1),
                )
                .is_err()
        );
    }

    #[test]
    fn rotation_proof_rejects_tampering_and_trailing_bytes() {
        let (identity, proof, previous) = sample_rotation();
        let mut encoded = proof.to_bytes().expect("encode");
        let signature_start = encoded.len() - PQ_SIGNATURE_BYTES;
        encoded[signature_start] ^= 1;
        let tampered = OnionRotationProof::from_bytes(&encoded).expect("decode");
        assert!(
            tampered
                .verify(
                    &identity.pq_proof_bytes(),
                    &identity.peer_id(),
                    &previous,
                    unix_time_seconds(),
                )
                .is_err()
        );

        let mut encoded = proof.to_bytes().expect("encode");
        encoded.push(0);
        assert!(OnionRotationProof::from_bytes(&encoded).is_err());
    }

    #[test]
    fn rotation_proof_is_not_a_binding_proof() {
        let (_, proof, _) = sample_rotation();
        let encoded = proof.to_bytes().expect("encode");
        assert!(OnionBindingProof::from_bytes(&encoded).is_err());
    }

    #[test]
    fn rotation_proof_rejects_zero_generation_and_same_onion() {
        let identity = Identity::generate().expect("identity");
        let hsid = sample_hsid();
        let nonce = [11u8; NONCE_BYTES];
        assert!(
            OnionRotationProof::sign(&identity, hsid, hsid, 2, nonce, unix_time_seconds()).is_err()
        );
        let proof_result = OnionRotationProof::sign(
            &identity,
            hsid,
            [9u8; HSID_BYTES],
            0,
            nonce,
            unix_time_seconds(),
        );
        if let Ok(proof) = proof_result {
            assert!(proof.to_bytes().is_err());
        }
    }
}
