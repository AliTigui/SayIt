// Persistent, public-only trusted-contact records and mutual verification.
//
// This module does not invent a cryptographic primitive. It uses the existing
// Ed25519 `Application` role signature and ML-DSA-65 `Application` signature
// helpers, the existing signed certificate/proof format, the existing signed
// root-rotation records, and SHA-256 transcript binding. Private keys are
// never encoded into a record or verification payload.
//
// A valid proof only authenticates key possession. Promotion to `Verified`
// additionally requires a mutual transcript whose short authentication string
// is compared out of band by the local user.

use std::fmt;

use base64::Engine;

use base64::engine::general_purpose::URL_SAFE_NO_PAD;

use libp2p_identity::{PeerId, PublicKey};

use sha2::{Digest, Sha256};

use crate::{
    ContactPayload, Fingerprint, Identity, IdentityError, IdentityProof, IdentityRole,
    MAX_IDENTITY_PROOF_BYTES, MAX_PQ_IDENTITY_PROOF_BYTES, PQ_PUBLIC_KEY_BYTES, PQ_SIGNATURE_BYTES,
    certified_pq_role_public_key, peer_id_from_raw_ed25519, verify_application_signature,
    verify_pq_application_signature,
};

/// Version of the trusted-contact record format implemented by this build.
pub const TRUST_RECORD_VERSION: u8 = 1;

/// Version of the mutual verification payloads implemented by this build.
pub const VERIFICATION_VERSION: u8 = 1;

/// Hard cap on one encoded trusted-contact record, including public proofs.
pub const MAX_TRUSTED_CONTACT_RECORD_BYTES: usize = 128 * 1024;

/// Hard cap on one base64-encoded or binary verification payload.
pub const MAX_VERIFICATION_MESSAGE_BYTES: usize = 192 * 1024;

/// Upper bound for an unverified contact display name in characters.
pub const MAX_TRUSTED_NAME_CHARS: usize = 64;

/// Upper bound for a stored transport public key in protobuf form.
const MAX_TRANSPORT_KEY_BYTES: usize = 1024;

/// Acceptable local clock skew for a freshly generated verification payload.
const MAX_VERIFICATION_SKEW_SECS: u64 = 300;

/// Displayed SAS character count (`XXXXX-XXXXX`).
pub const VERIFICATION_SAS_LEN: usize = 11;

/// Fixed number of hexadecimal digits compared after display formatting.
const SAS_HEX_DIGITS: usize = VERIFICATION_SAS_LEN - 1;

const TRUST_MAGIC: &[u8] = b"P2PMSGR-TRUST-CONTACT";

const OFFER_MAGIC: &[u8] = b"P2PMSGR-VERIFY-OFFER";

const RESPONSE_MAGIC: &[u8] = b"P2PMSGR-VERIFY-RESPONSE";

const OFFER_CONTEXT: &[u8] = b"p2p.contact.verify.offer/v1";

const TRANSCRIPT_CONTEXT: &[u8] = b"p2p.contact.verify.transcript/v1";

const SAS_CONTEXT: &[u8] = b"p2p.contact.verify.sas/v1";

const CLASSICAL_SIGNATURE_BYTES: usize = 64;

const ZERO_ROOT: [u8; 32] = [0u8; 32];

/// Local trust state for a contact. Connection, discovery, proxy, and proof
/// validity events never promote this state.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum ContactTrustState {
    /// Imported from a legacy contact URI or observed but not human-verified.
    Unverified = 0,
    /// A mutual transcript with matching out-of-band SAS was accepted.
    Verified = 1,
    /// A valid identity change or substituted proof needs re-verification.
    Changed = 2,
    /// Local user or policy marked the contact compromised.
    Compromised = 3,
}

impl ContactTrustState {
    /// Honest description that never implies network anonymity.
    pub fn description(self) -> &'static str {
        match self {
            Self::Unverified => "Unverified; key possession only",
            Self::Verified => "Verified out of band; not an identity guarantee",
            Self::Changed => "Changed; re-verification required",
            Self::Compromised => "Marked compromised; do not retry silently",
        }
    }

    fn from_code(code: u8) -> Result<Self, IdentityError> {
        match code {
            0 => Ok(Self::Unverified),
            1 => Ok(Self::Verified),
            2 => Ok(Self::Changed),
            3 => Ok(Self::Compromised),
            _ => Err(IdentityError::InvalidTrustedContact(
                "unknown trust state".to_owned(),
            )),
        }
    }
}

/// Recorded reason for a trust state change. All reasons are local decisions;
/// peer-provided text is never stored here.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TrustChangeReason {
    None = 0,
    LegacyImport = 1,
    SasMismatch = 2,
    RootChanged = 3,
    Revoked = 4,
    LocalReport = 5,
}

impl TrustChangeReason {
    /// Honest, local-only explanation for a stored trust state change.
    pub fn description(self) -> &'static str {
        match self {
            Self::None => "no pending change",
            Self::LegacyImport => "imported from a legacy contact URI",
            Self::SasMismatch => "SAS mismatch; re-verification required",
            Self::RootChanged => "identity root change needs re-verification",
            Self::Revoked => "revoked identity reported",
            Self::LocalReport => "marked locally",
        }
    }

    fn from_code(code: u8) -> Result<Self, IdentityError> {
        match code {
            0 => Ok(Self::None),
            1 => Ok(Self::LegacyImport),
            2 => Ok(Self::SasMismatch),
            3 => Ok(Self::RootChanged),
            4 => Ok(Self::Revoked),
            5 => Ok(Self::LocalReport),
            _ => Err(IdentityError::InvalidTrustedContact(
                "unknown trust change reason".to_owned(),
            )),
        }
    }
}

/// Public-only record for one locally trusted contact.
///
/// The record contains proofs, public keys, PeerId binding, the locally trusted
/// root, a pinned PQ application key, local verification time, and trust state.
/// It deliberately has no private key field and no remote timestamp field.
#[derive(Clone, PartialEq, Eq)]
pub struct TrustedContactRecord {
    peer: PeerId,
    transport_public_key: Vec<u8>,
    display_name: Option<String>,
    classical_proof: Vec<u8>,
    pq_proof: Vec<u8>,
    trusted_root: [u8; 32],
    pinned_pq_application_key: Option<Vec<u8>>,
    verified_at: u64,
    state: ContactTrustState,
    reason: TrustChangeReason,
}

impl TrustedContactRecord {
    /// Import a legacy v1 contact URI. The result is always `Unverified`.
    pub fn from_contact(contact: &ContactPayload) -> Result<Self, IdentityError> {
        Ok(Self {
            peer: contact.peer_id,
            transport_public_key: contact.public_key.encode_protobuf(),
            display_name: contact.display_name.clone(),
            classical_proof: Vec::new(),
            pq_proof: Vec::new(),
            trusted_root: ZERO_ROOT,
            pinned_pq_application_key: None,
            verified_at: 0,
            state: ContactTrustState::Unverified,
            reason: TrustChangeReason::LegacyImport,
        })
    }

    /// Construct an unverified record from already parsed public fields.
    pub fn new_unverified(
        peer: PeerId,
        transport_public_key: Vec<u8>,
        display_name: Option<String>,
    ) -> Result<Self, IdentityError> {
        let key = PublicKey::try_decode_protobuf(&transport_public_key).map_err(|_| {
            IdentityError::InvalidTrustedContact("public key decode failed".to_owned())
        })?;
        if key.to_peer_id() != peer {
            return Err(IdentityError::PeerIdMismatch);
        }
        Ok(Self {
            peer,
            transport_public_key,
            display_name: validate_name(display_name)?,
            classical_proof: Vec::new(),
            pq_proof: Vec::new(),
            trusted_root: ZERO_ROOT,
            pinned_pq_application_key: None,
            verified_at: 0,
            state: ContactTrustState::Unverified,
            reason: TrustChangeReason::LegacyImport,
        })
    }

    pub fn peer(&self) -> PeerId {
        self.peer
    }

    pub fn display_name(&self) -> Option<&str> {
        self.display_name.as_deref()
    }

    pub fn state(&self) -> ContactTrustState {
        self.state
    }

    pub fn reason(&self) -> TrustChangeReason {
        self.reason
    }

    pub fn verified_at(&self) -> u64 {
        self.verified_at
    }

    pub fn classical_proof(&self) -> &[u8] {
        &self.classical_proof
    }

    pub fn pq_proof(&self) -> &[u8] {
        &self.pq_proof
    }

    pub fn trusted_root(&self) -> [u8; 32] {
        self.trusted_root
    }

    pub fn pinned_pq_application_key(&self) -> Option<&[u8]> {
        self.pinned_pq_application_key.as_deref()
    }

    /// Fingerprint of the authenticated transport key.
    pub fn fingerprint(&self) -> Result<Fingerprint, IdentityError> {
        Fingerprint::from_public_key(&self.transport_public_key()?)
    }

    pub fn transport_public_key(&self) -> Result<PublicKey, IdentityError> {
        PublicKey::try_decode_protobuf(&self.transport_public_key).map_err(|_| {
            IdentityError::InvalidTrustedContact("public key decode failed".to_owned())
        })
    }

    /// Encode the record for authenticated, encrypted vault storage.
    pub fn to_bytes(&self) -> Result<Vec<u8>, IdentityError> {
        self.validate_structure()?;
        let mut out = Vec::with_capacity(512 + self.classical_proof.len() + self.pq_proof.len());
        out.extend_from_slice(TRUST_MAGIC);
        out.push(TRUST_RECORD_VERSION);
        out.push(self.state as u8);
        out.push(self.reason as u8);
        put_u64(&mut out, self.verified_at);
        put_len_prefixed(&mut out, &self.peer.to_bytes(), 2)?;
        put_len_prefixed(&mut out, &self.transport_public_key, 2)?;
        match &self.display_name {
            Some(name) => {
                out.push(1);
                put_len_prefixed(&mut out, name.as_bytes(), 2)?;
            }
            None => out.push(0),
        }
        out.extend_from_slice(&self.trusted_root);
        put_len_prefixed(&mut out, &self.classical_proof, 4)?;
        put_len_prefixed(&mut out, &self.pq_proof, 4)?;
        match &self.pinned_pq_application_key {
            Some(key) => {
                out.push(1);
                put_len_prefixed(&mut out, key, 2)?;
            }
            None => out.push(0),
        }
        if out.len() > MAX_TRUSTED_CONTACT_RECORD_BYTES {
            return Err(IdentityError::InvalidTrustedContact(
                "record exceeds storage bound".to_owned(),
            ));
        }
        Ok(out)
    }

    /// Decode a record with strict bounds and no trailing-byte tolerance.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, IdentityError> {
        if bytes.len() > MAX_TRUSTED_CONTACT_RECORD_BYTES {
            return Err(IdentityError::InvalidTrustedContact(
                "record exceeds storage bound".to_owned(),
            ));
        }
        let mut cursor = Cursor::new(bytes);
        let magic = cursor.take_fixed(TRUST_MAGIC.len())?;
        if magic != TRUST_MAGIC {
            return Err(IdentityError::InvalidTrustedContact("bad magic".to_owned()));
        }
        if cursor.take_u8()? != TRUST_RECORD_VERSION {
            return Err(IdentityError::InvalidTrustedContact(
                "unsupported record version".to_owned(),
            ));
        }
        let state = ContactTrustState::from_code(cursor.take_u8()?)?;
        let reason = TrustChangeReason::from_code(cursor.take_u8()?)?;
        let verified_at = cursor.take_u64()?;
        let peer_bytes = cursor.take_len_prefixed(2)?;
        let peer = PeerId::from_bytes(peer_bytes)
            .map_err(|_| IdentityError::InvalidTrustedContact("invalid PeerId".to_owned()))?;
        let transport_public_key = cursor.take_len_prefixed(2)?;
        let display_name = match cursor.take_u8()? {
            0 => None,
            1 => {
                let raw = cursor.take_len_prefixed(2)?;
                let name = String::from_utf8(raw.to_vec()).map_err(|_| {
                    IdentityError::InvalidTrustedContact("display name is not UTF-8".to_owned())
                })?;
                validate_name(Some(name))?
            }
            _ => {
                return Err(IdentityError::InvalidTrustedContact(
                    "invalid display-name flag".to_owned(),
                ));
            }
        };
        let trusted_root = cursor
            .take_fixed(32)?
            .try_into()
            .expect("fixed 32-byte root");
        let classical_proof = cursor.take_len_prefixed(4)?;
        let pq_proof = cursor.take_len_prefixed(4)?;
        let pinned_pq_application_key = match cursor.take_u8()? {
            0 => None,
            1 => Some(cursor.take_len_prefixed(2)?.to_vec()),
            _ => {
                return Err(IdentityError::InvalidTrustedContact(
                    "invalid PQ pin flag".to_owned(),
                ));
            }
        };
        if !cursor.is_empty() {
            return Err(IdentityError::InvalidTrustedContact(
                "trailing bytes".to_owned(),
            ));
        }
        let record = Self {
            peer,
            transport_public_key: transport_public_key.to_vec(),
            display_name,
            classical_proof: classical_proof.to_vec(),
            pq_proof: pq_proof.to_vec(),
            trusted_root,
            pinned_pq_application_key,
            verified_at,
            state,
            reason,
        };
        record.validate_structure()?;
        Ok(record)
    }

    fn validate_structure(&self) -> Result<(), IdentityError> {
        if self.transport_public_key.len() > MAX_TRANSPORT_KEY_BYTES {
            return Err(IdentityError::InvalidTrustedContact(
                "transport key too large".to_owned(),
            ));
        }
        let key = self.transport_public_key()?;
        if key.to_peer_id() != self.peer {
            return Err(IdentityError::PeerIdMismatch);
        }
        validate_name(self.display_name.clone())?;
        if self.classical_proof.len() > MAX_IDENTITY_PROOF_BYTES
            || self.pq_proof.len() > MAX_PQ_IDENTITY_PROOF_BYTES
        {
            return Err(IdentityError::InvalidTrustedContact(
                "proof exceeds bound".to_owned(),
            ));
        }
        if let Some(pin) = &self.pinned_pq_application_key
            && pin.len() != PQ_PUBLIC_KEY_BYTES
        {
            return Err(IdentityError::InvalidTrustedContact(
                "PQ pin has wrong length".to_owned(),
            ));
        }
        if self.state == ContactTrustState::Verified && self.verified_at == 0 {
            return Err(IdentityError::InvalidTrustedContact(
                "verified record has no local verification time".to_owned(),
            ));
        }
        Ok(())
    }

    /// Apply a completed mutual verification only after the displayed SAS was
    /// compared out of band by the local user.
    pub fn apply_verified(
        &mut self,
        summary: &VerificationSummary,
        now: u64,
    ) -> Result<(), IdentityError> {
        if summary.peer != self.peer {
            return Err(IdentityError::PeerIdMismatch);
        }
        // Re-derive the trust anchor and PQ pin from the proofs themselves. A
        // summary can only be produced by `verify_verification_response`, but
        // re-evaluation also binds it to this record's previous root and pin.
        let evaluation =
            evaluate_contact_proof(self, &summary.classical_proof, &summary.pq_proof, now)?;
        if summary.current_root != evaluation.current_root
            || summary.pq_application_key != evaluation.pq_application_key
        {
            return Err(IdentityError::VerificationRejected(
                "summary does not match the validated proofs",
            ));
        }
        self.classical_proof = summary.classical_proof.clone();
        self.pq_proof = summary.pq_proof.clone();
        self.trusted_root = summary.current_root;
        self.pinned_pq_application_key = Some(summary.pq_application_key.clone());
        self.verified_at = now;
        self.state = ContactTrustState::Verified;
        self.reason = TrustChangeReason::None;
        self.validate_structure()
    }

    /// Mark an unexplained proof or root substitution. The old trusted root is
    /// retained so it cannot be silently overwritten.
    pub fn mark_changed(&mut self, reason: TrustChangeReason) {
        self.state = ContactTrustState::Changed;
        self.reason = reason;
    }

    /// Mark a locally reported compromise. This state never auto-clears.
    pub fn mark_compromised(&mut self) {
        self.state = ContactTrustState::Compromised;
        self.reason = TrustChangeReason::LocalReport;
    }

    /// Explicitly return a changed contact to unverified after a fresh import.
    pub fn reset_unverified(&mut self, contact: &ContactPayload) -> Result<(), IdentityError> {
        if contact.peer_id != self.peer {
            return Err(IdentityError::PeerIdMismatch);
        }
        self.transport_public_key = contact.public_key.encode_protobuf();
        self.display_name = contact.display_name.clone();
        self.classical_proof.clear();
        self.pq_proof.clear();
        self.trusted_root = ZERO_ROOT;
        self.pinned_pq_application_key = None;
        self.verified_at = 0;
        self.state = ContactTrustState::Unverified;
        self.reason = TrustChangeReason::LegacyImport;
        self.validate_structure()
    }
}

impl fmt::Debug for TrustedContactRecord {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TrustedContactRecord")
            .field("peer", &self.peer)
            .field("fingerprint", &self.fingerprint().ok())
            .field("state", &self.state)
            .field("reason", &self.reason)
            .field("verified_at", &self.verified_at)
            .field("classical_proof_bytes", &self.classical_proof.len())
            .field("pq_proof_bytes", &self.pq_proof.len())
            .field("trusted_root", &crate::hex_short(&self.trusted_root))
            .field(
                "pq_pin",
                &self
                    .pinned_pq_application_key
                    .as_ref()
                    .map(|_| "<redacted>"),
            )
            .finish_non_exhaustive()
    }
}

/// Result of validating a presented proof against a locally stored root.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ContactProofEvaluation {
    pub current_root: [u8; 32],
    pub pq_application_key: Vec<u8>,
    pub root_was_updated: bool,
}

/// Validate a presented proof pair against the trusted root in `record`.
///
/// The caller must still require a matching out-of-band SAS before persisting
/// the returned evaluation.
pub fn evaluate_contact_proof(
    record: &TrustedContactRecord,
    classical_proof: &[u8],
    pq_proof: &[u8],
    now: u64,
) -> Result<ContactProofEvaluation, IdentityError> {
    if classical_proof.is_empty() || pq_proof.is_empty() {
        return Err(IdentityError::InvalidVerification(
            "both classical and post-quantum proofs are required".to_owned(),
        ));
    }
    let proof = IdentityProof::from_bytes(classical_proof)?;
    proof.validate_at(now)?;
    let transport = proof.role_public_key(IdentityRole::Transport)?;
    if peer_id_from_raw_ed25519(&transport)? != record.peer() {
        return Err(IdentityError::PeerIdMismatch);
    }
    let current_root = proof.root().public_key();
    let root_was_updated =
        follow_root(&record.trusted_root(), classical_proof, &current_root, now)?;
    let pq_application_key =
        certified_pq_role_public_key(pq_proof, IdentityRole::Application, &record.peer(), now)?;
    if let Some(pin) = record.pinned_pq_application_key()
        && pin != pq_application_key
    {
        return Err(IdentityError::VerificationRejected(
            "pinned post-quantum key changed",
        ));
    }
    Ok(ContactProofEvaluation {
        current_root,
        pq_application_key,
        root_was_updated,
    })
}

/// Verification offer generated locally for one named contact.
#[derive(Clone, PartialEq, Eq)]
pub struct VerificationOffer {
    pub initiator: PeerId,
    pub responder: PeerId,
    pub nonce: [u8; 32],
    pub issued_at: u64,
    pub classical_proof: Vec<u8>,
    pub pq_proof: Vec<u8>,
    pub signature: Vec<u8>,
    pub pq_signature: Vec<u8>,
}

impl fmt::Debug for VerificationOffer {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("VerificationOffer")
            .field("initiator", &self.initiator)
            .field("responder", &self.responder)
            .field("nonce", &"<redacted>")
            .field("issued_at", &self.issued_at)
            .field("classical_proof_len", &self.classical_proof.len())
            .field("pq_proof_len", &self.pq_proof.len())
            .field("signature_len", &self.signature.len())
            .field("pq_signature_len", &self.pq_signature.len())
            .finish_non_exhaustive()
    }
}

/// Verification response generated by the named responder.
#[derive(Clone, PartialEq, Eq)]
pub struct VerificationResponse {
    pub initiator: PeerId,
    pub responder: PeerId,
    pub offer_hash: [u8; 32],
    pub nonce: [u8; 32],
    pub issued_at: u64,
    pub classical_proof: Vec<u8>,
    pub pq_proof: Vec<u8>,
    pub signature: Vec<u8>,
    pub pq_signature: Vec<u8>,
}

impl fmt::Debug for VerificationResponse {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("VerificationResponse")
            .field("initiator", &self.initiator)
            .field("responder", &self.responder)
            .field("offer_hash", &self.offer_hash)
            .field("nonce", &"<redacted>")
            .field("issued_at", &self.issued_at)
            .field("classical_proof_len", &self.classical_proof.len())
            .field("pq_proof_len", &self.pq_proof.len())
            .field("signature_len", &self.signature.len())
            .field("pq_signature_len", &self.pq_signature.len())
            .finish_non_exhaustive()
    }
}

/// Authenticated, caller-displayed result of a complete mutual transcript.
///
/// Fields are private so a caller cannot construct a summary that bypasses
/// transcript validation. Use the getters after [`verify_verification_response`].
#[derive(Clone, PartialEq, Eq)]
pub struct VerificationSummary {
    peer: PeerId,
    transcript_hash: [u8; 32],
    sas: String,
    classical_proof: Vec<u8>,
    pq_proof: Vec<u8>,
    current_root: [u8; 32],
    pq_application_key: Vec<u8>,
}

impl VerificationSummary {
    pub fn peer(&self) -> PeerId {
        self.peer
    }

    pub fn transcript_hash(&self) -> &[u8; 32] {
        &self.transcript_hash
    }

    pub fn sas(&self) -> &str {
        &self.sas
    }

    pub fn classical_proof(&self) -> &[u8] {
        &self.classical_proof
    }

    pub fn pq_proof(&self) -> &[u8] {
        &self.pq_proof
    }

    pub fn current_root(&self) -> &[u8; 32] {
        &self.current_root
    }

    pub fn pq_application_key(&self) -> &[u8] {
        &self.pq_application_key
    }
}

/// Generate a fresh offer bound to both peers and the local identity proofs.
pub fn new_verification_offer(
    identity: &Identity,
    responder: PeerId,
    now: u64,
) -> Result<VerificationOffer, IdentityError> {
    if responder == identity.peer_id() {
        return Err(IdentityError::VerificationRejected(
            "cannot verify yourself",
        ));
    }
    let nonce = random_nonce()?;
    let classical_proof = identity.proof().to_bytes();
    let pq_proof = identity.pq_proof_bytes();
    let signing_bytes = offer_signing_bytes(&responder, &nonce, now, &classical_proof, &pq_proof);
    Ok(VerificationOffer {
        initiator: identity.peer_id(),
        responder,
        nonce,
        issued_at: now,
        classical_proof,
        pq_proof,
        signature: identity.sign_with_role(IdentityRole::Application, &signing_bytes)?,
        pq_signature: identity.pq_sign_with_role(IdentityRole::Application, &signing_bytes)?,
    })
}

/// Validate an offer and sign the full mutual transcript as its responder.
pub fn accept_verification_offer(
    identity: &Identity,
    offer: &VerificationOffer,
    now: u64,
) -> Result<VerificationResponse, IdentityError> {
    if offer.responder != identity.peer_id() {
        return Err(IdentityError::VerificationRejected(
            "offer is addressed to another peer",
        ));
    }
    check_freshness(offer.issued_at, now)?;
    check_nonce(&offer.nonce)?;
    let signing_bytes = offer_signing_bytes(
        &offer.responder,
        &offer.nonce,
        offer.issued_at,
        &offer.classical_proof,
        &offer.pq_proof,
    );
    verify_application_signature(
        &offer.classical_proof,
        IdentityRole::Application,
        &offer.initiator,
        &signing_bytes,
        &offer.signature,
        now,
    )?;
    verify_pq_application_signature(
        &offer.pq_proof,
        IdentityRole::Application,
        &offer.initiator,
        &signing_bytes,
        &offer.pq_signature,
        now,
    )?;

    let classical_proof = identity.proof().to_bytes();
    let pq_proof = identity.pq_proof_bytes();
    let nonce = random_nonce()?;
    let offer_hash: [u8; 32] = Sha256::digest(encode_offer(offer)?).into();
    let transcript = transcript_bytes(
        &offer_hash,
        &offer.initiator,
        &identity.peer_id(),
        &nonce,
        now,
        &classical_proof,
        &pq_proof,
    );
    Ok(VerificationResponse {
        initiator: offer.initiator,
        responder: identity.peer_id(),
        offer_hash,
        nonce,
        issued_at: now,
        classical_proof,
        pq_proof,
        signature: identity.sign_with_role(IdentityRole::Application, &transcript)?,
        pq_signature: identity.pq_sign_with_role(IdentityRole::Application, &transcript)?,
    })
}

/// Validate a response against the original offer and derive the SAS.
pub fn verify_verification_response(
    offer: &VerificationOffer,
    response: &VerificationResponse,
    now: u64,
) -> Result<VerificationSummary, IdentityError> {
    if response.initiator != offer.initiator || response.responder != offer.responder {
        return Err(IdentityError::VerificationRejected(
            "response peer binding mismatch",
        ));
    }
    validate_offer_structure(offer)?;
    check_freshness(offer.issued_at, now)?;
    check_nonce(&offer.nonce)?;
    check_freshness(response.issued_at, now)?;
    check_nonce(&response.nonce)?;
    // Validate the initiator's side of the transcript too. Previously only the
    // responder's signatures were checked here, which let a local caller treat
    // a stale or forged offer as authenticated merely because its hash matched.
    let offer_signing_bytes = offer_signing_bytes(
        &offer.responder,
        &offer.nonce,
        offer.issued_at,
        &offer.classical_proof,
        &offer.pq_proof,
    );
    verify_application_signature(
        &offer.classical_proof,
        IdentityRole::Application,
        &offer.initiator,
        &offer_signing_bytes,
        &offer.signature,
        now,
    )?;
    verify_pq_application_signature(
        &offer.pq_proof,
        IdentityRole::Application,
        &offer.initiator,
        &offer_signing_bytes,
        &offer.pq_signature,
        now,
    )?;
    let offer_hash: [u8; 32] = Sha256::digest(encode_offer(offer)?).into();
    if response.offer_hash != offer_hash {
        return Err(IdentityError::VerificationRejected(
            "response does not bind this offer",
        ));
    }
    let transcript = transcript_bytes(
        &offer_hash,
        &offer.initiator,
        &response.responder,
        &response.nonce,
        response.issued_at,
        &response.classical_proof,
        &response.pq_proof,
    );
    verify_application_signature(
        &response.classical_proof,
        IdentityRole::Application,
        &response.responder,
        &transcript,
        &response.signature,
        now,
    )?;
    verify_pq_application_signature(
        &response.pq_proof,
        IdentityRole::Application,
        &response.responder,
        &transcript,
        &response.pq_signature,
        now,
    )?;
    let responder_proof = IdentityProof::from_bytes(&response.classical_proof)?;
    responder_proof.validate_at(now)?;
    let responder_transport = responder_proof.role_public_key(IdentityRole::Transport)?;
    if peer_id_from_raw_ed25519(&responder_transport)? != response.responder {
        return Err(IdentityError::PeerIdMismatch);
    }
    let current_root = responder_proof.root().public_key();
    let pq_application_key = certified_pq_role_public_key(
        &response.pq_proof,
        IdentityRole::Application,
        &response.responder,
        now,
    )?;
    let transcript_hash: [u8; 32] = Sha256::digest(&transcript).into();
    let sas = derive_sas(
        &offer_hash,
        &transcript_hash,
        &offer.signature,
        &offer.pq_signature,
        &response.signature,
        &response.pq_signature,
    );
    Ok(VerificationSummary {
        peer: response.responder,
        transcript_hash,
        sas,
        classical_proof: response.classical_proof.clone(),
        pq_proof: response.pq_proof.clone(),
        current_root,
        pq_application_key,
    })
}

/// Encode an offer as a bounded URL-safe string for out-of-band transfer.
pub fn encode_verification_offer(offer: &VerificationOffer) -> Result<String, IdentityError> {
    validate_offer_structure(offer)?;
    Ok(URL_SAFE_NO_PAD.encode(encode_offer(offer)?))
}

/// Decode a bounded URL-safe offer string.
pub fn decode_verification_offer(input: &str) -> Result<VerificationOffer, IdentityError> {
    if input.len() > MAX_VERIFICATION_MESSAGE_BYTES {
        return Err(IdentityError::InvalidVerification(
            "encoded offer exceeds bound".to_owned(),
        ));
    }
    let bytes = URL_SAFE_NO_PAD.decode(input).map_err(|_| {
        IdentityError::InvalidVerification("offer is not valid base64url".to_owned())
    })?;
    if bytes.len() > MAX_VERIFICATION_MESSAGE_BYTES {
        return Err(IdentityError::InvalidVerification(
            "offer exceeds bound".to_owned(),
        ));
    }
    decode_offer(&bytes)
}

/// Encode a response as a bounded URL-safe string for out-of-band transfer.
pub fn encode_verification_response(
    response: &VerificationResponse,
) -> Result<String, IdentityError> {
    validate_response_structure(response)?;
    Ok(URL_SAFE_NO_PAD.encode(encode_response(response)?))
}

/// Decode a bounded URL-safe response string.
pub fn decode_verification_response(input: &str) -> Result<VerificationResponse, IdentityError> {
    if input.len() > MAX_VERIFICATION_MESSAGE_BYTES {
        return Err(IdentityError::InvalidVerification(
            "encoded response exceeds bound".to_owned(),
        ));
    }
    let bytes = URL_SAFE_NO_PAD.decode(input).map_err(|_| {
        IdentityError::InvalidVerification("response is not valid base64url".to_owned())
    })?;
    if bytes.len() > MAX_VERIFICATION_MESSAGE_BYTES {
        return Err(IdentityError::InvalidVerification(
            "response exceeds bound".to_owned(),
        ));
    }
    decode_response(&bytes)
}

/// Compare a user-entered SAS as a fixed-size byte string. The caller must
/// display the SAS and obtain explicit confirmation before promoting trust.
pub fn sas_matches(displayed: &str, entered: &str) -> bool {
    let (Some(displayed), Some(entered)) = (normalize_sas(displayed), normalize_sas(entered))
    else {
        return false;
    };
    let mut difference = 0u8;
    for index in 0..SAS_HEX_DIGITS {
        difference |= displayed[index] ^ entered[index];
    }
    difference == 0
}
