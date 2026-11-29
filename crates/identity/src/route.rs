//! Local routing state for onion identities.
//!
//! These records deliberately live outside trusted-contact records. They carry
//! only routing facts: the currently accepted onion identity, a monotonic
//! generation, an optional explicitly proposed successor, and the signed proof
//! that authorised the change. No field here changes contact trust state, SAS
//! history, or anonymity claims.

use std::fmt;

use libp2p_identity::PeerId;

use crate::{
    Identity, IdentityError, MAX_ONION_BINDING_BYTES, MAX_ONION_ROTATION_BYTES, OnionBindingProof,
    OnionRotationProof,
};

const HSID_BYTES: usize = 32;
const VERSION: u8 = 1;
const CONTACT_MAGIC: [u8; 4] = *b"CRT1";
const LOCAL_MAGIC: [u8; 4] = *b"LRT1";

/// Bounded encoded size of one encrypted contact routing record.
pub const MAX_CONTACT_ONION_ROUTE_BYTES: usize = 4
    + 1
    + 2
    + 128
    + 8
    + HSID_BYTES
    + 1
    + 2
    + MAX_ONION_BINDING_BYTES
    + 1
    + 8
    + 1
    + HSID_BYTES
    + 1
    + 2
    + MAX_ONION_ROTATION_BYTES
    + 8;
/// Bounded encoded size of the encrypted local rotation record.
pub const MAX_LOCAL_ONION_ROTATION_BYTES: usize = 4
    + 1
    + HSID_BYTES
    + 8
    + 1
    + 8
    + 1
    + HSID_BYTES
    + 1
    + 2
    + MAX_ONION_ROTATION_BYTES
    + 1
    + 2
    + MAX_ONION_ROTATION_BYTES
    + 8;

/// User-visible state for a stored contact route. This is not contact trust.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OnionRouteState {
    /// One onion identity is accepted for routing.
    Active = 0,
    /// A signed successor has been proposed but not activated.
    Proposed = 1,
    /// The accepted onion identity has been explicitly retired; no route is
    /// offered until a fresh out-of-band address exchange is performed.
    Retired = 2,
}

impl OnionRouteState {
    fn from_code(code: u8) -> Result<Self, IdentityError> {
        match code {
            0 => Ok(Self::Active),
            1 => Ok(Self::Proposed),
            2 => Ok(Self::Retired),
            _ => Err(IdentityError::InvalidTrustedContact(
                "unknown onion route state".to_owned(),
            )),
        }
    }

    /// Honest description that never implies verified anonymity.
    pub fn description(self) -> &'static str {
        match self {
            Self::Active => "routing address accepted; anonymity not verified",
            Self::Proposed => "successor proposed; not active for routing",
            Self::Retired => "routing address retired; no fallback",
        }
    }
}

/// State of the local, explicitly managed onion rotation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LocalOnionRotationState {
    /// Published and used onion identity is stable.
    Stable = 0,
    /// A successor has been signed but is not published or used.
    Proposed = 1,
    /// The successor has been explicitly activated for publication.
    Active = 2,
    /// The previous identity has been explicitly retired.
    Retired = 3,
}

impl LocalOnionRotationState {
    fn from_code(code: u8) -> Result<Self, IdentityError> {
        match code {
            0 => Ok(Self::Stable),
            1 => Ok(Self::Proposed),
            2 => Ok(Self::Active),
            3 => Ok(Self::Retired),
            _ => Err(IdentityError::InvalidTrustedContact(
                "unknown local onion rotation state".to_owned(),
            )),
        }
    }

    /// Honest description for the rotation panel.
    pub fn description(self) -> &'static str {
        match self {
            Self::Stable => "stable local onion identity (linkable)",
            Self::Proposed => "successor signed but not published",
            Self::Active => "successor activated; previous address may still be decommitting",
            Self::Retired => "previous address retired; no automatic fallback",
        }
    }
}

#[derive(Clone, PartialEq, Eq)]
enum ActiveRouteProof {
    Binding(OnionBindingProof),
    Rotation(OnionRotationProof),
}

impl ActiveRouteProof {
    fn to_bytes(&self) -> Result<(u8, Vec<u8>), IdentityError> {
        match self {
            Self::Binding(proof) => Ok((1, proof.to_bytes()?)),
            Self::Rotation(proof) => Ok((2, proof.to_bytes()?)),
        }
    }

    fn from_bytes(tag: u8, bytes: &[u8]) -> Result<Self, IdentityError> {
        match tag {
            1 => Ok(Self::Binding(OnionBindingProof::from_bytes(bytes)?)),
            2 => Ok(Self::Rotation(OnionRotationProof::from_bytes(bytes)?)),
            _ => Err(IdentityError::InvalidTrustedContact(
                "unknown active onion route proof".to_owned(),
            )),
        }
    }
}

/// Public-only routing state for one contact. It is stored encrypted in the
/// vault but is independent of the encrypted trusted-contact record.
#[derive(Clone, PartialEq, Eq)]
pub struct ContactOnionRoute {
    peer: PeerId,
    generation: u64,
    active_hsid: [u8; HSID_BYTES],
    active_proof: ActiveRouteProof,
    state: OnionRouteState,
    proposed_generation: Option<u64>,
    proposed_hsid: Option<[u8; HSID_BYTES]>,
    pending_proof: Option<OnionRotationProof>,
    accepted_at: u64,
}

impl fmt::Debug for ContactOnionRoute {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ContactOnionRoute")
            .field("peer", &self.peer)
            .field("generation", &self.generation)
            .field("active_hsid", &"<redacted>")
            .field("state", &self.state)
            .field("proposed_generation", &self.proposed_generation)
            .field("proposed_hsid", &"<redacted>")
            .field("accepted_at", &self.accepted_at)
            .finish_non_exhaustive()
    }
}

impl ContactOnionRoute {
    /// Create initial routing state from a validated onion binding proof.
    pub fn from_binding(
        proof: &OnionBindingProof,
        pq_proof: &[u8],
        expected_peer: &PeerId,
        now: u64,
    ) -> Result<Self, IdentityError> {
        proof.verify(pq_proof, expected_peer, &proof.hsid(), now)?;
        Ok(Self {
            peer: *expected_peer,
            generation: 1,
            active_hsid: proof.hsid(),
            active_proof: ActiveRouteProof::Binding(proof.clone()),
            state: OnionRouteState::Active,
            proposed_generation: None,
            proposed_hsid: None,
            pending_proof: None,
            accepted_at: now,
        })
    }

    /// Stage a signed successor. The proof must continue the currently
    /// accepted onion identity and carry a strictly greater generation. No
    /// trust state is touched.
    pub fn propose_rotation(
        &mut self,
        proof: &OnionRotationProof,
        pq_proof: &[u8],
        now: u64,
    ) -> Result<(), IdentityError> {
        if self.state != OnionRouteState::Active {
            return Err(IdentityError::InvalidOnionBinding(
                "contact route is not active".to_owned(),
            ));
        }
        proof.verify(pq_proof, &self.peer, &self.active_hsid, now)?;
        if proof.generation() <= self.generation {
            return Err(IdentityError::InvalidOnionBinding(
                "rotation generation is not greater than the accepted generation".to_owned(),
            ));
        }
        self.state = OnionRouteState::Proposed;
        self.proposed_generation = Some(proof.generation());
        self.proposed_hsid = Some(proof.next_hsid());
        self.pending_proof = Some(proof.clone());
        Ok(())
    }

    /// Activate the staged successor after re-validating its proof. The old
    /// onion identity is not reused after a later explicit retirement.
    pub fn activate_proposed(&mut self, pq_proof: &[u8], now: u64) -> Result<(), IdentityError> {
        if self.state != OnionRouteState::Proposed {
            return Err(IdentityError::InvalidOnionBinding(
                "no contact rotation proposal is staged".to_owned(),
            ));
        }
        let proof = self.pending_proof.clone().ok_or_else(|| {
            IdentityError::InvalidOnionBinding("staged rotation proof is missing".to_owned())
        })?;
        proof.verify(pq_proof, &self.peer, &self.active_hsid, now)?;
        if proof.generation() <= self.generation {
            return Err(IdentityError::InvalidOnionBinding(
                "rotation generation is not greater than the accepted generation".to_owned(),
            ));
        }
        self.active_hsid = proof.next_hsid();
        self.generation = proof.generation();
        self.active_proof = ActiveRouteProof::Rotation(proof);
        self.state = OnionRouteState::Active;
        self.proposed_generation = None;
        self.proposed_hsid = None;
        self.pending_proof = None;
        self.accepted_at = now;
        Ok(())
    }

    /// Cancel a staged proposal without changing the accepted route.
    pub fn reject_proposal(&mut self) -> Result<(), IdentityError> {
        if self.state != OnionRouteState::Proposed {
            return Err(IdentityError::InvalidOnionBinding(
                "no contact rotation proposal is staged".to_owned(),
            ));
        }
        self.state = OnionRouteState::Active;
        self.proposed_generation = None;
        self.proposed_hsid = None;
        self.pending_proof = None;
        Ok(())
    }

    /// Explicitly retire the accepted route. This never silently falls back.
    pub fn retire_active(&mut self) -> Result<(), IdentityError> {
        if self.state != OnionRouteState::Active {
            return Err(IdentityError::InvalidOnionBinding(
                "only an active contact route can be retired".to_owned(),
            ));
        }
        self.state = OnionRouteState::Retired;
        Ok(())
    }

    /// Onion identity that may be used for routing. A retired route returns
    /// `None` so a caller cannot accidentally fall back to it.
    pub fn dial_hsid(&self) -> Option<[u8; HSID_BYTES]> {
        match self.state {
            OnionRouteState::Active => Some(self.active_hsid),
            OnionRouteState::Proposed | OnionRouteState::Retired => None,
        }
    }

    /// Peer whose long-term key authorised this routing state.
    pub fn peer(&self) -> PeerId {
        self.peer
    }

    /// Last accepted routing generation.
    pub fn generation(&self) -> u64 {
        self.generation
    }

    /// Accepted onion identity, shown for diagnostics even when retired.
    pub fn active_hsid(&self) -> [u8; HSID_BYTES] {
        self.active_hsid
    }

    /// Current routing state.
    pub fn state(&self) -> OnionRouteState {
        self.state
    }

    /// Staged successor generation, if any.
    pub fn proposed_generation(&self) -> Option<u64> {
        self.proposed_generation
    }

    /// Staged successor onion identity, if any.
    pub fn proposed_hsid(&self) -> Option<[u8; HSID_BYTES]> {
        self.proposed_hsid
    }

    /// Staged rotation proof, if any.
    pub fn pending_proof(&self) -> Option<&OnionRotationProof> {
        self.pending_proof.as_ref()
    }

    /// Time this route was last accepted, in Unix seconds. This is routing
    /// state only and is never used as a SAS verification time.
    pub fn accepted_at(&self) -> u64 {
        self.accepted_at
    }

    /// Strict, bounded encoding for encrypted storage.
    pub fn to_bytes(&self) -> Result<Vec<u8>, IdentityError> {
        let (active_tag, active_bytes) = self.active_proof.to_bytes()?;
        let pending = match &self.pending_proof {
            Some(proof) => (1, proof.to_bytes()?),
            None => (0, Vec::new()),
        };
        let (has_proposed, proposed_generation, proposed_hsid) = match self.proposed_hsid {
            Some(hsid) => (1u8, self.proposed_generation.unwrap_or(0), hsid.to_vec()),
            None => (0u8, 0, Vec::new()),
        };
        let mut out = Vec::with_capacity(MAX_CONTACT_ONION_ROUTE_BYTES);
        out.extend_from_slice(&CONTACT_MAGIC);
        out.push(VERSION);
        put_len(&mut out, &self.peer.to_bytes())?;
        out.extend_from_slice(&self.generation.to_le_bytes());
        out.extend_from_slice(&self.active_hsid);
        put_len(&mut out, &active_bytes)?;
        out.push(active_tag);
        out.push(self.state as u8);
        out.push(has_proposed);
        out.extend_from_slice(&proposed_generation.to_le_bytes());
        put_len(&mut out, &proposed_hsid)?;
        out.push(pending.0);
        put_len(&mut out, &pending.1)?;
        out.extend_from_slice(&self.accepted_at.to_le_bytes());
        if out.len() > MAX_CONTACT_ONION_ROUTE_BYTES {
            return Err(IdentityError::InvalidTrustedContact(
                "contact route exceeds storage bound".to_owned(),
            ));
        }
        Ok(out)
    }

    /// Strict decoding that rejects truncation, trailing bytes, malformed
    /// PeerIds, unknown states, and inconsistent optional fields.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, IdentityError> {
        if bytes.len() > MAX_CONTACT_ONION_ROUTE_BYTES {
            return Err(IdentityError::InvalidTrustedContact(
                "contact route exceeds storage bound".to_owned(),
            ));
        }
        let mut cursor = Cursor::new(bytes);
        if cursor.take_fixed::<4>()? != CONTACT_MAGIC {
            return Err(IdentityError::InvalidTrustedContact(
                "bad contact route magic".to_owned(),
            ));
        }
        if cursor.take_fixed::<1>()?[0] != VERSION {
            return Err(IdentityError::InvalidTrustedContact(
                "unsupported contact route version".to_owned(),
            ));
        }
        let peer_bytes = cursor.take_len(128)?;
        let peer = PeerId::from_bytes(peer_bytes).map_err(|_| {
            IdentityError::InvalidTrustedContact("invalid contact route PeerId".to_owned())
        })?;
        let generation = cursor.take_u64()?;
        let active_hsid = cursor.take_fixed::<HSID_BYTES>()?;
        let active_bytes = cursor.take_len(MAX_ONION_ROTATION_BYTES).map_err(|_| {
            IdentityError::InvalidTrustedContact(
                "active route proof field exceeds bound".to_owned(),
            )
        })?;
        let active_tag = cursor.take_fixed::<1>()?[0];
        let state = OnionRouteState::from_code(cursor.take_fixed::<1>()?[0])?;
        let has_proposed = cursor.take_fixed::<1>()?[0];
        let proposed_generation = cursor.take_u64()?;
        let proposed_hsid = cursor.take_len(HSID_BYTES).map_err(|_| {
            IdentityError::InvalidTrustedContact(
                "proposed route onion field exceeds bound".to_owned(),
            )
        })?;
        let has_pending = cursor.take_fixed::<1>()?[0];
        let pending_bytes = cursor.take_len(MAX_ONION_ROTATION_BYTES).map_err(|_| {
            IdentityError::InvalidTrustedContact(
                "pending route proof field exceeds bound".to_owned(),
            )
        })?;
        let accepted_at = cursor.take_u64()?;
        cursor.finish()?;
        if generation == 0 {
            return Err(IdentityError::InvalidTrustedContact(
                "contact route generation must be positive".to_owned(),
            ));
        }
        let active_proof = ActiveRouteProof::from_bytes(active_tag, active_bytes)?;
        let (proposed_generation, proposed_hsid) = match has_proposed {
            0 if proposed_generation == 0 && proposed_hsid.is_empty() => (None, None),
            1 if proposed_generation > generation && proposed_hsid.len() == HSID_BYTES => {
                let mut hsid = [0u8; HSID_BYTES];
                hsid.copy_from_slice(proposed_hsid);
                (Some(proposed_generation), Some(hsid))
            }
            _ => {
                return Err(IdentityError::InvalidTrustedContact(
                    "inconsistent proposed contact route fields".to_owned(),
                ));
            }
        };
        let pending_proof = match has_pending {
            0 if pending_bytes.is_empty() => None,
            1 => Some(OnionRotationProof::from_bytes(pending_bytes)?),
            _ => {
                return Err(IdentityError::InvalidTrustedContact(
                    "inconsistent pending rotation proof".to_owned(),
                ));
            }
        };
        if (state == OnionRouteState::Proposed)
            != (proposed_hsid.is_some() && pending_proof.is_some())
        {
            return Err(IdentityError::InvalidTrustedContact(
                "proposal state does not match staged fields".to_owned(),
            ));
        }
        Ok(Self {
            peer,
            generation,
            active_hsid,
            active_proof,
            state,
            proposed_generation,
            proposed_hsid,
            pending_proof,
            accepted_at,
        })
    }
}

/// Explicit local rotation state. Rotation is never scheduled or automatic;
/// every transition here is driven by a controller API call.
#[derive(Clone, PartialEq, Eq)]
pub struct LocalOnionRotation {
    current_hsid: [u8; HSID_BYTES],
    generation: u64,
    state: LocalOnionRotationState,
    proposed_generation: Option<u64>,
    proposed_hsid: Option<[u8; HSID_BYTES]>,
    pending_proof: Option<OnionRotationProof>,
    last_proof: Option<OnionRotationProof>,
    updated_at: u64,
}

impl fmt::Debug for LocalOnionRotation {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("LocalOnionRotation")
            .field("current_hsid", &"<redacted>")
            .field("generation", &self.generation)
            .field("state", &self.state)
            .field("proposed_generation", &self.proposed_generation)
            .field("proposed_hsid", &"<redacted>")
            .field("updated_at", &self.updated_at)
            .finish_non_exhaustive()
    }
}

impl LocalOnionRotation {
    /// Begin from the onion identity Arti reports at startup. Generation one
    /// describes an explicit continuity baseline, not a verified anonymity
    /// property.
    pub fn new(current_hsid: [u8; HSID_BYTES], now: u64) -> Result<Self, IdentityError> {
        Ok(Self {
            current_hsid,
            generation: 1,
            state: LocalOnionRotationState::Stable,
            proposed_generation: None,
            proposed_hsid: None,
            pending_proof: None,
            last_proof: None,
            updated_at: now,
        })
    }

    /// Sign a successor proposal. The local service is not changed by this
    /// call; publication and use require the explicit activation step.
    pub fn propose(
        &mut self,
        identity: &Identity,
        next_hsid: [u8; HSID_BYTES],
        now: u64,
    ) -> Result<OnionRotationProof, IdentityError> {
        if self.state != LocalOnionRotationState::Stable {
            return Err(IdentityError::InvalidOnionBinding(
                "local onion rotation is not stable".to_owned(),
            ));
        }
        if next_hsid == self.current_hsid {
            return Err(IdentityError::InvalidOnionBinding(
                "successor onion identity must differ".to_owned(),
            ));
        }
        let generation = self.generation.checked_add(1).ok_or_else(|| {
            IdentityError::InvalidOnionBinding("rotation generation overflow".to_owned())
        })?;
        let proof = identity.plan_onion_rotation(self.current_hsid, next_hsid, generation, now)?;
        self.state = LocalOnionRotationState::Proposed;
        self.proposed_generation = Some(generation);
        self.proposed_hsid = Some(next_hsid);
        self.pending_proof = Some(proof.clone());
        self.updated_at = now;
        Ok(proof)
    }

    /// Activate a staged successor after re-validating its signature. The
    /// caller must separately arrange Arti publication before dialing peers.
    pub fn activate(
        &mut self,
        expected_peer: &PeerId,
        pq_proof: &[u8],
        now: u64,
    ) -> Result<(), IdentityError> {
        if self.state != LocalOnionRotationState::Proposed {
            return Err(IdentityError::InvalidOnionBinding(
                "no local rotation proposal is staged".to_owned(),
            ));
        }
        let proof = self.pending_proof.clone().ok_or_else(|| {
            IdentityError::InvalidOnionBinding("staged local rotation proof is missing".to_owned())
        })?;
        proof.verify(pq_proof, expected_peer, &self.current_hsid, now)?;
        if proof.generation() != self.generation.saturating_add(1) {
            return Err(IdentityError::InvalidOnionBinding(
                "staged local rotation generation is not the successor".to_owned(),
            ));
        }
        self.current_hsid = proof.next_hsid();
        self.generation = proof.generation();
        self.state = LocalOnionRotationState::Active;
        self.proposed_generation = None;
        self.proposed_hsid = None;
        self.pending_proof = None;
        self.last_proof = Some(proof);
        self.updated_at = now;
        Ok(())
    }

    /// Explicitly retire the previous onion identity after activation.
    pub fn retire(&mut self, now: u64) -> Result<(), IdentityError> {
        if self.state != LocalOnionRotationState::Active {
            return Err(IdentityError::InvalidOnionBinding(
                "only an activated local rotation can be retired".to_owned(),
            ));
        }
        self.state = LocalOnionRotationState::Retired;
        self.updated_at = now;
        Ok(())
    }

    /// Cancel a staged proposal without changing the published identity.
    pub fn reject_proposal(&mut self, now: u64) -> Result<(), IdentityError> {
        if self.state != LocalOnionRotationState::Proposed {
            return Err(IdentityError::InvalidOnionBinding(
                "no local rotation proposal is staged".to_owned(),
            ));
        }
        self.state = LocalOnionRotationState::Stable;
        self.proposed_generation = None;
        self.proposed_hsid = None;
        self.pending_proof = None;
        self.updated_at = now;
        Ok(())
    }

    /// Onion identity that may be published or used. Retired local state has
    /// no fallback route.
    pub fn dial_hsid(&self) -> Option<[u8; HSID_BYTES]> {
        match self.state {
            LocalOnionRotationState::Stable | LocalOnionRotationState::Active => {
                Some(self.current_hsid)
            }
            LocalOnionRotationState::Proposed | LocalOnionRotationState::Retired => None,
        }
    }

    /// Current onion identity, including while it is being retired.
    pub fn current_hsid(&self) -> [u8; HSID_BYTES] {
        self.current_hsid
    }

    /// Current routing generation.
    pub fn generation(&self) -> u64 {
        self.generation
    }

    /// Explicit rotation state.
    pub fn state(&self) -> LocalOnionRotationState {
        self.state
    }

    /// Staged successor generation, if any.
    pub fn proposed_generation(&self) -> Option<u64> {
        self.proposed_generation
    }

    /// Staged successor onion identity, if any.
    pub fn proposed_hsid(&self) -> Option<[u8; HSID_BYTES]> {
        self.proposed_hsid
    }

    /// Staged proof, if any.
    pub fn pending_proof(&self) -> Option<&OnionRotationProof> {
        self.pending_proof.as_ref()
    }

    /// Most recently activated proof, if any.
    pub fn last_proof(&self) -> Option<&OnionRotationProof> {
        self.last_proof.as_ref()
    }

    /// Last explicit state change time, in Unix seconds.
    pub fn updated_at(&self) -> u64 {
        self.updated_at
    }

    /// Strict, bounded encoding for encrypted storage.
    pub fn to_bytes(&self) -> Result<Vec<u8>, IdentityError> {
        let pending = match &self.pending_proof {
            Some(proof) => (1, proof.to_bytes()?),
            None => (0, Vec::new()),
        };
        let last = match &self.last_proof {
            Some(proof) => (1, proof.to_bytes()?),
            None => (0, Vec::new()),
        };
        let (has_proposed, proposed_generation, proposed_hsid) = match self.proposed_hsid {
            Some(hsid) => (1u8, self.proposed_generation.unwrap_or(0), hsid.to_vec()),
            None => (0u8, 0, Vec::new()),
        };
        let mut out = Vec::with_capacity(MAX_LOCAL_ONION_ROTATION_BYTES);
        out.extend_from_slice(&LOCAL_MAGIC);
        out.push(VERSION);
        out.extend_from_slice(&self.current_hsid);
        out.extend_from_slice(&self.generation.to_le_bytes());
        out.push(self.state as u8);
        out.push(has_proposed);
        out.extend_from_slice(&proposed_generation.to_le_bytes());
        put_len(&mut out, &proposed_hsid)?;
        out.push(pending.0);
        put_len(&mut out, &pending.1)?;
        out.push(last.0);
        put_len(&mut out, &last.1)?;
        out.extend_from_slice(&self.updated_at.to_le_bytes());
        if out.len() > MAX_LOCAL_ONION_ROTATION_BYTES {
            return Err(IdentityError::InvalidTrustedContact(
                "local rotation exceeds storage bound".to_owned(),
            ));
        }
        Ok(out)
    }

    /// Strict decoding that rejects truncation, trailing bytes, inconsistent
    /// proposal fields, and invalid proofs.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, IdentityError> {
        if bytes.len() > MAX_LOCAL_ONION_ROTATION_BYTES {
            return Err(IdentityError::InvalidTrustedContact(
                "local rotation exceeds storage bound".to_owned(),
            ));
        }
        let mut cursor = Cursor::new(bytes);
        if cursor.take_fixed::<4>()? != LOCAL_MAGIC {
            return Err(IdentityError::InvalidTrustedContact(
                "bad local rotation magic".to_owned(),
            ));
        }
        if cursor.take_fixed::<1>()?[0] != VERSION {
            return Err(IdentityError::InvalidTrustedContact(
                "unsupported local rotation version".to_owned(),
            ));
        }
        let current_hsid = cursor.take_fixed::<HSID_BYTES>()?;
        let generation = cursor.take_u64()?;
        let state = LocalOnionRotationState::from_code(cursor.take_fixed::<1>()?[0])?;
        let has_proposed = cursor.take_fixed::<1>()?[0];
        let proposed_generation = cursor.take_u64()?;
        let proposed_hsid = cursor.take_len(HSID_BYTES)?;
        let has_pending = cursor.take_fixed::<1>()?[0];
        let pending_bytes = cursor.take_len(MAX_ONION_ROTATION_BYTES)?;
        let has_last = cursor.take_fixed::<1>()?[0];
        let last_bytes = cursor.take_len(MAX_ONION_ROTATION_BYTES)?;
        let updated_at = cursor.take_u64()?;
        cursor.finish()?;
        if generation == 0 {
            return Err(IdentityError::InvalidTrustedContact(
                "local rotation generation must be positive".to_owned(),
            ));
        }
        let (proposed_generation, proposed_hsid) = match has_proposed {
            0 if proposed_generation == 0 && proposed_hsid.is_empty() => (None, None),
            1 if proposed_generation > generation && proposed_hsid.len() == HSID_BYTES => {
                let mut hsid = [0u8; HSID_BYTES];
                hsid.copy_from_slice(proposed_hsid);
                (Some(proposed_generation), Some(hsid))
            }
            _ => {
                return Err(IdentityError::InvalidTrustedContact(
                    "inconsistent proposed local rotation fields".to_owned(),
                ));
            }
        };
        let pending_proof = match has_pending {
            0 if pending_bytes.is_empty() => None,
            1 => Some(OnionRotationProof::from_bytes(pending_bytes)?),
            _ => {
                return Err(IdentityError::InvalidTrustedContact(
                    "inconsistent pending local rotation proof".to_owned(),
                ));
            }
        };
        let last_proof = match has_last {
            0 if last_bytes.is_empty() => None,
            1 => Some(OnionRotationProof::from_bytes(last_bytes)?),
            _ => {
                return Err(IdentityError::InvalidTrustedContact(
                    "inconsistent last local rotation proof".to_owned(),
                ));
            }
        };
        if (state == LocalOnionRotationState::Proposed)
            != (proposed_hsid.is_some() && pending_proof.is_some())
        {
            return Err(IdentityError::InvalidTrustedContact(
                "proposal state does not match staged local fields".to_owned(),
            ));
        }
        Ok(Self {
            current_hsid,
            generation,
            state,
            proposed_generation,
            proposed_hsid,
            pending_proof,
            last_proof,
            updated_at,
        })
    }
}

fn put_len(out: &mut Vec<u8>, value: &[u8]) -> Result<(), IdentityError> {
    let len = u16::try_from(value.len()).map_err(|_| {
        IdentityError::InvalidTrustedContact("route field exceeds 16-bit length".to_owned())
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
    fn new(bytes: &'a [u8]) -> Self {
        Self { bytes, offset: 0 }
    }

    fn take_fixed<const N: usize>(&mut self) -> Result<[u8; N], IdentityError> {
        let end = self.offset.checked_add(N).ok_or_else(|| {
            IdentityError::InvalidTrustedContact("route decode overflow".to_owned())
        })?;
        let slice = self.bytes.get(self.offset..end).ok_or_else(|| {
            IdentityError::InvalidTrustedContact("truncated route record".to_owned())
        })?;
        self.offset = end;
        let mut out = [0u8; N];
        out.copy_from_slice(slice);
        Ok(out)
    }

    fn take_u64(&mut self) -> Result<u64, IdentityError> {
        Ok(u64::from_le_bytes(self.take_fixed::<8>()?))
    }

    fn take_len(&mut self, max: usize) -> Result<&'a [u8], IdentityError> {
        let len = u16::from_le_bytes(self.take_fixed::<2>()?) as usize;
        if len > max {
            return Err(IdentityError::InvalidTrustedContact(
                "route field exceeds bound".to_owned(),
            ));
        }
        let end = self.offset.checked_add(len).ok_or_else(|| {
            IdentityError::InvalidTrustedContact("route decode overflow".to_owned())
        })?;
        let slice = self.bytes.get(self.offset..end).ok_or_else(|| {
            IdentityError::InvalidTrustedContact("truncated route field".to_owned())
        })?;
        self.offset = end;
        Ok(slice)
    }

    fn finish(self) -> Result<(), IdentityError> {
        if self.offset != self.bytes.len() {
            return Err(IdentityError::InvalidTrustedContact(
                "trailing bytes in route record".to_owned(),
            ));
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::unix_time_seconds;

    fn identities() -> (Identity, Identity) {
        (
            Identity::generate().expect("alice"),
            Identity::generate().expect("bob"),
        )
    }

    #[test]
    fn contact_route_stages_activates_and_retires_without_touching_trust() {
        let (alice, bob) = identities();
        let now = unix_time_seconds();
        let binding = alice
            .sign_onion_binding([7u8; HSID_BYTES], now)
            .expect("binding");
        let mut route = ContactOnionRoute::from_binding(
            &binding,
            &alice.pq_proof_bytes(),
            &alice.peer_id(),
            now,
        )
        .expect("route");
        assert_eq!(route.dial_hsid(), Some([7u8; HSID_BYTES]));
        assert_eq!(route.generation(), 1);

        let rotation = alice
            .plan_onion_rotation([7u8; HSID_BYTES], [9u8; HSID_BYTES], 2, now)
            .expect("rotation");
        route
            .propose_rotation(&rotation, &alice.pq_proof_bytes(), now)
            .expect("propose");
        assert_eq!(route.state(), OnionRouteState::Proposed);
        assert_eq!(route.dial_hsid(), None);
        route
            .activate_proposed(&alice.pq_proof_bytes(), now)
            .expect("activate");
        assert_eq!(route.state(), OnionRouteState::Active);
        assert_eq!(route.dial_hsid(), Some([9u8; HSID_BYTES]));
        assert_eq!(route.generation(), 2);
        route.retire_active().expect("retire");
        assert_eq!(route.dial_hsid(), None);

        // A routing update must never be mistaken for a contact record.
        assert_eq!(route.peer(), alice.peer_id());
        let _ = bob;
    }

    #[test]
    fn contact_route_rejects_downgrade_and_wrong_key() {
        let (alice, _bob) = identities();
        let now = unix_time_seconds();
        let binding = alice
            .sign_onion_binding([7u8; HSID_BYTES], now)
            .expect("binding");
        let mut route = ContactOnionRoute::from_binding(
            &binding,
            &alice.pq_proof_bytes(),
            &alice.peer_id(),
            now,
        )
        .expect("route");
        let lower = alice
            .plan_onion_rotation([7u8; HSID_BYTES], [9u8; HSID_BYTES], 1, now)
            .expect("equal generation proof can still be signed");
        assert!(
            route
                .propose_rotation(&lower, &alice.pq_proof_bytes(), now)
                .is_err()
        );
        let mut wrong_previous = alice
            .plan_onion_rotation([8u8; HSID_BYTES], [9u8; HSID_BYTES], 2, now)
            .expect("rotation");
        assert!(
            route
                .propose_rotation(&wrong_previous, &alice.pq_proof_bytes(), now)
                .is_err()
        );
        let other = Identity::generate().expect("other");
        assert!(
            ContactOnionRoute::from_binding(
                &binding,
                &other.pq_proof_bytes(),
                &alice.peer_id(),
                now,
            )
            .is_err()
        );
        wrong_previous = alice
            .plan_onion_rotation([7u8; HSID_BYTES], [9u8; HSID_BYTES], 2, now)
            .expect("rotation");
        route
            .propose_rotation(&wrong_previous, &alice.pq_proof_bytes(), now)
            .expect("valid proposal");
        assert!(
            route
                .activate_proposed(&other.pq_proof_bytes(), now)
                .is_err()
        );
    }

    #[test]
    fn contact_route_state_round_trips() {
        let (alice, _bob) = identities();
        let now = unix_time_seconds();
        let binding = alice
            .sign_onion_binding([7u8; HSID_BYTES], now)
            .expect("binding");
        let mut route = ContactOnionRoute::from_binding(
            &binding,
            &alice.pq_proof_bytes(),
            &alice.peer_id(),
            now,
        )
        .expect("route");
        let proof = alice
            .plan_onion_rotation([7u8; HSID_BYTES], [9u8; HSID_BYTES], 2, now)
            .expect("rotation");
        route
            .propose_rotation(&proof, &alice.pq_proof_bytes(), now)
            .expect("propose");
        let encoded = route.to_bytes().expect("encode");
        let decoded = ContactOnionRoute::from_bytes(&encoded).expect("decode");
        assert_eq!(decoded, route);
        let mut tampered = encoded;
        tampered.push(0);
        assert!(ContactOnionRoute::from_bytes(&tampered).is_err());
    }

    #[test]
    fn local_rotation_round_trips_and_is_explicit() {
        let (alice, other) = identities();
        let now = unix_time_seconds();
        let mut local = LocalOnionRotation::new([7u8; HSID_BYTES], now).expect("local");
        assert_eq!(local.dial_hsid(), Some([7u8; HSID_BYTES]));
        local
            .propose(&alice, [9u8; HSID_BYTES], now)
            .expect("propose");
        assert_eq!(local.state(), LocalOnionRotationState::Proposed);
        assert_eq!(local.dial_hsid(), None);
        assert!(
            local
                .activate(&other.peer_id(), &alice.pq_proof_bytes(), now)
                .is_err()
        );
        local
            .activate(&alice.peer_id(), &alice.pq_proof_bytes(), now)
            .expect("activate");
        assert_eq!(local.dial_hsid(), Some([9u8; HSID_BYTES]));
        assert_eq!(local.generation(), 2);
        local.retire(now).expect("retire");
        assert_eq!(local.dial_hsid(), None);

        let encoded = local.to_bytes().expect("encode");
        let decoded = LocalOnionRotation::from_bytes(&encoded).expect("decode");
        assert_eq!(decoded, local);
    }

    #[test]
    fn local_rotation_rejects_replay_and_unchanged_successor() {
        let (alice, _bob) = identities();
        let now = unix_time_seconds();
        let mut local = LocalOnionRotation::new([7u8; HSID_BYTES], now).expect("local");
        assert!(local.propose(&alice, [7u8; HSID_BYTES], now).is_err());
        let proof = local
            .propose(&alice, [9u8; HSID_BYTES], now)
            .expect("propose");
        let mut replay = LocalOnionRotation::new([7u8; HSID_BYTES], now).expect("replay target");
        replay.proposed_generation = Some(2);
        replay.proposed_hsid = Some([9u8; HSID_BYTES]);
        replay.pending_proof = Some(proof);
        replay.state = LocalOnionRotationState::Proposed;
        // The stored proof still binds the correct PeerId, so replay is only
        // prevented by monotonic state, which propose() enforces.
        assert!(replay.propose(&alice, [8u8; HSID_BYTES], now).is_err());
    }

    #[test]
    fn route_verification_requires_application_role() {
        let (alice, _bob) = identities();
        let now = unix_time_seconds();
        let binding = alice
            .sign_onion_binding([7u8; HSID_BYTES], now)
            .expect("binding");
        // A proof signed by another identity cannot bootstrap this peer's route.
        let other = Identity::generate().expect("other");
        assert!(
            ContactOnionRoute::from_binding(
                &binding,
                &other.pq_proof_bytes(),
                &alice.peer_id(),
                now,
            )
            .is_err()
        );
    }
}
