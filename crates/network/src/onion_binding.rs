//! Gated request-response proof that a Tor service onion identity belongs to
//! the ML-DSA-65/PeerId identity already admitted by PQ authentication.
//!
//! Only the dialing side verifies a binding: Tor clients do not learn the
//! source onion address of an inbound connection. The service responds with a
//! proof for its own local `HsId`. A missing, replayed, or mismatched proof
//! keeps the connection out of the `Connected` state and closes it. This never
//! changes a `ContactTrustState`.

use std::collections::{HashMap, HashSet};

use libp2p::swarm::ConnectionId;
use libp2p_request_response::{OutboundRequestId, ResponseChannel};
use p2p_identity::{Identity, MAX_ONION_BINDING_BYTES, OnionBindingProof, unix_time_seconds};

use crate::pq_auth;

const REQUEST_DOMAIN: &[u8] = b"p2p-messenger/onion-binding-request/v1";
const RESPONSE_DOMAIN: &[u8] = b"p2p-messenger/onion-binding-response/v1";
const NONCE_BYTES: usize = 32;
/// A signed ML-DSA-65 binding is larger than the small chat frames; the codec
/// bound must include the full canonical proof or every valid proof is rejected.
const MAX_RESPONSE_BYTES: usize = RESPONSE_DOMAIN.len() + NONCE_BYTES + 2 + MAX_ONION_BINDING_BYTES;

type Event = libp2p_request_response::Event<Vec<u8>, Vec<u8>>;
type Message = libp2p_request_response::Message<Vec<u8>, Vec<u8>>;

/// Worker actions computed from binding events. The worker owns all sends and
/// connection closes; this module only decides what should happen.
#[derive(Debug)]
pub(crate) enum Action {
    Respond {
        channel: ResponseChannel<Vec<u8>>,
        bytes: Vec<u8>,
    },
    Authenticated {
        connection_id: ConnectionId,
        peer: libp2p::PeerId,
    },
    Reject {
        connection_id: ConnectionId,
        peer: libp2p::PeerId,
        reason: &'static str,
    },
}

struct Session {
    peer: libp2p::PeerId,
    nonce: [u8; NONCE_BYTES],
    expected_hsid: [u8; 32],
    outbound: OutboundRequestId,
}

/// State for outbound onion-binding verification.
#[derive(Default)]
pub(crate) struct OnionBinding {
    sessions: HashMap<ConnectionId, Session>,
    by_outbound: HashMap<OutboundRequestId, ConnectionId>,
    authenticated: HashSet<ConnectionId>,
}

impl OnionBinding {
    /// Register the outbound request created after PQ admission succeeds.
    pub(crate) fn start(
        &mut self,
        connection_id: ConnectionId,
        peer: libp2p::PeerId,
        expected_hsid: [u8; 32],
        nonce: [u8; NONCE_BYTES],
        outbound: OutboundRequestId,
    ) {
        self.by_outbound.insert(outbound, connection_id);
        self.sessions.insert(
            connection_id,
            Session {
                peer,
                nonce,
                expected_hsid,
                outbound,
            },
        );
    }

    /// True when an outbound binding session is still pending. Inbound
    /// connections have no local session and are gated only by PQ admission.
    pub(crate) fn can_receive(&self, connection_id: ConnectionId) -> bool {
        !self.sessions.contains_key(&connection_id) || self.authenticated.contains(&connection_id)
    }

    /// True while an outbound binding proof is outstanding or already verified.
    pub(crate) fn has_session(&self, connection_id: ConnectionId) -> bool {
        self.sessions.contains_key(&connection_id)
    }

    /// True only after a valid signed binding was verified on this connection.
    pub(crate) fn is_authenticated(&self, connection_id: ConnectionId) -> bool {
        self.authenticated.contains(&connection_id)
    }

    pub(crate) fn on_closed(&mut self, connection_id: ConnectionId) {
        if let Some(session) = self.sessions.remove(&connection_id) {
            self.by_outbound.remove(&session.outbound);
        }
        self.authenticated.remove(&connection_id);
    }

    /// Consume one binding protocol event.
    pub(crate) fn handle_event(
        &mut self,
        event: Event,
        identity: &Identity,
        local_hsid: Option<[u8; 32]>,
        pq_proof: impl Fn(ConnectionId) -> Option<Vec<u8>>,
    ) -> Vec<Action> {
        match event {
            Event::Message {
                peer,
                connection_id,
                message:
                    Message::Request {
                        request, channel, ..
                    },
            } => self.on_request(peer, connection_id, &request, channel, identity, local_hsid),
            Event::Message {
                peer,
                connection_id,
                message:
                    Message::Response {
                        request_id,
                        response,
                    },
            } => self.on_response(peer, connection_id, request_id, &response, pq_proof),
            Event::OutboundFailure {
                peer,
                connection_id,
                ..
            } => vec![Action::Reject {
                connection_id,
                peer,
                reason: "onion binding request failed",
            }],
            Event::InboundFailure {
                peer,
                connection_id,
                ..
            } => vec![Action::Reject {
                connection_id,
                peer,
                reason: "onion binding response failed",
            }],
            Event::ResponseSent { .. } => Vec::new(),
        }
    }

    fn on_request(
        &mut self,
        peer: libp2p::PeerId,
        connection_id: ConnectionId,
        bytes: &[u8],
        channel: ResponseChannel<Vec<u8>>,
        identity: &Identity,
        local_hsid: Option<[u8; 32]>,
    ) -> Vec<Action> {
        let _ = peer;
        let Some(nonce) = decode_request(bytes) else {
            return vec![Action::Reject {
                connection_id,
                peer,
                reason: "onion binding request is malformed",
            }];
        };
        let Some(hsid) = local_hsid else {
            return vec![Action::Reject {
                connection_id,
                peer,
                reason: "peer requested a binding but no local onion service exists",
            }];
        };
        let now = unix_time_seconds();
        let binding = match identity.sign_onion_binding(hsid, now) {
            Ok(binding) => binding,
            Err(_) => {
                return vec![Action::Reject {
                    connection_id,
                    peer,
                    reason: "onion binding could not be signed",
                }];
            }
        };
        let proof = match binding.to_bytes() {
            Ok(proof) => proof,
            Err(_) => {
                return vec![Action::Reject {
                    connection_id,
                    peer,
                    reason: "onion binding could not be encoded",
                }];
            }
        };
        vec![Action::Respond {
            channel,
            bytes: encode_response(&nonce, &proof),
        }]
    }

    fn on_response<F>(
        &mut self,
        peer: libp2p::PeerId,
        connection_id: ConnectionId,
        request_id: OutboundRequestId,
        bytes: &[u8],
        pq_proof: F,
    ) -> Vec<Action>
    where
        F: Fn(ConnectionId) -> Option<Vec<u8>>,
    {
        let Some(mapped) = self.by_outbound.remove(&request_id) else {
            return Vec::new();
        };
        if mapped != connection_id {
            return vec![Action::Reject {
                connection_id,
                peer,
                reason: "onion binding response used the wrong connection",
            }];
        }
        let Some(session) = self.sessions.get(&connection_id) else {
            return vec![Action::Reject {
                connection_id,
                peer,
                reason: "onion binding response had no session",
            }];
        };
        if session.peer != peer || session.outbound != request_id {
            return vec![Action::Reject {
                connection_id,
                peer,
                reason: "onion binding response mismatched the session",
            }];
        }
        let (nonce, proof_bytes) = match decode_response(bytes) {
            Some(decoded) => decoded,
            None => {
                return vec![Action::Reject {
                    connection_id,
                    peer,
                    reason: "onion binding response is malformed",
                }];
            }
        };
        if nonce != session.nonce {
            return vec![Action::Reject {
                connection_id,
                peer,
                reason: "onion binding nonce echo mismatch",
            }];
        }
        let proof = match OnionBindingProof::from_bytes(&proof_bytes) {
            Ok(proof) => proof,
            Err(_) => {
                return vec![Action::Reject {
                    connection_id,
                    peer,
                    reason: "onion binding proof is malformed",
                }];
            }
        };
        let Some(pq_proof_bytes) = pq_proof(connection_id) else {
            return vec![Action::Reject {
                connection_id,
                peer,
                reason: "onion binding had no verified PQ identity proof",
            }];
        };
        if proof
            .verify(
                &pq_proof_bytes,
                &peer,
                &session.expected_hsid,
                unix_time_seconds(),
            )
            .is_err()
        {
            return vec![Action::Reject {
                connection_id,
                peer,
                reason: "onion address is not bound to the authenticated PeerId",
            }];
        }
        if self.authenticated.insert(connection_id) {
            vec![Action::Authenticated {
                connection_id,
                peer,
            }]
        } else {
            Vec::new()
        }
    }
}

pub(crate) fn encode_request(nonce: &[u8; NONCE_BYTES]) -> Vec<u8> {
    let mut bytes = Vec::with_capacity(REQUEST_DOMAIN.len() + NONCE_BYTES);
    bytes.extend_from_slice(REQUEST_DOMAIN);
    bytes.extend_from_slice(nonce);
    bytes
}

fn decode_request(bytes: &[u8]) -> Option<[u8; NONCE_BYTES]> {
    let rest = bytes.strip_prefix(REQUEST_DOMAIN)?;
    rest.try_into().ok()
}

fn encode_response(nonce: &[u8; NONCE_BYTES], proof: &[u8]) -> Vec<u8> {
    let mut bytes = Vec::with_capacity(RESPONSE_DOMAIN.len() + NONCE_BYTES + 2 + proof.len());
    bytes.extend_from_slice(RESPONSE_DOMAIN);
    bytes.extend_from_slice(nonce);
    let len = u16::try_from(proof.len()).expect("binding proof fits in u16");
    bytes.extend_from_slice(&len.to_le_bytes());
    bytes.extend_from_slice(proof);
    bytes
}

fn decode_response(bytes: &[u8]) -> Option<([u8; NONCE_BYTES], Vec<u8>)> {
    if bytes.len() > MAX_RESPONSE_BYTES {
        return None;
    }
    let rest = bytes.strip_prefix(RESPONSE_DOMAIN)?;
    if rest.len() < NONCE_BYTES + 2 {
        return None;
    }
    let nonce = rest.get(..NONCE_BYTES)?.try_into().ok()?;
    let len = u16::from_le_bytes(rest.get(NONCE_BYTES..NONCE_BYTES + 2)?.try_into().ok()?) as usize;
    if len == 0 || rest.len() != NONCE_BYTES + 2 + len {
        return None;
    }
    Some((nonce, rest[NONCE_BYTES + 2..].to_vec()))
}

pub(crate) fn random_nonce() -> Result<[u8; NONCE_BYTES], String> {
    pq_auth::random_nonce().map_err(|error| error.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn request_and_response_frames_round_trip() {
        let nonce = [7u8; NONCE_BYTES];
        let proof = vec![1u8, 2, 3];
        assert_eq!(decode_request(&encode_request(&nonce)), Some(nonce));
        assert_eq!(
            decode_response(&encode_response(&nonce, &proof)),
            Some((nonce, proof))
        );
    }

    #[test]
    fn malformed_and_truncated_frames_are_rejected() {
        assert_eq!(decode_request(&[0u8; NONCE_BYTES]), None);
        let mut response = encode_response(&[1u8; NONCE_BYTES], &[9u8; 8]);
        response.pop();
        assert_eq!(decode_response(&response), None);
        let mut oversized = encode_response(&[1u8; NONCE_BYTES], &[9u8; 600]);
        oversized.extend_from_slice(&[0u8; 100]);
        assert_eq!(decode_response(&oversized), None);
    }

    fn outbound_request_id(peer: libp2p::PeerId) -> OutboundRequestId {
        // Obtain a real opaque ID from the upstream behaviour rather than
        // relying on its private representation.
        let mut behaviour =
            libp2p_request_response::Behaviour::<crate::protocol::MessageCodec>::new(
                [(
                    crate::protocol::ONION_BINDING_PROTOCOL.to_owned(),
                    libp2p_request_response::ProtocolSupport::Full,
                )],
                libp2p_request_response::Config::default(),
            );
        behaviour.send_request(&peer, encode_request(&[9u8; NONCE_BYTES]))
    }

    fn response_event(
        peer: libp2p::PeerId,
        connection_id: ConnectionId,
        request_id: OutboundRequestId,
        response: Vec<u8>,
    ) -> Event {
        Event::Message {
            peer,
            connection_id,
            message: Message::Response {
                request_id,
                response,
            },
        }
    }

    #[test]
    fn valid_binding_authenticates_only_its_own_connection() {
        let identity = Identity::generate().expect("identity");
        let peer = identity.peer_id();
        let connection_id = ConnectionId::new_unchecked(41);
        let hsid = [3u8; 32];
        let nonce = [7u8; NONCE_BYTES];
        let request_id = outbound_request_id(peer);
        let proof = identity
            .sign_onion_binding(hsid, unix_time_seconds())
            .expect("sign binding")
            .to_bytes()
            .expect("encode binding");
        let mut state = OnionBinding::default();
        state.start(connection_id, peer, hsid, nonce, request_id);
        assert!(state.has_session(connection_id));
        assert!(!state.is_authenticated(connection_id));
        assert!(!state.can_receive(connection_id));

        let actions = state.handle_event(
            response_event(
                peer,
                connection_id,
                request_id,
                encode_response(&nonce, &proof),
            ),
            &identity,
            Some(hsid),
            |_| Some(identity.pq_proof_bytes()),
        );
        assert!(
            matches!(
                actions.as_slice(),
                [Action::Authenticated {
                    connection_id: id,
                    peer: authenticated_peer,
                }] if *id == connection_id && *authenticated_peer == peer
            ),
            "unexpected actions: {actions:?}"
        );
        assert!(state.is_authenticated(connection_id));
        assert!(state.can_receive(connection_id));
        assert!(
            !state
                .handle_event(
                    response_event(
                        peer,
                        connection_id,
                        request_id,
                        encode_response(&nonce, &proof)
                    ),
                    &identity,
                    Some(hsid),
                    |_| Some(identity.pq_proof_bytes()),
                )
                .iter()
                .any(|action| matches!(action, Action::Authenticated { .. }))
        );
    }

    #[test]
    fn binding_for_a_different_onion_is_rejected() {
        let identity = Identity::generate().expect("identity");
        let peer = identity.peer_id();
        let connection_id = ConnectionId::new_unchecked(42);
        let expected_hsid = [4u8; 32];
        let signed_hsid = [5u8; 32];
        let nonce = [8u8; NONCE_BYTES];
        let request_id = outbound_request_id(peer);
        let proof = identity
            .sign_onion_binding(signed_hsid, unix_time_seconds())
            .expect("sign binding")
            .to_bytes()
            .expect("encode binding");
        let mut state = OnionBinding::default();
        state.start(connection_id, peer, expected_hsid, nonce, request_id);

        let actions = state.handle_event(
            response_event(
                peer,
                connection_id,
                request_id,
                encode_response(&nonce, &proof),
            ),
            &identity,
            Some(expected_hsid),
            |_| Some(identity.pq_proof_bytes()),
        );
        assert!(matches!(
            actions.as_slice(),
            [Action::Reject { reason, .. }] if reason.contains("not bound")
        ));
        assert!(!state.is_authenticated(connection_id));
    }

    #[test]
    fn missing_binding_or_pq_proof_never_authenticates() {
        let identity = Identity::generate().expect("identity");
        let peer = identity.peer_id();
        let connection_id = ConnectionId::new_unchecked(43);
        let hsid = [6u8; 32];
        let nonce = [9u8; NONCE_BYTES];
        let request_id = outbound_request_id(peer);
        let proof = identity
            .sign_onion_binding(hsid, unix_time_seconds())
            .expect("sign binding")
            .to_bytes()
            .expect("encode binding");

        let mut failed = OnionBinding::default();
        failed.start(connection_id, peer, hsid, nonce, request_id);
        let actions = failed.handle_event(
            Event::OutboundFailure {
                peer,
                connection_id,
                request_id,
                error: libp2p_request_response::OutboundFailure::Timeout,
            },
            &identity,
            Some(hsid),
            |_| Some(identity.pq_proof_bytes()),
        );
        assert!(matches!(
            actions.as_slice(),
            [Action::Reject { reason, .. }] if reason.contains("request failed")
        ));
        assert!(!failed.is_authenticated(connection_id));

        let mut no_pq = OnionBinding::default();
        no_pq.start(connection_id, peer, hsid, nonce, request_id);
        let actions = no_pq.handle_event(
            response_event(
                peer,
                connection_id,
                request_id,
                encode_response(&nonce, &proof),
            ),
            &identity,
            Some(hsid),
            |_| None,
        );
        assert!(matches!(
            actions.as_slice(),
            [Action::Reject { reason, .. }] if reason.contains("no verified PQ")
        ));
        assert!(!no_pq.is_authenticated(connection_id));
    }
}
