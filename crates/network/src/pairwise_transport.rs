//! Phase 2 groundwork for selecting a pairwise transport keypair.
//!
//! This adapter validates a local [`PairwiseIdentityRecord`] and imports only
//! its derived libp2p transport key. It does not select a route, open a
//! listener, dial a peer, construct a swarm, or change the global `PeerId`
//! currently used by `Network::start`. It is therefore not Phase 2
//! implementation and does not establish per-contact routing, unlinkability,
//! or traffic-analysis resistance.

// This module is intentionally unreferenced until the separately audited
// per-relationship swarm refactor. Keep the groundwork visible without
// pretending that a transport path consumes it yet.
#![allow(dead_code)]

use std::fmt;

use libp2p::PeerId;
use p2p_identity::{IdentityError, PairwiseIdentityRecord};

use crate::NetworkError;

/// A validated libp2p transport keypair derived for one relationship.
///
/// The private key is kept only inside libp2p's `Keypair`; this wrapper's
/// [`fmt::Debug`] never prints it.
#[derive(Clone)]
pub(crate) struct PairwiseTransportKeypair {
    keypair: libp2p::identity::Keypair,
    peer: PeerId,
}

impl PairwiseTransportKeypair {
    /// Import the derived transport key from an active, correctly signed,
    /// unexpired pairwise record at the supplied time.
    ///
    /// The caller supplies the validation time explicitly so expiry and
    /// future-dated records are tested deterministically. Nothing here renews a
    /// credential or promotes trust.
    pub(crate) fn from_record_at(
        record: &PairwiseIdentityRecord,
        now: u64,
    ) -> Result<Self, NetworkError> {
        record.validate_active_at(now).map_err(map_identity_error)?;

        let expected = record.pairwise_peer();
        if expected == record.peer() {
            return Err(NetworkError::InvalidPairwiseTransport(
                "pairwise transport peer equals the bound contact peer".to_owned(),
            ));
        }

        let encoded = record.identity().export_keypair_bytes();
        let keypair =
            libp2p::identity::Keypair::from_protobuf_encoding(&encoded).map_err(|_| {
                NetworkError::InvalidPairwiseTransport(
                    "pairwise transport private key cannot be decoded".to_owned(),
                )
            })?;
        let peer = verify_imported_peer(&keypair, expected)?;
        Ok(Self { keypair, peer })
    }

    /// The imported libp2p keypair. Construction of any swarm remains the
    /// caller's explicit, separately audited decision.
    pub(crate) fn keypair(&self) -> &libp2p::identity::Keypair {
        &self.keypair
    }

    /// The authenticated `PeerId` derived from the pairwise transport key.
    pub(crate) fn peer_id(&self) -> PeerId {
        self.peer
    }
}

impl fmt::Debug for PairwiseTransportKeypair {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PairwiseTransportKeypair")
            .field("peer", &self.peer)
            .field("keypair", &"<redacted>")
            .finish()
    }
}

/// Bind the imported private key to the `PeerId` authenticated from the signed
/// pairwise record. This rejects a wrong or substituted key before it can reach
/// a future swarm builder.
fn verify_imported_peer(
    keypair: &libp2p::identity::Keypair,
    expected: PeerId,
) -> Result<PeerId, NetworkError> {
    let imported = keypair.public().to_peer_id();
    if imported != expected {
        return Err(NetworkError::InvalidPairwiseTransport(
            "imported pairwise key does not match the signed transport PeerId".to_owned(),
        ));
    }
    Ok(imported)
}

fn map_identity_error(error: IdentityError) -> NetworkError {
    match error {
        IdentityError::PairwiseRevoked => NetworkError::PairwiseTransportRevoked,
        IdentityError::PairwiseDowngrade => NetworkError::PairwiseTransportDowngrade,
        other => NetworkError::InvalidPairwiseTransport(other.to_string()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use p2p_identity::{
        DEFAULT_CERT_VALIDITY_SECONDS, Identity, PairwiseIdentityState, PairwiseRelationshipId,
        unix_time_seconds,
    };

    fn root() -> Identity {
        Identity::generate().expect("root identity")
    }

    fn relationship(byte: u8) -> PairwiseRelationshipId {
        PairwiseRelationshipId::from_bytes(&[byte; 16]).expect("relationship id")
    }

    #[test]
    fn derived_transport_peer_ids_are_distinct_from_root_and_contact() {
        let root = root();
        let contact = Identity::generate().expect("contact identity").peer_id();
        let now = unix_time_seconds();

        let first = PairwiseIdentityRecord::derive(&root, contact, relationship(1), 1, now)
            .expect("first pairwise record");
        let second = PairwiseIdentityRecord::derive(&root, contact, relationship(2), 1, now)
            .expect("second pairwise record");
        let rotated = first.rotate(&root, now).expect("explicit rotation");

        let first_key = PairwiseTransportKeypair::from_record_at(&first, now)
            .expect("valid first pairwise transport key");
        let second_key = PairwiseTransportKeypair::from_record_at(&second, now)
            .expect("valid second pairwise transport key");
        let rotated_key = PairwiseTransportKeypair::from_record_at(&rotated, now)
            .expect("valid rotated pairwise transport key");

        assert_eq!(first_key.peer_id(), first.pairwise_peer());
        assert_eq!(second_key.peer_id(), second.pairwise_peer());
        assert_eq!(rotated_key.peer_id(), rotated.pairwise_peer());
        assert_ne!(first_key.peer_id(), second_key.peer_id());
        assert_ne!(first_key.peer_id(), rotated_key.peer_id());

        for key in [&first_key, &second_key, &rotated_key] {
            assert_ne!(key.peer_id(), root.peer_id());
            assert_ne!(key.peer_id(), contact);
        }

        let root_keypair =
            libp2p::identity::Keypair::from_protobuf_encoding(&root.export_keypair_bytes())
                .expect("root transport key");
        assert_eq!(root_keypair.public().to_peer_id(), root.peer_id());
        assert_ne!(first_key.peer_id(), root_keypair.public().to_peer_id());
    }

    #[test]
    fn rejects_root_peer_id_mismatch_before_import() {
        let root = root();
        let contact = Identity::generate().expect("contact identity").peer_id();
        let now = unix_time_seconds();
        let record = PairwiseIdentityRecord::derive(&root, contact, relationship(3), 1, now)
            .expect("pairwise record");
        let encoded = record.identity().export_keypair_bytes();
        let keypair = libp2p::identity::Keypair::from_protobuf_encoding(&encoded)
            .expect("pairwise transport key");

        assert_eq!(record.pairwise_peer(), keypair.public().to_peer_id());
        assert!(matches!(
            verify_imported_peer(&keypair, root.peer_id()),
            Err(NetworkError::InvalidPairwiseTransport(_))
        ));
        assert!(matches!(
            verify_imported_peer(&keypair, contact),
            Err(NetworkError::InvalidPairwiseTransport(_))
        ));
    }

    #[test]
    fn rejects_revoked_and_superseded_records() {
        let root = root();
        let contact = Identity::generate().expect("contact identity").peer_id();
        let now = unix_time_seconds();
        let active = PairwiseIdentityRecord::derive(&root, contact, relationship(4), 1, now)
            .expect("active record");

        let revoked = active.clone().revoke().expect("signed revocation");
        assert_eq!(revoked.state(), PairwiseIdentityState::Revoked);
        assert!(matches!(
            PairwiseTransportKeypair::from_record_at(&revoked, now),
            Err(NetworkError::PairwiseTransportRevoked)
        ));

        let superseded = active.supersede().expect("signed supersession");
        assert_eq!(superseded.state(), PairwiseIdentityState::Superseded);
        assert!(matches!(
            PairwiseTransportKeypair::from_record_at(&superseded, now),
            Err(NetworkError::PairwiseTransportDowngrade)
        ));
    }

    #[test]
    fn rejects_future_dated_and_expired_records() {
        let root = root();
        let contact = Identity::generate().expect("contact identity").peer_id();
        let now = unix_time_seconds();

        let record = PairwiseIdentityRecord::derive(&root, contact, relationship(5), 1, now)
            .expect("pairwise record");
        assert!(matches!(
            PairwiseTransportKeypair::from_record_at(&record, now.saturating_sub(3_600),),
            Err(NetworkError::InvalidPairwiseTransport(_))
        ));
        assert!(matches!(
            PairwiseTransportKeypair::from_record_at(
                &record,
                now.saturating_add(DEFAULT_CERT_VALIDITY_SECONDS + 1),
            ),
            Err(NetworkError::InvalidPairwiseTransport(_))
        ));
    }

    #[test]
    fn debug_output_redacts_private_key_material() {
        let root = root();
        let contact = Identity::generate().expect("contact identity").peer_id();
        let now = unix_time_seconds();
        let record = PairwiseIdentityRecord::derive(&root, contact, relationship(7), 1, now)
            .expect("pairwise record");
        let key =
            PairwiseTransportKeypair::from_record_at(&record, now).expect("pairwise transport key");

        let debug = format!("{key:?}");
        let encoded = record.identity().export_keypair_bytes();
        let secret_hex = encoded
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect::<String>();
        assert_eq!(
            debug,
            format!(
                "PairwiseTransportKeypair {{ peer: {:?}, keypair: \"<redacted>\" }}",
                key.peer_id()
            )
        );
        assert!(!debug.contains(&secret_hex));
    }
}
