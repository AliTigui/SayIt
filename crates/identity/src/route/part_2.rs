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
