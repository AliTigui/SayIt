#[test]
fn contact_trust_rows_show_four_states_without_private_material() {
    use p2p_identity::{
        accept_verification_offer, new_verification_offer, unix_time_seconds,
        verify_verification_response,
    };

    let alice = Identity::generate().expect("alice");
    let bob = Identity::generate().expect("bob");
    let changed_peer = Identity::generate().expect("changed");
    let compromised_peer = Identity::generate().expect("compromised");

    let mut verified = TrustedContactRecord::new_unverified(
        bob.peer_id(),
        bob.public_key_bytes(),
        Some("verified contact".to_owned()),
    )
    .expect("verified record");
    let offer = new_verification_offer(&alice, bob.peer_id(), unix_time_seconds())
        .expect("verification offer");
    let response = accept_verification_offer(&bob, &offer, unix_time_seconds()).expect("response");
    let summary =
        verify_verification_response(&offer, &response, unix_time_seconds()).expect("summary");
    verified
        .apply_verified(&summary, unix_time_seconds())
        .expect("apply verification");

    let mut changed = TrustedContactRecord::new_unverified(
        changed_peer.peer_id(),
        changed_peer.public_key_bytes(),
        None,
    )
    .expect("changed record");
    changed.mark_changed(TrustChangeReason::RootChanged);
    let mut compromised = TrustedContactRecord::new_unverified(
        compromised_peer.peer_id(),
        compromised_peer.public_key_bytes(),
        None,
    )
    .expect("compromised record");
    compromised.mark_compromised();
    let unverified =
        TrustedContactRecord::new_unverified(alice.peer_id(), alice.public_key_bytes(), None)
            .expect("unverified record");

    let rows = contact_trust_rows(
        ContactTrustPolicy::RequireVerified,
        &[verified, unverified, changed, compromised],
    );
    assert_eq!(rows.len(), 6);
    assert!(
        rows[0]
            .value
            .contains("requires completed out-of-band verification")
    );
    let trust = rows
        .iter()
        .filter(|row| row.label == "Contact trust")
        .map(|row| row.value.as_str())
        .collect::<Vec<_>>();
    assert_eq!(trust.len(), 4);
    assert!(trust[0].contains(ContactTrustState::Verified.description()));
    assert!(trust[1].contains(ContactTrustState::Unverified.description()));
    assert!(trust[2].contains(ContactTrustState::Changed.description()));
    assert!(trust[3].contains(ContactTrustState::Compromised.description()));
    let joined = trust.join("\n");
    assert!(!joined.contains("private"));
    assert!(!joined.contains("seed"));
    let all_values = rows
        .iter()
        .map(|row| row.value.to_ascii_lowercase())
        .collect::<Vec<_>>()
        .join("\n");
    for route_term in ["tor", "socks", "onion", "route", "anonymity", "ip hiding"] {
        assert!(
            !all_values.contains(route_term),
            "contact trust must not imply a route claim: {route_term}"
        );
    }
}

#[test]
fn network_details_keep_the_bounded_non_claims() {
    let details = network_settings_details();
    assert!(details.contains("explicit opt-ins"));
    assert!(details.contains("advisory only"));
    assert!(details.contains("relay"));
    assert!(details.contains("maturity-limited"));
    assert!(details.contains("not a production anonymity claim"));
    assert!(details.contains("Application v4 hides sender"));
    assert!(details.contains("Wire bytes carry no transferable long-term-key authorship proof"));
    assert!(details.contains("configured SOCKS5 proxy is policy only"));
}

#[test]
fn onion_rotation_rows_separate_route_state_from_trust() {
    let contact = Identity::generate().expect("contact identity");
    let now = p2p_identity::unix_time_seconds();
    let local = p2p_identity::LocalOnionRotation::new([7u8; 32], now).expect("local rotation");
    let binding = contact
        .sign_onion_binding([7u8; 32], now)
        .expect("binding proof");
    let route = p2p_identity::ContactOnionRoute::from_binding(
        &binding,
        &contact.pq_proof_bytes(),
        &contact.peer_id(),
        now,
    )
    .expect("contact route");
    let rows = onion_rotation_rows(Some(&local), &[route]);
    let values = rows
        .iter()
        .map(|row| row.value.as_str())
        .collect::<Vec<_>>()
        .join("\n");
    assert!(values.contains("configured route; anonymity not verified"));
    assert!(values.contains("generation 1"));
    assert!(!values.contains("SAS"));
    assert!(!values.contains("verified contact"));
    assert!(!values.contains("Tor verified"));
    assert!(!values.contains("malware"));
}
