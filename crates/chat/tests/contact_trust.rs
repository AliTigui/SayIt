//! Adversarial acceptance tests for persistent contact verification.
//! No external network, CI, or human verification is involved.

use std::str::FromStr;
use std::thread;
use std::time::{Duration, Instant};

use p2p_chat::{
    ContactTrustPolicy, ContactTrustState, ConversationStatus, MessengerController, parse_address,
};

use p2p_identity::{
    ContactPayload, Identity, IdentityRole, unix_time_seconds, verify_verification_response,
};
use p2p_network::{ConnectionState, NetworkConfig};
use p2p_storage::Vault;

fn local_config() -> NetworkConfig {
    NetworkConfig {
        listen_addr: libp2p::Multiaddr::from_str("/ip4/127.0.0.1/tcp/0").expect("valid multiaddr"),
        max_redial_attempts: 0,
        ..NetworkConfig::direct()
    }
}

fn wait_for<F>(label: &str, mut predicate: F, timeout: Duration)
where
    F: FnMut() -> bool,
{
    let deadline = Instant::now() + timeout;
    while Instant::now() < deadline {
        if predicate() {
            return;
        }
        thread::sleep(Duration::from_millis(10));
    }
    panic!("{label} was not met before the timeout");
}

fn connect(
    alice: &mut MessengerController,
    bob: &mut MessengerController,
    bob_id: &Identity,
) -> String {
    let listening = |state: &ConnectionState| matches!(state, ConnectionState::Listening { addresses } if !addresses.is_empty());
    wait_for(
        "alice listening",
        || {
            alice.poll();
            listening(alice.connection_state())
        },
        Duration::from_secs(10),
    );
    wait_for(
        "bob listening",
        || {
            bob.poll();
            listening(bob.connection_state())
        },
        Duration::from_secs(10),
    );
    let address = bob.listen_addresses().into_iter().next().expect("address");
    let target = format!("{address}/p2p/{}", bob_id.peer_id());
    alice
        .connect(parse_address(&target).expect("valid target"))
        .expect("dial queued");
    wait_connected(alice, bob);
    target
}

fn wait_connected(alice: &mut MessengerController, bob: &mut MessengerController) {
    let connected = |state: &ConnectionState| matches!(state, ConnectionState::Connected { peers } if peers.len() == 1);
    wait_for(
        "alice connected",
        || {
            alice.poll();
            connected(alice.connection_state())
        },
        Duration::from_secs(10),
    );
    wait_for(
        "bob connected",
        || {
            bob.poll();
            connected(bob.connection_state())
        },
        Duration::from_secs(10),
    );
}

fn contact_uri(identity: &Identity) -> String {
    ContactPayload::new(identity.peer_id(), identity.public_key().clone(), None)
        .expect("contact payload")
        .encode()
}

#[test]
fn wrong_sas_blocks_setup_and_correct_mutual_sas_promotes_trust() {
    let alice_dir = tempfile::tempdir().expect("alice vault dir");
    let bob_dir = tempfile::tempdir().expect("bob vault dir");
    let alice_id = Identity::generate().expect("alice identity");
    let bob_id = Identity::generate().expect("bob identity");

    let alice_vault = Vault::open(alice_dir.path()).expect("open alice vault");
    let alice_session = alice_vault
        .create("alice", "alice-password", &alice_id)
        .expect("create alice vault");

    let bob_vault = Vault::open(bob_dir.path()).expect("open bob vault");
    let bob_session = bob_vault
        .create("bob", "bob-password", &bob_id)
        .expect("create bob vault");

    let mut alice =
        MessengerController::start_with_control_log(&alice_id, local_config(), alice_session)
            .expect("alice controller");
    let mut bob = MessengerController::start_with_control_log(&bob_id, local_config(), bob_session)
        .expect("bob controller");
    alice.set_trust_policy(ContactTrustPolicy::RequireVerified);
    bob.set_trust_policy(ContactTrustPolicy::RequireVerified);

    alice
        .import_contact_uri(&contact_uri(&bob_id))
        .expect("import bob");
    bob.import_contact_uri(&contact_uri(&alice_id))
        .expect("import alice");
    assert_eq!(
        alice
            .contact_trust_state(bob_id.peer_id())
            .expect("alice trust query"),
        ContactTrustState::Unverified
    );

    let target = format!("/ip4/127.0.0.1/tcp/9/p2p/{}", bob_id.peer_id());

    let error = alice
        .connect(parse_address(&target).expect("valid target"))
        .expect_err("unverified peer must not be authorized");

    assert!(
        error.to_string().contains("no locally pinned"),
        "unexpected dial error: {error}"
    );
    assert!(
        alice.start_conversation(bob_id.peer_id()).is_err(),
        "RequireVerified must block an unverified peer"
    );

    let offer = alice
        .begin_contact_verification(bob_id.peer_id())
        .expect("offer");
    let response = bob
        .respond_to_contact_verification(&offer)
        .expect("response");
    let decoded_offer = p2p_identity::decode_verification_offer(&offer).expect("decode offer");

    let decoded_response =
        p2p_identity::decode_verification_response(&response).expect("decode response");

    let summary =
        verify_verification_response(&decoded_offer, &decoded_response, unix_time_seconds())
            .expect("verification summary");

    let wrong_sas = if summary.sas() == "00000-00000" {
        "11111-11111"
    } else {
        "00000-00000"
    };
    assert!(
        alice
            .complete_contact_verification(&response, wrong_sas)
            .is_err(),
        "a mismatched SAS must fail"
    );

    assert_eq!(
        alice
            .contact_trust_state(bob_id.peer_id())
            .expect("changed state"),
        ContactTrustState::Changed
    );
    assert!(alice.start_conversation(bob_id.peer_id()).is_err());

    alice
        .reset_contact_trust(bob_id.peer_id())
        .expect("explicit reset");
    let offer = alice
        .begin_contact_verification(bob_id.peer_id())
        .expect("fresh offer");
    let response = bob
        .respond_to_contact_verification(&offer)
        .expect("fresh response");
    let now = unix_time_seconds();
    let decoded_offer =
        p2p_identity::decode_verification_offer(&offer).expect("decode fresh offer");
    let decoded_response =
        p2p_identity::decode_verification_response(&response).expect("decode fresh response");
    let fresh_summary = verify_verification_response(&decoded_offer, &decoded_response, now)
        .expect("fresh summary");
    alice
        .complete_contact_verification(&response, fresh_summary.sas())
        .expect("correct SAS");
    assert_eq!(
        alice
            .contact_trust_state(bob_id.peer_id())
            .expect("verified state"),
        ContactTrustState::Verified
    );
    // Alice's verification must not independently verify Alice
    // on Bob's device.
    assert_eq!(
        bob.contact_trust_state(alice_id.peer_id())
            .expect("bob trust state"),
        ContactTrustState::Unverified
    );

    // Bob cannot dial even after Alice has confirmed her own SAS.
    let bob_target = format!("/ip4/127.0.0.1/tcp/9/p2p/{}", alice_id.peer_id());
    let error = bob
        .connect(parse_address(&bob_target).expect("valid target"))
        .expect_err("unilateral confirmation must not authorize Bob's dial");
    assert!(error.to_string().contains("no locally pinned"));

    // A consumed response cannot be reused as a fresh local confirmation.
    assert!(
        alice
            .complete_contact_verification(&response, fresh_summary.sas())
            .is_err()
    );

    // Bob independently verifies Alice.
    let reverse_offer = bob
        .begin_contact_verification(alice_id.peer_id())
        .expect("reverse verification offer");

    let reverse_response = alice
        .respond_to_contact_verification(&reverse_offer)
        .expect("reverse verification response");

    let decoded_reverse_offer =
        p2p_identity::decode_verification_offer(&reverse_offer).expect("decode reverse offer");

    let decoded_reverse_response = p2p_identity::decode_verification_response(&reverse_response)
        .expect("decode reverse response");

    let reverse_summary = verify_verification_response(
        &decoded_reverse_offer,
        &decoded_reverse_response,
        unix_time_seconds(),
    )
    .expect("reverse verification summary");

    bob.complete_contact_verification(&reverse_response, reverse_summary.sas())
        .expect("bob confirms correct SAS");

    assert_eq!(
        bob.contact_trust_state(alice_id.peer_id())
            .expect("bob verified state"),
        ContactTrustState::Verified
    );

    // Both peers are now locally verified.
    let actual_target = connect(&mut alice, &mut bob, &bob_id);

    alice
        .start_conversation(bob_id.peer_id())
        .expect("verified setup allowed");
    wait_for(
        "setup joined",
        || {
            alice.poll();
            bob.poll();
            let alice_ready = alice
                .active_info()
                .is_some_and(|info| info.status == ConversationStatus::Joined);
            let bob_ready = bob
                .active_info()
                .is_some_and(|info| info.status == ConversationStatus::Joined);
            alice_ready && bob_ready
        },
        Duration::from_secs(10),
    );

    // A mismatch for an already authorized contact must also revoke the
    // existing connection, not merely change its encrypted vault record.
    let offer = alice
        .begin_contact_verification(bob_id.peer_id())
        .expect("offer");
    let response = bob
        .respond_to_contact_verification(&offer)
        .expect("response");
    let correct = alice
        .contact_verification_sas(&offer, &response)
        .expect("SAS");
    let incorrect = if correct == "00000-00000" {
        "11111-11111"
    } else {
        "00000-00000"
    };
    assert!(
        alice
            .complete_contact_verification(&response, incorrect)
            .is_err()
    );
    assert_eq!(
        alice.contact_trust_state(bob_id.peer_id()).expect("trust"),
        ContactTrustState::Changed
    );
    assert!(
        alice
            .complete_contact_verification(&response, &correct)
            .is_err(),
        "failed offer must be consumed"
    );
    let error = alice
        .connect(parse_address(&actual_target).expect("target"))
        .expect_err("changed contact cannot dial");
    assert!(error.to_string().contains("no locally pinned"));
    wait_for(
        "remote observes revoked connection close",
        || {
            alice.poll();
            bob.poll();
            matches!(bob.connection_state(), ConnectionState::Disconnected { peer } if *peer == alice_id.peer_id())
        },
        Duration::from_secs(10),
    );

    // Reverification must install a fresh authorization without restart.
    alice.reset_contact_trust(bob_id.peer_id()).expect("reset");
    assert!(
        alice
            .connect(parse_address(&actual_target).expect("target"))
            .is_err()
    );
    let offer = alice
        .begin_contact_verification(bob_id.peer_id())
        .expect("fresh offer");
    let response = bob
        .respond_to_contact_verification(&offer)
        .expect("fresh response");
    let correct = alice
        .contact_verification_sas(&offer, &response)
        .expect("SAS");
    alice
        .complete_contact_verification(&response, &correct)
        .expect("fresh confirmation");
    alice
        .connect(parse_address(&actual_target).expect("target"))
        .expect("re-authorized dial");
    wait_connected(&mut alice, &mut bob);

    alice
        .mark_contact_compromised(bob_id.peer_id())
        .expect("mark compromised");
    assert_eq!(
        alice.contact_trust_state(bob_id.peer_id()).expect("trust"),
        ContactTrustState::Compromised
    );
    let error = alice
        .connect(parse_address(&actual_target).expect("target"))
        .expect_err("compromised contact cannot dial");
    assert!(error.to_string().contains("no locally pinned"));
    wait_for(
        "remote observes compromised connection close",
        || {
            alice.poll();
            bob.poll();
            matches!(bob.connection_state(), ConnectionState::Disconnected { peer } if *peer == alice_id.peer_id())
        },
        Duration::from_secs(10),
    );

    // A committed revocation remains effective after restarting the controller.
    drop(alice);
    let session = alice_vault
        .unlock("alice-password")
        .expect("unlock after restart");
    let mut restarted =
        MessengerController::start_with_control_log(&alice_id, local_config(), session)
            .expect("restart controller");
    assert_eq!(
        restarted
            .contact_trust_state(bob_id.peer_id())
            .expect("persisted trust"),
        ContactTrustState::Compromised
    );
    let error = restarted
        .connect(parse_address(&actual_target).expect("target"))
        .expect_err("compromised contact remains unauthorized after restart");
    assert!(error.to_string().contains("no locally pinned"));
}

#[test]
fn empty_pin_startup_does_not_authorize_unpinned_peers() {
    let directory = tempfile::tempdir().expect("vault dir");
    let identity = Identity::generate().expect("identity");
    let vault = Vault::open(directory.path()).expect("open vault");
    let session = vault
        .create("alice", "alice-password", &identity)
        .expect("create vault");

    let unverified = Identity::generate().expect("unverified peer");
    let unverified_peer: libp2p_identity::PeerId = unverified
        .peer_id()
        .to_string()
        .parse()
        .expect("valid PeerId");
    let mut config = local_config();
    config
        .pq_transport
        .insert(
            unverified_peer,
            &identity
                .pq_role_public_bytes(IdentityRole::Application)
                .expect("application key"),
        )
        .expect("caller pin");

    // A fresh install must be able to start before any contact is verified.
    let mut controller =
        MessengerController::start(&identity, config.clone()).expect("start without a vault");
    let target = format!("/ip4/127.0.0.1/tcp/9/p2p/{unverified_peer}");
    let target = parse_address(&target).expect("target address");
    let error = controller
        .connect(target)
        .expect_err("caller pins must not authorize a peer without a verified contact");
    assert!(
        error.to_string().contains("no locally pinned"),
        "unexpected dial error: {error}"
    );

    // A vault with no verified contacts also starts, but with an empty pin
    // table; no peer is authorized.
    let controller = MessengerController::start_with_control_log(&identity, config, session)
        .expect("fresh vault starts with an empty pin table");
    drop(controller);
}
