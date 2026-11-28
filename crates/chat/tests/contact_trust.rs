//! Adversarial acceptance tests for persistent contact verification.
//! No external network, CI, or human verification is involved.

use std::str::FromStr;
use std::thread;
use std::time::{Duration, Instant};

use p2p_chat::{
    ContactTrustPolicy, ContactTrustState, ConversationStatus, MessengerController, parse_address,
};
use p2p_identity::{ContactPayload, Identity, unix_time_seconds, verify_verification_response};
use p2p_network::{ConnectionState, NetworkConfig, PqTransportConfig};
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

fn connect(alice: &mut MessengerController, bob: &mut MessengerController, bob_id: &Identity) {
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

    connect(&mut alice, &mut bob, &bob_id);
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
    assert!(
        alice
            .complete_contact_verification(&response, "00000-00000")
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
}

#[test]
fn pinned_pq_transport_fails_closed_without_a_verified_contact_store() {
    let directory = tempfile::tempdir().expect("vault dir");
    let identity = Identity::generate().expect("identity");
    let vault = Vault::open(directory.path()).expect("open vault");
    let session = vault
        .create("alice", "alice-password", &identity)
        .expect("create vault");

    let mut config = local_config();
    config.pq_transport = Some(PqTransportConfig::default());

    assert!(
        MessengerController::start(&identity, config.clone()).is_err(),
        "a vault-backed pin table is mandatory"
    );
    assert!(
        MessengerController::start_with_control_log(&identity, config, session).is_err(),
        "an unverified contact store must not authorize PQ transport"
    );
}
