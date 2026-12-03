// Acceptance tests for the application-level MLS setup and message path.
// Two controllers use only explicit loopback addresses; no discovery infra.

use std::collections::BTreeSet;

use std::fs;

use std::path::Path;

use std::thread;

use std::time::{Duration, Instant};

use libp2p_identity::PeerId;

use p2p_chat::{
    CIPHERSUITE_ID, ChannelGroupStatus, ChatError, ConversationInfo, ConversationStatus,
    DEFAULT_CHANNEL_ID, FileConfig, FileFormat, FileScanner, GroupOperation, MessageOrigin,
    MessengerController, QuarantineDeletionPolicy, RedialState, ReleaseApproval, ReleasePolicy,
    SETUP_VERSION, ScanRequest, ScanResult, ScanStatus, SecurityConfig, SetupEnvelope,
    SetupMessage, TransferDirection, TransferStatus, parse_address,
};

use p2p_identity::TrustedContactRecord;

use p2p_identity::{
    Identity, accept_verification_offer, new_verification_offer, unix_time_seconds,
    verify_verification_response,
};

use p2p_messaging::DeliveryState;

use p2p_network::{ConnectionState, NetworkConfig};

use p2p_storage::Vault;

use std::str::FromStr;

struct FixedScanner(ScanResult);

impl FileScanner for FixedScanner {
    fn scan(&self, _request: &ScanRequest<'_>) -> ScanResult {
        self.0
    }
}

fn local_config() -> NetworkConfig {
    NetworkConfig {
        listen_addr: libp2p::Multiaddr::from_str("/ip4/127.0.0.1/tcp/0").expect("valid multiaddr"),
        max_redial_attempts: 0,
        ..NetworkConfig::direct()
    }
}

fn redial_config() -> NetworkConfig {
    NetworkConfig {
        max_redial_attempts: 2,
        redial_base_delay: Duration::from_millis(80),
        redial_max_delay: Duration::from_millis(200),
        ..local_config()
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

// These fixtures test application protocols after authentication. The SAS
// onboarding and revocation path is exercised separately by contact_trust.rs.
fn seed_verified_contacts(
    session: &p2p_storage::Session,
    identity: &Identity,
    peers: &[&Identity],
) {
    let now = unix_time_seconds();
    for peer in peers {
        let offer = new_verification_offer(identity, peer.peer_id(), now).expect("offer");
        let response = accept_verification_offer(peer, &offer, now).expect("response");
        let summary = verify_verification_response(&offer, &response, now).expect("summary");
        let mut record =
            TrustedContactRecord::new_unverified(peer.peer_id(), peer.public_key_bytes(), None)
                .expect("record");
        record.apply_verified(&summary, now).expect("verified");
        session.store_trusted_contact(&record).expect("store");
    }
}

fn start_pq_controller(
    identity: &Identity,
    config: NetworkConfig,
    pin_for: &[&Identity],
) -> MessengerController {
    let dir = tempfile::tempdir().expect("tempdir");
    let vault = Vault::open(dir.path()).expect("vault");
    let session = vault
        .create("tester", "password", identity)
        .expect("session");
    seed_verified_contacts(&session, identity, pin_for);
    let controller =
        MessengerController::start_with_control_log(identity, config, session).expect("controller");
    std::mem::forget(dir);
    controller
}

fn start_file_controller(
    identity: &Identity,
    peer: &Identity,
    vault_path: &Path,
    file_config: FileConfig,
    security_config: SecurityConfig,
    timeout: Duration,
) -> MessengerController {
    let vault = Vault::open(vault_path).expect("file test vault");
    let session = vault
        .create("tester", "password", identity)
        .expect("file test session");
    seed_verified_contacts(&session, identity, &[peer]);
    MessengerController::start_with_vault_and_file_policy(
        identity, local_config(), session, file_config, security_config, timeout,
    )
    .expect("file controller")
}

fn connected_controllers() -> (
    Identity,
    Identity,
    MessengerController,
    MessengerController,
    String,
) {
    connected_controllers_with_config(local_config())
}

fn connected_controllers_with_config(
    alice_config: NetworkConfig,
) -> (
    Identity,
    Identity,
    MessengerController,
    MessengerController,
    String,
) {
    let alice_identity = Identity::generate().expect("alice identity");
    let bob_identity = Identity::generate().expect("bob identity");
    let mut alice = start_pq_controller(&alice_identity, alice_config, &[&bob_identity]);
    let mut bob = start_pq_controller(&bob_identity, local_config(), &[&alice_identity]);
    let target = connect_controllers(&mut alice, &mut bob, &bob_identity);
    (alice_identity, bob_identity, alice, bob, target)
}

fn connect_controllers(
    alice: &mut MessengerController,
    bob: &mut MessengerController,
    bob_identity: &Identity,
) -> String {
    let listening = |state: &p2p_network::ConnectionState| matches!(state, p2p_network::ConnectionState::Listening { addresses } if !addresses.is_empty());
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

    let address = bob
        .listen_addresses()
        .into_iter()
        .next()
        .expect("bob listen address");
    let target = format!("{address}/p2p/{}", bob_identity.peer_id());
    alice
        .connect(parse_address(&target).expect("valid target"))
        .expect("dial queued");

    let connected = |state: &p2p_network::ConnectionState| matches!(state, p2p_network::ConnectionState::Connected { peers } if peers.len() == 1);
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
    target
}

fn wait_for_joined(alice: &mut MessengerController, bob: &mut MessengerController) {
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

fn contains(haystack: &[u8], needle: &[u8]) -> bool {
    needle.is_empty()
        || haystack
            .windows(needle.len())
            .any(|window| window == needle)
}

fn hex_id(id: &[u8; 16]) -> String {
    id.iter().map(|byte| format!("{byte:02x}")).collect()
}

fn every_file(directory: &std::path::Path) -> Vec<std::path::PathBuf> {
    let mut files = Vec::new();
    let Ok(entries) = fs::read_dir(directory) else {
        return files;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        if path.is_dir() {
            files.extend(every_file(&path));
        } else {
            files.push(path);
        }
    }
    files
}

#[test]
fn mls_setup_exchange_and_text_delivery_work_end_to_end() {
    let (_alice_identity, bob_identity, mut alice, mut bob, _bob_target) = connected_controllers();

    let conversation_id = alice
        .start_conversation(bob_identity.peer_id())
        .expect("start MLS setup");
    assert_eq!(
        alice.active_info().expect("alice active").conversation_id,
        conversation_id
    );
    assert_eq!(
        alice.active_info().expect("alice active").status,
        ConversationStatus::KeyPackageRequested
    );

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

    let alice_info = alice.active_info().expect("alice conversation");
    let bob_info = bob.active_info().expect("bob conversation");
    assert_eq!(alice_info.peer, bob_identity.peer_id());
    assert_eq!(bob_info.peer, _alice_identity.peer_id());
    assert_eq!(alice_info.conversation_id, bob_info.conversation_id);
    assert_eq!(alice_info.epoch, bob_info.epoch);

    let secret = "plaintext exists only after MLS decryption";
    let message_id = alice
        .send_text(bob_identity.peer_id(), secret)
        .expect("send text");

    wait_for(
        "message delivered",
        || {
            alice.poll();
            bob.poll();
            let alice_delivered = alice.active_messages().iter().any(|message| {
                message.message_id == message_id
                    && message.origin == MessageOrigin::Local
                    && message.delivery == Some(DeliveryState::Delivered)
            });
            let bob_received = bob
                .active_messages()
                .iter()
                .any(|message| message.origin == MessageOrigin::Remote && message.text == secret);
            alice_delivered && bob_received
        },
        Duration::from_secs(10),
    );

    let received = bob
        .active_messages()
        .into_iter()
        .find(|message| message.origin == MessageOrigin::Remote)
        .expect("received message");
    assert!(!format!("{received:?}").contains(secret));
    assert_eq!(alice.last_error(), None);
    assert_eq!(bob.last_error(), None);
}

#[test]
fn setup_requires_an_authenticated_connection() {
    let alice_identity = Identity::generate().expect("alice identity");
    let bob_identity = Identity::generate().expect("bob identity");
    let mut alice = start_pq_controller(&alice_identity, local_config(), &[&bob_identity]);

    assert!(matches!(
        alice.start_conversation(bob_identity.peer_id()),
        Err(p2p_chat::ChatError::PeerNotConnected)
    ));
    assert!(alice.active_info().is_none());
}

#[test]
fn offline_text_is_queued_and_retried_only_after_reconnect() {
    let (_alice_identity, bob_identity, mut alice, mut bob, bob_target) = connected_controllers();
    let bob_peer = bob_identity.peer_id();

    alice.start_conversation(bob_peer).expect("start MLS setup");
    wait_for_joined(&mut alice, &mut bob);

    alice.disconnect_all().expect("disconnect all");
    wait_for(
        "alice disconnected",
        || {
            alice.poll();
            matches!(
                alice.connection_state(),
                ConnectionState::Disconnected { .. }
            )
        },
        Duration::from_secs(10),
    );
    wait_for(
        "bob disconnected",
        || {
            bob.poll();
            matches!(bob.connection_state(), ConnectionState::Disconnected { .. })
        },
        Duration::from_secs(10),
    );

    let secret = "OFFLINE_QUEUE_SENTINEL_42";
    let message_id = alice
        .send_text(bob_peer, secret)
        .expect("queue offline text");
    let queued = alice
        .active_messages()
        .into_iter()
        .find(|message| message.message_id == message_id)
        .expect("queued local line");
    assert_eq!(queued.delivery, Some(DeliveryState::Queued));
    assert_eq!(alice.queued_count(&bob_peer), 1);

    // Polling while disconnected must not hand the envelope to the transport.
    for _ in 0..5 {
        alice.poll();
    }
    assert_eq!(alice.queued_count(&bob_peer), 1);
    assert!(
        alice
            .active_messages()
            .iter()
            .all(|message| message.delivery != Some(DeliveryState::SentToPeer))
    );
    assert!(
        bob.active_messages()
            .iter()
            .all(|message| message.text != secret)
    );

    alice
        .connect(parse_address(&bob_target).expect("valid reconnect address"))
        .expect("reconnect queued");
    wait_for(
        "alice reconnected",
        || {
            alice.poll();
            matches!(
                alice.connection_state(),
                ConnectionState::Connected { peers } if peers
                    .iter()
                    .any(|peer| peer.to_string() == bob_peer.to_string())
            )
        },
        Duration::from_secs(10),
    );

    // Bob is deliberately not polled yet: without a verified receipt Alice may
    // reach SentToPeer, but it must never claim Delivered.
    wait_for(
        "queued send handed to transport",
        || {
            alice.poll();
            alice.active_messages().iter().any(|message| {
                message.message_id == message_id
                    && message.delivery == Some(DeliveryState::SentToPeer)
            })
        },
        Duration::from_secs(10),
    );
    let sent = alice
        .active_messages()
        .into_iter()
        .find(|message| message.message_id == message_id)
        .expect("retried local line");
    assert_eq!(sent.delivery, Some(DeliveryState::SentToPeer));
    assert_ne!(sent.delivery, Some(DeliveryState::Delivered));
    assert_eq!(alice.queued_count(&bob_peer), 0);

    wait_for(
        "retried message delivered",
        || {
            alice.poll();
            bob.poll();
            let delivered = alice.active_messages().iter().any(|message| {
                message.message_id == message_id
                    && message.delivery == Some(DeliveryState::Delivered)
            });
            let received = bob
                .active_messages()
                .iter()
                .any(|message| message.origin == MessageOrigin::Remote && message.text == secret);
            delivered && received
        },
        Duration::from_secs(10),
    );
    assert_eq!(alice.last_error(), None);
    assert_eq!(bob.last_error(), None);
}

#[test]
fn queued_text_is_not_persisted_in_plaintext() {
    let alice_identity = Identity::generate().expect("alice identity");
    let bob_identity = Identity::generate().expect("bob identity");
    let directory = tempfile::tempdir().expect("temp vault directory");
    let vault = Vault::open(directory.path()).expect("open vault");
    let session = vault
        .create("offline-user", "offline-password", &alice_identity)
        .expect("create vault");
    seed_verified_contacts(&session, &alice_identity, &[&bob_identity]);
    let mut alice = MessengerController::start_with_control_log(
        &alice_identity, local_config(), session,
    )
    .expect("vault-backed alice");
    let mut bob = start_pq_controller(&bob_identity, local_config(), &[&alice_identity]);
    connect_controllers(&mut alice, &mut bob, &bob_identity);
    let bob_peer = bob_identity.peer_id();
    alice.start_conversation(bob_peer).expect("start MLS setup");
    wait_for_joined(&mut alice, &mut bob);

    alice.disconnect_all().expect("disconnect all");
    wait_for(
        "alice disconnected before queueing",
        || {
            alice.poll();
            matches!(
                alice.connection_state(),
                ConnectionState::Disconnected { .. }
            )
        },
        Duration::from_secs(10),
    );

    let secret = "PERSISTENCE_SENTINEL_77";
    alice
        .send_text(bob_peer, secret)
        .expect("queue offline text");
    assert_eq!(alice.queued_count(&bob_peer), 1);
    assert!(!format!("{alice:?}").contains(secret));

    let database = vault.database_path();
    assert!(database.is_file(), "active vault database must exist");
    for path in every_file(directory.path()) {
        let bytes = fs::read(&path).expect("read active vault file");
        assert!(
            !contains(&bytes, secret.as_bytes()),
            "{} contains queued plaintext", path.display()
        );
    }
}

#[test]
fn vault_backed_offline_queue_and_receipts_restore_after_restart() {
    let directory = tempfile::tempdir().expect("temp vault directory");
    let alice_identity = Identity::generate().expect("alice identity");
    let bob_identity = Identity::generate().expect("bob identity");
    let vault = Vault::open(directory.path()).expect("open vault");
    let session = vault
        .create("restore-user", "restore-password", &alice_identity)
        .expect("create vault session");
    seed_verified_contacts(&session, &alice_identity, &[&bob_identity]);
    let mut alice = MessengerController::start_with_control_log(
        &alice_identity,
        local_config(),
        session.try_clone().expect("clone session"),
    )
    .expect("vault-backed alice");
    let mut bob = start_pq_controller(&bob_identity, local_config(), &[&alice_identity]);
    let target = connect_controllers(&mut alice, &mut bob, &bob_identity);

    let bob_peer = bob_identity.peer_id();
    alice.start_conversation(bob_peer).expect("start MLS setup");
    wait_for_joined(&mut alice, &mut bob);
    wait_for(
        "alice joined state persisted",
        || {
            alice.poll();
            alice.active_info().is_some_and(|info| {
                info.status == ConversationStatus::Joined && info.pending_operation.is_none()
            })
        },
        Duration::from_secs(10),
    );

    alice.disconnect_all().expect("disconnect alice");
    wait_for(
        "alice disconnected before queueing",
        || {
            alice.poll();
            matches!(
                alice.connection_state(),
                ConnectionState::Disconnected { .. }
            )
        },
        Duration::from_secs(10),
    );

    let secret = "PENDING_RESTORE_SENTINEL_91";
    alice
        .send_text(bob_peer, secret)
        .expect("queue offline text in vault");
    assert_eq!(alice.queued_count(&bob_peer), 1);
    drop(alice);
    drop(session);

    let storage = vault
        .unlock("restore-password")
        .expect("unlock after restart");
    let mut alice =
        MessengerController::start_with_control_log(&alice_identity, local_config(), storage)
            .expect("restore vault-backed alice");
    assert_eq!(alice.queued_count(&bob_peer), 1);
    assert!(
        alice.active_messages().is_empty(),
        "decrypted text must not be restored"
    );
    let info = alice.active_info().expect("restored conversation");
    assert_eq!(info.status, ConversationStatus::Joined);
    assert_eq!(info.pending_operation, None);

    alice
        .connect(parse_address(&target).expect("valid reconnect target"))
        .expect("reconnect queued");
    wait_for(
        "restored queue reaches bob after reconnect",
        || {
            alice.poll();
            bob.poll();
            bob.active_messages()
                .iter()
                .any(|message| message.text == secret)
        },
        Duration::from_secs(15),
    );
    wait_for(
        "restored queue is drained",
        || {
            alice.poll();
            bob.poll();
            alice.queued_count(&bob_peer) == 0
        },
        Duration::from_secs(15),
    );
}

#[test]
fn automatic_redial_is_bounded_and_reports_honest_state() {
    let alice_identity = Identity::generate().expect("alice identity");
    let bob_identity = Identity::generate().expect("bob identity");
    let mut alice = start_pq_controller(&alice_identity, redial_config(), &[&bob_identity]);
    let bob_peer = bob_identity.peer_id();

    wait_for(
        "alice listening before redial test",
        || {
            alice.poll();
            matches!(alice.connection_state(), ConnectionState::Listening { .. })
        },
        Duration::from_secs(10),
    );
    assert_eq!(alice.redial_state(&bob_peer), RedialState::NoSavedAddress);

    // Port 1 is a user-supplied address with no listener; every retry must
    // fail and the scheduler must stop at the configured limit.
    let unreachable = format!("/ip4/127.0.0.1/tcp/1/p2p/{bob_peer}");
    alice
        .connect(parse_address(&unreachable).expect("valid unreachable address"))
        .expect("initial dial queued");
    assert_eq!(alice.redial_peers().len(), 1);

    wait_for(
        "bounded redial reaches its limit",
        || {
            alice.poll();
            matches!(
                alice.redial_state(&bob_peer),
                RedialState::Exhausted { attempts: 2 }
            )
        },
        Duration::from_secs(10),
    );
    assert!(
        !matches!(alice.connection_state(), ConnectionState::Connected { .. }),
        "a failed dial must never become a connected claim"
    );
}

#[test]
fn user_disconnect_suppresses_redial_until_a_new_explicit_dial() {
    let (_alice_identity, bob_identity, mut alice, mut bob, bob_target) =
        connected_controllers_with_config(redial_config());
    let bob_peer = bob_identity.peer_id();
    assert_eq!(alice.redial_state(&bob_peer), RedialState::Idle);

    alice.disconnect_all().expect("user disconnect");
    wait_for(
        "alice disconnected",
        || {
            alice.poll();
            matches!(
                alice.connection_state(),
                ConnectionState::Disconnected { .. }
            )
        },
        Duration::from_secs(10),
    );
    assert_eq!(alice.redial_state(&bob_peer), RedialState::Suppressed);

    for _ in 0..20 {
        alice.poll();
        thread::sleep(Duration::from_millis(20));
    }
    assert_eq!(alice.redial_state(&bob_peer), RedialState::Suppressed);
    assert!(!matches!(
        alice.connection_state(),
        ConnectionState::Connected { .. }
    ));

    alice
        .connect(parse_address(&bob_target).expect("valid reconnect address"))
        .expect("fresh explicit dial");
    wait_for(
        "explicit reconnect",
        || {
            alice.poll();
            bob.poll();
            matches!(alice.connection_state(), ConnectionState::Connected { .. })
        },
        Duration::from_secs(10),
    );
    assert_eq!(alice.redial_state(&bob_peer), RedialState::Idle);
}

#[test]
fn encrypted_file_transfer_verifies_integrity_without_claiming_a_scan() {
    let directory = tempfile::tempdir().expect("temp file directory");
    let source = directory.path().join("report.bin");
    let sentinel = b"FILE_TRANSFER_PLAINTEXT_SENTINEL_9182";
    let mut payload = vec![0x5au8; 300 * 1024];
    payload.extend_from_slice(sentinel);
    fs::write(&source, &payload).expect("source file");

    let alice_identity = Identity::generate().expect("alice identity");
    let bob_identity = Identity::generate().expect("bob identity");
    let file_config = FileConfig {
        quarantine_dir: directory.path().join("quarantine"),
        quarantine_deletion: QuarantineDeletionPolicy::Retain,
    };
    let mut alice = start_file_controller(
        &alice_identity, &bob_identity, &directory.path().join("alice-controller-vault"),
        file_config.clone(), SecurityConfig::default(), p2p_chat::DEFAULT_FILE_TRANSFER_TIMEOUT,
    );
    let mut bob = start_file_controller(
        &bob_identity, &alice_identity, &directory.path().join("bob-controller-vault"),
        file_config, SecurityConfig::default(), p2p_chat::DEFAULT_FILE_TRANSFER_TIMEOUT,
    );
    connect_controllers(&mut alice, &mut bob, &bob_identity);

    let bob_peer = bob_identity.peer_id();
    alice.start_conversation(bob_peer).expect("start MLS setup");
    wait_for_joined(&mut alice, &mut bob);

    let transfer_id = alice.send_file(bob_peer, &source).expect("offer file");
    wait_for(
        "both sides reach integrity verified",
        || {
            alice.poll();
            bob.poll();
            let sender_done = alice.file_transfers().into_iter().any(|info| {
                info.transfer_id == transfer_id
                    && info.direction == TransferDirection::Outgoing
                    && info.status == TransferStatus::IntegrityVerified
            });
            let receiver_done = bob.file_transfers().into_iter().any(|info| {
                info.transfer_id == transfer_id
                    && info.direction == TransferDirection::Incoming
                    && info.status == TransferStatus::IntegrityVerified
            });
            sender_done && receiver_done
        },
        Duration::from_secs(20),
    );

    for info in alice
        .file_transfers()
        .into_iter()
        .chain(bob.file_transfers())
    {
        assert_eq!(info.scan, ScanStatus::Unavailable);
        assert!(info.status.completed());
        assert_eq!(info.chunks_done, info.chunks_total);
        assert_eq!(info.size, payload.len() as u64);
    }
    assert_eq!(alice.last_error(), None);
    assert_eq!(bob.last_error(), None);

    let mut quarantine = Vec::new();
    let transfer_dir = directory.path().join("quarantine").join(
        transfer_id
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect::<String>(),
    );
    for entry in fs::read_dir(&transfer_dir).expect("quarantine transfer directory") {
        let path = entry.expect("quarantine entry").path();
        if path.is_file() {
            quarantine.extend(fs::read(path).expect("quarantine file"));
        }
    }
    assert!(
        !contains(&quarantine, sentinel),
        "quarantine contains plaintext file content"
    );
    assert!(!format!("{alice:?}").contains(std::str::from_utf8(sentinel).expect("sentinel")));
    assert!(!format!("{bob:?}").contains(std::str::from_utf8(sentinel).expect("sentinel")));
}

#[test]
fn stalled_transfer_times_out_and_terminal_state_allows_a_new_transfer() {
    let directory = tempfile::tempdir().expect("temp file directory");
    let source = directory.path().join("stalled.txt");
    fs::write(&source, b"stalled transfer payload").expect("source file");
    let timeout = Duration::from_secs(2);
    let file_config = |name: &str| FileConfig {
        quarantine_dir: directory.path().join(name),
        quarantine_deletion: QuarantineDeletionPolicy::Retain,
    };

    let alice_identity = Identity::generate().expect("alice identity");
    let bob_identity = Identity::generate().expect("bob identity");
    let mut alice = start_file_controller(
        &alice_identity, &bob_identity, &directory.path().join("alice-controller-vault"),
        file_config("alice-quarantine"), SecurityConfig::default(), timeout,
    );
    let mut bob = start_file_controller(
        &bob_identity, &alice_identity, &directory.path().join("bob-controller-vault"),
        file_config("bob-quarantine"), SecurityConfig::default(), timeout,
    );
    let _target = connect_controllers(&mut alice, &mut bob, &bob_identity);
    let alice_peer = alice_identity.peer_id();
    let bob_peer = bob_identity.peer_id();
    alice.start_conversation(bob_peer).expect("start MLS setup");
    wait_for_joined(&mut alice, &mut bob);

    let transfer_id = alice.send_file(bob_peer, &source).expect("offer file");
    wait_for(
        "bob observes the active offer",
        || {
            bob.poll();
            bob.file_transfers()
                .into_iter()
                .any(|info| info.transfer_id == transfer_id && info.status.active())
        },
        Duration::from_secs(10),
    );
    assert!(bob.cancel_file(alice_peer).is_err());

    // Keep Bob's controller unpolled so no chunk acknowledgement is emitted.
    // Alice's transfer must still fail after its own inactivity deadline.
    wait_for(
        "sender times out without progress",
        || {
            alice.poll();
            alice.file_transfers().into_iter().any(|info| {
                info.transfer_id == transfer_id
                    && info.status == TransferStatus::Failed("Transfer timed out")
            })
        },
        Duration::from_secs(10),
    );
    assert_eq!(alice.pending_file_requests(), 0);

    wait_for(
        "receiver times out without progress",
        || {
            bob.poll();
            bob.file_transfers().into_iter().any(|info| {
                info.transfer_id == transfer_id
                    && info.status == TransferStatus::Failed("Transfer timed out")
            })
        },
        Duration::from_secs(10),
    );
    assert_eq!(bob.pending_file_requests(), 0);
    assert!(
        !directory
            .path()
            .join("bob-quarantine")
            .join(hex_id(&transfer_id))
            .exists()
    );

    let replacement = alice
        .send_file(bob_peer, &source)
        .expect("replacement offer");
    wait_for(
        "replacement transfer completes",
        || {
            alice.poll();
            bob.poll();
            let sender_done = alice.file_transfers().into_iter().any(|info| {
                info.transfer_id == replacement && info.status == TransferStatus::IntegrityVerified
            });
            let receiver_done = bob.file_transfers().into_iter().any(|info| {
                info.transfer_id == replacement && info.status == TransferStatus::IntegrityVerified
            });
            sender_done && receiver_done
        },
        Duration::from_secs(15),
    );
    assert!(bob.abort_file(alice_peer).is_err());
    bob.cancel_file(alice_peer)
        .expect("cancel completed release");
}
