//! Real-network two-instance onion reachability probe.
//!
//! This is an opt-in integration probe, not a unit test. It starts two real
//! `Network` workers with independent Arti state directories, waits for both
//! onion services to be published, then has instance A dial instance B using
//! only an `/onion3/<v3-address>:<port>/p2p/<peer-id>` multiaddr. It reports
//! only observed status and connection events; it does not claim anonymity.
//!
//! Run with real Internet access and two private state directories:
//!
//! ```text
//! PROBE_DATA_DIR_A=/path/a PROBE_DATA_DIR_B=/path/b \
//!   cargo run -p p2p-network --example managed_tor_two_instance_probe
//! ```

use std::env;
use std::path::PathBuf;
use std::str::FromStr;
use std::time::{Duration, Instant};

use libp2p::{Multiaddr, PeerId};
use p2p_identity::Identity;
use p2p_network::{ConnectionState, ManagedTorConfig, Network, NetworkConfig, TorStatus};

fn published(status: &TorStatus) -> bool {
    status.bootstrap_ready && status.onion_published && status.onion_address.is_some()
}

fn timeout_secs() -> Duration {
    let secs = env::var("PROBE_TIMEOUT_SECS")
        .ok()
        .and_then(|raw| raw.parse::<u64>().ok())
        .unwrap_or(300);
    Duration::from_secs(secs)
}

fn fail(reason: &str) -> ! {
    // diagnostic-guard-allow: external reachability probe result marker
    println!("TWO_INSTANCE result=FAIL reason={reason}");
    std::process::exit(1)
}

fn main() {
    let dir_a = PathBuf::from(
        env::var("PROBE_DATA_DIR_A").unwrap_or_else(|_| "/tmp/p2p-two-instance-a".to_owned()),
    );
    let dir_b = PathBuf::from(
        env::var("PROBE_DATA_DIR_B").unwrap_or_else(|_| "/tmp/p2p-two-instance-b".to_owned()),
    );
    if dir_a == dir_b {
        fail("both instances would share one Arti keystore");
    }

    let identity_a = Identity::generate().expect("identity A");
    let identity_b = Identity::generate().expect("identity B");
    let config_a = NetworkConfig {
        tor: ManagedTorConfig {
            data_dir: Some(dir_a),
            ..ManagedTorConfig::default()
        },
        ..NetworkConfig::managed_tor()
    };
    let config_b = NetworkConfig {
        tor: ManagedTorConfig {
            data_dir: Some(dir_b),
            ..ManagedTorConfig::default()
        },
        ..NetworkConfig::managed_tor()
    };

    let mut network_a = match Network::start(&identity_a, config_a) {
        Ok(network) => network,
        Err(error) => fail(&format!("instance A failed to start: {error}")),
    };
    let mut network_b = match Network::start(&identity_b, config_b) {
        Ok(network) => network,
        Err(error) => fail(&format!("instance B failed to start: {error}")),
    };

    let deadline = Instant::now() + timeout_secs();
    loop {
        let status_a = network_a.tor_status();
        let status_b = network_b.tor_status();
        if published(&status_a) && published(&status_b) {
            break;
        }
        if Instant::now() >= deadline {
            fail(&format!(
                "onion publication timed out: A {{bootstrap={}, published={}, state={}}}, \
                 B {{bootstrap={}, published={}, state={}}}",
                status_a.bootstrap_percent,
                status_a.onion_published,
                status_a.onion_state,
                status_b.bootstrap_percent,
                status_b.onion_published,
                status_b.onion_state
            ));
        }
        // Drain Tor events so bounded queues cannot fill during bootstrap.
        while network_a.poll_tor_event().is_some() {}
        while network_b.poll_tor_event().is_some() {}
        std::thread::sleep(Duration::from_millis(200));
    }

    let onion_b = network_b
        .tor_status()
        .onion_address
        .expect("published onion address");
    // Arti reports the user-facing `<base32>.onion` form; libp2p's onion3
    // protocol codec expects the bare 56-character base32 identity.
    let onion_base32 = onion_b.strip_suffix(".onion").unwrap_or(&onion_b);
    let target = Multiaddr::from_str(&format!(
        "/onion3/{onion_base32}:443/p2p/{}",
        identity_b.peer_id()
    ))
    .unwrap_or_else(|error| {
        fail(&format!(
            "invalid onion multiaddr (onion_len={}, base32_len={}): {error}",
            onion_b.len(),
            onion_base32.len()
        ))
    });
    // diagnostic-guard-allow: external reachability probe result marker
    println!("TWO_INSTANCE published=true onion_shape=valid");
    if let Err(error) = network_a.dial(target) {
        fail(&format!("onion dial was rejected: {error}"));
    }
    // diagnostic-guard-allow: external reachability probe result marker
    println!("TWO_INSTANCE dial=accepted");

    let expected_a: PeerId = identity_b.peer_id();
    let expected_b: PeerId = identity_a.peer_id();
    let mut a_sees_b = false;
    let mut b_sees_a = false;
    let deadline = Instant::now() + timeout_secs();
    while Instant::now() < deadline && !(a_sees_b && b_sees_a) {
        while let Some(event) = network_a.poll_event() {
            if matches!(event, ConnectionState::Connected { peers } if peers.contains(&expected_a))
            {
                a_sees_b = true;
            }
        }
        while let Some(event) = network_b.poll_event() {
            if matches!(event, ConnectionState::Connected { peers } if peers.contains(&expected_b))
            {
                b_sees_a = true;
            }
        }
        std::thread::sleep(Duration::from_millis(100));
    }

    // diagnostic-guard-allow: external reachability probe result marker
    println!("TWO_INSTANCE connected a_sees_b={a_sees_b} b_sees_a={b_sees_a}");
    if a_sees_b && b_sees_a {
        // diagnostic-guard-allow: external reachability probe result marker
        println!("TWO_INSTANCE result=PASS");
    } else {
        fail("mutual authenticated onion connection was not observed");
    }
}
