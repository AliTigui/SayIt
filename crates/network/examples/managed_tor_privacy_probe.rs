//! External-harness probe for managed-Tor IP-leak verification.
//!
//! This binary is deliberately small: it starts the real network worker in
//! managed-Tor mode, applies one adversarial dial shape, and prints observational
//! markers. The Python harness judges it from packet capture and syscall
//! tracing, not from these markers.

use std::str::FromStr;
use std::time::{Duration, Instant};

use libp2p::PeerId;
use libp2p::multiaddr::{Multiaddr, Protocol};
use p2p_identity::Identity;
use p2p_network::{ManagedTorConfig, Network, NetworkConfig};

fn env_or(name: &str, default: &str) -> String {
    std::env::var(name).unwrap_or_else(|_| default.to_owned())
}

fn peer_id() -> PeerId {
    let identity = Identity::generate().expect("fresh probe identity");
    PeerId::from_str(&identity.peer_id().to_string()).expect("valid PeerId")
}

fn dial_address(case: &str, peer: PeerId) -> Option<Multiaddr> {
    let text = match case {
        "startup" => return None,
        "direct-v4" => format!("/ip4/10.99.0.2/tcp/4001/p2p/{peer}"),
        "direct-v6" => format!("/ip6/fd00:99::2/udp/4001/quic-v1/p2p/{peer}"),
        "dns" => format!("/dns4/peer.invalid/tcp/4001/p2p/{peer}"),
        "onion" => format!(
            "/onion3/25njqamcweflpvkl73j4szahhihoc4xt3ktcgjnpaingr5yhkenl5sid:443/p2p/{peer}"
        ),
        _ => return None,
    };
    Some(Multiaddr::from_str(&text).expect("probe multiaddr"))
}

fn relay_address(peer: PeerId) -> Multiaddr {
    let relay = Multiaddr::from_str(&format!("/ip4/10.99.0.2/tcp/4001/p2p/{}", peer_id()))
        .expect("relay multiaddr");
    let mut circuit = relay;
    circuit.push(Protocol::P2pCircuit);
    circuit.push(Protocol::P2p(peer));
    circuit
}

fn main() {
    let case = env_or("PROBE_CASE", "startup");
    let hold_ms: u64 = env_or("PROBE_HOLD_MS", "1500")
        .parse()
        .expect("PROBE_HOLD_MS must be an integer");
    let data_dir = std::path::PathBuf::from(env_or(
        "PROBE_TOR_DATA_DIR",
        "/tmp/opencode/network-privacy-probe/tor",
    ));
    std::fs::create_dir_all(&data_dir).expect("create probe Tor data directory");

    let config = NetworkConfig {
        tor: ManagedTorConfig {
            data_dir: Some(data_dir),
            ..ManagedTorConfig::default()
        },
        ..NetworkConfig::managed_tor()
    };
    let identity = Identity::generate().expect("identity");
    let mut network = match Network::start(&identity, config) {
        Ok(network) => network,
        Err(error) => {
            // diagnostic-guard-allow: external harness observation marker
            println!("PROBE startup=error reason={error}");
            std::process::exit(1);
        }
    };
    // diagnostic-guard-allow: external harness observation marker
    println!("PROBE startup=ready case={case}");

    let peer = peer_id();
    let address = if case == "relay" {
        Some(relay_address(peer))
    } else {
        dial_address(&case, peer)
    };
    if let Some(address) = address {
        match network.dial(address) {
            // diagnostic-guard-allow: external harness observation marker
            Ok(()) => println!("PROBE dial=accepted case={case}"),
            // diagnostic-guard-allow: external harness observation marker
            Err(error) => println!("PROBE dial=rejected case={case} reason={error}"),
        }
    } else {
        // diagnostic-guard-allow: external harness observation marker
        println!("PROBE dial=none case={case}");
    }

    let deadline = Instant::now() + Duration::from_millis(hold_ms);
    while Instant::now() < deadline {
        while let Some(event) = network.poll_event() {
            // diagnostic-guard-allow: external harness observation marker
            println!("PROBE event={event:?}");
        }
        while let Some(event) = network.poll_tor_event() {
            // diagnostic-guard-allow: external harness observation marker
            println!("PROBE tor_event={}", event.description());
        }
        let status = network.tor_status();
        // diagnostic-guard-allow: external harness observation marker
        println!(
            "PROBE tor_status percent={} ready={} blocked={} onion_state={}",
            status.bootstrap_percent,
            status.bootstrap_ready,
            status.bootstrap_blocked,
            status.onion_state
        );
        std::thread::sleep(Duration::from_millis(100));
    }

    let status = network.tor_status();
    // diagnostic-guard-allow: external harness observation marker
    println!(
        "PROBE final bootstrap_ready={} bootstrap_blocked={} onion_published={}",
        status.bootstrap_ready, status.bootstrap_blocked, status.onion_published
    );
}
