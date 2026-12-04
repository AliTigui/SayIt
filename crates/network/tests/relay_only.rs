//! Mandatory pinned PQ transport must reject unsupported relay modes.

mod common;

use p2p_identity::Identity;
use p2p_network::{DialPolicy, Network, NetworkConfig, NetworkError, RelayMode};

#[test]
fn mandatory_pq_transport_rejects_relay_server_client_and_relay_only() {
    let identity = Identity::generate().expect("identity");
    let relay = Identity::generate().expect("relay");
    let address: libp2p::Multiaddr = format!("/ip4/127.0.0.1/tcp/4001/p2p/{}", relay.peer_id())
        .parse()
        .expect("relay address");
    for (mode, policy, servers) in [
        (RelayMode::Server, DialPolicy::DirectAllowed, vec![]),
        (
            RelayMode::Client,
            DialPolicy::DirectAllowed,
            vec![address.clone()],
        ),
        (RelayMode::Client, DialPolicy::RelayOnly, vec![address]),
    ] {
        let config = NetworkConfig {
            relay_mode: mode,
            dial_policy: policy,
            relay_servers: servers,
            ..common::with_pins(NetworkConfig::direct(), &[&relay])
        };
        match Network::start(&identity, config) {
            Err(NetworkError::InvalidConfig(reason)) => {
                assert!(reason.contains("pinned PQ transport"), "{reason}")
            }
            Err(error) => panic!("unexpected relay rejection: {error}"),
            Ok(_) => panic!("unsupported relay mode started"),
        }
    }
}
