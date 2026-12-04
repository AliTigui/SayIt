use p2p_identity::{Identity, IdentityRole};
use p2p_network::NetworkConfig;

pub fn with_pins(mut config: NetworkConfig, peers: &[&Identity]) -> NetworkConfig {
    for peer in peers {
        let key = peer
            .pq_role_public_bytes(IdentityRole::Application)
            .expect("application public key");
        config
            .pq_transport
            .insert(
                peer.peer_id().to_string().parse().expect("network PeerId"),
                &key,
            )
            .expect("verified test peer pin");
    }
    config
}
