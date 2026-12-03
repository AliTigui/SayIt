use super::*;

#[test]
fn default_config_requires_a_proxy_and_has_no_bootstrap_or_relay() {
    let config = NetworkConfig::default();
    assert_eq!(config.transport_mode, TransportPrivacyMode::ExternalSocks5);
    assert!(config.socks5_proxy.is_none());
    assert!(matches!(
        validate_config(&config),
        Err(NetworkError::InvalidConfig(reason))
            if reason.contains("direct fallback is disabled")
    ));
    assert_eq!(
        privacy_status_from_config(&config).transport_mode,
        TransportPrivacyMode::ExternalSocks5
    );
}

#[test]
fn legacy_tor_required_alias_keeps_external_socks5_fail_closed_behavior() {
    let mut config = NetworkConfig::direct();
    config.transport_mode = TransportPrivacyMode::TorRequired;
    config.socks5_proxy = Some("127.0.0.1:9050".parse().expect("proxy"));
    assert!(validate_config(&config).is_ok());
    assert!(config.transport_mode.uses_external_socks5());
    assert!(!config.transport_mode.is_managed_tor());
}

#[test]
fn managed_tor_mode_rejects_proxy_and_direct_discovery() {
    let config = NetworkConfig {
        transport_mode: TransportPrivacyMode::ManagedTor,
        socks5_proxy: Some("127.0.0.1:9050".parse().expect("proxy")),
        ..Default::default()
    };
    assert!(matches!(
        validate_config(&config),
        Err(NetworkError::InvalidConfig(reason))
            if reason.contains("cannot use an external SOCKS5 proxy")
    ));

    let direct_peer = Multiaddr::from_str(&format!(
        "/ip4/127.0.0.1/tcp/4001/p2p/{}",
        Identity::generate().expect("peer").peer_id()
    ))
    .expect("direct multiaddr");
    let cases = vec![
        (
            "mDNS",
            NetworkConfig {
                enable_mdns: true,
                ..NetworkConfig::managed_tor()
            },
        ),
        (
            "Kademlia",
            NetworkConfig {
                enable_kad: true,
                ..NetworkConfig::managed_tor()
            },
        ),
        (
            "Kademlia bootstrap peers",
            NetworkConfig {
                kad_bootstrap_peers: vec![direct_peer.clone()],
                ..NetworkConfig::managed_tor()
            },
        ),
        (
            "AutoNAT",
            NetworkConfig {
                enable_autonat: true,
                ..NetworkConfig::managed_tor()
            },
        ),
        (
            "DCUtR",
            NetworkConfig {
                enable_dcutr: true,
                ..NetworkConfig::managed_tor()
            },
        ),
        (
            "relay client",
            NetworkConfig {
                relay_mode: RelayMode::Client,
                ..NetworkConfig::managed_tor()
            },
        ),
        (
            "relay server",
            NetworkConfig {
                relay_mode: RelayMode::Server,
                ..NetworkConfig::managed_tor()
            },
        ),
        (
            "relay servers",
            NetworkConfig {
                relay_servers: vec![direct_peer],
                ..NetworkConfig::managed_tor()
            },
        ),
        (
            "relay-only policy",
            NetworkConfig {
                dial_policy: DialPolicy::RelayOnly,
                ..NetworkConfig::managed_tor()
            },
        ),
    ];
    for (label, config) in cases {
        assert!(
            matches!(
                validate_config(&config),
                Err(NetworkError::InvalidConfig(reason))
                    if reason.contains("managed Tor disables direct discovery")
            ),
            "managed Tor accepted {label}"
        );
    }

    let config = NetworkConfig::managed_tor();
    assert!(validate_config(&config).is_ok());
}

#[test]
fn managed_tor_traffic_requires_arti_bootstrap_readiness() {
    let tor = NetworkConfig::managed_tor();
    let direct = NetworkConfig::direct();
    assert!(!managed_tor_traffic_allowed(&tor, false));
    assert!(managed_tor_traffic_allowed(&tor, true));
    assert!(managed_tor_traffic_allowed(&direct, false));
    assert!(managed_tor_traffic_allowed(&direct, true));
}

#[test]
fn managed_tor_worker_guard_rejects_direct_and_mismatched_onion_dials() {
    let peer = Identity::generate().expect("peer").peer_id();
    let other = Identity::generate().expect("other peer").peer_id();
    let direct = Multiaddr::from_str(&format!("/ip4/127.0.0.1/tcp/4001/p2p/{peer}"))
        .expect("direct address");
    let onion = Multiaddr::from_str(&format!(
        "/onion3/25njqamcweflpvkl73j4szahhihoc4xt3ktcgjnpaingr5yhkenl5sid:443/p2p/{peer}"
    ))
    .expect("onion address");

    assert!(managed_tor_dial_target(&direct, peer).is_err());
    assert!(managed_tor_dial_target(&onion, other).is_err());
    assert!(managed_tor_dial_target(&onion, peer).is_ok());
}

#[test]
fn managed_tor_swarm_construction_fails_without_artis_handles() {
    let identity = Identity::generate().expect("identity");
    let keypair =
        libp2p::identity::Keypair::from_protobuf_encoding(&identity.export_keypair_bytes())
            .expect("keypair import");
    let (tx, _rx) = tokio_mpsc::channel(4);
    let config = NetworkConfig::managed_tor();
    let result = build_swarm(&keypair, &identity, &config, &tx, None, PqPinRegistry::new(&config.pq_transport));
    assert!(
        matches!(result, Err(reason) if reason.contains("handles were not initialized")),
        "managed Tor must fail closed when Arti handles are missing"
    );
}

#[test]
fn managed_tor_onion_binding_timeout_is_bounded_and_allows_slower_round_trips() {
    let direct = NetworkConfig::direct();
    let tor = NetworkConfig::managed_tor();

    assert_eq!(
        onion_binding_request_timeout(&direct),
        direct.connection_timeout
    );
    assert_eq!(onion_binding_request_timeout(&tor), ONION_BINDING_TIMEOUT);
    assert!(ONION_BINDING_TIMEOUT > direct.connection_timeout);
    assert!(ONION_BINDING_TIMEOUT <= Duration::from_secs(60));
}

#[test]
fn parse_address_for_mode_never_crosses_route_shapes() {
    let peer = Identity::generate().expect("peer").peer_id();
    let onion =
        format!("/onion3/25njqamcweflpvkl73j4szahhihoc4xt3ktcgjnpaingr5yhkenl5sid:443/p2p/{peer}");
    let direct = format!("/ip4/127.0.0.1/tcp/4001/p2p/{peer}");

    assert!(Network::parse_address_for_mode(&onion, TransportPrivacyMode::ManagedTor).is_ok());
    assert!(Network::parse_address_for_mode(&onion, TransportPrivacyMode::ExternalSocks5).is_err());
    assert!(Network::parse_address_for_mode(&onion, TransportPrivacyMode::Direct).is_err());
    assert!(Network::parse_address_for_mode(&direct, TransportPrivacyMode::ManagedTor).is_err());
    assert!(Network::parse_address_for_mode(&direct, TransportPrivacyMode::Direct).is_ok());
}

#[test]
fn direct_config_has_no_bootstrap_or_relay() {
    let config = NetworkConfig::direct();
    assert!(config.listen_addr.to_string().starts_with("/ip4/"));
    assert_eq!(config.connection_timeout, Duration::from_secs(10));
    assert_eq!(config.max_redial_attempts, 3);
    assert_eq!(config.max_connections_per_peer, 1);
    assert_eq!(config.max_pending_incoming_connections, 16);
    assert_eq!(config.max_pending_outgoing_connections, 16);
    assert!(config.max_request_bytes_per_peer_per_window > MAX_MESSAGE_BYTES);
    assert!(!config.enable_identify);
    assert!(!config.enable_ping);
    assert!(!config.enable_mdns);
    assert!(!config.enable_kad);
    assert!(!config.enable_autonat);
    assert!(!config.enable_dcutr);
    assert!(config.kad_bootstrap_peers.is_empty());
    assert!(config.relay_servers.is_empty());
    assert!(config.socks5_proxy.is_none());
    assert_eq!(config.relay_mode, RelayMode::Off);
    assert_eq!(config.max_relayed_connections, 4);
    assert_eq!(config.transport_mode, TransportPrivacyMode::Direct);
    assert!(validate_config(&config).is_ok());
}

#[test]
fn transport_limits_map_config_to_explicit_libp2p_bounds() {
    let config = NetworkConfig::direct();
    assert_eq!(
        TransportLimits::from_config(&config).expect("transport limits"),
        TransportLimits {
            max_pending_incoming: 16,
            max_pending_outgoing: 16,
            max_established_total: 16,
            max_established_per_peer: 1,
        }
    );
}

#[test]
fn config_validation_rejects_zero_or_oversized_connection_limits() {
    assert!(matches!(
        validate_config(&NetworkConfig {
            max_pending_incoming_connections: 0,
            ..NetworkConfig::direct()
        }),
        Err(NetworkError::InvalidConfig(_))
    ));
    assert!(matches!(
        validate_config(&NetworkConfig {
            max_pending_outgoing_connections: 0,
            ..NetworkConfig::direct()
        }),
        Err(NetworkError::InvalidConfig(_))
    ));
    assert!(matches!(
        validate_config(&NetworkConfig {
            max_total_connections: 0,
            ..NetworkConfig::direct()
        }),
        Err(NetworkError::InvalidConfig(_))
    ));
    assert!(matches!(
        validate_config(&NetworkConfig {
            max_total_connections: usize::MAX,
            ..NetworkConfig::direct()
        }),
        Err(NetworkError::InvalidConfig(_))
    ));
}

#[test]
fn tor_required_fails_closed_without_direct_fallback() {
    let identity = Identity::generate().expect("identity");
    let config = NetworkConfig {
        transport_mode: TransportPrivacyMode::ExternalSocks5,
        ..NetworkConfig::direct()
    };
    assert!(matches!(
        validate_config(&config),
        Err(NetworkError::InvalidConfig(reason))
            if reason.contains("direct fallback is disabled")
    ));
    assert!(matches!(
        Network::start(&identity, config),
        Err(NetworkError::InvalidConfig(_))
    ));
    assert_eq!(
        privacy_status_from_config(&NetworkConfig::direct()).transport_mode,
        TransportPrivacyMode::Direct
    );
}

#[test]
fn optional_config_validation_rejects_missing_or_indirect_peers() {
    let identity = Identity::generate().expect("identity");
    let peer = libp2p::identity::Keypair::from_protobuf_encoding(&identity.export_keypair_bytes())
        .expect("stable keypair encoding")
        .public()
        .to_peer_id();
    let direct =
        Multiaddr::from_str(&format!("/ip4/127.0.0.1/tcp/4001/p2p/{peer}")).expect("address");
    let mut circuit = direct.clone();
    circuit.push(Protocol::P2pCircuit);

    assert!(validate_config(&NetworkConfig::direct()).is_ok());
    assert!(
        validate_config(&NetworkConfig {
            enable_kad: true,
            ..NetworkConfig::direct()
        })
        .is_err()
    );
    assert!(
        validate_config(&NetworkConfig {
            relay_mode: RelayMode::Client,
            ..NetworkConfig::direct()
        })
        .is_err()
    );
    assert!(
        validate_config(&NetworkConfig {
            kad_bootstrap_peers: vec![
                Multiaddr::from_str("/ip4/127.0.0.1/tcp/4001").expect("address without peer id")
            ],
            ..NetworkConfig::direct()
        })
        .is_err()
    );
    assert!(
        validate_config(&NetworkConfig {
            relay_servers: vec![circuit],
            ..NetworkConfig::direct()
        })
        .is_err()
    );
    assert!(
        validate_config(&NetworkConfig {
            relay_mode: RelayMode::Client,
            relay_servers: vec![direct.clone()],
            max_relayed_connections: 0,
            ..NetworkConfig::direct()
        })
        .is_err()
    );
    assert!(matches!(
        validate_config(&NetworkConfig {
            relay_mode: RelayMode::Client,
            relay_servers: vec![direct],
            ..NetworkConfig::direct()
        }),
        Err(NetworkError::InvalidConfig(reason))
            if reason.contains("pinned PQ transport does not support relay paths")
    ));
    assert!(matches!(
        validate_config(&NetworkConfig {
            relay_mode: RelayMode::Server,
            ..NetworkConfig::direct()
        }),
        Err(NetworkError::InvalidConfig(reason))
            if reason.contains("pinned PQ transport does not support relay paths")
    ));
}

#[test]
fn socks5_route_requires_a_proxy_and_disables_direct_discovery() {
    let proxy = "127.0.0.1:9050".parse().expect("proxy address");
    let base = NetworkConfig {
        transport_mode: TransportPrivacyMode::ExternalSocks5,
        socks5_proxy: Some(proxy),
        ..NetworkConfig::direct()
    };
    assert!(validate_config(&base).is_ok());
    assert!(
        privacy_status_from_config(&base).socks5_proxy_configured,
        "configured proxy must be reported without claiming it works"
    );
    assert!(matches!(
        validate_config(&NetworkConfig {
            enable_mdns: true,
            ..base.clone()
        }),
        Err(NetworkError::InvalidConfig(reason))
            if reason.contains("mDNS")
    ));
    assert!(matches!(
        validate_config(&NetworkConfig {
            enable_autonat: true,
            ..base.clone()
        }),
        Err(NetworkError::InvalidConfig(reason))
            if reason.contains("AutoNAT")
    ));
    assert!(matches!(
        validate_config(&NetworkConfig {
            transport_mode: TransportPrivacyMode::Direct,
            ..base.clone()
        }),
        Err(NetworkError::InvalidConfig(reason))
            if reason.contains("requires an external SOCKS5 route mode")
    ));
    assert!(matches!(
        validate_config(&NetworkConfig {
            relay_mode: RelayMode::Server,
            ..base
        }),
        Err(NetworkError::InvalidConfig(reason))
            if reason.contains("cannot serve as a relay")
    ));
}

fn relay_only_config(relay: Multiaddr) -> NetworkConfig {
    NetworkConfig {
        dial_policy: DialPolicy::RelayOnly,
        relay_mode: RelayMode::Client,
        relay_servers: vec![relay],
        ..NetworkConfig::direct()
    }
}

#[test]
fn relay_only_config_fails_closed_on_conflicting_policy() {
    let peer = generated_peer_id();
    let relay = Multiaddr::from_str(&format!("/ip4/127.0.0.1/tcp/4001/p2p/{peer}")).expect("relay");

    assert!(matches!(
        validate_config(&relay_only_config(relay.clone())),
        Err(NetworkError::InvalidConfig(reason))
            if reason.contains("pinned PQ transport does not support relay paths")
    ));
    assert!(matches!(
        validate_config(&NetworkConfig {
            dial_policy: DialPolicy::RelayOnly,
            relay_mode: RelayMode::Off,
            relay_servers: vec![relay.clone()],
            ..NetworkConfig::direct()
        }),
        Err(NetworkError::InvalidConfig(reason))
            if reason.contains("relay-client mode")
    ));
    assert!(matches!(
        validate_config(&NetworkConfig {
            enable_dcutr: true,
            ..relay_only_config(relay)
        }),
        Err(NetworkError::InvalidConfig(reason))
            if reason.contains("DCUtR")
    ));
}

#[test]
fn circuit_address_validation_rejects_unconfigured_or_malformed_paths() {
    let relay_peer = generated_peer_id();
    let destination = generated_peer_id();
    let relay = Multiaddr::from_str(&format!("/ip4/127.0.0.1/tcp/4001/p2p/{relay_peer}"))
        .expect("relay address");
    let circuit = relayed_peer_address(&relay, destination);
    assert_eq!(
        validate_relayed_peer_address(&circuit, std::slice::from_ref(&relay)).expect("destination"),
        destination
    );

    let other_relay = Multiaddr::from_str(&format!(
        "/ip4/127.0.0.1/tcp/4002/p2p/{}",
        generated_peer_id()
    ))
    .expect("other relay");
    assert!(validate_relayed_peer_address(&circuit, &[other_relay]).is_err());

    let mut doubled = circuit.clone();
    doubled.push(Protocol::P2pCircuit);
    doubled.push(Protocol::P2p(destination));
    assert!(validate_relayed_peer_address(&doubled, std::slice::from_ref(&relay)).is_err());

    let mut extra_suffix = circuit.clone();
    extra_suffix.push(Protocol::P2p(generated_peer_id()));
    assert!(validate_relayed_peer_address(&extra_suffix, std::slice::from_ref(&relay)).is_err());

    let mut destination_missing = relay.clone();
    destination_missing.push(Protocol::P2pCircuit);
    assert!(validate_relayed_peer_address(&destination_missing, &[relay]).is_err());
}

#[test]
fn relay_only_dial_rejects_direct_paths_and_queues_configured_circuits() {
    let relay_peer = generated_peer_id();
    let destination = generated_peer_id();
    let relay = Multiaddr::from_str(&format!("/ip4/127.0.0.1/tcp/4001/p2p/{relay_peer}"))
        .expect("relay address");
    let (mut network, _events, mut commands) = network_with_test_channels();
    network.dial_policy = DialPolicy::RelayOnly;
    network.relay_servers = vec![relay.clone()];

    let direct = Multiaddr::from_str(&format!("/ip4/127.0.0.1/tcp/4002/p2p/{destination}"))
        .expect("direct destination");
    assert!(matches!(
        network.dial(direct),
        Err(NetworkError::InvalidConfig(reason))
            if reason.contains("rejects direct dials")
    ));
    assert!(network.pending_addresses.is_empty());
    assert!(matches!(
        commands.try_recv(),
        Err(tokio_mpsc::error::TryRecvError::Empty)
    ));

    network
        .dial_relayed(destination)
        .expect("relayed dial queued");
    assert_eq!(network.pending_addresses.len(), 1);
    match commands.try_recv() {
        Ok(Command::Dial { address, expected, .. }) => {
            assert_eq!(expected, destination);
            assert_eq!(address, relayed_peer_address(&relay, destination));
        }
        _ => panic!("expected a queued relayed dial"),
    }
}

#[test]
fn application_route_requires_observed_relay_under_relay_only_policy() {
    let peer = generated_peer_id();
    let empty = HashMap::new();
    let relayed = HashMap::from([(peer, 1usize)]);
    assert!(application_route_allowed(
        peer,
        &empty,
        DialPolicy::DirectAllowed
    ));
    assert!(!application_route_allowed(
        peer,
        &empty,
        DialPolicy::RelayOnly
    ));
    assert!(application_route_allowed(
        peer,
        &relayed,
        DialPolicy::RelayOnly
    ));
}

#[test]
fn connection_limits_reject_over_admission() {
    let limits = ConnectionLimits {
        max_total: 2,
        max_per_peer: 1,
        max_per_ip: 1,
    };
    assert!(!limits.exceeded(2, 1, Some(1)));
    assert!(limits.exceeded(3, 1, Some(1)));
    assert!(limits.exceeded(2, 2, Some(1)));
    assert!(limits.exceeded(2, 1, Some(2)));
    assert!(!limits.exceeded(2, 1, None));
}

#[test]
fn rate_limiter_tracks_both_requests_and_bytes_per_peer() {
    let config = NetworkConfig {
        rate_window: Duration::from_secs(1),
        max_requests_per_peer_per_window: 2,
        max_request_bytes_per_peer_per_window: 10,
        ..NetworkConfig::direct()
    };
    let mut limiter = RateLimiter::new(&config);
    let peer = Identity::generate().expect("identity");
    let peer_id = libp2p::identity::Keypair::from_protobuf_encoding(&peer.export_keypair_bytes())
        .expect("stable keypair encoding")
        .public()
        .to_peer_id();
    let now = Instant::now();

    assert!(limiter.allow(peer_id, RequestProtocol::Message, 6, now));
    assert!(limiter.allow(peer_id, RequestProtocol::Message, 4, now));
    assert!(
        !limiter.allow(peer_id, RequestProtocol::Message, 1, now),
        "byte cap must be enforced"
    );
    assert!(
        !limiter.allow(
            peer_id,
            RequestProtocol::Message,
            0,
            now + Duration::from_millis(500)
        ),
        "request count cap must be enforced"
    );
    assert!(
        limiter.allow(
            peer_id,
            RequestProtocol::Message,
            1,
            now + Duration::from_secs(2)
        ),
        "old entries must leave the sliding window"
    );
}

#[test]
fn rate_limiter_reserves_protocol_shares_inside_the_aggregate_ceiling() {
    let config = NetworkConfig {
        rate_window: Duration::from_secs(1),
        max_requests_per_peer_per_window: 8,
        max_request_bytes_per_peer_per_window: 8 * MAX_MESSAGE_BYTES,
        ..NetworkConfig::direct()
    };
    let mut limiter = RateLimiter::new(&config);
    assert_eq!(limiter.max_protocol_requests, 2);
    assert_eq!(limiter.max_protocol_bytes, 2 * MAX_MESSAGE_BYTES);
    let peer = generated_peer_id();
    let now = Instant::now();
    let frame = MAX_MESSAGE_BYTES;

    assert!(limiter.allow(peer, RequestProtocol::Control, frame, now));
    assert!(limiter.allow(peer, RequestProtocol::Control, frame, now));
    assert!(
        !limiter.allow(peer, RequestProtocol::Control, frame, now),
        "control must not exceed its reserved byte share"
    );
    assert!(
        limiter.allow(peer, RequestProtocol::Message, frame, now),
        "saturated control traffic must not block messages"
    );
    assert!(limiter.allow(peer, RequestProtocol::Setup, frame, now));
    assert!(limiter.allow(peer, RequestProtocol::File, frame, now));
    assert!(limiter.allow(peer, RequestProtocol::Message, frame, now));
    assert!(
        !limiter.allow(peer, RequestProtocol::Message, frame, now),
        "messages must not exceed their reserved byte share"
    );
    assert_eq!(limiter.entries.len(), 1);
    assert_eq!(limiter.protocol_entries.len(), 4);
}

#[test]
fn rate_limiter_denied_request_does_not_charge_the_aggregate_budget() {
    let config = NetworkConfig {
        rate_window: Duration::from_secs(1),
        max_requests_per_peer_per_window: 3,
        max_request_bytes_per_peer_per_window: 64,
        ..NetworkConfig::direct()
    };
    let mut limiter = RateLimiter::new(&config);
    assert_eq!(limiter.max_protocol_requests, 2);
    let peer = generated_peer_id();
    let now = Instant::now();

    assert!(limiter.allow(peer, RequestProtocol::Message, 1, now));
    assert!(limiter.allow(peer, RequestProtocol::Message, 1, now));
    assert!(!limiter.allow(peer, RequestProtocol::Message, 1, now));
    assert!(
        limiter.allow(peer, RequestProtocol::Setup, 1, now),
        "a per-protocol denial must not consume the aggregate request budget"
    );
    assert!(
        !limiter.allow(peer, RequestProtocol::File, 1, now),
        "the aggregate request ceiling must still apply"
    );
}

#[test]
fn hostile_peer_matrix_cannot_bypass_the_aggregate_byte_ceiling() {
    let config = NetworkConfig {
        rate_window: Duration::from_secs(1),
        max_requests_per_peer_per_window: 64,
        max_request_bytes_per_peer_per_window: 128,
        ..NetworkConfig::direct()
    };
    let mut limiter = RateLimiter::new(&config);
    let peer = generated_peer_id();
    let now = Instant::now();

    for protocol in RequestProtocol::ALL {
        assert!(
            !limiter.allow(peer, protocol, 129, now),
            "oversized request must be denied on every protocol"
        );
    }
    assert!(
        limiter.entries.is_empty() && limiter.protocol_entries.is_empty(),
        "denied hostile requests must not reserve accounting state"
    );
}

#[test]
fn address_parsing_requires_a_direct_peer_id() {
    assert!(Network::parse_address("/ip4/127.0.0.1/tcp/4001").is_err());
    let identity = Identity::generate().expect("identity");
    let address = format!("/ip4/127.0.0.1/tcp/4001/p2p/{}", identity.peer_id());
    assert!(Network::parse_address(&address).is_ok());
    assert!(Network::parse_address(&format!("{address}/p2p-circuit")).is_err());
}

#[test]
fn imported_keypair_preserves_the_vault_peer_id() {
    let identity = Identity::generate().expect("identity");
    let bytes = identity.export_keypair_bytes();
    let imported = libp2p::identity::Keypair::from_protobuf_encoding(&bytes)
        .expect("stable protobuf keypair encoding");
    assert_eq!(
        imported.public().to_peer_id().to_string(),
        identity.peer_id().to_string()
    );
}

#[test]
fn message_frame_bounds_are_checked_before_queueing() {
    assert_eq!(MESSAGE_PROTOCOL, "/p2p-messenger/message/1");
    assert_eq!(MLS_SETUP_PROTOCOL, "/p2p-messenger/mls-setup/2");
    assert_eq!(LEGACY_MLS_SETUP_PROTOCOL, "/p2p-messenger/mls-setup/1");
    assert_ne!(MLS_SETUP_PROTOCOL, LEGACY_MLS_SETUP_PROTOCOL);
    assert_eq!(FILE_PROTOCOL, "/p2p-messenger/file/1");
    assert!(matches!(
        validate_message_bytes(&[]),
        Err(NetworkError::EmptyMessage)
    ));
    assert!(matches!(
        validate_message_bytes(&vec![0u8; MAX_MESSAGE_BYTES + 1]),
        Err(NetworkError::MessageTooLarge { .. })
    ));
    assert!(validate_message_bytes(b"opaque envelope").is_ok());
}

#[test]
fn state_descriptions_never_claim_a_fake_connection() {
    let listening = ConnectionState::Listening { addresses: vec![] };
    assert!(listening.description().contains("no peers connected"));
    assert_eq!(ConnectionState::Unknown.connected_count(), 0);
    assert_eq!(ConnectionState::Starting.connected_count(), 0);
    let failed = ConnectionState::Failed {
        peer: None,
        reason: "dial failed".to_owned(),
    };
    assert!(failed.description().starts_with("Failed:"));
}

#[test]
fn peerless_failure_event_does_not_erase_live_connections() {
    let (mut network, events, _commands) = network_with_test_channels();
    let peer = generated_peer_id();
    let connected = ConnectionState::Connected { peers: vec![peer] };
    events
        .try_send(connected.clone())
        .expect("connected event queued");
    events
        .try_send(ConnectionState::Failed {
            peer: None,
            reason: "connection limit exceeded".to_owned(),
        })
        .expect("advisory failure event queued");

    assert_eq!(network.poll_event(), Some(connected.clone()));
    assert_eq!(network.state(), &connected);
    let advisory = network.poll_event().expect("advisory failure event");
    assert!(matches!(
        advisory,
        ConnectionState::Failed { peer: None, .. }
    ));
    assert_eq!(network.state(), &connected);
}

/// A `Network` whose command and event receivers stay in the test, so queue
/// writes and cached-state transitions can be observed without a worker.
fn network_with_test_channels() -> (
    Network,
    tokio_mpsc::Sender<ConnectionState>,
    tokio_mpsc::Receiver<Command>,
) {
    let (commands, command_rx) = tokio_mpsc::channel(16);
    let (events, events_rx) = tokio_mpsc::channel(4);
    let (message_events_tx, message_rx) = tokio_mpsc::channel(4);
    let (setup_events_tx, setup_rx) = tokio_mpsc::channel(4);
    let (file_events_tx, file_rx) = tokio_mpsc::channel(4);
    let (control_events_tx, control_rx) = tokio_mpsc::channel(4);
    let (discovery_events_tx, discovery_rx) = tokio_mpsc::channel(4);
    let (relay_events_tx, relay_rx) = tokio_mpsc::channel(4);
    let (nat_events_tx, nat_rx) = tokio_mpsc::channel(4);
    let (identify_events_tx, identify_rx) = tokio_mpsc::channel(4);
    let (tor_events_tx, tor_event_rx) = tokio_mpsc::channel(4);
    let (_tor_status_tx, tor_status_rx) = watch::channel(TorStatus::default());
    let worker_event_senders = WorkerEventSenders {
        events: events.clone(),
        message_events: message_events_tx.clone(),
        setup_events: setup_events_tx.clone(),
        file_events: file_events_tx.clone(),
        control_events: control_events_tx.clone(),
        discovery_events: discovery_events_tx.clone(),
        relay_events: relay_events_tx.clone(),
        nat_events: nat_events_tx.clone(),
        identify_events: identify_events_tx.clone(),
        tor_events: tor_events_tx.clone(),
    };
    let network = Network {
        commands,
        events: events_rx,
        message_events: message_rx,
        setup_events: setup_rx,
        file_events: file_rx,
        control_events: control_rx,
        discovery_events: discovery_rx,
        relay_events: relay_rx,
        nat_events: nat_rx,
        identify_events: identify_rx,
        tor_events: tor_event_rx,
        tor_status_rx: Some(tor_status_rx),
        state: ConnectionState::Unknown,
        privacy_status: NetworkPrivacyStatus::default(),
        dial_policy: DialPolicy::DirectAllowed,
        relay_servers: Vec::new(),
        pq_pinned_peers: None,
        pending_addresses: HashMap::new(),
        next_request_id: AtomicU64::new(1),
        next_setup_request_id: AtomicU64::new(1),
        next_file_request_id: AtomicU64::new(1),
        next_control_request_id: AtomicU64::new(1),
        worker: None,
        pairwise_commands: HashMap::new(),
        pairwise_configs: HashMap::new(),
        pairwise_pins: HashMap::new(),
        pairwise_local_peers: HashMap::new(),
        pairwise_workers: HashMap::new(),
        worker_event_senders,
    };
    (network, events, command_rx)
}

fn generated_peer_id() -> PeerId {
    let identity = Identity::generate().expect("identity");
    PeerId::from_str(&identity.peer_id().to_string()).expect("peer id")
}

#[test]
fn dial_rejects_circuit_address_before_queue_or_pending_insert() {
    let (mut network, _events, mut commands) = network_with_test_channels();
    let identity = Identity::generate().expect("identity");
    let direct = Multiaddr::from_str(&format!(
        "/ip4/127.0.0.1/tcp/4001/p2p/{}",
        identity.peer_id()
    ))
    .expect("direct address");
    let mut circuit = direct.clone();
    circuit.push(Protocol::P2pCircuit);

    assert!(matches!(
        network.dial(circuit),
        Err(NetworkError::InvalidAddress(_))
    ));
    assert!(network.pending_addresses.is_empty());
    assert!(
        matches!(
            commands.try_recv(),
            Err(tokio_mpsc::error::TryRecvError::Empty)
        ),
        "a circuit address must not reach the command queue"
    );

    assert!(network.dial(direct).is_ok());
    assert_eq!(network.pending_addresses.len(), 1);
    assert!(matches!(commands.try_recv(), Ok(Command::Dial { .. })));
}

#[test]
fn managed_tor_public_dial_rejects_every_direct_shape() {
    let (mut network, _events, mut commands) = network_with_test_channels();
    network.privacy_status.transport_mode = TransportPrivacyMode::ManagedTor;
    let peer = Identity::generate().expect("peer").peer_id();
    let shapes = [
        format!("/ip4/127.0.0.1/tcp/4001/p2p/{peer}"),
        format!("/ip6/::1/tcp/4001/p2p/{peer}"),
        format!("/ip4/127.0.0.1/udp/4001/quic-v1/p2p/{peer}"),
        format!("/dns4/peer.invalid/tcp/4001/p2p/{peer}"),
        format!("/ip4/127.0.0.1/tcp/4001/p2p/{peer}/p2p-circuit/p2p/{peer}"),
    ];
    for shape in shapes {
        let address = Multiaddr::from_str(&shape).expect("valid multiaddr");
        assert!(
            network.dial(address).is_err(),
            "managed Tor accepted {shape}"
        );
    }
    assert!(network.pending_addresses.is_empty());
    assert!(
        matches!(
            commands.try_recv(),
            Err(tokio_mpsc::error::TryRecvError::Empty)
        ),
        "no rejected address may reach the worker command queue"
    );
}
