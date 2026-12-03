impl Drop for Network {
    fn drop(&mut self) {
        request_worker_shutdown(self.commands.clone());
        let pairwise_senders = self
            .pairwise_commands
            .drain()
            .map(|(_, sender)| sender)
            .collect::<Vec<_>>();
        for sender in pairwise_senders {
            request_worker_shutdown(sender);
        }
        if let Some(worker) = self.worker.take() {
            let _ = worker.join();
        }
        for worker in self.pairwise_workers.drain().map(|(_, worker)| worker) {
            let _ = worker.join();
        }
    }
}

fn peer_from_address(address: &Multiaddr) -> Option<PeerId> {
    address.iter().find_map(|protocol| match protocol {
        Protocol::P2p(peer) => Some(peer),
        _ => None,
    })
}

// Derive a QUIC listener from the configured direct TCP listener. A listener
// explicitly configured as `/quic-v1` is left alone; a TCP listener becomes a
// UDP listener with the same port. This is address derivation only and does not
// make the configured peer an authority on any cryptographic identity.
/*

fn quic_listen_addr(address: &Multiaddr) -> Option<Multiaddr> {
    let mut derived = Multiaddr::empty();
    let mut have_ip = false;
    let mut have_transport = false;
    for protocol in address.iter() {
        match protocol {
            Protocol::Ip4(ip) => {
                derived.push(Protocol::Ip4(ip));
                have_ip = true;
            }
            Protocol::Ip6(ip) => {
                derived.push(Protocol::Ip6(ip));
                have_ip = true;
            }
            Protocol::Tcp(port) if have_ip && !have_transport => {
                derived.push(Protocol::Udp(port));
                derived.push(Protocol::QuicV1);
                have_transport = true;
            }
            // A listener address must not contain an authenticated peer suffix.
            Protocol::P2p(_) | Protocol::P2pCircuit => return None,
            _ => return None,
        }
    }
    (have_ip && have_transport).then_some(derived)
}
*/

fn validate_direct_peer_address(address: &Multiaddr) -> Result<(), NetworkError> {
    let protocols: Vec<_> = address.iter().collect();
    if !protocols
        .last()
        .is_some_and(|protocol| matches!(protocol, Protocol::P2p(_)))
    {
        return Err(NetworkError::InvalidAddress(
            "address must end in /p2p/<peer-id>".to_owned(),
        ));
    }
    if protocols
        .iter()
        .any(|protocol| matches!(protocol, Protocol::P2pCircuit))
    {
        return Err(NetworkError::InvalidAddress(
            "address must be direct, not /p2p-circuit".to_owned(),
        ));
    }
    // A direct or external-SOCKS5 address must name a concrete transport
    // endpoint. Onion addresses have their own strict parser and must never be
    // accepted as "direct" merely because they end in a PeerId.
    let has_endpoint = protocols.iter().any(|protocol| {
        matches!(
            protocol,
            Protocol::Ip4(_)
                | Protocol::Ip6(_)
                | Protocol::Dns4(_)
                | Protocol::Dns6(_)
                | Protocol::Dnsaddr(_)
        )
    });
    let has_transport = protocols.iter().any(|protocol| {
        matches!(
            protocol,
            Protocol::Tcp(_) | Protocol::Udp(_) | Protocol::Quic | Protocol::QuicV1
        )
    });
    if !has_endpoint || !has_transport {
        return Err(NetworkError::InvalidAddress(
            "address must contain a concrete IP/DNS endpoint and TCP/QUIC transport".to_owned(),
        ));
    }
    Ok(())
}

/// Split a libp2p circuit address into its configured relay prefix and the
/// destination PeerId after `/p2p-circuit`. Exactly one circuit marker and one
/// destination component are accepted; anything else fails closed.
fn relay_circuit_parts(address: &Multiaddr) -> Result<(Multiaddr, PeerId), NetworkError> {
    let protocols: Vec<_> = address.iter().collect();
    let circuit_positions: Vec<_> = protocols
        .iter()
        .enumerate()
        .filter_map(|(index, protocol)| matches!(protocol, Protocol::P2pCircuit).then_some(index))
        .collect();
    if circuit_positions.len() != 1 {
        return Err(NetworkError::InvalidAddress(
            "circuit address must contain exactly one /p2p-circuit".to_owned(),
        ));
    }
    let circuit_index = circuit_positions[0];
    let mut relay = Multiaddr::empty();
    for protocol in &protocols[..circuit_index] {
        relay.push(protocol.clone());
    }
    validate_direct_peer_address(&relay)?;
    let destination = &protocols[circuit_index + 1..];
    match destination {
        [Protocol::P2p(peer)] => Ok((relay, *peer)),
        _ => Err(NetworkError::InvalidAddress(
            "circuit address must end in exactly one destination /p2p/<peer-id>".to_owned(),
        )),
    }
}

/// Validate a relayed dial address against the relays the user configured.
fn validate_relayed_peer_address(
    address: &Multiaddr,
    relay_servers: &[Multiaddr],
) -> Result<PeerId, NetworkError> {
    let (relay, destination) = relay_circuit_parts(address)?;
    if !relay_servers.iter().any(|configured| configured == &relay) {
        return Err(NetworkError::InvalidAddress(
            "circuit relay is not in the configured relay address list".to_owned(),
        ));
    }
    Ok(destination)
}

/// Build `relay + /p2p-circuit + destination` for a configured relay.
fn relayed_peer_address(relay: &Multiaddr, destination: PeerId) -> Multiaddr {
    let mut address = relay.clone();
    address.push(Protocol::P2pCircuit);
    address.push(Protocol::P2p(destination));
    address
}

fn application_route_allowed(
    peer: PeerId,
    relayed_peers: &HashMap<PeerId, usize>,
    policy: DialPolicy,
) -> bool {
    match policy {
        DialPolicy::DirectAllowed => true,
        DialPolicy::RelayOnly => relayed_peers.get(&peer).copied().unwrap_or(0) > 0,
    }
}

fn privacy_status_from_config(config: &NetworkConfig) -> NetworkPrivacyStatus {
    NetworkPrivacyStatus {
        transport_mode: config.transport_mode,
        socks5_proxy_configured: config.socks5_proxy.is_some(),
        dial_policy: config.dial_policy,
        identify_enabled: config.enable_identify,
        ping_enabled: config.enable_ping,
        mdns_enabled: config.enable_mdns,
        kad_enabled: config.enable_kad,
        kad_bootstrap_peers: config.kad_bootstrap_peers.len(),
        relay_mode: config.relay_mode,
        relay_servers: config.relay_servers.len(),
        autonat_enabled: config.enable_autonat,
        dcutr_enabled: config.enable_dcutr,
        discovered_candidates: 0,
        kad_routes: 0,
        relay_reservations: 0,
        relay_circuits: 0,
        nat_status: "Unknown".to_owned(),
        identified_peers: 0,
        relayed_connections: 0,
    }
}

/// Managed Tor withholds dials and peer connections until Arti reports
/// `ready_for_traffic()`. Non-managed routes are unaffected.
fn managed_tor_traffic_allowed(config: &NetworkConfig, bootstrap_ready: bool) -> bool {
    !config.transport_mode.is_managed_tor() || bootstrap_ready
}

/// Worker-side dial guard. It is independent of the GUI and of the cached
/// public API state, so no retry or injected command can smuggle a direct
/// address into a managed-Tor session.
fn managed_tor_dial_target(address: &Multiaddr, expected: PeerId) -> Result<(), String> {
    let target = tor::address::parse_onion_peer_multiaddr(address)
        .map_err(|error| format!("managed Tor rejected a non-onion dial: {error}"))?;
    if target.peer != expected {
        return Err(
            "managed Tor rejected an onion address whose PeerId does not match the expected peer"
                .to_owned(),
        );
    }
    Ok(())
}

fn onion_binding_request_timeout(config: &NetworkConfig) -> Duration {
    if config.transport_mode.is_managed_tor() {
        ONION_BINDING_TIMEOUT.max(config.connection_timeout)
    } else {
        config.connection_timeout
    }
}

fn validate_config(config: &NetworkConfig) -> Result<(), NetworkError> {
    if config.transport_mode.is_managed_tor() {
        config.tor.validate()?;
        if config.socks5_proxy.is_some() {
            return Err(NetworkError::InvalidConfig(
                "managed Tor cannot use an external SOCKS5 proxy".to_owned(),
            ));
        }
        if config.enable_mdns
            || config.enable_kad
            || config.enable_autonat
            || config.enable_dcutr
            || config.relay_mode != RelayMode::Off
            || !config.kad_bootstrap_peers.is_empty()
            || !config.relay_servers.is_empty()
            || config.dial_policy == DialPolicy::RelayOnly
        {
            return Err(NetworkError::InvalidConfig(
                "managed Tor disables direct discovery, relays, AutoNAT, DCUtR and direct dial policy"
                    .to_owned(),
            ));
        }
    } else if config.transport_mode.uses_external_socks5() {
        if config.socks5_proxy.is_none() {
            return Err(NetworkError::InvalidConfig(
                "external SOCKS5 route requires a user-supplied proxy address; direct fallback is disabled"
                    .to_owned(),
            ));
        }
        if config.enable_mdns || config.enable_autonat || config.enable_dcutr {
            return Err(NetworkError::InvalidConfig(
                "external SOCKS5 route disables mDNS, AutoNAT and DCUtR".to_owned(),
            ));
        }
        if config.relay_mode == RelayMode::Server {
            return Err(NetworkError::InvalidConfig(
                "external SOCKS5 route cannot serve as a relay: no listener can accept reservations"
                    .to_owned(),
            ));
        }
    } else if config.socks5_proxy.is_some() {
        return Err(NetworkError::InvalidConfig(
            "SOCKS5 proxy address requires an external SOCKS5 route mode".to_owned(),
        ));
    }
    if config.max_total_connections == 0
        || config.max_connections_per_peer == 0
        || config.max_connections_per_ip == 0
    {
        return Err(NetworkError::InvalidConfig(
            "connection limits must be at least one".to_owned(),
        ));
    }
    // `request_response::Behaviour::send_request` selects a connection by
    // PeerId. PQ admission is therefore defined for one connection per peer so
    // its challenge and acknowledgement cannot be delivered on a different
    // connection than the one being admitted.
    if config.max_connections_per_peer != 1 {
        return Err(NetworkError::InvalidConfig(
            "PQ connection admission requires max_connections_per_peer == 1".to_owned(),
        ));
    }
    if config.max_pending_incoming_connections == 0 || config.max_pending_outgoing_connections == 0
    {
        return Err(NetworkError::InvalidConfig(
            "pending connection limits must be at least one".to_owned(),
        ));
    }
    TransportLimits::from_config(config).map_err(NetworkError::InvalidConfig)?;
    if config.enable_kad && config.kad_bootstrap_peers.is_empty() {
        return Err(NetworkError::InvalidAddress(
            "Kademlia requires at least one user-supplied bootstrap address".to_owned(),
        ));
    }
    if config.relay_mode == RelayMode::Client && config.relay_servers.is_empty() {
        return Err(NetworkError::InvalidAddress(
            "relay-client mode requires at least one user-supplied relay address".to_owned(),
        ));
    }
    if config.relay_mode == RelayMode::Client && config.max_relayed_connections == 0 {
        return Err(NetworkError::InvalidAddress(
            "relay-client mode requires at least one allowed relayed connection".to_owned(),
        ));
    }
    if config.dial_policy == DialPolicy::RelayOnly {
        if config.relay_mode != RelayMode::Client {
            return Err(NetworkError::InvalidConfig(
                "relay-only routing requires relay-client mode".to_owned(),
            ));
        }
        if config.enable_dcutr {
            return Err(NetworkError::InvalidConfig(
                "relay-only routing disables DCUtR hole punching".to_owned(),
            ));
        }
    }
    // Relay configuration is validated first so the most specific policy error
    // wins, then the mandatory pinned-PQ transport rejects the resulting path.
    // PQ transport is mandatory, but the pin table may start empty so a fresh
    // install can create its local network before any contact has been
    // verified. An empty table authorizes no peer: the pinned PQ upgrade still
    // runs and rejects every unpinned peer at connection time.
    if config.relay_mode != RelayMode::Off
        || !config.relay_servers.is_empty()
        || config.dial_policy == DialPolicy::RelayOnly
    {
        return Err(NetworkError::InvalidConfig(
            "pinned PQ transport does not support relay paths; disable relay mode and relay-only routing"
                .to_owned(),
        ));
    }
    for address in &config.kad_bootstrap_peers {
        validate_direct_peer_address(address)?;
    }
    for address in &config.relay_servers {
        validate_direct_peer_address(address)?;
    }
    Ok(())
}

fn expected_peer_for_config(
    config: &NetworkConfig,
    address: &Multiaddr,
) -> Result<PeerId, NetworkError> {
    if config.transport_mode.is_managed_tor() {
        return tor::address::parse_onion_peer_multiaddr(address).map(|target| target.peer);
    }
    match config.dial_policy {
        DialPolicy::DirectAllowed => {
            validate_direct_peer_address(address)?;
            peer_from_address(address).ok_or_else(|| {
                NetworkError::InvalidAddress("address has no /p2p/<peer-id>".to_owned())
            })
        }
        DialPolicy::RelayOnly => {
            if !address
                .iter()
                .any(|protocol| matches!(protocol, Protocol::P2pCircuit))
            {
                return Err(NetworkError::InvalidConfig(
                    "relay-only policy rejects direct dials".to_owned(),
                ));
            }
            validate_relayed_peer_address(address, &config.relay_servers)
        }
    }
}

fn expected_peer_key(address: &Multiaddr) -> String {
    peer_from_address(address)
        .map(|peer| peer.to_string())
        .unwrap_or_default()
}

fn validate_message_bytes(bytes: &[u8]) -> Result<(), NetworkError> {
    if bytes.is_empty() {
        Err(NetworkError::EmptyMessage)
    } else if bytes.len() > MAX_MESSAGE_BYTES {
        Err(NetworkError::MessageTooLarge {
            max: MAX_MESSAGE_BYTES,
        })
    } else {
        Ok(())
    }
}
