#[allow(clippy::too_many_arguments)]
fn run_worker(
    keypair: libp2p::identity::Keypair,
    identity: Identity,
    config: NetworkConfig,
    pins: PqPinRegistry,
    mut commands: tokio_mpsc::Receiver<Command>,
    events: tokio_mpsc::Sender<ConnectionState>,
    message_events: tokio_mpsc::Sender<QueuedProtocolEvent<MessageEvent>>,
    setup_events: tokio_mpsc::Sender<QueuedProtocolEvent<SetupEvent>>,
    file_events: tokio_mpsc::Sender<QueuedProtocolEvent<FileEvent>>,
    control_events: tokio_mpsc::Sender<QueuedProtocolEvent<ControlEvent>>,
    discovery_events: tokio_mpsc::Sender<DiscoveryEvent>,
    relay_events: tokio_mpsc::Sender<RelayEvent>,
    nat_events: tokio_mpsc::Sender<NatEvent>,
    identify_events: tokio_mpsc::Sender<IdentifyEvent>,
    tor_events: tokio_mpsc::Sender<TorEvent>,
    tor_status_tx: watch::Sender<TorStatus>,
    startup: mpsc::Sender<Startup>,
) {
    let runtime = match tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
    {
        Ok(runtime) => runtime,
        Err(error) => {
            let _ = startup.send(Startup::Error(error.to_string()));
            return;
        }
    };

    runtime.block_on(async move {
        // The worker observes Arti's watch status directly. Managed Tor never
        // treats worker readiness as Tor readiness, and withholds all peer
        // connections until Arti reports `ready_for_traffic()`.
        let mut tor_status_rx = tor_status_tx.subscribe();
        let mut pins_changed = pins.subscribe();
        let mut tor_bootstrap_ready = !config.transport_mode.is_managed_tor();
        let mut tor_runtime = if config.transport_mode.is_managed_tor() {
            match tor::runtime::TorRuntime::start(&config.tor, &tor_status_tx, tor_events.clone())
                .await
            {
                Ok(runtime) => Some(runtime),
                Err(error) => {
                    let _ = startup.send(Startup::Error(format!(
                        "managed Tor initialization failed: {}",
                        truncate_reason(&error.to_string())
                    )));
                    return;
                }
            }
        } else {
            None
        };
        let tor_parts = tor_runtime.as_mut().and_then(|runtime| runtime.transport_parts());
        let mut swarm = match build_swarm(
            &keypair,
            &identity,
            &config,
            &discovery_events,
            tor_parts,
            pins.clone(),
        ) {
            Ok(swarm) => swarm,
            Err(error) => {
                let _ = startup.send(Startup::Error(error));
                return;
            }
        };

        // Neither relay-only nor external SOCKS5 route mode advertises a direct TCP
        // or QUIC listener. Relay clients still create circuit listeners below,
        // and those reservation dials use the selected transport. Pinned PQ
        // transport has no QUIC upgrade, so it must not open a QUIC listener.
        if !config.transport_mode.forbids_direct_listener()
            && config.dial_policy != DialPolicy::RelayOnly
        {
            if let Err(error) = swarm.listen_on(config.listen_addr.clone()) {
                let _ = startup.send(Startup::Error(error.to_string()));
                return;
            }
        } else if let Some(runtime) = tor_runtime.as_ref()
            && let Some(onion_address) = runtime.local_onion_address()
        {
            match tor::address::local_onion_listen_address(
                onion_address,
                config.tor.service_port,
                *swarm.local_peer_id(),
            ) {
                Ok(address) => {
                    if let Err(error) = swarm.listen_on(address) {
                        let _ = startup.send(Startup::Error(error.to_string()));
                        return;
                    }
                }
                Err(error) => {
                    let _ = startup.send(Startup::Error(error.to_string()));
                    return;
                }
            }
        }

        // Optional capabilities are applied only at worker startup. Only peers
        // whose addresses the local user supplied may be contacted here.
        if config.enable_kad
            && let Some(kad) = swarm.behaviour_mut().kad.as_mut()
        {
            for address in &config.kad_bootstrap_peers {
                if let Some(peer) = peer_from_address(address) {
                    kad.add_address(&peer, address.clone());
                }
            }
            match kad.bootstrap() {
                Ok(query) => emit_discovery(
                    &discovery_events,
                    DiscoveryEvent::KadBootstrapStarted {
                        query_id: query.to_string().parse().unwrap_or(0),
                    },
                ),
                Err(_) => emit_discovery(
                    &discovery_events,
                    DiscoveryEvent::Failed {
                        source: DiscoverySource::Kad,
                        reason: "bootstrap could not start".to_owned(),
                    },
                ),
            }
        }
        if config.relay_mode == RelayMode::Client {
            for address in &config.relay_servers {
                let mut circuit_address = address.clone();
                circuit_address.push(Protocol::P2pCircuit);
                if let Err(error) = swarm.listen_on(circuit_address) {
                    emit_relay(
                        &relay_events,
                        RelayEvent::Failed {
                            reason: format!(
                                "relay reservation could not start: {}",
                                truncate_reason(&error.to_string())
                            ),
                        },
                    );
                }
            }
        }

        let relay_peers: BTreeSet<PeerId> = config
            .relay_servers
            .iter()
            .filter_map(peer_from_address)
            .collect();
        let limits = ConnectionLimits::from_config(&config);
        let mut rate_limiter = RateLimiter::new(&config);
        let mut addresses = Vec::new();
        let mut connected: BTreeSet<PeerId> = BTreeSet::new();
        let mut connection_pins: HashMap<ConnectionId, (PeerId, Arc<PinLease>)> = HashMap::new();
        let mut expected_peers: BTreeSet<PeerId> = BTreeSet::new();
        let local_peer_id = *swarm.local_peer_id();
        let mut pq = pq_auth::PqAuth::default();
        let mut onion_binding = onion_binding::OnionBinding::default();
        // Outbound managed-Tor connections carry the dialed HsId; inbound
        // connections do not expose the client's onion identity in Tor.
        let mut connection_onion_hsid: HashMap<ConnectionId, [u8; 32]> = HashMap::new();
        let mut pq_failed_connections: HashSet<ConnectionId> = HashSet::new();
        let mut total_connections = 0usize;
        let mut ip_connections: HashMap<IpKey, usize> = HashMap::new();
        let mut rejected_connections: HashSet<ConnectionId> = HashSet::new();
        let mut relayed_connections: HashSet<ConnectionId> = HashSet::new();
        let mut relayed_peers: HashMap<PeerId, usize> = HashMap::new();
        let mut next_response_id = 1u64;
        let mut outbound_ids: HashMap<RequestKey<MessageRequestId>, OutboundRequestId> =
            HashMap::new();
        let mut outbound_by_swarm: HashMap<RequestKey<OutboundRequestId>, MessageRequestId> =
            HashMap::new();
        let mut pending_responses: PendingResponses<MessageResponseId> = HashMap::new();
        let mut inbound_by_swarm: HashMap<RequestKey<InboundRequestId>, MessageResponseId> =
            HashMap::new();

        let mut next_setup_response_id = 1u64;
        let mut setup_outbound_ids: HashMap<RequestKey<SetupRequestId>, OutboundRequestId> =
            HashMap::new();
        let mut setup_outbound_by_swarm: HashMap<RequestKey<OutboundRequestId>, SetupRequestId> =
            HashMap::new();
        let mut pending_setup_responses: PendingResponses<SetupResponseId> = HashMap::new();
        let mut setup_inbound_by_swarm: HashMap<RequestKey<InboundRequestId>, SetupResponseId> =
            HashMap::new();

        let mut next_file_response_id = 1u64;
        let mut file_outbound_ids: HashMap<RequestKey<FileRequestId>, OutboundRequestId> =
            HashMap::new();
        let mut file_outbound_by_swarm: HashMap<RequestKey<OutboundRequestId>, FileRequestId> =
            HashMap::new();
        let mut pending_file_responses: PendingResponses<FileResponseId> = HashMap::new();
        let mut file_inbound_by_swarm: HashMap<RequestKey<InboundRequestId>, FileResponseId> =
            HashMap::new();

        let mut next_control_response_id = 1u64;
        let mut control_outbound_ids: HashMap<RequestKey<ControlRequestId>, OutboundRequestId> =
            HashMap::new();
        let mut control_outbound_by_swarm: HashMap<RequestKey<OutboundRequestId>, ControlRequestId> =
            HashMap::new();
        let mut pending_control_responses: PendingResponses<ControlResponseId> = HashMap::new();
        let mut control_inbound_by_swarm: HashMap<RequestKey<InboundRequestId>, ControlResponseId> =
            HashMap::new();

        // Optional peer-facing observations are queued here until PQ admission
        // completes on the exact connection that produced them. Local listener
        // and startup failure events are not peer observations and stay direct.
        let mut pending_observations: Vec<PendingObservation> = Vec::new();
        let observation_senders = ObservationSenders {
            state: &events,
            discovery: &discovery_events,
            relay: &relay_events,
            nat: &nat_events,
            identify: &identify_events,
        };

        let _ = startup.send(Startup::Ready);

        loop {
            tokio::select! {
                event = swarm.next() => {
                    let Some(event) = event else { break };
                    match event {
                        SwarmEvent::NewListenAddr { address, .. } => {
                            // libp2p only puts confirmed external addresses in
                            // relay reservations. An explicitly configured
                            // relay server confirms each concrete local listen
                            // address so clients receive a dialable relay
                            // address without AutoNAT or a public discovery
                            // service. Wildcard/unspecified addresses are not
                            // dialable and are not advertised.
                            if config.relay_mode == RelayMode::Server
                                && !address.iter().any(|protocol| match protocol {
                                    Protocol::Ip4(ip) => ip.is_unspecified(),
                                    Protocol::Ip6(ip) => ip.is_unspecified(),
                                    _ => false,
                                })
                            {
                                swarm.add_external_address(address.clone());
                            }
                            if !addresses.contains(&address) {
                                addresses.push(address);
                            }
                            emit(&events, ConnectionState::Listening {
                                addresses: addresses.clone(),
                            });
                        }
                        SwarmEvent::Dialing {
                            peer_id: Some(peer),
                            ..
                        } => {
                            emit(&events, ConnectionState::Connecting { peer });
                        }
                        SwarmEvent::ConnectionEstablished {
                            peer_id,
                            connection_id,
                            endpoint,
                            num_established,
                            ..
                        } => {
                            let Ok(lease) = pins.acquire(&peer_id) else {
                                rejected_connections.insert(connection_id);
                                let _ = swarm.close_connection(connection_id);
                                emit(&events, ConnectionState::Failed {
                                    peer: Some(peer_id),
                                    reason: "PQ authorization revoked before admission".to_owned(),
                                });
                                continue;
                            };
                            connection_pins.insert(connection_id, (peer_id, lease));
                            if !managed_tor_traffic_allowed(&config, tor_bootstrap_ready) {
                                let _ = swarm.close_connection(connection_id);
                                emit(&events, ConnectionState::Failed {
                                    peer: Some(peer_id),
                                    reason: "managed Tor closed a peer connection before Arti bootstrap was ready".to_owned(),
                                });
                                continue;
                            }
                            let remote_ip = ip_key(endpoint.get_remote_address());
                            let peer_count = num_established.get() as usize;
                            let ip_count = remote_ip
                                .map(|key| ip_connections.get(&key).copied().unwrap_or(0) + 1);
                            let relayed = endpoint.is_relayed();
                            if config.transport_mode.is_managed_tor() {
                                let onion_result = if relayed {
                                    Err("managed Tor rejects relayed connections".to_owned())
                                } else {
                                    match &endpoint {
                                        libp2p::core::ConnectedPoint::Dialer {
                                            address, ..
                                        } => match tor::address::parse_onion_peer_multiaddr(address)
                                        {
                                            Ok(target) if target.peer == peer_id => Ok(target.hsid),
                                            Ok(_) => Err(
                                                "dialed onion address PeerId mismatch".to_owned(),
                                            ),
                                            Err(error) => Err(error.to_string()),
                                        },
                                        libp2p::core::ConnectedPoint::Listener {
                                            local_addr, ..
                                        } => {
                                            match tor::address::parse_onion_peer_multiaddr(local_addr)
                                            {
                                                Ok(address) => Ok(address.hsid),
                                                Err(error) => Err(error.to_string()),
                                            }
                                        }
                                    }
                                };
                                match onion_result {
                                    Ok(hsid) => {
                                        if matches!(
                                            &endpoint,
                                            libp2p::core::ConnectedPoint::Dialer { .. }
                                        ) {
                                            connection_onion_hsid.insert(connection_id, hsid);
                                        }
                                    }
                                    Err(reason) => {
                                        rejected_connections.insert(connection_id);
                                        let _ = swarm.close_connection(connection_id);
                                        emit(&events, ConnectionState::Failed {
                                            peer: Some(peer_id),
                                            reason,
                                        });
                                        continue;
                                    }
                                }
                            }
                            // Relay-only accepts direct TCP only to configured
                            // relays for reservation signalling. Every other
                            // direct connection is closed before application
                            // protocols can observe or send traffic.
                            if config.dial_policy == DialPolicy::RelayOnly
                                && !relayed
                                && !relay_peers.contains(&peer_id)
                            {
                                rejected_connections.insert(connection_id);
                                let _ = swarm.close_connection(connection_id);
                                emit(&events, ConnectionState::Failed {
                                    peer: Some(peer_id),
                                    reason: "relay-only policy rejected a direct connection"
                                        .to_owned(),
                                });
                                continue;
                            }
                            if (relayed && relayed_connections.len() >= config.max_relayed_connections)
                                || limits.exceeded(total_connections + 1, peer_count, ip_count)
                            {
                                rejected_connections.insert(connection_id);
                                let _ = swarm.close_connection(connection_id);
                                emit(&events, ConnectionState::Failed {
                                    peer: Some(peer_id),
                                    reason: if relayed {
                                        "relayed connection limit exceeded".to_owned()
                                    } else {
                                        "connection limit exceeded".to_owned()
                                    },
                                });
                                if relayed {
                                    emit_relay(&relay_events, RelayEvent::Failed {
                                        reason: "relayed connection limit exceeded".to_owned(),
                                    });
                                }
                                continue;
                            }
                            expected_peers.remove(&peer_id);
                            total_connections += 1;
                            if let Some(key) = remote_ip {
                                *ip_connections.entry(key).or_default() += 1;
                            }
                            if relayed {
                                relayed_connections.insert(connection_id);
                                let count = relayed_peers.entry(peer_id).or_default();
                                *count = count.saturating_add(1);
                                // The relayed path exists, but it is not a
                                // usable peer until admission completes.
                                defer_observation(
                                    &mut pending_observations,
                                    PendingObservation::RelayedConnectionsChanged {
                                        connection_id,
                                        count: relayed_connections.len(),
                                    },
                                );
                            }
                            // The transport is classically authenticated by
                            // Noise/TLS. Start the mandatory ML-DSA-65 admission
                            // exchange and withhold `Connected` and all
                            // application events until it succeeds.
                            let nonce = match pq_auth::random_nonce() {
                                Ok(nonce) => nonce,
                                Err(_) => {
                                    rejected_connections.insert(connection_id);
                                    let _ = swarm.close_connection(connection_id);
                                    emit(&events, ConnectionState::Failed {
                                        peer: Some(peer_id),
                                        reason: "PQ authentication randomness source failed"
                                            .to_owned(),
                                    });
                                    continue;
                                }
                            };
                            let request = match pq_auth::encode_request(
                                &identity,
                                local_peer_id,
                                peer_id,
                                &nonce,
                            ) {
                                Ok(request) => request,
                                Err(_) => {
                                    rejected_connections.insert(connection_id);
                                    let _ = swarm.close_connection(connection_id);
                                    emit(&events, ConnectionState::Failed {
                                        peer: Some(peer_id),
                                        reason: "PQ authentication request could not be signed"
                                            .to_owned(),
                                    });
                                    continue;
                                }
                            };
                            let outbound = swarm.behaviour_mut().pq_auth.send_request(&peer_id, request);
                            pq.start(connection_id, peer_id, outbound, nonce);
                        }
                        SwarmEvent::ConnectionClosed {
                            peer_id,
                            connection_id,
                            endpoint,
                            num_established,
                            ..
                        } => {
                            connection_pins.remove(&connection_id);
                            let pq_pending = pq.is_pending(connection_id);
                            let pq_authenticated = pq.is_authenticated(connection_id);
                            let onion_pending = onion_binding.has_session(connection_id)
                                && !onion_binding.is_authenticated(connection_id);
                            pq.on_closed(connection_id);
                            onion_binding.on_closed(connection_id);
                            connection_onion_hsid.remove(&connection_id);
                            if relayed_connections.remove(&connection_id) {
                                let entry = relayed_peers.entry(peer_id).or_default();
                                *entry = entry.saturating_sub(1);
                                if *entry == 0 {
                                    relayed_peers.remove(&peer_id);
                                }
                                drop_pending_connection_observations(
                                    &mut pending_observations,
                                    connection_id,
                                );
                                if pq_authenticated {
                                    emit_relay(
                                        &relay_events,
                                        RelayEvent::RelayedConnectionsChanged {
                                            count: relayed_connections.len(),
                                        },
                                    );
                                }
                            }
                            if !pq_authenticated || onion_pending {
                                // Observations from a connection that never
                                // completed both admission gates must never be
                                // promoted.
                                drop_pending_peer_observations(&mut pending_observations, peer_id);
                            }
                            if rejected_connections.remove(&connection_id) {
                                continue;
                            }
                            let pq_failed = pq_failed_connections.remove(&connection_id);
                            total_connections = total_connections.saturating_sub(1);
                            if let Some(key) = ip_key(endpoint.get_remote_address()) {
                                let entry = ip_connections.entry(key).or_default();
                                *entry = entry.saturating_sub(1);
                                if *entry == 0 {
                                    ip_connections.remove(&key);
                                }
                            }
                            if num_established == 0 {
                                connected.remove(&peer_id);
                            }
                            // A connection that never completed PQ admission
                            // was never a `Connected` peer. Report an
                            // unfinished admission as a failure, not as a
                            // normal disconnect.
                            if pq_failed {
                                continue;
                            }
                            if !pq_authenticated && pq_pending {
                                emit(&events, ConnectionState::Failed {
                                    peer: Some(peer_id),
                                    reason: "PQ connection admission did not complete".to_owned(),
                                });
                                continue;
                            }
                            if pq_authenticated && onion_pending {
                                emit(&events, ConnectionState::Failed {
                                    peer: Some(peer_id),
                                    reason: "onion identity binding did not complete".to_owned(),
                                });
                                continue;
                            }
                            if connected.is_empty() {
                                emit(&events, ConnectionState::Disconnected { peer: peer_id });
                            } else {
                                emit_connected(&events, &connected);
                            }
                        }
                        SwarmEvent::IncomingConnectionError { error, .. } => {
                            // Transport-level rejections (including connection-limit
                            // denials) are reported as failures, never as connections.
                            emit(&events, ConnectionState::Failed {
                                peer: None,
                                reason: incoming_error_reason(&error),
                            });
                        }
                        SwarmEvent::OutgoingConnectionError { peer_id, error, .. } => {
                            if let Some(peer) = peer_id {
                                expected_peers.remove(&peer);
                            }
                            emit(&events, ConnectionState::Failed {
                                peer: peer_id,
                                reason: dial_error_reason(&error),
                            });
                        }
                        SwarmEvent::ListenerError { error, .. } => {
                            emit(&events, ConnectionState::Failed {
                                peer: None,
                                reason: truncate_reason(&error.to_string()),
                            });
                        }
                        SwarmEvent::Behaviour(BehaviourEvent::PqAuth(event)) => {
                            let (_, connection) = application_event_connection(&event);
                            if connection_pins.get(&connection).is_none_or(|(_, lease)| lease.check().is_err()) {
                                let _ = swarm.close_connection(connection);
                                continue;
                            }
                            for action in pq.handle_event(event, local_peer_id, unix_time_seconds()) {
                                match action {
                                    pq_auth::Action::Respond { channel, bytes } => {
                                        let _ = swarm.behaviour_mut().pq_auth.send_response(channel, bytes);
                                    }
                                    pq_auth::Action::Authenticated {
                                        connection_id,
                                        peer,
                                    } => {
                                        if connection_pins.get(&connection_id).is_none_or(|(_, lease)| lease.check().is_err()) {
                                            let _ = swarm.close_connection(connection_id);
                                            continue;
                                        }
                                        if let Some(&hsid) =
                                            connection_onion_hsid.get(&connection_id)
                                        {
                                            // On an outbound Tor connection the
                                            // transport never learns the remote
                                            // onion identity. Request the signed
                                            // binding only after PQ admission and
                                            // withhold Connected until it verifies.
                                            let nonce = match onion_binding::random_nonce() {
                                                Ok(nonce) => nonce,
                                                Err(reason) => {
                                                    pq_failed_connections.insert(connection_id);
                                                    let _ = swarm.close_connection(connection_id);
                                                    emit(&events, ConnectionState::Failed {
                                                        peer: Some(peer),
                                                        reason,
                                                    });
                                                    continue;
                                                }
                                            };
                                            let request = onion_binding::encode_request(&nonce);
                                            let outbound = swarm
                                                .behaviour_mut()
                                                .onion_binding
                                                .send_request(&peer, request);
                                            onion_binding.start(
                                                connection_id,
                                                peer,
                                                hsid,
                                                nonce,
                                                outbound,
                                            );
                                        } else {
                                            connected.insert(peer);
                                            emit_connected(&events, &connected);
                                            flush_pending_observations(
                                                &mut pending_observations,
                                                peer,
                                                connection_id,
                                                &observation_senders,
                                            );
                                        }
                                    }
                                    pq_auth::Action::Reject {
                                        connection_id,
                                        peer,
                                        reason,
                                    } => {
                                        pq_failed_connections.insert(connection_id);
                                        let _ = swarm.close_connection(connection_id);
                                        emit(&events, ConnectionState::Failed {
                                            peer: Some(peer),
                                            reason: reason.to_owned(),
                                        });
                                    }
                                }
                            }
                        }
                        SwarmEvent::Behaviour(BehaviourEvent::OnionBinding(event)) => {
                            let (event_peer, event_connection) = application_event_connection(&event);
                            if !pq.can_receive(event_connection) || connection_pins.get(&event_connection).is_none_or(|(_, lease)| lease.check().is_err()) {
                                pq_failed_connections.insert(event_connection);
                                let _ = swarm.close_connection(event_connection);
                                emit(&events, ConnectionState::Failed {
                                    peer: Some(event_peer),
                                    reason: "onion binding traffic before PQ authentication"
                                        .to_owned(),
                                });
                                continue;
                            }
                            let local_hsid = tor_runtime.as_ref().and_then(|runtime| runtime.local_hsid());
                            let actions = onion_binding.handle_event(
                                event,
                                &identity,
                                local_hsid,
                                |connection| pq.verified_peer_proof(connection),
                            );
                            for action in actions {
                                match action {
                                    onion_binding::Action::Respond { channel, bytes } => {
                                        let _ = swarm
                                            .behaviour_mut()
                                            .onion_binding
                                            .send_response(channel, bytes);
                                    }
                                    onion_binding::Action::Authenticated {
                                        connection_id,
                                        peer,
                                    } => {
                                        if connection_pins.get(&connection_id).is_none_or(|(_, lease)| lease.check().is_err()) {
                                            let _ = swarm.close_connection(connection_id);
                                            continue;
                                        }
                                        connected.insert(peer);
                                        emit_connected(&events, &connected);
                                        flush_pending_observations(
                                            &mut pending_observations,
                                            peer,
                                            connection_id,
                                            &observation_senders,
                                        );
                                    }
                                    onion_binding::Action::Reject {
                                        connection_id,
                                        peer,
                                        reason,
                                    } => {
                                        pq_failed_connections.insert(connection_id);
                                        let _ = swarm.close_connection(connection_id);
                                        emit(&events, ConnectionState::Failed {
                                            peer: Some(peer),
                                            reason: reason.to_owned(),
                                        });
                                    }
                                }
                            }
                        }
                        SwarmEvent::Behaviour(BehaviourEvent::Messages(event)) => {
                            let (event_peer, event_connection) = application_event_connection(&event);
                            if !pq.can_receive(event_connection) || connection_pins.get(&event_connection).is_none_or(|(_, lease)| lease.check().is_err()) {
                                pq_failed_connections.insert(event_connection);
                                let _ = swarm.close_connection(event_connection);
                                emit(&events, ConnectionState::Failed {
                                    peer: Some(event_peer),
                                    reason: "application traffic before PQ authentication".to_owned(),
                                });
                                continue;
                            }
                            if !onion_binding.can_receive(event_connection) {
                                pq_failed_connections.insert(event_connection);
                                let _ = swarm.close_connection(event_connection);
                                emit(&events, ConnectionState::Failed {
                                    peer: Some(event_peer),
                                    reason: "application traffic before onion identity binding"
                                        .to_owned(),
                                });
                                continue;
                            }
                            if let Some((peer, bytes, route_denied)) =
                                denied_request(&event, config.dial_policy, &relayed_peers)
                                && (route_denied
                                    || !rate_limiter.allow(
                                        peer,
                                        RequestProtocol::Message,
                                        bytes,
                                        Instant::now(),
                                    ))
                            {
                                let raw = next_response_id;
                                next_response_id = next_response_id.checked_add(1).unwrap_or(1);
                                emit_message(&message_events, MessageEvent::Failed {
                                    request_id: None,
                                    response_id: Some(MessageResponseId(raw)),
                                    peer,
                                    reason: if route_denied {
                                        "relay-only policy rejected a direct application request"
                                            .to_owned()
                                    } else {
                                        "peer request rate limit exceeded".to_owned()
                                    },
                                });
                                continue;
                            }
                            handle_message_event(
                                RequestOwner::Global,
                                event,
                                &mut next_response_id,
                                &mut outbound_ids,
                                &mut outbound_by_swarm,
                                &mut pending_responses,
                                &mut inbound_by_swarm,
                                &message_events,
                                &connection_pins.get(&event_connection).expect("checked admission lease").1,
                            );
                        }
                        SwarmEvent::Behaviour(BehaviourEvent::Setup(event)) => {
                            let (event_peer, event_connection) = application_event_connection(&event);
                            if !pq.can_receive(event_connection) || connection_pins.get(&event_connection).is_none_or(|(_, lease)| lease.check().is_err()) {
                                pq_failed_connections.insert(event_connection);
                                let _ = swarm.close_connection(event_connection);
                                emit(&events, ConnectionState::Failed {
                                    peer: Some(event_peer),
                                    reason: "application traffic before PQ authentication".to_owned(),
                                });
                                continue;
                            }
                            if !onion_binding.can_receive(event_connection) {
                                pq_failed_connections.insert(event_connection);
                                let _ = swarm.close_connection(event_connection);
                                emit(&events, ConnectionState::Failed {
                                    peer: Some(event_peer),
                                    reason: "application traffic before onion identity binding"
                                        .to_owned(),
                                });
                                continue;
                            }
                            if let Some((peer, bytes, route_denied)) =
                                denied_request(&event, config.dial_policy, &relayed_peers)
                                && (route_denied
                                    || !rate_limiter.allow(
                                        peer,
                                        RequestProtocol::Setup,
                                        bytes,
                                        Instant::now(),
                                    ))
                            {
                                let raw = next_setup_response_id;
                                next_setup_response_id =
                                    next_setup_response_id.checked_add(1).unwrap_or(1);
                                emit_setup(&setup_events, SetupEvent::Failed {
                                    request_id: None,
                                    response_id: Some(SetupResponseId(raw)),
                                    peer,
                                    reason: if route_denied {
                                        "relay-only policy rejected a direct application request"
                                            .to_owned()
                                    } else {
                                        "peer request rate limit exceeded".to_owned()
                                    },
                                });
                                continue;
                            }
                            handle_setup_event(
                                RequestOwner::Global,
                                event,
                                &mut next_setup_response_id,
                                &mut setup_outbound_ids,
                                &mut setup_outbound_by_swarm,
                                &mut pending_setup_responses,
                                &mut setup_inbound_by_swarm,
                                &setup_events,
                                &connection_pins.get(&event_connection).expect("checked admission lease").1,
                            );
                        }
                        SwarmEvent::Behaviour(BehaviourEvent::Files(event)) => {
                            let (event_peer, event_connection) = application_event_connection(&event);
                            if !pq.can_receive(event_connection) || connection_pins.get(&event_connection).is_none_or(|(_, lease)| lease.check().is_err()) {
                                pq_failed_connections.insert(event_connection);
                                let _ = swarm.close_connection(event_connection);
                                emit(&events, ConnectionState::Failed {
                                    peer: Some(event_peer),
                                    reason: "application traffic before PQ authentication".to_owned(),
                                });
                                continue;
                            }
                            if !onion_binding.can_receive(event_connection) {
                                pq_failed_connections.insert(event_connection);
                                let _ = swarm.close_connection(event_connection);
                                emit(&events, ConnectionState::Failed {
                                    peer: Some(event_peer),
                                    reason: "application traffic before onion identity binding"
                                        .to_owned(),
                                });
                                continue;
                            }
                            if let Some((peer, bytes, route_denied)) =
                                denied_request(&event, config.dial_policy, &relayed_peers)
                                && (route_denied
                                    || !rate_limiter.allow(
                                        peer,
                                        RequestProtocol::File,
                                        bytes,
                                        Instant::now(),
                                    ))
                            {
                                let raw = next_file_response_id;
                                next_file_response_id =
                                    next_file_response_id.checked_add(1).unwrap_or(1);
                                emit_file(&file_events, FileEvent::Failed {
                                    request_id: None,
                                    response_id: Some(FileResponseId(raw)),
                                    peer,
                                    reason: if route_denied {
                                        "relay-only policy rejected a direct application request"
                                            .to_owned()
                                    } else {
                                        "peer request rate limit exceeded".to_owned()
                                    },
                                });
                                continue;
                            }
                            handle_file_event(
                                RequestOwner::Global,
                                event,
                                &relayed_peers,
                                &mut next_file_response_id,
                                &mut file_outbound_ids,
                                &mut file_outbound_by_swarm,
                                &mut pending_file_responses,
                                &mut file_inbound_by_swarm,
                                &file_events,
                                &connection_pins.get(&event_connection).expect("checked admission lease").1,
                            );
                        }
                        SwarmEvent::Behaviour(BehaviourEvent::Control(event)) => {
                            let (event_peer, event_connection) = application_event_connection(&event);
                            if !pq.can_receive(event_connection) || connection_pins.get(&event_connection).is_none_or(|(_, lease)| lease.check().is_err()) {
                                pq_failed_connections.insert(event_connection);
                                let _ = swarm.close_connection(event_connection);
                                emit(&events, ConnectionState::Failed {
                                    peer: Some(event_peer),
                                    reason: "application traffic before PQ authentication".to_owned(),
                                });
                                continue;
                            }
                            if !onion_binding.can_receive(event_connection) {
                                pq_failed_connections.insert(event_connection);
                                let _ = swarm.close_connection(event_connection);
                                emit(&events, ConnectionState::Failed {
                                    peer: Some(event_peer),
                                    reason: "application traffic before onion identity binding"
                                        .to_owned(),
                                });
                                continue;
                            }
                            if let Some((peer, bytes, route_denied)) =
                                denied_request(&event, config.dial_policy, &relayed_peers)
                                && (route_denied
                                    || !rate_limiter.allow(
                                        peer,
                                        RequestProtocol::Control,
                                        bytes,
                                        Instant::now(),
                                    ))
                            {
                                let raw = next_control_response_id;
                                next_control_response_id =
                                    next_control_response_id.checked_add(1).unwrap_or(1);
                                emit_control(&control_events, ControlEvent::Failed {
                                    request_id: None,
                                    response_id: Some(ControlResponseId(raw)),
                                    peer,
                                    reason: if route_denied {
                                        "relay-only policy rejected a direct application request"
                                            .to_owned()
                                    } else {
                                        "peer request rate limit exceeded".to_owned()
                                    },
                                });
                                continue;
                            }
                            handle_control_event(
                                RequestOwner::Global,
                                event,
                                &mut next_control_response_id,
                                &mut control_outbound_ids,
                                &mut control_outbound_by_swarm,
                                &mut pending_control_responses,
                                &mut control_inbound_by_swarm,
                                &control_events,
                                &connection_pins.get(&event_connection).expect("checked admission lease").1,
                            );
                        }
                        SwarmEvent::Behaviour(BehaviourEvent::Identify(event)) => match event {
                            identify::Event::Received {
                                peer_id, info, ..
                            } => emit_or_defer_peer_observation(
                                &mut pending_observations,
                                &pq,
                                &observation_senders,
                                PendingObservation::Identify(IdentifyEvent::Identified {
                                    peer: peer_id,
                                    protocol_version: privacy::bounded_text(
                                        &info.protocol_version,
                                        64,
                                    ),
                                    agent_version: privacy::bounded_text(&info.agent_version, 64),
                                    protocol_count: info.protocols.len(),
                                    listen_address_count: info.listen_addrs.len(),
                                }),
                            ),
                            identify::Event::Error { peer_id, .. } => {
                                emit_or_defer_peer_observation(
                                    &mut pending_observations,
                                    &pq,
                                    &observation_senders,
                                    PendingObservation::Identify(IdentifyEvent::Failed {
                                        peer: peer_id,
                                        reason: "identify exchange failed".to_owned(),
                                    }),
                                );
                            }
                            _ => {}
                        },
                        SwarmEvent::Behaviour(BehaviourEvent::Ping(_)) => {}
                        SwarmEvent::Behaviour(BehaviourEvent::Mdns(event)) => match event {
                            mdns::Event::Discovered(peers) => {
                                for (peer, address) in peers {
                                    emit_discovery(
                                        &discovery_events,
                                        DiscoveryEvent::Discovered {
                                            source: DiscoverySource::Mdns,
                                            peer,
                                            address,
                                        },
                                    );
                                }
                            }
                            mdns::Event::Expired(peers) => {
                                for (peer, address) in peers {
                                    emit_discovery(
                                        &discovery_events,
                                        DiscoveryEvent::Expired {
                                            source: DiscoverySource::Mdns,
                                            peer,
                                            address,
                                        },
                                    );
                                }
                            }
                        },
                        SwarmEvent::Behaviour(BehaviourEvent::Kad(event)) => match event {
                            kad::Event::OutboundQueryProgressed { id, result, .. }
                                if matches!(result, kad::QueryResult::Bootstrap(_)) =>
                            {
                                let outcome = match result {
                                    kad::QueryResult::Bootstrap(Ok(_)) => "ok",
                                    kad::QueryResult::Bootstrap(Err(_)) => "timeout",
                                    _ => unreachable!(),
                                };
                                emit_discovery(
                                    &discovery_events,
                                    DiscoveryEvent::KadBootstrapFinished {
                                        query_id: id.to_string().parse().unwrap_or(0),
                                        result: outcome.to_owned(),
                                    },
                                );
                            }
                            kad::Event::RoutingUpdated {
                                peer, addresses, ..
                            } => emit_or_defer_peer_observation(
                                &mut pending_observations,
                                &pq,
                                &observation_senders,
                                PendingObservation::Discovery(DiscoveryEvent::Discovered {
                                    source: DiscoverySource::Kad,
                                    peer,
                                    address: addresses.first().clone(),
                                }),
                            ),
                            kad::Event::UnroutablePeer { .. } | kad::Event::ModeChanged { .. } => {}
                            _ => {}
                        },
                        SwarmEvent::Behaviour(BehaviourEvent::RelayClient(event)) => match event {
                            relay::client::Event::ReservationReqAccepted {
                                relay_peer_id, ..
                            } => {
                                // The relay reservation exchange is operational
                                // bootstrap traffic and may occur before PQ
                                // admission. Its observable event and circuit
                                // listener state are withheld until the relay
                                // itself completes admission.
                                emit_or_defer_peer_observation(
                                    &mut pending_observations,
                                    &pq,
                                    &observation_senders,
                                    PendingObservation::Relay(RelayEvent::ReservationAccepted {
                                        relay: relay_peer_id,
                                    }),
                                );
                                if let Some(relay_address) = config
                                    .relay_servers
                                    .iter()
                                    .find(|address| peer_from_address(address) == Some(relay_peer_id))
                                {
                                    let mut circuit_address = relay_address.clone();
                                    circuit_address.push(Protocol::P2pCircuit);
                                    circuit_address.push(Protocol::P2p(*swarm.local_peer_id()));
                                    if !addresses.contains(&circuit_address) {
                                        addresses.push(circuit_address);
                                        emit_or_defer_peer_observation(
                                            &mut pending_observations,
                                            &pq,
                                            &observation_senders,
                                            PendingObservation::Listening {
                                                peer: relay_peer_id,
                                                addresses: addresses.clone(),
                                            },
                                        );
                                    }
                                }
                            }
                            relay::client::Event::OutboundCircuitEstablished {
                                relay_peer_id, ..
                            } => emit_or_defer_peer_observation(
                                &mut pending_observations,
                                &pq,
                                &observation_senders,
                                PendingObservation::Relay(
                                    RelayEvent::OutboundCircuitEstablished {
                                        relay: relay_peer_id,
                                    },
                                ),
                            ),
                            relay::client::Event::InboundCircuitEstablished { src_peer_id, .. } => {
                                emit_or_defer_peer_observation(
                                    &mut pending_observations,
                                    &pq,
                                    &observation_senders,
                                    PendingObservation::Relay(
                                        RelayEvent::InboundCircuitEstablished {
                                            source: src_peer_id,
                                        },
                                    ),
                                );
                            }
                        },
                        SwarmEvent::Behaviour(BehaviourEvent::RelayServer(event)) => match event {
                            relay::Event::ReservationReqAccepted { src_peer_id, .. } => {
                                emit_or_defer_peer_observation(
                                    &mut pending_observations,
                                    &pq,
                                    &observation_senders,
                                    PendingObservation::Relay(
                                        RelayEvent::ServerReservationAccepted {
                                            source: src_peer_id,
                                        },
                                    ),
                                );
                            }
                            relay::Event::CircuitReqAccepted {
                                src_peer_id,
                                dst_peer_id,
                            } => emit_or_defer_peer_observation(
                                &mut pending_observations,
                                &pq,
                                &observation_senders,
                                PendingObservation::Relay(RelayEvent::ServerCircuitAccepted {
                                    source: src_peer_id,
                                    destination: dst_peer_id,
                                }),
                            ),
                            _ => {}
                        },
                        SwarmEvent::Behaviour(BehaviourEvent::Autonat(
                            autonat::v1::Event::StatusChanged { new, .. },
                        )) => {
                            let (status, address) = match new {
                                autonat::v1::NatStatus::Public(address) => {
                                    ("Public".to_owned(), Some(address))
                                }
                                autonat::v1::NatStatus::Private => ("Private".to_owned(), None),
                                autonat::v1::NatStatus::Unknown => ("Unknown".to_owned(), None),
                            };
                            emit_nat(
                                &nat_events,
                                NatEvent::StatusChanged { status, address },
                            );
                        }
                        SwarmEvent::Behaviour(BehaviourEvent::Dcutr(event)) => {
                            emit_or_defer_peer_observation(
                                &mut pending_observations,
                                &pq,
                                &observation_senders,
                                PendingObservation::Nat(NatEvent::HolePunch {
                                    peer: event.remote_peer_id,
                                    succeeded: event.result.is_ok(),
                                    reason: if event.result.is_ok() {
                                        "hole punch established a direct connection".to_owned()
                                    } else {
                                        "hole punch did not establish a direct connection".to_owned()
                                    },
                                }),
                            );
                        }
                        _ => {}
                    }
                }
                _ = tor_status_rx.changed(), if config.transport_mode.is_managed_tor() => {
                    tor_bootstrap_ready = tor_status_rx.borrow_and_update().bootstrap_ready;
                }
                _ = pins_changed.changed() => {
                    // Revocation invalidates the lease even when the same key
                    // has already been re-authorized before this wakeup.
                    for (connection, (_, lease)) in &connection_pins {
                        if lease.check().is_err() {
                            let _ = swarm.close_connection(*connection);
                        }
                    }
                }
                command = commands.recv() => {
                    match command {
                        Some(Command::Dial { address, expected, authorization }) => {
                            if authorization.is_none_or(|lease| lease.check().is_err()) || !pins.contains(&expected) {
                                emit(&events, ConnectionState::Failed {
                                    peer: Some(expected),
                                    reason: "PQ authorization revoked before dial".to_owned(),
                                });
                                continue;
                            }
                            if !managed_tor_traffic_allowed(&config, tor_bootstrap_ready) {
                                emit(&events, ConnectionState::Failed {
                                    peer: Some(expected),
                                    reason: "managed Tor dial withheld until Arti bootstrap is ready".to_owned(),
                                });
                                continue;
                            }
                            // Defense in depth: the public API already parses
                            // by mode, but the worker re-checks before handing
                            // any address to libp2p. No injected command,
                            // retry scheduler, or future caller can turn a
                            // managed-Tor session into a direct dial.
                            if config.transport_mode.is_managed_tor()
                                && let Err(reason) = managed_tor_dial_target(&address, expected)
                            {
                                emit(&events, ConnectionState::Failed {
                                    peer: Some(expected),
                                    reason: truncate_reason(&reason),
                                });
                                continue;
                            }
                            expected_peers.insert(expected);
                            match swarm.dial(address) {
                                Ok(()) => {}
                                Err(error) => {
                                    expected_peers.remove(&expected);
                                    emit(&events, ConnectionState::Failed {
                                        peer: Some(expected),
                                        reason: truncate_reason(&error.to_string()),
                                    });
                                }
                            }
                        }
                        Some(Command::SendMessage { owner, id, peer, bytes, authorization }) => {
                            if authorization.is_none_or(|lease| lease.check().is_err()) || !connected.contains(&peer) || !pins.contains(&peer)
                                || !connection_pins.values().any(|(remote, lease)| *remote == peer && lease.check().is_ok())
                            {
                                emit_message(&message_events, MessageEvent::Failed {
                                    request_id: Some(id),
                                    response_id: None,
                                    peer,
                                    reason: "peer is not connected".to_owned(),
                                });
                                continue;
                            }
                            if !application_route_allowed(peer, &relayed_peers, config.dial_policy) {
                                emit_message(&message_events, MessageEvent::Failed {
                                    request_id: Some(id),
                                    response_id: None,
                                    peer,
                                    reason: "relay-only policy requires a relayed path".to_owned(),
                                });
                                continue;
                            }
                            let swarm_id =
                                swarm.behaviour_mut().messages.send_request(&peer, bytes);
                            outbound_ids.insert((owner, id), swarm_id);
                            outbound_by_swarm.insert((owner, swarm_id), id);
                            emit_message(&message_events, MessageEvent::SentToPeer {
                                request_id: id,
                                peer,
                            });
                        }
                        Some(Command::RespondMessage { owner, id, bytes }) => {
                            match pending_responses.remove(&(owner, id)) {
                                Some((peer, inbound_id, channel)) => {
                                    inbound_by_swarm.remove(&(owner, inbound_id));
                                    if !pins.contains(&peer)
                                        || !connection_pins.values().any(|(remote, lease)| *remote == peer && lease.check().is_ok())
                                        || swarm
                                        .behaviour_mut()
                                        .messages
                                        .send_response(channel, bytes)
                                        .is_err()
                                    {
                                        emit_message(&message_events, MessageEvent::Failed {
                                            request_id: None,
                                            response_id: Some(id),
                                            peer,
                                            reason: "response channel is closed".to_owned(),
                                        });
                                    }
                                }
                                None => {
                                    emit_message(&message_events, MessageEvent::Failed {
                                        request_id: None,
                                        response_id: Some(id),
                                        peer: *swarm.local_peer_id(),
                                        reason: "unknown response identifier".to_owned(),
                                    });
                                }
                            }
                        }
                        Some(Command::SendSetup { owner, id, peer, bytes, authorization }) => {
                            if authorization.is_none_or(|lease| lease.check().is_err()) || !connected.contains(&peer) || !pins.contains(&peer)
                                || !connection_pins.values().any(|(remote, lease)| *remote == peer && lease.check().is_ok())
                            {
                                emit_setup(&setup_events, SetupEvent::Failed {
                                    request_id: Some(id),
                                    response_id: None,
                                    peer,
                                    reason: "peer is not connected".to_owned(),
                                });
                                continue;
                            }
                            if !application_route_allowed(peer, &relayed_peers, config.dial_policy) {
                                emit_setup(&setup_events, SetupEvent::Failed {
                                    request_id: Some(id),
                                    response_id: None,
                                    peer,
                                    reason: "relay-only policy requires a relayed path".to_owned(),
                                });
                                continue;
                            }
                            let swarm_id =
                                swarm.behaviour_mut().setup.send_request(&peer, bytes);
                            setup_outbound_ids.insert((owner, id), swarm_id);
                            setup_outbound_by_swarm.insert((owner, swarm_id), id);
                            emit_setup(&setup_events, SetupEvent::SentToPeer {
                                request_id: id,
                                peer,
                            });
                        }
                        Some(Command::RespondSetup { owner, id, bytes }) => {
                            match pending_setup_responses.remove(&(owner, id)) {
                                Some((peer, inbound_id, channel)) => {
                                    setup_inbound_by_swarm.remove(&(owner, inbound_id));
                                    if !pins.contains(&peer)
                                        || !connection_pins.values().any(|(remote, lease)| *remote == peer && lease.check().is_ok())
                                        || swarm
                                        .behaviour_mut()
                                        .setup
                                        .send_response(channel, bytes)
                                        .is_err()
                                    {
                                        emit_setup(&setup_events, SetupEvent::Failed {
                                            request_id: None,
                                            response_id: Some(id),
                                            peer,
                                            reason: "response channel is closed".to_owned(),
                                        });
                                    }
                                }
                                None => {
                                    emit_setup(&setup_events, SetupEvent::Failed {
                                        request_id: None,
                                        response_id: Some(id),
                                        peer: *swarm.local_peer_id(),
                                        reason: "unknown response identifier".to_owned(),
                                    });
                                }
                            }
                        }
                        Some(Command::SendFile { owner, id, peer, bytes, authorization }) => {
                            if authorization.is_none_or(|lease| lease.check().is_err()) || !connected.contains(&peer) || !pins.contains(&peer)
                                || !connection_pins.values().any(|(remote, lease)| *remote == peer && lease.check().is_ok())
                            {
                                emit_file(&file_events, FileEvent::Failed {
                                    request_id: Some(id),
                                    response_id: None,
                                    peer,
                                    reason: "peer is not connected".to_owned(),
                                });
                                continue;
                            }
                            if !application_route_allowed(peer, &relayed_peers, config.dial_policy) {
                                emit_file(&file_events, FileEvent::Failed {
                                    request_id: Some(id),
                                    response_id: None,
                                    peer,
                                    reason: "relay-only policy requires a relayed path".to_owned(),
                                });
                                continue;
                            }
                            // libp2p 0.56 upgrades the relay client transport
                            // with the same Noise upgrade used for direct TCP:
                            // the relay forwards opaque Noise bytes, so it sees
                            // PeerIds/IPs/timing/sizes but not application
                            // plaintext or the file content key. This remains
                            // a conservative metadata/policy restriction until
                            // a dedicated relay-safe file-key/transport design
                            // exists; it is not a claim that the relay can
                            // read the offer.
                            if !outbound_file_request_allowed(peer, &relayed_peers) {
                                emit_file(&file_events, FileEvent::Failed {
                                    request_id: Some(id),
                                    response_id: None,
                                    peer,
                                    reason: FILE_RELAY_POLICY_REASON.to_owned(),
                                });
                                continue;
                            }
                            let swarm_id =
                                swarm.behaviour_mut().files.send_request(&peer, bytes);
                            file_outbound_ids.insert((owner, id), swarm_id);
                            file_outbound_by_swarm.insert((owner, swarm_id), id);
                            emit_file(&file_events, FileEvent::SentToPeer {
                                request_id: id,
                                peer,
                            });
                        }
                        Some(Command::RespondFile { owner, id, bytes }) => {
                            match pending_file_responses.remove(&(owner, id)) {
                                Some((peer, inbound_id, channel)) => {
                                    file_inbound_by_swarm.remove(&(owner, inbound_id));
                                    if !pins.contains(&peer)
                                        || !connection_pins.values().any(|(remote, lease)| *remote == peer && lease.check().is_ok())
                                        || swarm
                                        .behaviour_mut()
                                        .files
                                        .send_response(channel, bytes)
                                        .is_err()
                                    {
                                        emit_file(&file_events, FileEvent::Failed {
                                            request_id: None,
                                            response_id: Some(id),
                                            peer,
                                            reason: "response channel is closed".to_owned(),
                                        });
                                    }
                                }
                                None => {
                                    emit_file(&file_events, FileEvent::Failed {
                                        request_id: None,
                                        response_id: Some(id),
                                        peer: *swarm.local_peer_id(),
                                        reason: "unknown response identifier".to_owned(),
                                    });
                                }
                            }
                        }
                        Some(Command::SendControl { owner, id, peer, bytes, authorization }) => {
                            if authorization.is_none_or(|lease| lease.check().is_err()) || !connected.contains(&peer) || !pins.contains(&peer)
                                || !connection_pins.values().any(|(remote, lease)| *remote == peer && lease.check().is_ok())
                            {
                                emit_control(&control_events, ControlEvent::Failed {
                                    request_id: Some(id),
                                    response_id: None,
                                    peer,
                                    reason: "peer is not connected".to_owned(),
                                });
                                continue;
                            }
                            if !application_route_allowed(peer, &relayed_peers, config.dial_policy) {
                                emit_control(&control_events, ControlEvent::Failed {
                                    request_id: Some(id),
                                    response_id: None,
                                    peer,
                                    reason: "relay-only policy requires a relayed path".to_owned(),
                                });
                                continue;
                            }
                            let swarm_id =
                                swarm.behaviour_mut().control.send_request(&peer, bytes);
                            control_outbound_ids.insert((owner, id), swarm_id);
                            control_outbound_by_swarm.insert((owner, swarm_id), id);
                            emit_control(&control_events, ControlEvent::SentToPeer {
                                request_id: id,
                                peer,
                            });
                        }
                        Some(Command::RespondControl { owner, id, bytes }) => {
                            match pending_control_responses.remove(&(owner, id)) {
                                Some((peer, inbound_id, channel)) => {
                                    control_inbound_by_swarm.remove(&(owner, inbound_id));
                                    if !pins.contains(&peer)
                                        || !connection_pins.values().any(|(remote, lease)| *remote == peer && lease.check().is_ok())
                                        || swarm
                                        .behaviour_mut()
                                        .control
                                        .send_response(channel, bytes)
                                        .is_err()
                                    {
                                        emit_control(&control_events, ControlEvent::Failed {
                                            request_id: None,
                                            response_id: Some(id),
                                            peer,
                                            reason: "response channel is closed".to_owned(),
                                        });
                                    }
                                }
                                None => {
                                    emit_control(&control_events, ControlEvent::Failed {
                                        request_id: None,
                                        response_id: Some(id),
                                        peer: *swarm.local_peer_id(),
                                        reason: "unknown response identifier".to_owned(),
                                    });
                                }
                            }
                        }
                        Some(Command::DisconnectAll) => {
                            for peer in connected.iter().copied().collect::<Vec<_>>() {
                                let _ = swarm.disconnect_peer_id(peer);
                            }
                        }
                        Some(Command::Shutdown) | None => break,
                    }
                }
            }
        }
    });
}
