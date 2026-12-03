fn build_swarm(
    keypair: &libp2p::identity::Keypair,
    identity: &Identity,
    config: &NetworkConfig,
    discovery_events: &tokio_mpsc::Sender<DiscoveryEvent>,
    tor_parts: Option<tor::runtime::TorTransportParts>,
    pins: PqPinRegistry,
) -> Result<Swarm<Behaviour>, String> {
    let local_peer_id = keypair.public().to_peer_id();
    let connection_timeout = config.connection_timeout;
    let transport_limits = TransportLimits::from_config(config)?;

    let mdns = if config.enable_mdns {
        match mdns::tokio::Behaviour::new(mdns::Config::default(), local_peer_id) {
            Ok(behaviour) => Some(behaviour),
            Err(_) => {
                emit_discovery(
                    discovery_events,
                    DiscoveryEvent::Failed {
                        source: DiscoverySource::Mdns,
                        reason: "mDNS initialization failed".to_owned(),
                    },
                );
                None
            }
        }
    } else {
        None
    };

    let mut kad_config = kad::Config::default();
    kad_config.set_publication_interval(None);
    kad_config.set_provider_publication_interval(None);
    kad_config.set_replication_interval(None);
    kad_config.set_periodic_bootstrap_interval(None);
    kad_config.set_caching(kad::Caching::Disabled);

    let relay_config = relay::Config {
        max_circuits: config.max_relayed_connections,
        max_circuits_per_peer: config.max_relayed_connections.max(1),
        max_circuit_bytes: (MAX_MESSAGE_BYTES * 8) as u64,
        ..Default::default()
    }
    .reservation_rate_per_peer(
        NonZeroU32::new(2).expect("literal is non-zero"),
        Duration::from_secs(60),
    )
    .circuit_src_per_peer(
        NonZeroU32::new(2).expect("literal is non-zero"),
        Duration::from_secs(60),
    );

    let autonat_config = autonat::v1::Config {
        boot_delay: Duration::from_secs(30),
        retry_interval: Duration::from_secs(300),
        refresh_interval: Duration::from_secs(15 * 60),
        use_connected: true,
        confidence_max: 2,
        ..autonat::v1::Config::default()
    };

    let identify_config = config.enable_identify.then(|| {
        identify::Config::new("p2p-messenger/1".to_owned(), keypair.public())
            .with_agent_version("p2p-messenger".to_owned())
            .with_interval(Duration::from_secs(60 * 60))
            .with_push_listen_addr_updates(false)
            .with_hide_listen_addrs(config.relay_mode != RelayMode::Server)
    });
    let ping_config = ping::Config::default()
        .with_interval(Duration::from_secs(60))
        .with_timeout(Duration::from_secs(10));

    // Direct TCP transport is constructed only inside the explicit
    // direct route below. Managed Tor and external SOCKS5 never instantiate a
    // direct transport object, so no construction-time or retry path can reuse
    // one after a privacy-mode selection.
    let transport: libp2p::core::transport::Boxed<(PeerId, StreamMuxerBox)> = if config
        .transport_mode
        .is_managed_tor()
    {
        // Managed Tor registers exactly one Arti onion transport. It has
        // no direct, proxy, relay, or discovery fallback.
        let parts = tor_parts
            .ok_or_else(|| "managed Tor transport handles were not initialized".to_owned())?;
        tor::transport::build_tor_transport(
            parts.client,
            parts.inbound,
            parts.service_addresses,
            keypair,
            identity,
            config,
            pins.clone(),
        )?
    } else if config.transport_mode.uses_external_socks5() {
        // Fail closed on a missing proxy in `validate_config`; never build
        // a direct TCP fallback transport in external SOCKS5 route mode.
        let proxy = config
            .socks5_proxy
            .ok_or_else(|| "external SOCKS5 route requires a proxy address".to_owned())?;

        let security = PqNoiseConfig::new(keypair, identity.clone(), pins.clone())?;
        PerIpPendingTransport::new(
            socks5::Socks5OnlyTransport::new(proxy)
                .upgrade(libp2p::core::upgrade::Version::V1Lazy)
                .authenticate(security)
                .multiplex(libp2p::yamux::Config::default())
                .map(|(peer, connection), _| (peer, StreamMuxerBox::new(connection))),
            config.max_connections_per_ip,
        )
        .boxed()
    } else {
        // Direct mode — PQ is mandatory.
        let security = PqNoiseConfig::new(keypair, identity.clone(), pins.clone())?;
        PerIpPendingTransport::new(
            libp2p::tcp::tokio::Transport::new(Default::default())
                .upgrade(libp2p::core::upgrade::Version::V1Lazy)
                .authenticate(security)
                .multiplex(libp2p::yamux::Config::default())
                .map(|(peer, connection), _| (peer, StreamMuxerBox::new(connection))),
            config.max_connections_per_ip,
        )
        .boxed()
    };

    let make_behaviour = |key: &libp2p::identity::Keypair,
                          relay_client: Option<relay::client::Behaviour>| {
        Behaviour {
            pq_auth: request_response::Behaviour::new(
                [(PQ_AUTH_PROTOCOL.to_owned(), ProtocolSupport::Full)],
                // Both endpoints send a request on the same connection. Allow
                // one inbound and one outbound stream concurrently so the two
                // directions cannot block each other during admission.
                request_response::Config::default()
                    .with_request_timeout(connection_timeout)
                    .with_max_concurrent_streams(2),
            ),
            onion_binding: request_response::Behaviour::new(
                [(ONION_BINDING_PROTOCOL.to_owned(), ProtocolSupport::Full)],
                request_response::Config::default()
                    .with_request_timeout(onion_binding_request_timeout(config))
                    .with_max_concurrent_streams(2),
            ),
            messages: request_response::Behaviour::new(
                [(MESSAGE_PROTOCOL.to_owned(), ProtocolSupport::Full)],
                request_response::Config::default()
                    .with_request_timeout(connection_timeout)
                    .with_max_concurrent_streams(4),
            ),
            setup: request_response::Behaviour::new(
                [(MLS_SETUP_PROTOCOL.to_owned(), ProtocolSupport::Full)],
                request_response::Config::default()
                    .with_request_timeout(connection_timeout)
                    .with_max_concurrent_streams(4),
            ),
            files: request_response::Behaviour::new(
                [(FILE_PROTOCOL.to_owned(), ProtocolSupport::Full)],
                request_response::Config::default()
                    .with_request_timeout(connection_timeout)
                    .with_max_concurrent_streams(4),
            ),
            control: request_response::Behaviour::new(
                [(CONTROL_PROTOCOL.to_owned(), ProtocolSupport::Full)],
                request_response::Config::default()
                    .with_request_timeout(connection_timeout)
                    .with_max_concurrent_streams(4),
            ),
            identify: identify_config.map(identify::Behaviour::new).into(),
            ping: config
                .enable_ping
                .then(|| ping::Behaviour::new(ping_config))
                .into(),
            mdns: mdns.into(),
            kad: config
                .enable_kad
                .then(|| {
                    kad::Behaviour::with_config(
                        local_peer_id,
                        kad::store::MemoryStore::new(local_peer_id),
                        kad_config,
                    )
                })
                .into(),
            relay_client: (config.relay_mode == RelayMode::Client)
                .then_some(relay_client)
                .flatten()
                .into(),
            relay_server: (config.relay_mode == RelayMode::Server)
                .then(|| {
                    let mut behaviour =
                        relay::Behaviour::new(key.public().to_peer_id(), relay_config);
                    // A user who explicitly enables RelayMode::Server is asking
                    // this node to relay. libp2p's automatic status keeps the
                    // HOP protocol disabled until it observes a confirmed
                    // external address, which prevents a local/on-LAN relay
                    // from accepting reservations at all. Explicit opt-in is
                    // enough here; the capability remains off by default.
                    behaviour.set_status(Some(relay::Status::Enable));
                    behaviour
                })
                .into(),
            autonat: config
                .enable_autonat
                .then(|| autonat::v1::Behaviour::new(local_peer_id, autonat_config))
                .into(),
            dcutr: config
                .enable_dcutr
                .then(|| dcutr::Behaviour::new(local_peer_id))
                .into(),
            connection_limits: ConnectionLimitBehaviour::new(transport_limits.libp2p()),
        }
    };

    // Relay mode is rejected by validate_config. Never construct a classical
    // relay fallback merely because the initial authorization table is empty.
    let swarm = SwarmBuilder::with_existing_identity(keypair.clone())
        .with_tokio()
        .with_other_transport(move |_| transport)
        .map_err(|never| -> String { match never {} })?
        .with_behaviour(|key| make_behaviour(key, None))
        .map_err(|never| -> String { match never {} })?
        .with_swarm_config(std::convert::identity)
        .with_connection_timeout(connection_timeout)
        .build();
    Ok(swarm)
}

#[allow(clippy::too_many_arguments)]
fn handle_message_event(
    owner: RequestOwner,
    event: request_response::Event<Vec<u8>, Vec<u8>>,
    next_response_id: &mut u64,
    outbound_ids: &mut HashMap<RequestKey<MessageRequestId>, OutboundRequestId>,
    outbound_by_swarm: &mut HashMap<RequestKey<OutboundRequestId>, MessageRequestId>,
    pending_responses: &mut PendingResponses<MessageResponseId>,
    inbound_by_swarm: &mut HashMap<RequestKey<InboundRequestId>, MessageResponseId>,
    events: &tokio_mpsc::Sender<QueuedProtocolEvent<MessageEvent>>,
    authorization: &Arc<PinLease>,
) {
    match event {
        request_response::Event::Message { peer, message, .. } => match message {
            request_response::Message::Request {
                request_id,
                request,
                channel,
            } => {
                let raw = *next_response_id;
                *next_response_id = next_response_id.checked_add(1).unwrap_or(1);
                let response_id = MessageResponseId(raw);
                pending_responses.insert((owner, response_id), (peer, request_id, channel));
                inbound_by_swarm.insert((owner, request_id), response_id);
                emit_authorized(
                    events,
                    MessageEvent::RequestReceived {
                        response_id,
                        peer,
                        bytes: request,
                    },
                    authorization,
                );
            }
            request_response::Message::Response {
                request_id,
                response,
            } => {
                if let Some(id) = outbound_by_swarm.remove(&(owner, request_id)) {
                    outbound_ids.remove(&(owner, id));
                    emit_authorized(
                        events,
                        MessageEvent::ResponseReceived {
                            request_id: id,
                            peer,
                            bytes: response,
                        },
                        authorization,
                    );
                }
            }
        },
        request_response::Event::OutboundFailure {
            peer,
            request_id,
            error,
            ..
        } => {
            if let Some(id) = outbound_by_swarm.remove(&(owner, request_id)) {
                outbound_ids.remove(&(owner, id));
                emit_message(
                    events,
                    MessageEvent::Failed {
                        request_id: Some(id),
                        response_id: None,
                        peer,
                        reason: outbound_failure_reason(&error).to_owned(),
                    },
                );
            }
        }
        request_response::Event::InboundFailure {
            peer,
            request_id,
            error,
            ..
        } => {
            if let Some(id) = inbound_by_swarm.remove(&(owner, request_id)) {
                pending_responses.remove(&(owner, id));
                emit_message(
                    events,
                    MessageEvent::Failed {
                        request_id: None,
                        response_id: Some(id),
                        peer,
                        reason: inbound_failure_reason(&error).to_owned(),
                    },
                );
            }
        }
        request_response::Event::ResponseSent { .. } => {}
    }
}

#[allow(clippy::too_many_arguments)]
fn handle_setup_event(
    owner: RequestOwner,
    event: request_response::Event<Vec<u8>, Vec<u8>>,
    next_response_id: &mut u64,
    outbound_ids: &mut HashMap<RequestKey<SetupRequestId>, OutboundRequestId>,
    outbound_by_swarm: &mut HashMap<RequestKey<OutboundRequestId>, SetupRequestId>,
    pending_responses: &mut PendingResponses<SetupResponseId>,
    inbound_by_swarm: &mut HashMap<RequestKey<InboundRequestId>, SetupResponseId>,
    events: &tokio_mpsc::Sender<QueuedProtocolEvent<SetupEvent>>,
    authorization: &Arc<PinLease>,
) {
    match event {
        request_response::Event::Message { peer, message, .. } => match message {
            request_response::Message::Request {
                request_id,
                request,
                channel,
            } => {
                let raw = *next_response_id;
                *next_response_id = next_response_id.checked_add(1).unwrap_or(1);
                let response_id = SetupResponseId(raw);
                pending_responses.insert((owner, response_id), (peer, request_id, channel));
                inbound_by_swarm.insert((owner, request_id), response_id);
                emit_authorized(
                    events,
                    SetupEvent::RequestReceived {
                        response_id,
                        peer,
                        bytes: request,
                    },
                    authorization,
                );
            }
            request_response::Message::Response {
                request_id,
                response,
            } => {
                if let Some(id) = outbound_by_swarm.remove(&(owner, request_id)) {
                    outbound_ids.remove(&(owner, id));
                    emit_authorized(
                        events,
                        SetupEvent::ResponseReceived {
                            request_id: id,
                            peer,
                            bytes: response,
                        },
                        authorization,
                    );
                }
            }
        },
        request_response::Event::OutboundFailure {
            peer,
            request_id,
            error,
            ..
        } => {
            if let Some(id) = outbound_by_swarm.remove(&(owner, request_id)) {
                outbound_ids.remove(&(owner, id));
                emit_setup(
                    events,
                    SetupEvent::Failed {
                        request_id: Some(id),
                        response_id: None,
                        peer,
                        reason: outbound_failure_reason(&error).to_owned(),
                    },
                );
            }
        }
        request_response::Event::InboundFailure {
            peer,
            request_id,
            error,
            ..
        } => {
            if let Some(id) = inbound_by_swarm.remove(&(owner, request_id)) {
                pending_responses.remove(&(owner, id));
                emit_setup(
                    events,
                    SetupEvent::Failed {
                        request_id: None,
                        response_id: Some(id),
                        peer,
                        reason: inbound_failure_reason(&error).to_owned(),
                    },
                );
            }
        }
        request_response::Event::ResponseSent { .. } => {}
    }
}

/// Refuse outbound file offers on an observed relayed path. The same policy
/// applies to inbound requests in `file_request_policy_response_id`; neither
/// direction depends on an application-level claim about the relay.
fn outbound_file_request_allowed(peer: PeerId, relayed_peers: &HashMap<PeerId, usize>) -> bool {
    relayed_peers.get(&peer).copied().unwrap_or(0) == 0
}

/// Allocate a response ID for an inbound file request unless the peer is on an
/// observed relayed path. Rejection emits one `FileEvent::Failed` and allocates
/// no pending response slot. This helper is separate from the libp2p event
/// handler so the policy can be tested without constructing a private
/// `ResponseChannel`.
fn file_request_policy_response_id(
    peer: PeerId,
    relayed_peers: &HashMap<PeerId, usize>,
    next_response_id: &mut u64,
    events: &tokio_mpsc::Sender<QueuedProtocolEvent<FileEvent>>,
) -> Option<FileResponseId> {
    let raw = *next_response_id;
    *next_response_id = next_response_id.checked_add(1).unwrap_or(1);
    if relayed_peers.get(&peer).copied().unwrap_or(0) > 0 {
        emit_file(
            events,
            FileEvent::Failed {
                request_id: None,
                response_id: Some(FileResponseId(raw)),
                peer,
                reason: FILE_RELAY_POLICY_REASON.to_owned(),
            },
        );
        return None;
    }
    Some(FileResponseId(raw))
}

#[allow(clippy::too_many_arguments)]
fn handle_file_event(
    owner: RequestOwner,
    event: request_response::Event<Vec<u8>, Vec<u8>>,
    relayed_peers: &HashMap<PeerId, usize>,
    next_response_id: &mut u64,
    outbound_ids: &mut HashMap<RequestKey<FileRequestId>, OutboundRequestId>,
    outbound_by_swarm: &mut HashMap<RequestKey<OutboundRequestId>, FileRequestId>,
    pending_responses: &mut PendingResponses<FileResponseId>,
    inbound_by_swarm: &mut HashMap<RequestKey<InboundRequestId>, FileResponseId>,
    events: &tokio_mpsc::Sender<QueuedProtocolEvent<FileEvent>>,
    authorization: &Arc<PinLease>,
) {
    match event {
        request_response::Event::Message { peer, message, .. } => match message {
            request_response::Message::Request {
                request_id,
                request,
                channel,
            } => {
                let Some(response_id) =
                    file_request_policy_response_id(peer, relayed_peers, next_response_id, events)
                else {
                    // Drop the inbound channel without creating a response
                    // slot or emitting RequestReceived. The behaviour sees a
                    // response omission; the application sees only the Failed
                    // event emitted by the policy helper.
                    drop(channel);
                    return;
                };
                pending_responses.insert((owner, response_id), (peer, request_id, channel));
                inbound_by_swarm.insert((owner, request_id), response_id);
                emit_authorized(
                    events,
                    FileEvent::RequestReceived {
                        response_id,
                        peer,
                        bytes: request,
                    },
                    authorization,
                );
            }
            request_response::Message::Response {
                request_id,
                response,
            } => {
                if let Some(id) = outbound_by_swarm.remove(&(owner, request_id)) {
                    outbound_ids.remove(&(owner, id));
                    emit_authorized(
                        events,
                        FileEvent::ResponseReceived {
                            request_id: id,
                            peer,
                            bytes: response,
                        },
                        authorization,
                    );
                }
            }
        },
        request_response::Event::OutboundFailure {
            peer,
            request_id,
            error,
            ..
        } => {
            if let Some(id) = outbound_by_swarm.remove(&(owner, request_id)) {
                outbound_ids.remove(&(owner, id));
                emit_file(
                    events,
                    FileEvent::Failed {
                        request_id: Some(id),
                        response_id: None,
                        peer,
                        reason: outbound_failure_reason(&error).to_owned(),
                    },
                );
            }
        }
        request_response::Event::InboundFailure {
            peer,
            request_id,
            error,
            ..
        } => {
            if let Some(id) = inbound_by_swarm.remove(&(owner, request_id)) {
                pending_responses.remove(&(owner, id));
                emit_file(
                    events,
                    FileEvent::Failed {
                        request_id: None,
                        response_id: Some(id),
                        peer,
                        reason: inbound_failure_reason(&error).to_owned(),
                    },
                );
            }
        }
        request_response::Event::ResponseSent { .. } => {}
    }
}

#[allow(clippy::too_many_arguments)]
fn handle_control_event(
    owner: RequestOwner,
    event: request_response::Event<Vec<u8>, Vec<u8>>,
    next_response_id: &mut u64,
    outbound_ids: &mut HashMap<RequestKey<ControlRequestId>, OutboundRequestId>,
    outbound_by_swarm: &mut HashMap<RequestKey<OutboundRequestId>, ControlRequestId>,
    pending_responses: &mut PendingResponses<ControlResponseId>,
    inbound_by_swarm: &mut HashMap<RequestKey<InboundRequestId>, ControlResponseId>,
    events: &tokio_mpsc::Sender<QueuedProtocolEvent<ControlEvent>>,
    authorization: &Arc<PinLease>,
) {
    match event {
        request_response::Event::Message { peer, message, .. } => match message {
            request_response::Message::Request {
                request_id,
                request,
                channel,
            } => {
                let raw = *next_response_id;
                *next_response_id = next_response_id.checked_add(1).unwrap_or(1);
                let response_id = ControlResponseId(raw);
                pending_responses.insert((owner, response_id), (peer, request_id, channel));
                inbound_by_swarm.insert((owner, request_id), response_id);
                emit_authorized(
                    events,
                    ControlEvent::RequestReceived {
                        response_id,
                        peer,
                        bytes: request,
                    },
                    authorization,
                );
            }
            request_response::Message::Response {
                request_id,
                response,
            } => {
                if let Some(id) = outbound_by_swarm.remove(&(owner, request_id)) {
                    outbound_ids.remove(&(owner, id));
                    emit_authorized(
                        events,
                        ControlEvent::ResponseReceived {
                            request_id: id,
                            peer,
                            bytes: response,
                        },
                        authorization,
                    );
                }
            }
        },
        request_response::Event::OutboundFailure {
            peer,
            request_id,
            error,
            ..
        } => {
            if let Some(id) = outbound_by_swarm.remove(&(owner, request_id)) {
                outbound_ids.remove(&(owner, id));
                emit_control(
                    events,
                    ControlEvent::Failed {
                        request_id: Some(id),
                        response_id: None,
                        peer,
                        reason: outbound_failure_reason(&error).to_owned(),
                    },
                );
            }
        }
        request_response::Event::InboundFailure {
            peer,
            request_id,
            error,
            ..
        } => {
            if let Some(id) = inbound_by_swarm.remove(&(owner, request_id)) {
                pending_responses.remove(&(owner, id));
                emit_control(
                    events,
                    ControlEvent::Failed {
                        request_id: None,
                        response_id: Some(id),
                        peer,
                        reason: inbound_failure_reason(&error).to_owned(),
                    },
                );
            }
        }
        request_response::Event::ResponseSent { .. } => {}
    }
}

fn outbound_failure_reason(error: &request_response::OutboundFailure) -> &'static str {
    match error {
        request_response::OutboundFailure::DialFailure => "dial failed",
        request_response::OutboundFailure::Timeout => "request timed out",
        request_response::OutboundFailure::ConnectionClosed => "connection closed",
        request_response::OutboundFailure::UnsupportedProtocols => {
            "remote does not support the requested application protocol"
        }
        request_response::OutboundFailure::Io(_) => "transport I/O error",
    }
}

fn inbound_failure_reason(error: &request_response::InboundFailure) -> &'static str {
    match error {
        request_response::InboundFailure::Timeout => "inbound request timed out",
        request_response::InboundFailure::ConnectionClosed => "connection closed",
        request_response::InboundFailure::UnsupportedProtocols => "unsupported inbound protocol",
        request_response::InboundFailure::ResponseOmission => "response was not sent",
        request_response::InboundFailure::Io(_) => "transport I/O error",
    }
}

/// Peer and connection that produced an application protocol event. Every
/// request-response event carries the connection, so PQ admission can gate
/// application traffic before any payload is decoded or emitted.
fn application_event_connection(
    event: &request_response::Event<Vec<u8>, Vec<u8>>,
) -> (PeerId, ConnectionId) {
    match event {
        request_response::Event::Message {
            peer,
            connection_id,
            ..
        }
        | request_response::Event::OutboundFailure {
            peer,
            connection_id,
            ..
        }
        | request_response::Event::InboundFailure {
            peer,
            connection_id,
            ..
        }
        | request_response::Event::ResponseSent {
            peer,
            connection_id,
            ..
        } => (*peer, *connection_id),
    }
}

/// Inbound application request denied by the selected route policy. The
/// boolean marks a relay-only policy rejection; rate-limit rejection is decided
/// separately by the caller.
fn denied_request(
    event: &request_response::Event<Vec<u8>, Vec<u8>>,
    policy: DialPolicy,
    relayed_peers: &HashMap<PeerId, usize>,
) -> Option<(PeerId, usize, bool)> {
    match event {
        request_response::Event::Message {
            peer,
            message: request_response::Message::Request { request, .. },
            ..
        } => Some((
            *peer,
            request.len(),
            !application_route_allowed(*peer, relayed_peers, policy),
        )),
        _ => None,
    }
}

fn emit_authorized<T>(
    events: &tokio_mpsc::Sender<QueuedProtocolEvent<T>>,
    event: T,
    authorization: &Arc<PinLease>,
) {
    if authorization.check().is_ok() {
        let _ = events.try_send(QueuedProtocolEvent {
            event,
            authorization: Some(Arc::clone(authorization)),
        });
    }
}

fn emit_message(events: &tokio_mpsc::Sender<QueuedProtocolEvent<MessageEvent>>, event: MessageEvent) {
    // Dropping a stale projection is safe; the GUI or application can poll for
    // the latest protocol state. No message bytes are logged here.
    let _ = events.try_send(QueuedProtocolEvent { event, authorization: None });
}

fn emit_setup(events: &tokio_mpsc::Sender<QueuedProtocolEvent<SetupEvent>>, event: SetupEvent) {
    // Dropping a stale projection is safe; setup requests are retried by the
    // application, which polls for the latest protocol state. No KeyPackage,
    // Welcome, or signature bytes are logged here.
    let _ = events.try_send(QueuedProtocolEvent { event, authorization: None });
}

fn emit_file(events: &tokio_mpsc::Sender<QueuedProtocolEvent<FileEvent>>, event: FileEvent) {
    // Dropping a stale file projection is safe; transfer state is driven by
    // authenticated frames and local acknowledgements, not by queue pressure.
    // No file bytes or content keys are logged here.
    let _ = events.try_send(QueuedProtocolEvent { event, authorization: None });
}

fn emit_control(events: &tokio_mpsc::Sender<QueuedProtocolEvent<ControlEvent>>, event: ControlEvent) {
    // Control frames are opaque and never written to logs by the worker.
    let _ = events.try_send(QueuedProtocolEvent { event, authorization: None });
}

fn emit_discovery(events: &tokio_mpsc::Sender<DiscoveryEvent>, event: DiscoveryEvent) {
    // Discovery is advisory only. Dropping an observation cannot create a
    // connection, a verified contact, or a delivery claim.
    let _ = events.try_send(event);
}

fn emit_relay(events: &tokio_mpsc::Sender<RelayEvent>, event: RelayEvent) {
    // Cache the latest observable relay facts without blocking the Swarm.
    let _ = events.try_send(event);
}

fn emit_nat(events: &tokio_mpsc::Sender<NatEvent>, event: NatEvent) {
    // NAT status is best effort. Dropping a probe result never implies reachability.
    let _ = events.try_send(event);
}

fn emit_identify(events: &tokio_mpsc::Sender<IdentifyEvent>, event: IdentifyEvent) {
    // Only bounded strings and counts are emitted; peer-provided addresses are
    // deliberately discarded.
    let _ = events.try_send(event);
}

/// Output channels used to project optional libp2p observations to callers.
struct ObservationSenders<'a> {
    state: &'a tokio_mpsc::Sender<ConnectionState>,
    discovery: &'a tokio_mpsc::Sender<DiscoveryEvent>,
    relay: &'a tokio_mpsc::Sender<RelayEvent>,
    nat: &'a tokio_mpsc::Sender<NatEvent>,
    identify: &'a tokio_mpsc::Sender<IdentifyEvent>,
}

fn defer_observation(pending: &mut Vec<PendingObservation>, observation: PendingObservation) {
    // Keep the queue bounded even when an unauthenticated peer churns identify
    // or relay events. Dropping the oldest advisory observation is safe.
    if pending.len() >= MAX_PENDING_OBSERVATIONS {
        pending.remove(0);
    }
    pending.push(observation);
}

fn emit_observation(observation: PendingObservation, senders: &ObservationSenders<'_>) {
    match observation {
        PendingObservation::Identify(event) => emit_identify(senders.identify, event),
        PendingObservation::Discovery(event) => emit_discovery(senders.discovery, event),
        PendingObservation::Relay(event) => emit_relay(senders.relay, event),
        PendingObservation::Nat(event) => emit_nat(senders.nat, event),
        PendingObservation::Listening { addresses, .. } => {
            emit(senders.state, ConnectionState::Listening { addresses });
        }
        PendingObservation::RelayedConnectionsChanged { count, .. } => {
            emit_relay(
                senders.relay,
                RelayEvent::RelayedConnectionsChanged { count },
            );
        }
    }
}

/// Gate one optional observation before it reaches callers. Peer-scoped
/// observations wait until that peer completes PQ admission; advisory facts
/// without a peer are emitted immediately.
fn emit_or_defer_peer_observation(
    pending: &mut Vec<PendingObservation>,
    pq: &pq_auth::PqAuth,
    senders: &ObservationSenders<'_>,
    observation: PendingObservation,
) {
    let Some(peer) = observation.peer() else {
        emit_observation(observation, senders);
        return;
    };
    if pq.is_peer_authenticated(peer) {
        emit_observation(observation, senders);
    } else {
        defer_observation(pending, observation);
    }
}

fn flush_pending_observations(
    pending: &mut Vec<PendingObservation>,
    peer: PeerId,
    connection_id: ConnectionId,
    senders: &ObservationSenders<'_>,
) {
    let queued = std::mem::take(pending);
    for observation in queued {
        let ready = match &observation {
            PendingObservation::RelayedConnectionsChanged {
                connection_id: queued_connection,
                ..
            } => *queued_connection == connection_id,
            other => other.peer() == Some(peer),
        };
        if ready {
            emit_observation(observation, senders);
        } else {
            defer_observation(pending, observation);
        }
    }
}

fn drop_pending_peer_observations(pending: &mut Vec<PendingObservation>, peer: PeerId) {
    pending.retain(|observation| observation.peer() != Some(peer));
}

fn drop_pending_connection_observations(
    pending: &mut Vec<PendingObservation>,
    connection_id: ConnectionId,
) {
    pending.retain(|observation| {
        !matches!(
            observation,
            PendingObservation::RelayedConnectionsChanged {
                connection_id: queued_connection,
                ..
            } if *queued_connection == connection_id
        )
    });
}

fn emit_connected(events: &tokio_mpsc::Sender<ConnectionState>, peers: &BTreeSet<PeerId>) {
    emit(
        events,
        ConnectionState::Connected {
            peers: peers.iter().copied().collect(),
        },
    );
}

fn emit(events: &tokio_mpsc::Sender<ConnectionState>, state: ConnectionState) {
    // State is a projection; dropping stale updates is safe and prevents a
    // slow GUI from blocking the Swarm event loop.
    let _ = events.try_send(state);
}

fn truncate_reason(reason: &str) -> String {
    const MAX: usize = 160;
    match reason.char_indices().nth(MAX) {
        Some((index, _)) => format!("{}…", &reason[..index]),
        None => reason.to_owned(),
    }
}
