#[test]
fn rate_limiter_removes_peer_entries_after_expiry() {
    let config = NetworkConfig {
        rate_window: Duration::from_secs(1),
        max_requests_per_peer_per_window: 2,
        max_request_bytes_per_peer_per_window: 10,
        ..NetworkConfig::direct()
    };
    let mut limiter = RateLimiter::new(&config);
    let peers = [
        generated_peer_id(),
        generated_peer_id(),
        generated_peer_id(),
    ];
    let now = Instant::now();

    for peer in peers {
        assert!(limiter.allow(peer, RequestProtocol::Message, 1, now));
    }
    assert_eq!(limiter.entries.len(), 3);
    assert_eq!(limiter.protocol_entries.len(), 3);

    let later = now + Duration::from_secs(2);
    assert!(limiter.allow(peers[0], RequestProtocol::Message, 1, later));
    assert_eq!(
        limiter.entries.len(),
        1,
        "expired peer entries must be removed after retain"
    );
    assert_eq!(limiter.protocol_entries.len(), 1);
    assert!(limiter.allow(peers[1], RequestProtocol::Message, 1, later));
    assert_eq!(limiter.entries.len(), 2);
    assert!(limiter.allow(peers[2], RequestProtocol::Message, 1, later));
    assert_eq!(limiter.entries.len(), 3);

    let zero_window = NetworkConfig {
        max_requests_per_peer_per_window: 0,
        ..config
    };
    let mut limiter = RateLimiter::new(&zero_window);
    assert!(!limiter.allow(peers[0], RequestProtocol::Message, 1, now));
    assert!(
        limiter.entries.is_empty(),
        "a rejected peer must not leave an empty entry behind"
    );
    assert!(limiter.protocol_entries.is_empty());
}

#[test]
fn relayed_inbound_file_request_emits_only_a_failed_event() {
    let (events, mut received) = tokio_mpsc::channel(4);
    let peer = generated_peer_id();
    let relayed_peers = HashMap::from([(peer, 1usize)]);
    let mut next_response_id = 7;

    assert_eq!(
        file_request_policy_response_id(peer, &relayed_peers, &mut next_response_id, &events),
        None
    );
    assert_eq!(next_response_id, 8);
    let event = received.try_recv().expect("failed event").event;
    assert!(
        matches!(
            &event,
            FileEvent::Failed {
                request_id: None,
                response_id: Some(FileResponseId(7)),
                ..
            }
        ),
        "{event:?}"
    );
    assert!(matches!(
        &event,
        FileEvent::Failed { reason, .. } if reason == FILE_RELAY_POLICY_REASON
    ));
    assert!(
        received.try_recv().is_err(),
        "no RequestReceived event may be emitted for a relayed peer"
    );

    let direct_peers: HashMap<PeerId, usize> = HashMap::new();
    assert_eq!(
        file_request_policy_response_id(peer, &direct_peers, &mut next_response_id, &events),
        Some(FileResponseId(8))
    );
    assert_eq!(next_response_id, 9);
    assert!(
        received.try_recv().is_err(),
        "a direct peer must not produce a policy failure"
    );
}

#[test]
fn outbound_file_requests_use_the_same_relay_policy_as_inbound() {
    let peer = generated_peer_id();
    let relayed = HashMap::from([(peer, 2usize)]);
    assert!(!outbound_file_request_allowed(peer, &relayed));
    let direct = HashMap::new();
    assert!(outbound_file_request_allowed(peer, &direct));
}

#[test]
fn transport_event_debug_never_prints_frame_bytes() {
    let identity = Identity::generate().expect("identity");
    let peer = PeerId::from_str(&identity.peer_id().to_string()).expect("peer id");
    let bytes = vec![0xa5, 0x5a, 0xff];
    let bytes_debug = format!("{bytes:?}");

    let received = [
        format!(
            "{:?}",
            MessageEvent::RequestReceived {
                response_id: MessageResponseId(1),
                peer,
                bytes: bytes.clone(),
            }
        ),
        format!(
            "{:?}",
            MessageEvent::ResponseReceived {
                request_id: MessageRequestId(2),
                peer,
                bytes: bytes.clone(),
            }
        ),
        format!(
            "{:?}",
            SetupEvent::RequestReceived {
                response_id: SetupResponseId(3),
                peer,
                bytes: bytes.clone(),
            }
        ),
        format!(
            "{:?}",
            SetupEvent::ResponseReceived {
                request_id: SetupRequestId(4),
                peer,
                bytes: bytes.clone(),
            }
        ),
        format!(
            "{:?}",
            FileEvent::RequestReceived {
                response_id: FileResponseId(5),
                peer,
                bytes: bytes.clone(),
            }
        ),
        format!(
            "{:?}",
            FileEvent::ResponseReceived {
                request_id: FileRequestId(6),
                peer,
                bytes: bytes.clone(),
            }
        ),
        format!(
            "{:?}",
            ControlEvent::RequestReceived {
                response_id: ControlResponseId(7),
                peer,
                bytes: bytes.clone(),
            }
        ),
        format!(
            "{:?}",
            ControlEvent::ResponseReceived {
                request_id: ControlRequestId(8),
                peer,
                bytes,
            }
        ),
    ];

    for debug in received {
        assert!(debug.contains("bytes_len"), "{debug}");
        assert!(debug.contains("<redacted>"), "{debug}");
        assert!(!debug.contains(&bytes_debug), "{debug}");
    }
}

#[test]
fn pending_optional_observations_are_bounded_and_peer_scoped() {
    let peer = generated_peer_id();
    let other = generated_peer_id();
    let mut pending = Vec::new();
    for index in 0..(MAX_PENDING_OBSERVATIONS + 2) {
        defer_observation(
            &mut pending,
            PendingObservation::Identify(IdentifyEvent::Failed {
                peer,
                reason: format!("failure-{index}"),
            }),
        );
    }
    assert_eq!(pending.len(), MAX_PENDING_OBSERVATIONS);
    assert!(
        matches!(&pending[0], PendingObservation::Identify(IdentifyEvent::Failed { reason, .. }) if reason == "failure-2"),
        "the oldest advisory observations are dropped first"
    );

    drop_pending_peer_observations(&mut pending, other);
    assert_eq!(pending.len(), MAX_PENDING_OBSERVATIONS);
    drop_pending_peer_observations(&mut pending, peer);
    assert!(pending.is_empty());

    let (state_tx, _state_rx) = tokio_mpsc::channel(4);
    let (discovery_tx, mut discovery_rx) = tokio_mpsc::channel(4);
    let (relay_tx, _relay_rx) = tokio_mpsc::channel(4);
    let (nat_tx, _nat_rx) = tokio_mpsc::channel(4);
    let (identify_tx, _identify_rx) = tokio_mpsc::channel(4);
    let senders = ObservationSenders {
        state: &state_tx,
        discovery: &discovery_tx,
        relay: &relay_tx,
        nat: &nat_tx,
        identify: &identify_tx,
    };
    emit_or_defer_peer_observation(
        &mut pending,
        &pq_auth::PqAuth::default(),
        &senders,
        PendingObservation::Discovery(DiscoveryEvent::KadBootstrapFinished {
            query_id: 7,
            result: "ok".to_owned(),
        }),
    );
    assert!(
        pending.is_empty(),
        "advisory observations without a peer must not be deferred"
    );
    assert!(
        matches!(
            discovery_rx.try_recv(),
            Ok(DiscoveryEvent::KadBootstrapFinished { query_id: 7, .. })
        ),
        "advisory observations without a peer must be emitted immediately"
    );
}

#[test]
fn request_owner_keys_do_not_collide_across_relationship_and_generation() {
    let first_relationship = PairwiseRelationshipId::generate().expect("first relationship id");
    let second_relationship = PairwiseRelationshipId::generate().expect("second relationship id");
    assert_ne!(first_relationship, second_relationship);

    let first = RequestOwner::Pairwise {
        relationship_id: first_relationship,
        generation: 1,
    };
    let next_generation = RequestOwner::Pairwise {
        relationship_id: first_relationship,
        generation: 2,
    };
    let other_relationship = RequestOwner::Pairwise {
        relationship_id: second_relationship,
        generation: 1,
    };
    let global = RequestOwner::Global;

    assert_ne!(first, next_generation);
    assert_ne!(first, other_relationship);
    assert_ne!(first, global);

    let mut correlation: HashMap<RequestKey<u64>, &'static str> = HashMap::new();
    assert!(correlation.insert((global, 7), "global").is_none());
    assert!(correlation.insert((first, 7), "first").is_none());
    assert!(
        correlation
            .insert((next_generation, 7), "next-generation")
            .is_none()
    );
    assert!(
        correlation
            .insert((other_relationship, 7), "other-relationship")
            .is_none()
    );
    assert_eq!(correlation.len(), 4);
    assert_eq!(correlation.remove(&(first, 7)), Some("first"));
    assert_eq!(correlation.remove(&(global, 7)), Some("global"));
}

#[test]
fn single_swarm_keeps_public_request_ids_and_global_namespace() {
    let id = MessageRequestId(41);
    assert_eq!(id.to_string(), "msg-req-41");
    assert_eq!((RequestOwner::Global, id).1, id);

    let mut outbound: HashMap<RequestKey<MessageRequestId>, u64> = HashMap::new();
    outbound.insert((RequestOwner::Global, id), 9);
    assert_eq!(outbound.remove(&(RequestOwner::Global, id)), Some(9));
}

#[test]
fn pairwise_owner_commands_fail_closed_without_registered_worker() {
    let (network, _events, _command_rx) = network_with_test_channels();
    let peer = generated_peer_id();
    let owner = RequestOwner::Pairwise {
        relationship_id: PairwiseRelationshipId::from_bytes(&[7u8; 16]).expect("relationship id"),
        generation: 1,
    };
    let err = network
        .send_message_with_owner(owner, peer, vec![1, 2, 3])
        .expect_err("unregistered pairwise owner must fail closed");
    assert!(matches!(err, NetworkError::Message(_)));
}

#[test]
fn unregister_pairwise_worker_waits_for_shutdown_and_clears_policy() {
    let (mut network, _events, _command_rx) = network_with_test_channels();
    let owner = RequestOwner::Pairwise {
        relationship_id: PairwiseRelationshipId::from_bytes(&[11u8; 16]).expect("relationship id"),
        generation: 2,
    };
    let (pairwise_tx, mut pairwise_rx) = tokio_mpsc::channel(1);
    pairwise_tx
        .try_send(Command::DisconnectAll)
        .expect("queue one command before shutdown");
    let exited = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
    let worker_exited = std::sync::Arc::clone(&exited);
    let worker = thread::spawn(move || {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .expect("test worker runtime");
        runtime.block_on(async move {
            while let Some(command) = pairwise_rx.recv().await {
                if matches!(command, Command::Shutdown) {
                    worker_exited.store(true, std::sync::atomic::Ordering::SeqCst);
                    break;
                }
            }
        });
    });
    network.pairwise_commands.insert(owner, pairwise_tx);
    network
        .pairwise_configs
        .insert(owner, NetworkConfig::direct());
    network
        .pairwise_local_peers
        .insert(owner, generated_peer_id());
    network.pairwise_workers.insert(owner, worker);

    assert!(network.unregister_pairwise_worker(owner));
    assert!(exited.load(std::sync::atomic::Ordering::SeqCst));
    assert!(!network.pairwise_worker_registered(owner));
    assert!(!network.pairwise_configs.contains_key(&owner));
    assert!(!network.pairwise_local_peers.contains_key(&owner));
    assert!(!network.pairwise_workers.contains_key(&owner));
    assert!(!network.unregister_pairwise_worker(owner));
}

#[test]
fn pairwise_owner_commands_route_to_registered_worker() {
    let (mut network, _events, mut global_rx) = network_with_test_channels();
    let peer = generated_peer_id();
    let owner = RequestOwner::Pairwise {
        relationship_id: PairwiseRelationshipId::from_bytes(&[9u8; 16]).expect("relationship id"),
        generation: 1,
    };
    let (pairwise_tx, mut pairwise_rx) = tokio_mpsc::channel(8);
    network.pairwise_commands.insert(owner, pairwise_tx);

    let id = network
        .send_message_with_owner(owner, peer, vec![4, 5, 6])
        .expect("registered pairwise owner should route");
    let command = pairwise_rx.try_recv().expect("pairwise command");
    match command {
        Command::SendMessage {
            owner: got_owner,
            id: got_id,
            peer: got_peer,
            bytes,
            ..
        } => {
            assert_eq!(got_owner, owner);
            assert_eq!(got_id, id);
            assert_eq!(got_peer, peer);
            assert_eq!(bytes, vec![4, 5, 6]);
        }
        _ => panic!("unexpected command variant"),
    }
    assert!(
        global_rx.try_recv().is_err(),
        "global worker must not receive pairwise command"
    );
}

#[test]
fn revoked_generation_cannot_release_buffered_protocol_payloads_or_dials() {
    let (mut network, _events, mut commands) = network_with_test_channels();
    let remote = generated_peer_id();
    let pin = [7u8; p2p_identity::PQ_PUBLIC_KEY_BYTES];
    let registry = PqPinRegistry::default();
    network.pq_pinned_peers = Some(registry.clone());
    network.set_verified_application_pin(remote, Some(&pin)).expect("pin");
    let old = registry.acquire(&remote).expect("old lease");
    let target = format!("/ip4/127.0.0.1/tcp/9/p2p/{remote}");
    network.dial(Network::parse_address(&target).expect("target")).expect("dial queued");
    emit_authorized(&network.worker_event_senders.message_events, MessageEvent::RequestReceived {
        response_id: MessageResponseId(1),
        peer: remote,
        bytes: vec![1],
    }, &old);
    network.set_verified_application_pin(remote, None).expect("revoke");
    network.set_verified_application_pin(remote, Some(&pin)).expect("reverify");
    assert!(network.poll_message_event().is_none(), "old payload must stay invalid");
    match commands.try_recv().expect("old dial") {
        Command::Dial { authorization: Some(lease), .. } => assert!(lease.check().is_err()),
        _ => panic!("expected queued dial with its original authorization"),
    }
    let fresh = registry.acquire(&remote).expect("fresh lease");
    emit_authorized(&network.worker_event_senders.message_events, MessageEvent::RequestReceived {
        response_id: MessageResponseId(2),
        peer: remote,
        bytes: vec![2],
    }, &fresh);
    assert!(matches!(network.poll_message_event(), Some(MessageEvent::RequestReceived { response_id: MessageResponseId(2), .. })));
}
