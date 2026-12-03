impl Network {
    /// Parse a user-supplied direct multiaddr. The `/p2p/<peer-id>` suffix is
    /// required so the expected remote identity is known before dialing. This
    /// never accepts onion, relay, or proxy addresses.
    pub fn parse_address(input: &str) -> Result<Multiaddr, NetworkError> {
        let address = Multiaddr::from_str(input.trim())
            .map_err(|error| NetworkError::InvalidAddress(error.to_string()))?;
        validate_direct_peer_address(&address)?;
        Ok(address)
    }

    /// Parse a user-supplied onion multiaddr for managed Tor. Only
    /// `/onion3/<v3-address>:<port>/p2p/<peer-id>` is accepted; no DNS name,
    /// IP address, TCP component, relay circuit, or local address is resolved.
    pub fn parse_onion_address(input: &str) -> Result<Multiaddr, NetworkError> {
        let parsed = tor::address::parse_onion_peer_address(input)?;
        let base32 = parsed
            .onion
            .strip_suffix(".onion")
            .expect("validated onion address has suffix");
        Multiaddr::from_str(&format!(
            "/onion3/{base32}:{}/p2p/{}",
            parsed.port, parsed.peer
        ))
        .map_err(|error| NetworkError::InvalidAddress(error.to_string()))
    }

    /// Parse a peer address according to the configured route. This is the only
    /// address parser a GUI should call before dialing, so a direct address
    /// cannot be pasted into managed Tor mode (or vice versa).
    pub fn parse_address_for_mode(
        input: &str,
        mode: TransportPrivacyMode,
    ) -> Result<Multiaddr, NetworkError> {
        if mode.is_managed_tor() {
            Self::parse_onion_address(input)
        } else {
            Self::parse_address(input)
        }
    }

    /// Parse and validate an address against the complete route policy that
    /// will be used by one worker, including relay-only and managed-Tor rules.
    pub fn parse_address_for_config(
        input: &str,
        config: &NetworkConfig,
    ) -> Result<Multiaddr, NetworkError> {
        let address = Multiaddr::from_str(input.trim())
            .map_err(|error| NetworkError::InvalidAddress(error.to_string()))?;
        expected_peer_for_config(config, &address)?;
        Ok(address)
    }

    /// Start listening with the vault identity.
    ///
    /// Each accepted connection must complete the mandatory ML-DSA-65 admission
    /// exchange before it is reported as `Connected` or application protocols
    /// are delivered. This gate is bound to the classical libp2p PeerId; it
    /// does not make Transport authentication quantum-resistant.
    ///
    /// With the default configuration this contacts no peer; dialing requires
    /// an explicit address from the user. If the user explicitly configures
    /// DHT bootstrap peers or relay servers, those user-supplied peers may be
    /// contacted during startup. No developer-operated default exists.
    ///
    /// The pinned PQ transport is mandatory and always active. An empty pin
    /// table is valid for startup so a fresh install can run locally, but it
    /// authorizes no peer: every dial and every inbound upgrade still requires
    /// a locally pinned ML-DSA-65 application key.
    pub fn start(identity: &Identity, config: NetworkConfig) -> Result<Self, NetworkError> {
        validate_config(&config)?;
        let privacy_status = privacy_status_from_config(&config);
        let dial_policy = config.dial_policy;
        let relay_servers = config.relay_servers.clone();
        let pq_pinned_peers = PqPinRegistry::new(&config.pq_transport);
        let worker_pins = pq_pinned_peers.clone();
        // libp2p 0.56 uses an older `libp2p-identity` than the identity crate.
        // The protobuf keypair encoding is a stable, version-independent
        // boundary; importing it preserves the exact vault PeerId.
        let keypair =
            libp2p::identity::Keypair::from_protobuf_encoding(&identity.export_keypair_bytes())
                .map_err(|error| {
                    NetworkError::Runtime(format!("identity key import failed: {error}"))
                })?;
        // The worker needs the role-separated identity to sign PQ admission
        // challenges on each accepted connection. It never exports private key
        // bytes to the wire or to diagnostics.
        let identity = identity.clone();
        let (command_tx, command_rx) = tokio_mpsc::channel(16);
        let (event_tx, event_rx) = tokio_mpsc::channel(32);
        let (message_event_tx, message_event_rx) = tokio_mpsc::channel(64);
        let (setup_event_tx, setup_event_rx) = tokio_mpsc::channel(64);
        let (file_event_tx, file_event_rx) = tokio_mpsc::channel(64);
        let (control_event_tx, control_event_rx) = tokio_mpsc::channel(64);
        let (discovery_event_tx, discovery_event_rx) = tokio_mpsc::channel(64);
        let (relay_event_tx, relay_event_rx) = tokio_mpsc::channel(64);
        let (nat_event_tx, nat_event_rx) = tokio_mpsc::channel(64);
        let (identify_event_tx, identify_event_rx) = tokio_mpsc::channel(64);
        let (tor_event_tx, tor_event_rx) = tokio_mpsc::channel(64);
        let (tor_status_tx, tor_status_rx) = watch::channel(TorStatus::default());
        let (startup_tx, startup_rx) = mpsc::channel();

        let worker_event_senders = WorkerEventSenders {
            events: event_tx.clone(),
            message_events: message_event_tx.clone(),
            setup_events: setup_event_tx.clone(),
            file_events: file_event_tx.clone(),
            control_events: control_event_tx.clone(),
            discovery_events: discovery_event_tx.clone(),
            relay_events: relay_event_tx.clone(),
            nat_events: nat_event_tx.clone(),
            identify_events: identify_event_tx.clone(),
            tor_events: tor_event_tx.clone(),
        };

        let worker = thread::Builder::new()
            .name("p2p-network".to_owned())
            .spawn(move || {
                run_worker(
                    keypair,
                    identity,
                    config,
                    worker_pins,
                    command_rx,
                    event_tx,
                    message_event_tx,
                    setup_event_tx,
                    file_event_tx,
                    control_event_tx,
                    discovery_event_tx,
                    relay_event_tx,
                    nat_event_tx,
                    identify_event_tx,
                    tor_event_tx,
                    tor_status_tx,
                    startup_tx,
                );
            })
            .map_err(|error| NetworkError::Runtime(error.to_string()))?;

        match startup_rx.recv() {
            Ok(Startup::Ready) => Ok(Self {
                commands: command_tx,
                events: event_rx,
                message_events: message_event_rx,
                setup_events: setup_event_rx,
                file_events: file_event_rx,
                control_events: control_event_rx,
                discovery_events: discovery_event_rx,
                relay_events: relay_event_rx,
                nat_events: nat_event_rx,
                identify_events: identify_event_rx,
                tor_events: tor_event_rx,
                tor_status_rx: Some(tor_status_rx),
                state: ConnectionState::Unknown,
                privacy_status,
                dial_policy,
                relay_servers,
                pq_pinned_peers: Some(pq_pinned_peers),
                pending_addresses: HashMap::new(),
                next_request_id: AtomicU64::new(1),
                next_setup_request_id: AtomicU64::new(1),
                next_file_request_id: AtomicU64::new(1),
                next_control_request_id: AtomicU64::new(1),
                worker: Some(worker),
                pairwise_commands: HashMap::new(),
                pairwise_configs: HashMap::new(),
                pairwise_pins: HashMap::new(),
                pairwise_local_peers: HashMap::new(),
                pairwise_workers: HashMap::new(),
                worker_event_senders,
            }),
            Ok(Startup::Error(reason)) => {
                let _ = command_tx.try_send(Command::Shutdown);
                let _ = worker.join();
                Err(NetworkError::Runtime(reason))
            }
            Err(_) => {
                let _ = worker.join();
                Err(NetworkError::Runtime(
                    "network worker exited before reporting readiness".to_owned(),
                ))
            }
        }
    }

    /// Register an additional worker for one pairwise owner. The supplied
    /// keypair determines its libp2p PeerId, and the identity signs mandatory
    /// PQ admission; they must identify the same peer. Controller routing can
    /// select this worker after a remote endpoint binding is stored. The caller
    /// still owns worker configuration and relationship lifecycle policy, and
    /// this does not remove global identities from application frames or
    /// provision a per-relationship Arti service. Fail-closed if the owner is
    /// already registered or is Global.
    pub fn register_pairwise_worker(
        &mut self,
        owner: RequestOwner,
        keypair: libp2p::identity::Keypair,
        identity: Identity,
        config: NetworkConfig,
    ) -> Result<(), NetworkError> {
        match owner {
            RequestOwner::Global => {
                return Err(NetworkError::InvalidConfig(
                    "cannot register a worker for the Global owner".to_owned(),
                ));
            }
            RequestOwner::Pairwise { .. } => {
                if self.pairwise_commands.contains_key(&owner) {
                    return Err(NetworkError::InvalidConfig(
                        "pairwise worker already registered for this owner".to_owned(),
                    ));
                }
                if keypair.public().to_peer_id() != identity.peer_id() {
                    return Err(NetworkError::InvalidPairwiseTransport(
                        "worker keypair does not match its PQ authentication identity".to_owned(),
                    ));
                }
            }
        }
        validate_config(&config)?;
        let local_peer = keypair.public().to_peer_id();
        let (command_tx, command_rx) = tokio_mpsc::channel(16);
        let (startup_tx, startup_rx) = mpsc::channel::<Startup>();
        let senders = self.worker_event_senders.clone();
        let config_clone = config.clone();
        let pins = PqPinRegistry::new(&config.pq_transport);
        let worker_pins = pins.clone();
        let worker = thread::Builder::new()
            .name("p2p-network-pairwise".to_owned())
            .spawn(move || {
                run_worker(
                    keypair,
                    identity,
                    config_clone,
                    worker_pins,
                    command_rx,
                    senders.events,
                    senders.message_events,
                    senders.setup_events,
                    senders.file_events,
                    senders.control_events,
                    senders.discovery_events,
                    senders.relay_events,
                    senders.nat_events,
                    senders.identify_events,
                    senders.tor_events,
                    watch::channel(TorStatus::default()).0, // Each pairwise worker gets its own status channel for now; events merged is harder.
                    startup_tx,
                );
            })
            .map_err(|error| NetworkError::Runtime(error.to_string()))?;
        match startup_rx.recv() {
            Ok(Startup::Ready) => {
                self.pairwise_commands.insert(owner, command_tx);
                self.pairwise_configs.insert(owner, config);
                self.pairwise_pins.insert(owner, pins);
                self.pairwise_local_peers.insert(owner, local_peer);
                self.pairwise_workers.insert(owner, worker);
                Ok(())
            }
            Ok(Startup::Error(reason)) => {
                let _ = command_tx.try_send(Command::Shutdown);
                let _ = worker.join();
                Err(NetworkError::Runtime(reason))
            }
            Err(_) => {
                let _ = worker.join();
                Err(NetworkError::Runtime(
                    "pairwise worker exited before reporting readiness".to_owned(),
                ))
            }
        }
    }

    /// Queue a dial to a user-supplied address with a known PeerId. An address
    /// already awaiting a dial, connection, or failure is rejected so repeated
    /// button presses or retry loops cannot stack duplicate dials.
    ///
    /// Under `DialPolicy::DirectAllowed` this accepts only direct addresses.
    /// Under `DialPolicy::RelayOnly` it accepts only circuit addresses built
    /// from a configured relay; direct application dials fail closed.
    pub fn dial(&mut self, address: Multiaddr) -> Result<(), NetworkError> {
        if self.privacy_status.transport_mode.is_managed_tor() {
            let target = tor::address::parse_onion_peer_multiaddr(&address)?;
            return self.queue_dial(address, target.peer);
        }
        let expected = match self.dial_policy {
            DialPolicy::DirectAllowed => {
                validate_direct_peer_address(&address)?;
                peer_from_address(&address).ok_or_else(|| {
                    NetworkError::InvalidAddress("address has no /p2p/<peer-id>".to_owned())
                })?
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
                validate_relayed_peer_address(&address, &self.relay_servers)?
            }
        };
        self.queue_dial(address, expected)
    }

    /// Queue a dial on one relationship-specific worker. The expected remote
    /// PeerId is taken from the address and checked against that worker's
    /// transport policy and optional PQ pins before the command is queued.
    pub fn dial_with_owner(
        &mut self,
        owner: RequestOwner,
        address: Multiaddr,
    ) -> Result<(), NetworkError> {
        if owner == RequestOwner::Global {
            return self.dial(address);
        }
        let config = self.pairwise_configs.get(&owner).ok_or_else(|| {
            NetworkError::InvalidConfig(
                "unknown pairwise request owner; worker not registered".to_owned(),
            )
        })?;
        let expected = expected_peer_for_config(config, &address)?;
        self.queue_dial_with_owner(owner, address, expected)
    }

    /// Whether a relationship worker with this owner, local transport PeerId,
    /// and exact network policy is already running.
    pub fn pairwise_worker_matches(
        &self,
        owner: RequestOwner,
        local_peer: PeerId,
        config: &NetworkConfig,
    ) -> bool {
        self.pairwise_commands.contains_key(&owner)
            && self.pairwise_local_peers.get(&owner) == Some(&local_peer)
            && self.pairwise_configs.get(&owner) == Some(config)
    }

    pub fn pairwise_worker_registered(&self, owner: RequestOwner) -> bool {
        self.pairwise_commands.contains_key(&owner)
    }

    /// Stop and join one relationship-specific worker. Dropping its command
    /// sender alone would allow buffered requests to drain, so shutdown is
    /// queued on a helper thread that can wait for capacity even when the
    /// caller is running inside an async executor.
    pub fn unregister_pairwise_worker(&mut self, owner: RequestOwner) -> bool {
        if owner == RequestOwner::Global {
            return false;
        }
        let Some(sender) = self.pairwise_commands.remove(&owner) else {
            return false;
        };
        if let Some(pins) = self.pairwise_pins.remove(&owner) {
            pins.clear();
        }
        self.pairwise_configs.remove(&owner);
        self.pairwise_local_peers.remove(&owner);
        request_worker_shutdown(sender);
        if let Some(worker) = self.pairwise_workers.remove(&owner) {
            let _ = worker.join();
        }
        true
    }

    /// Address used to reach a PeerId through the first configured relay. This
    /// never proves the destination is reachable or that a relay is online.
    pub fn relayed_address(&self, peer: PeerId) -> Result<Multiaddr, NetworkError> {
        if self.dial_policy != DialPolicy::RelayOnly {
            return Err(NetworkError::InvalidConfig(
                "relayed addresses require relay-only policy".to_owned(),
            ));
        }
        let relay = self.relay_servers.first().ok_or_else(|| {
            NetworkError::InvalidConfig("relay-only policy requires a configured relay".to_owned())
        })?;
        Ok(relayed_peer_address(relay, peer))
    }

    /// Queue a dial through a configured relay to a destination PeerId. This
    /// avoids asking the user to hand-assemble a circuit multiaddr.
    pub fn dial_relayed(&mut self, peer: PeerId) -> Result<(), NetworkError> {
        let address = self.relayed_address(peer)?;
        self.queue_dial(address, peer)
    }

    fn queue_dial(&mut self, address: Multiaddr, expected: PeerId) -> Result<(), NetworkError> {
        self.queue_dial_with_owner(RequestOwner::Global, address, expected)
    }

    fn queue_dial_with_owner(
        &mut self,
        owner: RequestOwner,
        address: Multiaddr,
        expected: PeerId,
    ) -> Result<(), NetworkError> {
        let pinned = match owner {
            RequestOwner::Global => self
                .pq_pinned_peers
                .as_ref()
                .is_some_and(|pins| !pins.contains(&expected)),
            RequestOwner::Pairwise { .. } => self
                .pairwise_pins
                .get(&owner)
                .is_none_or(|pins| !pins.contains(&expected)),
        };
        if pinned {
            return Err(NetworkError::InvalidConfig(format!(
                "peer {expected} has no locally pinned ML-DSA-65 application key"
            )));
        }
        if self
            .pending_addresses
            .insert(address.clone(), expected)
            .is_some()
        {
            return Err(NetworkError::DuplicateAddress);
        }
        let command_tx = match self.command_sender_for_owner(owner) {
            Ok(sender) => sender.clone(),
            Err(error) => {
                self.pending_addresses.remove(&address);
                return Err(error);
            }
        };
        if let Err(error) = command_tx.try_send(Command::Dial {
            address: address.clone(),
            expected,
            authorization: self.authorization_for_owner(owner, &expected),
        }) {
            self.pending_addresses.remove(&address);
            return Err(NetworkError::Dial(error.to_string()));
        }
        Ok(())
    }

    /// Replace one global application pin after the higher-level contact policy
    /// has authenticated it. None revokes all leases for the old key.
    pub fn set_verified_application_pin(
        &mut self,
        peer: PeerId,
        key: Option<&[u8]>,
    ) -> Result<(), NetworkError> {
        let mut validated = PqTransportConfig::default();
        if let Some(key) = key {
            validated.insert(peer, key).map_err(NetworkError::InvalidConfig)?;
        }
        let registry = self.pq_pinned_peers.as_ref().ok_or_else(|| {
            NetworkError::InvalidConfig("missing PQ registry".to_owned())
        })?;
        registry.set(peer, validated.application_keys.get(&peer).copied());
        if key.is_none() {
            self.pending_addresses.retain(|_, expected| *expected != peer);
            if let ConnectionState::Connected { peers } = &mut self.state {
                peers.retain(|connected| *connected != peer);
                if peers.is_empty() {
                    self.state = ConnectionState::Disconnected { peer };
                }
            }
        }
        Ok(())
    }

    /// Drop every live connection and clear pending dial addresses. Listening
    /// continues. Callers that want a different peer must dial explicitly.
    pub fn disconnect_all(&mut self) -> Result<(), NetworkError> {
        let mut first_error = None;
        if let Err(error) = self.commands.try_send(Command::DisconnectAll) {
            first_error = Some(NetworkError::Dial(error.to_string()));
        }
        for sender in self.pairwise_commands.values() {
            if let Err(error) = sender.try_send(Command::DisconnectAll)
                && first_error.is_none()
            {
                first_error = Some(NetworkError::Dial(error.to_string()));
            }
        }
        self.pending_addresses.clear();
        if let Some(error) = first_error {
            return Err(error);
        }
        Ok(())
    }

    /// Hand an already-encoded envelope to the message protocol for one
    /// authenticated peer. The returned ID tracks the transport request only;
    /// it is not a delivery receipt.
    fn command_sender_for_owner(
        &self,
        owner: RequestOwner,
    ) -> Result<&tokio_mpsc::Sender<Command>, NetworkError> {
        match owner {
            RequestOwner::Global => Ok(&self.commands),
            pairwise @ RequestOwner::Pairwise { .. } => {
                self.pairwise_commands.get(&pairwise).ok_or_else(|| {
                    NetworkError::Message(
                        "unknown pairwise request owner; worker not registered".to_owned(),
                    )
                })
            }
        }
    }

    fn authorization_for_owner(&self, owner: RequestOwner, peer: &PeerId) -> Option<Arc<PinLease>> {
        let pins = match owner {
            RequestOwner::Global => self.pq_pinned_peers.as_ref(),
            RequestOwner::Pairwise { .. } => self.pairwise_pins.get(&owner),
        }?;
        pins.acquire(peer).ok()
    }

    pub fn send_message(
        &self,
        peer: PeerId,
        bytes: Vec<u8>,
    ) -> Result<MessageRequestId, NetworkError> {
        self.send_message_with_owner(RequestOwner::Global, peer, bytes)
    }

    pub fn send_message_with_owner(
        &self,
        owner: RequestOwner,
        peer: PeerId,
        bytes: Vec<u8>,
    ) -> Result<MessageRequestId, NetworkError> {
        validate_message_bytes(&bytes)?;
        let id = MessageRequestId(self.next_request_id.fetch_add(1, Ordering::Relaxed));
        self.command_sender_for_owner(owner)?
            .try_send(Command::SendMessage {
                owner,
                id,
                peer,
                bytes,
                authorization: self.authorization_for_owner(owner, &peer),
            })
            .map_err(|error| NetworkError::Message(error.to_string()))?;
        Ok(id)
    }

    /// Send the application's response to a previously received message
    /// request. Validation and signing must happen before this call.
    pub fn respond_to_message(
        &self,
        id: MessageResponseId,
        bytes: Vec<u8>,
    ) -> Result<(), NetworkError> {
        self.respond_to_message_with_owner(RequestOwner::Global, id, bytes)
    }

    pub fn respond_to_message_with_owner(
        &self,
        owner: RequestOwner,
        id: MessageResponseId,
        bytes: Vec<u8>,
    ) -> Result<(), NetworkError> {
        validate_message_bytes(&bytes)?;
        self.command_sender_for_owner(owner)?
            .try_send(Command::RespondMessage { owner, id, bytes })
            .map_err(|error| NetworkError::Message(error.to_string()))
    }

    /// Hand a signed MLS setup frame to the setup protocol. The returned ID
    /// tracks the transport request only; it does not mean the peer joined.
    pub fn send_setup(&self, peer: PeerId, bytes: Vec<u8>) -> Result<SetupRequestId, NetworkError> {
        self.send_setup_with_owner(RequestOwner::Global, peer, bytes)
    }

    pub fn send_setup_with_owner(
        &self,
        owner: RequestOwner,
        peer: PeerId,
        bytes: Vec<u8>,
    ) -> Result<SetupRequestId, NetworkError> {
        validate_message_bytes(&bytes)?;
        let id = SetupRequestId(self.next_setup_request_id.fetch_add(1, Ordering::Relaxed));
        self.command_sender_for_owner(owner)?
            .try_send(Command::SendSetup {
                owner,
                id,
                peer,
                bytes,
                authorization: self.authorization_for_owner(owner, &peer),
            })
            .map_err(|error| NetworkError::Message(error.to_string()))?;
        Ok(id)
    }

    /// Send the application's response to a previously received setup request.
    /// Signature verification and MLS validation must happen before this call.
    pub fn respond_to_setup(
        &self,
        id: SetupResponseId,
        bytes: Vec<u8>,
    ) -> Result<(), NetworkError> {
        self.respond_to_setup_with_owner(RequestOwner::Global, id, bytes)
    }

    pub fn respond_to_setup_with_owner(
        &self,
        owner: RequestOwner,
        id: SetupResponseId,
        bytes: Vec<u8>,
    ) -> Result<(), NetworkError> {
        validate_message_bytes(&bytes)?;
        self.command_sender_for_owner(owner)?
            .try_send(Command::RespondSetup { owner, id, bytes })
            .map_err(|error| NetworkError::Message(error.to_string()))
    }

    /// Hand a signed file frame to the file protocol for one authenticated
    /// peer. The returned ID tracks a transport request; it never means the
    /// file was received, verified, scanned, or safe.
    ///
    /// With pinned libp2p 0.56 the relay client transport uses the same Noise
    /// security upgrade as direct TCP, so a relay forwards opaque Noise bytes
    /// and cannot read application plaintext or the file content key. It can
    /// still observe PeerIds, IPs, timing, and sizes. File transfer is
    /// conservatively disabled on observed relayed paths pending a dedicated
    /// relay-safe file-key/transport design.
    pub fn send_file(&self, peer: PeerId, bytes: Vec<u8>) -> Result<FileRequestId, NetworkError> {
        self.send_file_with_owner(RequestOwner::Global, peer, bytes)
    }

    pub fn send_file_with_owner(
        &self,
        owner: RequestOwner,
        peer: PeerId,
        bytes: Vec<u8>,
    ) -> Result<FileRequestId, NetworkError> {
        validate_message_bytes(&bytes)?;
        let id = FileRequestId(self.next_file_request_id.fetch_add(1, Ordering::Relaxed));
        self.command_sender_for_owner(owner)?
            .try_send(Command::SendFile {
                owner,
                id,
                peer,
                bytes,
                authorization: self.authorization_for_owner(owner, &peer),
            })
            .map_err(|error| NetworkError::File(error.to_string()))?;
        Ok(id)
    }

    /// Send the application's response to a previously received file frame.
    /// Signature and peer verification must happen before this call.
    pub fn respond_to_file(&self, id: FileResponseId, bytes: Vec<u8>) -> Result<(), NetworkError> {
        self.respond_to_file_with_owner(RequestOwner::Global, id, bytes)
    }

    pub fn respond_to_file_with_owner(
        &self,
        owner: RequestOwner,
        id: FileResponseId,
        bytes: Vec<u8>,
    ) -> Result<(), NetworkError> {
        validate_message_bytes(&bytes)?;
        self.command_sender_for_owner(owner)?
            .try_send(Command::RespondFile { owner, id, bytes })
            .map_err(|error| NetworkError::File(error.to_string()))
    }

    /// Hand an opaque capability/control frame to the versioned control
    /// protocol. The returned ID tracks the transport request only; it does
    /// not mean the peer supports or accepted the application semantics.
    pub fn send_control(
        &self,
        peer: PeerId,
        bytes: Vec<u8>,
    ) -> Result<ControlRequestId, NetworkError> {
        self.send_control_with_owner(RequestOwner::Global, peer, bytes)
    }

    pub fn send_control_with_owner(
        &self,
        owner: RequestOwner,
        peer: PeerId,
        bytes: Vec<u8>,
    ) -> Result<ControlRequestId, NetworkError> {
        validate_message_bytes(&bytes)?;
        let id = ControlRequestId(self.next_control_request_id.fetch_add(1, Ordering::Relaxed));
        self.command_sender_for_owner(owner)?
            .try_send(Command::SendControl {
                owner,
                id,
                peer,
                bytes,
                authorization: self.authorization_for_owner(owner, &peer),
            })
            .map_err(|error| NetworkError::Control(error.to_string()))?;
        Ok(id)
    }

    /// Respond to a previously received control frame. Application-level
    /// validation must happen before this call.
    pub fn respond_to_control(
        &self,
        id: ControlResponseId,
        bytes: Vec<u8>,
    ) -> Result<(), NetworkError> {
        self.respond_to_control_with_owner(RequestOwner::Global, id, bytes)
    }

    pub fn respond_to_control_with_owner(
        &self,
        owner: RequestOwner,
        id: ControlResponseId,
        bytes: Vec<u8>,
    ) -> Result<(), NetworkError> {
        validate_message_bytes(&bytes)?;
        self.command_sender_for_owner(owner)?
            .try_send(Command::RespondControl { owner, id, bytes })
            .map_err(|error| NetworkError::Control(error.to_string()))
    }

    // Worker events can already be buffered when a contact is revoked. Do
    // not deliver received application payloads for a currently unpinned peer.
    fn transport_peer_authorized(&self, peer: &PeerId) -> bool {
        self.pq_pinned_peers.as_ref().is_none_or(|pins| pins.contains(peer))
            || self.pairwise_pins.values().any(|pins| pins.contains(peer))
    }

    /// Drain one pending message-protocol event.
    pub fn poll_message_event(&mut self) -> Option<MessageEvent> {
        while let Ok(queued) = self.message_events.try_recv() {
            match &queued.event {
                MessageEvent::RequestReceived { peer, .. }
                | MessageEvent::ResponseReceived { peer, .. }
                    if queued.authorization.as_ref().is_none_or(|lease| lease.check().is_err())
                        || !self.transport_peer_authorized(peer) => continue,
                _ => return Some(queued.event),
            }
        }
        None
    }

    /// Drain one pending MLS setup-protocol event.
    pub fn poll_setup_event(&mut self) -> Option<SetupEvent> {
        while let Ok(queued) = self.setup_events.try_recv() {
            match &queued.event {
                SetupEvent::RequestReceived { peer, .. }
                | SetupEvent::ResponseReceived { peer, .. }
                    if queued.authorization.as_ref().is_none_or(|lease| lease.check().is_err())
                        || !self.transport_peer_authorized(peer) => continue,
                _ => return Some(queued.event),
            }
        }
        None
    }

    /// Drain one pending file-protocol event.
    pub fn poll_file_event(&mut self) -> Option<FileEvent> {
        while let Ok(queued) = self.file_events.try_recv() {
            match &queued.event {
                FileEvent::RequestReceived { peer, .. }
                | FileEvent::ResponseReceived { peer, .. }
                    if queued.authorization.as_ref().is_none_or(|lease| lease.check().is_err())
                        || !self.transport_peer_authorized(peer) => continue,
                _ => return Some(queued.event),
            }
        }
        None
    }

    /// Drain one pending control-protocol event.
    pub fn poll_control_event(&mut self) -> Option<ControlEvent> {
        while let Ok(queued) = self.control_events.try_recv() {
            match &queued.event {
                ControlEvent::RequestReceived { peer, .. }
                | ControlEvent::ResponseReceived { peer, .. }
                    if queued.authorization.as_ref().is_none_or(|lease| lease.check().is_err())
                        || !self.transport_peer_authorized(peer) => continue,
                _ => return Some(queued.event),
            }
        }
        None
    }

    /// Drain one pending discovery observation and update the cached snapshot.
    /// Peer-scoped Kademlia observations are released only after PQ admission;
    /// mDNS and non-peer facts remain advisory.
    pub fn poll_discovery_event(&mut self) -> Option<DiscoveryEvent> {
        let event = match self.discovery_events.try_recv() {
            Ok(event) => event,
            Err(tokio_mpsc::error::TryRecvError::Empty)
            | Err(tokio_mpsc::error::TryRecvError::Disconnected) => return None,
        };
        match &event {
            DiscoveryEvent::Discovered {
                source: DiscoverySource::Mdns,
                ..
            } => {
                self.privacy_status.discovered_candidates =
                    self.privacy_status.discovered_candidates.saturating_add(1)
            }
            DiscoveryEvent::Expired {
                source: DiscoverySource::Mdns,
                ..
            } => {
                self.privacy_status.discovered_candidates =
                    self.privacy_status.discovered_candidates.saturating_sub(1)
            }
            DiscoveryEvent::Discovered {
                source: DiscoverySource::Kad,
                ..
            } => self.privacy_status.kad_routes = self.privacy_status.kad_routes.saturating_add(1),
            DiscoveryEvent::Expired {
                source: DiscoverySource::Kad,
                ..
            } => self.privacy_status.kad_routes = self.privacy_status.kad_routes.saturating_sub(1),
            _ => {}
        }
        Some(event)
    }

    /// Drain one pending relay observation and update the cached snapshot.
    /// Peer-scoped reservation, circuit, and relayed-connection observations
    /// are released only after PQ admission.
    pub fn poll_relay_event(&mut self) -> Option<RelayEvent> {
        let event = match self.relay_events.try_recv() {
            Ok(event) => event,
            Err(tokio_mpsc::error::TryRecvError::Empty)
            | Err(tokio_mpsc::error::TryRecvError::Disconnected) => return None,
        };
        match &event {
            RelayEvent::ReservationAccepted { .. } => {
                self.privacy_status.relay_reservations =
                    self.privacy_status.relay_reservations.saturating_add(1)
            }
            RelayEvent::OutboundCircuitEstablished { .. }
            | RelayEvent::ServerCircuitAccepted { .. } => {
                self.privacy_status.relay_circuits =
                    self.privacy_status.relay_circuits.saturating_add(1)
            }
            RelayEvent::RelayedConnectionsChanged { count } => {
                self.privacy_status.relayed_connections = *count
            }
            _ => {}
        }
        Some(event)
    }

    /// Drain one pending NAT observation and update the cached snapshot.
    /// DCUtR hole-punch observations are released only after PQ admission;
    /// AutoNAT status is advisory.
    pub fn poll_nat_event(&mut self) -> Option<NatEvent> {
        let event = match self.nat_events.try_recv() {
            Ok(event) => event,
            Err(tokio_mpsc::error::TryRecvError::Empty)
            | Err(tokio_mpsc::error::TryRecvError::Disconnected) => return None,
        };
        if let NatEvent::StatusChanged { status, .. } = &event {
            self.privacy_status.nat_status = status.clone();
        }
        Some(event)
    }

    /// Drain one pending identify observation and update the cached snapshot.
    /// Results and errors are released only after PQ admission.
    pub fn poll_identify_event(&mut self) -> Option<IdentifyEvent> {
        let event = match self.identify_events.try_recv() {
            Ok(event) => event,
            Err(tokio_mpsc::error::TryRecvError::Empty)
            | Err(tokio_mpsc::error::TryRecvError::Disconnected) => return None,
        };
        if matches!(event, IdentifyEvent::Identified { .. }) {
            self.privacy_status.identified_peers =
                self.privacy_status.identified_peers.saturating_add(1);
        }
        Some(event)
    }

    /// Snapshot of configured capabilities and observed optional-network facts.
    /// Callers must drain the privacy event queues to keep observations current.
    pub fn privacy_status(&self) -> &NetworkPrivacyStatus {
        &self.privacy_status
    }

    /// Latest Arti-derived Tor status snapshot, including the local onion
    /// address reported by the running service.
    pub fn tor_status(&self) -> TorStatus {
        self.tor_status_rx
            .as_ref()
            .map(|receiver| receiver.borrow().clone())
            .unwrap_or_default()
    }

    /// Drain one real Arti bootstrap or onion-service status event. Status
    /// snapshots come from the same Arti watch channel used by the worker.
    pub fn poll_tor_event(&mut self) -> Option<TorEvent> {
        match self.tor_events.try_recv() {
            Ok(event) => Some(event),
            Err(tokio_mpsc::error::TryRecvError::Empty)
            | Err(tokio_mpsc::error::TryRecvError::Disconnected) => None,
        }
    }

    /// Latest observed state.
    pub fn state(&self) -> &ConnectionState {
        &self.state
    }

    /// Listener addresses reported by the Swarm.
    pub fn listen_addresses(&self) -> Vec<Multiaddr> {
        self.state.listen_addresses()
    }

    /// Drain one pending state event, updating the cached state and clearing
    /// dial addresses that reached a terminal dial or connection outcome.
    pub fn poll_event(&mut self) -> Option<ConnectionState> {
        match self.events.try_recv() {
            Ok(mut state) => {
                if let ConnectionState::Connected { peers } = &mut state {
                    peers.retain(|peer| self.transport_peer_authorized(peer));
                }
                self.clear_settled_addresses(&state);
                // A peerless transport failure (for example a rejected inbound
                // socket) is advisory: the caller still receives it, but it
                // must not erase live authenticated connections from the
                // cached state used to decide whether peers are reachable.
                if !matches!(&state, ConnectionState::Failed { peer: None, .. }) {
                    self.state = state.clone();
                }
                Some(state)
            }
            Err(tokio_mpsc::error::TryRecvError::Empty) => None,
            Err(tokio_mpsc::error::TryRecvError::Disconnected) => {
                self.state = ConnectionState::Failed {
                    peer: None,
                    reason: "network worker stopped".to_owned(),
                };
                Some(self.state.clone())
            }
        }
    }

    fn clear_settled_addresses(&mut self, state: &ConnectionState) {
        let peer: &PeerId = match state {
            ConnectionState::Connected { peers } => {
                let peers: HashSet<String> = peers.iter().map(ToString::to_string).collect();
                self.pending_addresses
                    .retain(|address, _| !peers.contains(&expected_peer_key(address)));
                return;
            }
            ConnectionState::Disconnected { peer } => peer,
            ConnectionState::Failed {
                peer: Some(peer), ..
            } => peer,
            _ => return,
        };
        let key = peer.to_string();
        self.pending_addresses
            .retain(|address, _| expected_peer_key(address) != key);
    }

    /// Stop the worker and wait for it to exit.
    pub fn shutdown(mut self) {
        request_worker_shutdown(self.commands.clone());
        if let Some(worker) = self.worker.take() {
            let _ = worker.join();
        }
    }
}
