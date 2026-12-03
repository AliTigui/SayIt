impl std::fmt::Debug for ControlEvent {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::SentToPeer { request_id, peer } => f
                .debug_struct("ControlEvent::SentToPeer")
                .field("request_id", request_id)
                .field("peer", peer)
                .finish_non_exhaustive(),
            Self::RequestReceived {
                response_id,
                peer,
                bytes,
            } => f
                .debug_struct("ControlEvent::RequestReceived")
                .field("response_id", response_id)
                .field("peer", peer)
                .field("bytes_len", &bytes.len())
                .field("bytes", &"<redacted>")
                .finish_non_exhaustive(),
            Self::ResponseReceived {
                request_id,
                peer,
                bytes,
            } => f
                .debug_struct("ControlEvent::ResponseReceived")
                .field("request_id", request_id)
                .field("peer", peer)
                .field("bytes_len", &bytes.len())
                .field("bytes", &"<redacted>")
                .finish_non_exhaustive(),
            Self::Failed {
                request_id,
                response_id,
                peer,
                reason,
            } => f
                .debug_struct("ControlEvent::Failed")
                .field("request_id", request_id)
                .field("response_id", response_id)
                .field("peer", peer)
                .field("reason", reason)
                .finish_non_exhaustive(),
        }
    }
}

/// Configuration for a direct-connect network worker.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NetworkConfig {
    pub pq_transport: PqTransportConfig,
    /// Managed-Tor v2 authenticated shaping profile; no raw fallback.
    pub traffic_shaping: TrafficShapingConfig,
    /// Direct TCP listen address. Ephemeral ports are allowed. QUIC and relay
    /// transports are unsupported by mandatory pinned PQ; proxy and Tor modes
    /// use no direct listener.
    pub listen_addr: Multiaddr,
    /// Maximum time for a transport upgrade or dial.
    pub connection_timeout: Duration,
    /// Automatic redial attempts after an observed disconnect or failed dial.
    /// Zero disables automatic redial; the initial user dial does not count.
    pub max_redial_attempts: u32,
    /// First automatic redial delay; each attempt doubles until the cap.
    pub redial_base_delay: Duration,
    /// Upper bound for the exponential redial delay.
    pub redial_max_delay: Duration,
    /// Hard cap on simultaneously established connections.
    pub max_total_connections: usize,
    /// Hard cap on simultaneous connections to one authenticated PeerId.
    /// PQ admission requires exactly one connection per peer so its challenge
    /// and acknowledgement cannot be delivered on a different connection.
    pub max_connections_per_peer: usize,
    /// Hard cap on simultaneous established or pre-authentication connections
    /// from one observed IP address. Pre-auth slots are released when the
    /// transport upgrade completes or is dropped.
    pub max_connections_per_ip: usize,
    /// Hard cap on concurrent inbound sockets before transport authentication.
    pub max_pending_incoming_connections: u32,
    /// Hard cap on concurrent outbound sockets before transport authentication.
    pub max_pending_outgoing_connections: u32,
    /// Maximum inbound application requests from one peer per rate window.
    pub max_requests_per_peer_per_window: u32,
    /// Maximum inbound application request bytes from one peer per rate window.
    pub max_request_bytes_per_peer_per_window: usize,
    /// Sliding window used by the per-peer request and byte limits.
    pub rate_window: Duration,

    /// Requested transport route. `ExternalSocks5` means all dials go through
    /// a user-configured proxy whose Tor identity is not verified.
    /// `ManagedTor` uses the embedded Arti client and onion streams only.
    pub transport_mode: TransportPrivacyMode,
    /// IP literal and port of a local SOCKS5 proxy. Hostnames are rejected so
    /// proxy selection cannot trigger a local DNS lookup. Ignored and rejected
    /// in managed Tor mode.
    pub socks5_proxy: Option<SocketAddr>,
    /// Embedded Arti state directory and local onion-service settings.
    pub tor: ManagedTorConfig,
    /// Route classes allowed for application traffic. `RelayOnly` rejects
    /// direct dials and direct inbound application connections; it is a local
    /// policy, not proof that a relay path exists.
    pub dial_policy: DialPolicy,
    /// Enable privacy-hardened libp2p identify. Disabled by default because it
    /// reveals a protocol list even when listen addresses are hidden.
    pub enable_identify: bool,
    /// Enable low-frequency libp2p ping. Disabled by default to avoid periodic
    /// traffic on connections that do not need health checks.
    pub enable_ping: bool,
    /// Enable mDNS local-network discovery. Discovery emits candidates only;
    /// it never auto-dials or authenticates a human identity.
    pub enable_mdns: bool,
    /// Enable Kademlia discovery. Requires explicit bootstrap peers below.
    pub enable_kad: bool,
    /// User-supplied DHT bootstrap addresses. Every address must end in
    /// `/p2p/<peer-id>` and contain no `/p2p-circuit`.
    pub kad_bootstrap_peers: Vec<Multiaddr>,
    /// Optional peer-operated relay mode. Off by default.
    pub relay_mode: RelayMode,
    /// User-supplied relay server addresses for relay-client mode.
    pub relay_servers: Vec<Multiaddr>,
    /// Enable best-effort AutoNAT status probing. Disabled by default.
    pub enable_autonat: bool,
    /// Enable DCUtR hole punching when a relayed connection exists.
    pub enable_dcutr: bool,
    /// Hard cap on simultaneously established relayed connections.
    pub max_relayed_connections: usize,
    // Mandatory pinned PQ transport mode. Every accepted connection must
    // present an ML-DSA-65 `Application` signature from a locally pinned key
    // and complete an authenticated ML-KEM-768 exchange. QUIC and relay paths
    // are disabled so no classical-only transport remains. The table may be
    // empty before the first contact is verified, but an empty table authorizes
    // no peer.
}

impl NetworkConfig {
    /// Explicit opt-in to a direct, non-private transport. This is **not** the
    /// default: the default configuration requires a user-supplied SOCKS5
    /// proxy and fails closed before any listener or dial is created. Use this
    /// constructor only when the caller deliberately accepts direct IP
    /// exposure to peers.
    pub fn direct() -> Self {
        Self {
            transport_mode: TransportPrivacyMode::Direct,
            ..Self::default()
        }
    }

    /// Embedded Arti Tor with a local onion service. Direct listeners,
    /// proxies, relays, and discovery remain disabled.
    pub fn managed_tor() -> Self {
        Self {
            transport_mode: TransportPrivacyMode::ManagedTor,
            ..Self::default()
        }
    }
}

impl Default for NetworkConfig {
    fn default() -> Self {
        Self {
            listen_addr: Multiaddr::from_str("/ip4/0.0.0.0/tcp/0")
                .expect("literal multiaddr is valid"),
            connection_timeout: Duration::from_secs(10),
            max_redial_attempts: 3,
            redial_base_delay: Duration::from_millis(500),
            redial_max_delay: Duration::from_secs(8),
            max_total_connections: 16,
            max_connections_per_peer: 1,
            max_connections_per_ip: 4,
            max_pending_incoming_connections: 16,
            max_pending_outgoing_connections: 16,
            max_requests_per_peer_per_window: 64,
            max_request_bytes_per_peer_per_window: 16 * MAX_MESSAGE_BYTES,
            rate_window: Duration::from_secs(1),
            transport_mode: TransportPrivacyMode::ExternalSocks5,
            socks5_proxy: None,
            tor: ManagedTorConfig::default(),
            dial_policy: DialPolicy::DirectAllowed,
            enable_identify: false,
            enable_ping: false,
            enable_mdns: false,
            enable_kad: false,
            kad_bootstrap_peers: Vec::new(),
            relay_mode: RelayMode::Off,
            relay_servers: Vec::new(),
            enable_autonat: false,
            enable_dcutr: false,
            max_relayed_connections: 4,
            pq_transport: PqTransportConfig::default(),
            traffic_shaping: TrafficShapingConfig::default(),
        }
    }
}

// A payload is tagged with the exact worker-side connection lease that
// authorized it. An old queued payload stays invalid after re-verification.
struct QueuedProtocolEvent<T> {
    event: T,
    authorization: Option<Arc<PinLease>>,
}

enum Command {
    Dial {
        address: Multiaddr,
        expected: PeerId,
        authorization: Option<Arc<PinLease>>,
    },
    SendMessage {
        owner: RequestOwner,
        id: MessageRequestId,
        peer: PeerId,
        bytes: Vec<u8>,
        authorization: Option<Arc<PinLease>>,
    },
    RespondMessage {
        owner: RequestOwner,
        id: MessageResponseId,
        bytes: Vec<u8>,
    },
    SendSetup {
        owner: RequestOwner,
        id: SetupRequestId,
        peer: PeerId,
        bytes: Vec<u8>,
        authorization: Option<Arc<PinLease>>,
    },
    RespondSetup {
        owner: RequestOwner,
        id: SetupResponseId,
        bytes: Vec<u8>,
    },
    SendFile {
        owner: RequestOwner,
        id: FileRequestId,
        peer: PeerId,
        bytes: Vec<u8>,
        authorization: Option<Arc<PinLease>>,
    },
    RespondFile {
        owner: RequestOwner,
        id: FileResponseId,
        bytes: Vec<u8>,
    },
    SendControl {
        owner: RequestOwner,
        id: ControlRequestId,
        peer: PeerId,
        bytes: Vec<u8>,
        authorization: Option<Arc<PinLease>>,
    },
    RespondControl {
        owner: RequestOwner,
        id: ControlResponseId,
        bytes: Vec<u8>,
    },
    DisconnectAll,
    Shutdown,
}

enum Startup {
    Ready,
    Error(String),
}

fn request_worker_shutdown(sender: tokio_mpsc::Sender<Command>) {
    // `blocking_send` must not run on a Tokio worker thread. A small standard
    // thread lets shutdown wait for queue capacity even when the synchronous
    // controller API is called from an async application runtime.
    if let Ok(shutdown_sender) = thread::Builder::new()
        .name("p2p-network-shutdown".to_owned())
        .spawn(move || {
            let _ = sender.blocking_send(Command::Shutdown);
        })
    {
        let _ = shutdown_sender.join();
    }
}

/// A running direct-connect worker. Dropping it shuts the Swarm down.
pub struct Network {
    commands: tokio_mpsc::Sender<Command>,
    events: tokio_mpsc::Receiver<ConnectionState>,
    message_events: tokio_mpsc::Receiver<QueuedProtocolEvent<MessageEvent>>,
    setup_events: tokio_mpsc::Receiver<QueuedProtocolEvent<SetupEvent>>,
    file_events: tokio_mpsc::Receiver<QueuedProtocolEvent<FileEvent>>,
    control_events: tokio_mpsc::Receiver<QueuedProtocolEvent<ControlEvent>>,
    discovery_events: tokio_mpsc::Receiver<DiscoveryEvent>,
    relay_events: tokio_mpsc::Receiver<RelayEvent>,
    nat_events: tokio_mpsc::Receiver<NatEvent>,
    identify_events: tokio_mpsc::Receiver<IdentifyEvent>,
    tor_events: tokio_mpsc::Receiver<TorEvent>,
    tor_status_rx: Option<watch::Receiver<TorStatus>>,
    state: ConnectionState,
    privacy_status: NetworkPrivacyStatus,
    dial_policy: DialPolicy,
    relay_servers: Vec<Multiaddr>,
    pq_pinned_peers: Option<PqPinRegistry>,
    pending_addresses: HashMap<Multiaddr, PeerId>,
    next_request_id: AtomicU64,
    next_setup_request_id: AtomicU64,
    next_file_request_id: AtomicU64,
    next_control_request_id: AtomicU64,
    worker: Option<thread::JoinHandle<()>>,
    pairwise_commands: HashMap<RequestOwner, tokio_mpsc::Sender<Command>>,
    pairwise_configs: HashMap<RequestOwner, NetworkConfig>,
    pairwise_pins: HashMap<RequestOwner, PqPinRegistry>,
    pairwise_local_peers: HashMap<RequestOwner, PeerId>,
    pairwise_workers: HashMap<RequestOwner, thread::JoinHandle<()>>,
    worker_event_senders: WorkerEventSenders,
}

#[derive(Clone)]
struct WorkerEventSenders {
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
}
