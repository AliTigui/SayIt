// Direct peer-to-peer networking with zero mandatory infrastructure.
//
// A [`Network`] owns a libp2p Swarm on a dedicated Tokio runtime thread. It
// listens on a local address and dials only addresses the user supplies. No
// bootstrap nodes, DHT servers, relays, or developer-operated services are
// configured by default. Direct TCP/SOCKS5/relay connections use Noise and
// direct QUIC uses libp2p TLS; both authenticate the remote PeerId. The pinned
// QUIC stack negotiates X25519MLKEM768 for hybrid key exchange, but PeerId
// authentication remains classical. The caller's identity keypair is reused so
// the network identity matches the vault.
//
// Every accepted connection must first complete a mandatory ML-DSA-65
// admission exchange (`/p2p-messenger/pq-auth/1`). It proves possession of the
// certified PQ application key bound to the classical PeerId and withholds all
// application protocol events until verification succeeds. It is an admission
// gate, not quantum-resistant PeerId authentication: Noise and libp2p TLS
// remain classical.
//
// Three explicit protocols then share the libp2p connection: message
// delivery, MLS setup, and encrypted file transfer. All carry
// application-authenticated opaque bytes; the transport never composes,
// decrypts, or accepts application state.

use std::collections::{BTreeSet, HashMap, HashSet, VecDeque};

use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr};

use std::num::NonZeroU32;

use std::str::FromStr;

use std::sync::atomic::{AtomicU64, Ordering};

use std::sync::mpsc;

use std::thread;

use std::time::{Duration, Instant};

use libp2p::connection_limits::{
    Behaviour as ConnectionLimitBehaviour, ConnectionLimits as Libp2pConnectionLimits,
};

use libp2p::core::muxing::StreamMuxerBox;

use libp2p::core::transport::Transport;

use libp2p::futures::StreamExt;

use libp2p::multiaddr::Protocol;

use libp2p::swarm::behaviour::toggle::Toggle;

use libp2p::swarm::{ConnectionId, NetworkBehaviour, SwarmEvent};

use libp2p::{
    Multiaddr, PeerId, Swarm, SwarmBuilder, autonat, dcutr, identify, kad, mdns, ping, relay,
};

use libp2p_request_response as request_response;

use libp2p_request_response::{
    InboundRequestId, OutboundRequestId, ProtocolSupport, ResponseChannel,
};

use p2p_identity::{Identity, PairwiseRelationshipId, unix_time_seconds};

use thiserror::Error;

use tokio::sync::mpsc as tokio_mpsc;

use tokio::sync::watch;

use pending_admission::PerIpPendingTransport;

use pq_transport::PqNoiseConfig;

pub use pairwise_transport::PairwiseTransportKeypair;

pub use pq_transport::PqTransportConfig;

pub use tor::transport::TrafficShapingConfig;

pub use tor::{
    ManagedOnionServiceConfig, ManagedPtTransport, ManagedTorConfig, OnionIdentityLifecycle,
    TorBridgeMode, TorEvent, TorStatus, hsid_from_onion_address, pairwise_service_nickname,
};

pub use privacy::{
    DialPolicy, DiscoveryEvent, DiscoverySource, IdentifyEvent, NatEvent, NetworkPrivacyStatus,
    RelayEvent, RelayMode, TransportPrivacyMode,
};

pub use protocol::{
    CONTROL_PROTOCOL, FILE_PROTOCOL, LEGACY_MLS_SETUP_PROTOCOL, MAX_MESSAGE_BYTES,
    MESSAGE_PROTOCOL, MLS_SETUP_PROTOCOL, MessageCodec, ONION_BINDING_PROTOCOL, PQ_AUTH_PROTOCOL,
};

/// Onion-binding round trips may exceed the short direct-connection timeout.
/// This remains a bounded request/response deadline; it is not a readiness or
/// reachability claim.
const ONION_BINDING_TIMEOUT: Duration = Duration::from_secs(60);

// The derive emits an `unreachable!()` arm for event variants that cannot occur
// with the selected behaviour set. Keep the lint allowance module-local so it
// covers the generated impls without hiding unreachable code in the rest of the
// network crate.

mod behaviour {
    #![allow(unreachable_code)]

    use super::*;

    /// Combined libp2p behaviour. The four application protocols are always
    /// present; discovery, identify, NAT, and relay behaviours are wrapped in
    /// `Toggle` and disabled unless the local user explicitly opts in at
    /// `Network::start`.
    #[derive(NetworkBehaviour)]
    pub(super) struct Behaviour {
        /// Mandatory PQ admission protocol. It is always present, never
        /// toggled, and must complete before application events are delivered.
        pub(super) pq_auth: request_response::Behaviour<MessageCodec>,
        /// Managed-Tor-only onion binding proof, presented after PQ admission.
        pub(super) onion_binding: request_response::Behaviour<MessageCodec>,
        pub(super) messages: request_response::Behaviour<MessageCodec>,
        pub(super) setup: request_response::Behaviour<MessageCodec>,
        pub(super) files: request_response::Behaviour<MessageCodec>,
        pub(super) control: request_response::Behaviour<MessageCodec>,
        pub(super) identify: Toggle<identify::Behaviour>,
        pub(super) ping: Toggle<ping::Behaviour>,
        pub(super) mdns: Toggle<mdns::tokio::Behaviour>,
        pub(super) kad: Toggle<kad::Behaviour<kad::store::MemoryStore>>,
        pub(super) relay_client: Toggle<relay::client::Behaviour>,
        pub(super) relay_server: Toggle<relay::Behaviour>,
        pub(super) autonat: Toggle<autonat::v1::Behaviour>,
        pub(super) dcutr: Toggle<dcutr::Behaviour>,
        // Enforces socket admission limits before transport authentication. The
        // established-connection counters below remain authoritative for
        // per-peer/per-IP policy and relayed-path accounting.
        pub(super) connection_limits: ConnectionLimitBehaviour,
    }
}

use behaviour::{Behaviour, BehaviourEvent};

/// Errors from the direct-connect network layer.
#[derive(Debug, Error)]
pub enum NetworkError {
    #[error("network runtime failed to start: {0}")]
    Runtime(String),
    #[error("libp2p transport setup failed: {0}")]
    Transport(String),
    #[error("invalid peer address: {0}")]
    InvalidAddress(String),
    #[error("invalid network configuration: {0}")]
    InvalidConfig(String),
    #[error("pairwise transport credential is invalid: {0}")]
    InvalidPairwiseTransport(String),
    #[error("pairwise transport credential is revoked")]
    PairwiseTransportRevoked,
    #[error("pairwise transport credential is superseded or downgraded")]
    PairwiseTransportDowngrade,
    #[error("network worker is not running")]
    Stopped,
    #[error("dial request could not be queued: {0}")]
    Dial(String),
    #[error("address is already queued for dialing")]
    DuplicateAddress,
    #[error("message bytes cannot be empty")]
    EmptyMessage,
    #[error("message bytes exceed {max} bytes")]
    MessageTooLarge { max: usize },
    #[error("unknown message response identifier")]
    UnknownResponse,
    #[error("message request could not be queued: {0}")]
    Message(String),
    #[error("file request could not be queued: {0}")]
    File(String),
    #[error("control request could not be queued: {0}")]
    Control(String),
    #[error("file transfer over a relay is disabled by policy")]
    FileOverRelay,
}

/// Shared, static reason for the conservative file-over-relay policy. It is a
/// metadata/policy choice, not a claim that a relay sees file keys or plaintext.
const FILE_RELAY_POLICY_REASON: &str = "file transfer over a relay is disabled by policy";

/// Observed connection state. Every variant comes from a real Swarm event.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ConnectionState {
    /// The worker has not reported anything yet.
    Unknown,
    /// The runtime is being created.
    Starting,
    /// One or more listeners are live; no peers connected yet.
    Listening { addresses: Vec<Multiaddr> },
    /// An outbound dial is in progress.
    Connecting { peer: PeerId },
    /// At least one classically authenticated connection has also completed
    /// the mandatory ML-DSA-65 admission exchange.
    Connected { peers: Vec<PeerId> },
    /// The last known peer disconnected and none remain.
    Disconnected { peer: PeerId },
    /// A transport or dial failure occurred. `peer` is present when the Swarm
    /// could attribute the failure to an expected PeerId.
    Failed {
        peer: Option<PeerId>,
        reason: String,
    },
}

impl ConnectionState {
    /// Number of currently connected peers, from the last observed event.
    pub fn connected_count(&self) -> usize {
        match self {
            Self::Connected { peers } => peers.len(),
            _ => 0,
        }
    }

    /// Honest, user-facing text. It never says "connected" unless the Swarm
    /// reported a live authenticated connection.
    pub fn description(&self) -> String {
        match self {
            Self::Unknown => "Unknown".to_owned(),
            Self::Starting => "Starting".to_owned(),
            Self::Listening { .. } => "Listening (no peers connected)".to_owned(),
            Self::Connecting { peer } => format!("Connecting to {}", short_peer(peer)),
            Self::Connected { peers } => format!("Connected ({})", peers.len()),
            Self::Disconnected { peer } => format!("Disconnected from {}", short_peer(peer)),
            Self::Failed { reason, .. } => format!("Failed: {reason}"),
        }
    }

    fn listen_addresses(&self) -> Vec<Multiaddr> {
        match self {
            Self::Listening { addresses } => addresses.clone(),
            _ => Vec::new(),
        }
    }
}

fn short_peer(peer: &PeerId) -> String {
    let text = peer.to_string();
    text.chars().take(12).collect()
}

/// Upper bound on observations waiting for PQ admission. Optional behaviours
/// can emit from many peers before any admission completes; the queue is a
/// bounded projection, not a buffer of transport payloads.
const MAX_PENDING_OBSERVATIONS: usize = 64;

/// A peer-scoped optional observation that is withheld until the peer has
/// completed PQ admission. The underlying libp2p behaviour may still exchange
/// protocol bytes before admission; only application-visible state is gated.
#[derive(Debug, Clone)]
enum PendingObservation {
    Identify(IdentifyEvent),
    Discovery(DiscoveryEvent),
    Relay(RelayEvent),
    Nat(NatEvent),
    Listening {
        peer: PeerId,
        addresses: Vec<Multiaddr>,
    },
    RelayedConnectionsChanged {
        connection_id: ConnectionId,
        count: usize,
    },
}

impl PendingObservation {
    fn peer(&self) -> Option<PeerId> {
        match self {
            Self::Identify(IdentifyEvent::Identified { peer, .. })
            | Self::Identify(IdentifyEvent::Failed { peer, .. })
            | Self::Discovery(DiscoveryEvent::Discovered { peer, .. })
            | Self::Discovery(DiscoveryEvent::Expired { peer, .. })
            | Self::Relay(RelayEvent::ReservationAccepted { relay: peer })
            | Self::Relay(RelayEvent::OutboundCircuitEstablished { relay: peer })
            | Self::Relay(RelayEvent::InboundCircuitEstablished { source: peer })
            | Self::Relay(RelayEvent::ServerReservationAccepted { source: peer })
            | Self::Relay(RelayEvent::ServerCircuitAccepted { source: peer, .. })
            | Self::Nat(NatEvent::HolePunch { peer, .. })
            | Self::Listening { peer, .. } => Some(*peer),
            Self::Discovery(_) | Self::Relay(_) | Self::Nat(_) => None,
            Self::RelayedConnectionsChanged { .. } => None,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
enum IpKey {
    V4(Ipv4Addr),
    V6(Ipv6Addr),
}

fn ip_key(address: &Multiaddr) -> Option<IpKey> {
    address.iter().find_map(|protocol| match protocol {
        Protocol::Ip4(ip) => Some(IpKey::V4(ip)),
        Protocol::Ip6(ip) => Some(IpKey::V6(ip)),
        _ => None,
    })
}

/// Admission counters for established connections. They are checked at the
/// authenticated `ConnectionEstablished` event; raw pre-authentication sockets
/// are bounded by [`TransportLimits`] and `PerIpPendingTransport`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct ConnectionLimits {
    max_total: usize,
    max_per_peer: usize,
    max_per_ip: usize,
}

impl ConnectionLimits {
    fn from_config(config: &NetworkConfig) -> Self {
        Self {
            max_total: config.max_total_connections,
            max_per_peer: config.max_connections_per_peer,
            max_per_ip: config.max_connections_per_ip,
        }
    }

    fn exceeded(&self, total: usize, peer: usize, ip: Option<usize>) -> bool {
        total > self.max_total
            || peer > self.max_per_peer
            || ip.is_some_and(|count| count > self.max_per_ip)
    }
}

/// Explicit libp2p pending-socket limits enforced before transport authentication.
/// `PerIpPendingTransport` adds a per-source-IP pre-auth cap; the worker-side
/// [`ConnectionLimits`] owns established per-IP and relayed-path policy.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct TransportLimits {
    max_pending_incoming: u32,
    max_pending_outgoing: u32,
    max_established_total: u32,
    max_established_per_peer: u32,
}

impl TransportLimits {
    fn from_config(config: &NetworkConfig) -> Result<Self, String> {
        let u32_value = |value: usize, name: &str| {
            u32::try_from(value).map_err(|_| format!("{name} exceeds the libp2p u32 limit"))
        };
        Ok(Self {
            max_pending_incoming: config.max_pending_incoming_connections,
            max_pending_outgoing: config.max_pending_outgoing_connections,
            max_established_total: u32_value(
                config.max_total_connections,
                "max_total_connections",
            )?,
            max_established_per_peer: u32_value(
                config.max_connections_per_peer,
                "max_connections_per_peer",
            )?,
        })
    }

    fn libp2p(self) -> Libp2pConnectionLimits {
        Libp2pConnectionLimits::default()
            .with_max_pending_incoming(Some(self.max_pending_incoming))
            .with_max_pending_outgoing(Some(self.max_pending_outgoing))
            .with_max_established(Some(self.max_established_total))
            .with_max_established_per_peer(Some(self.max_established_per_peer))
    }
}

/// Inbound application protocol family used for fair-share rate limiting.
/// Each family gets a reserved sliding window inside the aggregate per-peer
/// budget, so one saturated protocol cannot consume another protocol's share.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
enum RequestProtocol {
    Message,
    Setup,
    File,
    Control,
}

impl RequestProtocol {
    const ALL: [Self; 4] = [Self::Message, Self::Setup, Self::File, Self::Control];
}

/// Sliding-window budget for inbound application requests. It counts opaque
/// request bytes before the application decodes them; responses and transport
/// handshake bytes are not counted. An aggregate per-peer window remains the
/// hard ceiling, with a derived per-protocol reservation inside it.
#[derive(Debug)]
struct RateLimiter {
    window: Duration,
    max_bytes: usize,
    max_requests: u32,
    max_protocol_bytes: usize,
    max_protocol_requests: u32,
    entries: HashMap<PeerId, VecDeque<(Instant, usize)>>,
    protocol_entries: HashMap<(PeerId, RequestProtocol), VecDeque<(Instant, usize)>>,
}

impl RateLimiter {
    fn new(config: &NetworkConfig) -> Self {
        let protocol_count = RequestProtocol::ALL.len();
        let protocol_count_u32 = protocol_count as u32;
        let max_protocol_requests = if config.max_requests_per_peer_per_window == 0 {
            0
        } else {
            let requested = config.max_requests_per_peer_per_window;
            // Preserve a small meaningful burst for each protocol even when
            // the aggregate ceiling is below four requests; never let the
            // reservation exceed that ceiling.
            let minimum = requested.min(2);
            requested
                .saturating_add(protocol_count_u32 - 1)
                .saturating_div(protocol_count_u32)
                .max(minimum)
                .min(requested)
        };
        // Keep a full frame available per protocol whenever the configured
        // aggregate ceiling is large enough. Small custom ceilings fall back
        // to the aggregate byte cap; the aggregate window is always enforced.
        let max_protocol_bytes = (config.max_request_bytes_per_peer_per_window / protocol_count)
            .max(MAX_MESSAGE_BYTES)
            .min(config.max_request_bytes_per_peer_per_window);
        Self {
            window: config.rate_window,
            max_bytes: config.max_request_bytes_per_peer_per_window,
            max_requests: config.max_requests_per_peer_per_window,
            max_protocol_bytes,
            max_protocol_requests,
            entries: HashMap::new(),
            protocol_entries: HashMap::new(),
        }
    }

    fn allow(
        &mut self,
        peer: PeerId,
        protocol: RequestProtocol,
        bytes: usize,
        now: Instant,
    ) -> bool {
        // Sweep every expired history, not only the current peer's: otherwise
        // distinct-peer churn could grow either map forever. A peer whose
        // window has fully elapsed has no effect on any current limit, and an
        // empty entry must never remain after `retain`.
        for entry in self.entries.values_mut() {
            entry.retain(|(seen, _)| now.saturating_duration_since(*seen) < self.window);
        }
        for entry in self.protocol_entries.values_mut() {
            entry.retain(|(seen, _)| now.saturating_duration_since(*seen) < self.window);
        }
        self.entries.retain(|_, entry| !entry.is_empty());
        self.protocol_entries.retain(|_, entry| !entry.is_empty());

        let protocol_key = (peer, protocol);
        // Check both windows before recording either one. A rejected request
        // must not consume another protocol's aggregate capacity.
        if !Self::fits(
            self.entries.get(&peer),
            bytes,
            self.max_requests,
            self.max_bytes,
        ) || !Self::fits(
            self.protocol_entries.get(&protocol_key),
            bytes,
            self.max_protocol_requests,
            self.max_protocol_bytes,
        ) {
            return false;
        }
        Self::record(&mut self.entries, peer, bytes, now);
        Self::record(&mut self.protocol_entries, protocol_key, bytes, now);
        true
    }

    fn fits(
        entry: Option<&VecDeque<(Instant, usize)>>,
        bytes: usize,
        max_requests: u32,
        max_bytes: usize,
    ) -> bool {
        let Some(entry) = entry else {
            return max_requests > 0 && bytes <= max_bytes;
        };
        let seen_bytes = entry
            .iter()
            .fold(0usize, |sum, (_, bytes)| sum.saturating_add(*bytes));
        (entry.len() as u32) < max_requests && seen_bytes.saturating_add(bytes) <= max_bytes
    }

    fn record<K: Eq + std::hash::Hash>(
        entries: &mut HashMap<K, VecDeque<(Instant, usize)>>,
        key: K,
        bytes: usize,
        now: Instant,
    ) {
        entries.entry(key).or_default().push_back((now, bytes));
    }
}

/// Local identifier for one outbound message request.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct MessageRequestId(u64);

/// Local identifier for one inbound message request awaiting a response.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct MessageResponseId(u64);

impl std::fmt::Display for MessageRequestId {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "msg-req-{}", self.0)
    }
}

impl std::fmt::Display for MessageResponseId {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "msg-resp-{}", self.0)
    }
}

/// Local identifier for one outbound MLS setup request.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct SetupRequestId(u64);

impl SetupRequestId {
    /// Construct a local transport request identifier. Inbound identifiers are
    /// normally produced by the swarm worker; this supports explicit event
    /// construction in tests and adapters.
    pub fn new(raw: u64) -> Self {
        Self(raw)
    }
}

/// Local identifier for one inbound MLS setup request awaiting a response.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct SetupResponseId(u64);

impl SetupResponseId {
    /// Construct a local transport response identifier. Inbound identifiers
    /// are normally produced by the swarm worker; this supports explicit event
    /// construction in tests and adapters.
    pub fn new(raw: u64) -> Self {
        Self(raw)
    }
}

impl std::fmt::Display for SetupRequestId {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "setup-req-{}", self.0)
    }
}

impl std::fmt::Display for SetupResponseId {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "setup-resp-{}", self.0)
    }
}

/// Local identifier for one outbound file-protocol request. It tracks a
/// transport frame only, never a completed transfer.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct FileRequestId(u64);

/// Local identifier for one inbound file-protocol request awaiting a response.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct FileResponseId(u64);

impl std::fmt::Display for FileRequestId {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "file-req-{}", self.0)
    }
}

impl std::fmt::Display for FileResponseId {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "file-resp-{}", self.0)
    }
}

impl FileResponseId {
    /// Construct an identifier for adversarial tests in downstream crates.
    /// Production identifiers are issued only by the network receive path.
    #[doc(hidden)]
    pub fn for_tests(raw: u64) -> Self {
        Self(raw)
    }
}

/// Local identifier for one outbound control-protocol request.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct ControlRequestId(u64);

/// Local identifier for one inbound control-protocol request awaiting a response.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct ControlResponseId(u64);

impl std::fmt::Display for ControlRequestId {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "ctrl-req-{}", self.0)
    }
}

impl std::fmt::Display for ControlResponseId {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "ctrl-resp-{}", self.0)
    }
}

/// Internal correlation namespace for worker request/response state.
///
/// The default worker uses [`RequestOwner::Global`]. Pairwise workers use a
/// relationship and generation so identical raw request IDs stay isolated.
/// This owner tag is a routing boundary; it does not hide global application
/// credentials or prove route anonymity.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum RequestOwner {
    Global,
    Pairwise {
        relationship_id: PairwiseRelationshipId,
        generation: u64,
    },
}

type RequestKey<Id> = (RequestOwner, Id);

type PendingResponses<Id> =
    HashMap<RequestKey<Id>, (PeerId, InboundRequestId, ResponseChannel<Vec<u8>>)>;

/// Transport observations for the message protocol. These events deliberately
/// do not claim message delivery or application-level acceptance.
#[derive(Clone, PartialEq, Eq)]
pub enum MessageEvent {
    /// The request was handed to the transport-protected libp2p behaviour. This is
    /// not proof that the peer received, accepted, or read it.
    SentToPeer {
        request_id: MessageRequestId,
        peer: PeerId,
    },
    /// A request arrived from an authenticated peer. The application must
    /// decode and verify it before calling [`Network::respond_to_message`].
    RequestReceived {
        response_id: MessageResponseId,
        peer: PeerId,
        bytes: Vec<u8>,
    },
    /// A response arrived for a previously sent request. The application must
    /// verify its contents before changing any delivery state.
    ResponseReceived {
        request_id: MessageRequestId,
        peer: PeerId,
        bytes: Vec<u8>,
    },
    /// A request, response, or scheduled response failed.
    Failed {
        request_id: Option<MessageRequestId>,
        response_id: Option<MessageResponseId>,
        peer: PeerId,
        reason: String,
    },
}

/// Transport observations for the MLS setup protocol. These events carry
/// opaque frames and never claim that a group was created or joined; only the
/// application's verified setup state may make that claim.
#[derive(Clone, PartialEq, Eq)]
pub enum SetupEvent {
    /// A signed setup request was handed to the Noise-protected behaviour.
    SentToPeer {
        request_id: SetupRequestId,
        peer: PeerId,
    },
    /// A setup request arrived. The application must verify its signature and
    /// expected peer before calling [`Network::respond_to_setup`].
    RequestReceived {
        response_id: SetupResponseId,
        peer: PeerId,
        bytes: Vec<u8>,
    },
    /// A response arrived for a previously sent setup request. Its contents
    /// must be verified before changing any conversation state.
    ResponseReceived {
        request_id: SetupRequestId,
        peer: PeerId,
        bytes: Vec<u8>,
    },
    /// A setup request, response, or scheduled response failed.
    Failed {
        request_id: Option<SetupRequestId>,
        response_id: Option<SetupResponseId>,
        peer: PeerId,
        reason: String,
    },
}

/// Transport observations for the encrypted file protocol. These events carry
/// opaque signed frames and never claim a completed, scanned, or safe file.
#[derive(Clone, PartialEq, Eq)]
pub enum FileEvent {
    /// A file frame was handed to the Noise-protected behaviour. This is not
    /// proof of chunk acceptance or transfer completion.
    SentToPeer {
        request_id: FileRequestId,
        peer: PeerId,
    },
    /// A file frame arrived. The application must verify its signature and
    /// expected peer before calling [`Network::respond_to_file`].
    RequestReceived {
        response_id: FileResponseId,
        peer: PeerId,
        bytes: Vec<u8>,
    },
    /// A response arrived for a previously sent file frame. Its contents must
    /// be verified before changing transfer state.
    ResponseReceived {
        request_id: FileRequestId,
        peer: PeerId,
        bytes: Vec<u8>,
    },
    /// A file request, response, or scheduled response failed.
    Failed {
        request_id: Option<FileRequestId>,
        response_id: Option<FileResponseId>,
        peer: PeerId,
        reason: String,
    },
}

/// Transport observations for the versioned control protocol. Control frames
/// are opaque here; the application must define and verify their semantics.
#[derive(Clone, PartialEq, Eq)]
pub enum ControlEvent {
    /// A control request was handed to the Noise-protected behaviour.
    SentToPeer {
        request_id: ControlRequestId,
        peer: PeerId,
    },
    /// A control request arrived from an authenticated peer.
    RequestReceived {
        response_id: ControlResponseId,
        peer: PeerId,
        bytes: Vec<u8>,
    },
    /// A control response arrived for a previously sent request.
    ResponseReceived {
        request_id: ControlRequestId,
        peer: PeerId,
        bytes: Vec<u8>,
    },
    /// A control request, response, or scheduled response failed.
    Failed {
        request_id: Option<ControlRequestId>,
        response_id: Option<ControlResponseId>,
        peer: PeerId,
        reason: String,
    },
}

// Opaque frames are redacted from Debug output. Events may be logged by the
// application, so printing them could leak MLS ciphertext, setup payloads, or
// encrypted file chunks even though the transport itself cannot decrypt them.

impl std::fmt::Debug for MessageEvent {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::SentToPeer { request_id, peer } => f
                .debug_struct("MessageEvent::SentToPeer")
                .field("request_id", request_id)
                .field("peer", peer)
                .finish_non_exhaustive(),
            Self::RequestReceived {
                response_id,
                peer,
                bytes,
            } => f
                .debug_struct("MessageEvent::RequestReceived")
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
                .debug_struct("MessageEvent::ResponseReceived")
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
                .debug_struct("MessageEvent::Failed")
                .field("request_id", request_id)
                .field("response_id", response_id)
                .field("peer", peer)
                .field("reason", reason)
                .finish_non_exhaustive(),
        }
    }
}

impl std::fmt::Debug for SetupEvent {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::SentToPeer { request_id, peer } => f
                .debug_struct("SetupEvent::SentToPeer")
                .field("request_id", request_id)
                .field("peer", peer)
                .finish_non_exhaustive(),
            Self::RequestReceived {
                response_id,
                peer,
                bytes,
            } => f
                .debug_struct("SetupEvent::RequestReceived")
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
                .debug_struct("SetupEvent::ResponseReceived")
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
                .debug_struct("SetupEvent::Failed")
                .field("request_id", request_id)
                .field("response_id", response_id)
                .field("peer", peer)
                .field("reason", reason)
                .finish_non_exhaustive(),
        }
    }
}

impl std::fmt::Debug for FileEvent {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::SentToPeer { request_id, peer } => f
                .debug_struct("FileEvent::SentToPeer")
                .field("request_id", request_id)
                .field("peer", peer)
                .finish_non_exhaustive(),
            Self::RequestReceived {
                response_id,
                peer,
                bytes,
            } => f
                .debug_struct("FileEvent::RequestReceived")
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
                .debug_struct("FileEvent::ResponseReceived")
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
                .debug_struct("FileEvent::Failed")
                .field("request_id", request_id)
                .field("response_id", response_id)
                .field("peer", peer)
                .field("reason", reason)
                .finish_non_exhaustive(),
        }
    }
}
