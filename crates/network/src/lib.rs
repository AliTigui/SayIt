//! Direct peer-to-peer networking with zero mandatory infrastructure.
//!
//! A [`Network`] owns a libp2p Swarm on a dedicated Tokio runtime thread. It
//! listens on a local address and dials only addresses the user supplies. No
//! bootstrap nodes, DHT servers, relays, or developer-operated services are
//! configured by default. Direct TCP/SOCKS5/relay connections use Noise and
//! direct QUIC uses libp2p TLS; both authenticate the remote PeerId. The pinned
//! QUIC stack negotiates X25519MLKEM768 for hybrid key exchange, but PeerId
//! authentication remains classical. The caller's identity keypair is reused so
//! the network identity matches the vault.
//!
//! Every accepted connection must first complete a mandatory ML-DSA-65
//! admission exchange (`/p2p-messenger/pq-auth/1`). It proves possession of the
//! certified PQ application key bound to the classical PeerId and withholds all
//! application protocol events until verification succeeds. It is an admission
//! gate, not quantum-resistant PeerId authentication: Noise and libp2p TLS
//! remain classical.
//!
//! Three explicit protocols then share the libp2p connection: message
//! delivery, MLS setup, and encrypted file transfer. All carry
//! application-authenticated opaque bytes; the transport never composes,
//! decrypts, or accepts application state.

#![forbid(unsafe_code)]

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

mod onion_binding;
pub mod pairwise_transport;
mod pending_admission;
mod pq_auth;
mod pq_transport;
mod privacy;
mod protocol;
mod socks5;
mod tor;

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
    pub pq_transport: Option<PqTransportConfig>,
    /// ADR-0019 traffic shaping configuration (batching, jitter, padding).
    pub traffic_shaping: TrafficShapingConfig,
    /// Direct TCP listen address. Ephemeral ports are allowed. In direct mode a
    /// same-port UDP/QUIC listener is also derived; proxy and relay-only modes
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
    // Optional pinned PQ transport mode. When set, every accepted connection
    // must present an ML-DSA-65 `Application` signature from a locally pinned
    // key and complete an authenticated ML-KEM-768 exchange. QUIC and relay
    // paths are disabled in this mode so no classical-only transport remains.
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
            pq_transport: None,
            traffic_shaping: TrafficShapingConfig::default(),
        }
    }
}

enum Command {
    Dial {
        address: Multiaddr,
        expected: PeerId,
    },
    SendMessage {
        owner: RequestOwner,
        id: MessageRequestId,
        peer: PeerId,
        bytes: Vec<u8>,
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
    message_events: tokio_mpsc::Receiver<MessageEvent>,
    setup_events: tokio_mpsc::Receiver<SetupEvent>,
    file_events: tokio_mpsc::Receiver<FileEvent>,
    control_events: tokio_mpsc::Receiver<ControlEvent>,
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
    pq_pinned_peers: Option<BTreeSet<PeerId>>,
    pending_addresses: HashMap<Multiaddr, PeerId>,
    next_request_id: AtomicU64,
    next_setup_request_id: AtomicU64,
    next_file_request_id: AtomicU64,
    next_control_request_id: AtomicU64,
    worker: Option<thread::JoinHandle<()>>,
    pairwise_commands: HashMap<RequestOwner, tokio_mpsc::Sender<Command>>,
    pairwise_configs: HashMap<RequestOwner, NetworkConfig>,
    pairwise_local_peers: HashMap<RequestOwner, PeerId>,
    pairwise_workers: HashMap<RequestOwner, thread::JoinHandle<()>>,
    worker_event_senders: WorkerEventSenders,
}

#[derive(Clone)]
struct WorkerEventSenders {
    events: tokio_mpsc::Sender<ConnectionState>,
    message_events: tokio_mpsc::Sender<MessageEvent>,
    setup_events: tokio_mpsc::Sender<SetupEvent>,
    file_events: tokio_mpsc::Sender<FileEvent>,
    control_events: tokio_mpsc::Sender<ControlEvent>,
    discovery_events: tokio_mpsc::Sender<DiscoveryEvent>,
    relay_events: tokio_mpsc::Sender<RelayEvent>,
    nat_events: tokio_mpsc::Sender<NatEvent>,
    identify_events: tokio_mpsc::Sender<IdentifyEvent>,
    tor_events: tokio_mpsc::Sender<TorEvent>,
}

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
    pub fn start(identity: &Identity, config: NetworkConfig) -> Result<Self, NetworkError> {
        validate_config(&config)?;
        let privacy_status = privacy_status_from_config(&config);
        let dial_policy = config.dial_policy;
        let relay_servers = config.relay_servers.clone();
        let pq_pinned_peers = config
            .pq_transport
            .as_ref()
            .map(|pq| pq.application_keys.keys().copied().collect::<BTreeSet<_>>());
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
                pq_pinned_peers,
                pending_addresses: HashMap::new(),
                next_request_id: AtomicU64::new(1),
                next_setup_request_id: AtomicU64::new(1),
                next_file_request_id: AtomicU64::new(1),
                next_control_request_id: AtomicU64::new(1),
                worker: Some(worker),
                pairwise_commands: HashMap::new(),
                pairwise_configs: HashMap::new(),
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
        let worker = thread::Builder::new()
            .name("p2p-network-pairwise".to_owned())
            .spawn(move || {
                run_worker(
                    keypair,
                    identity,
                    config_clone,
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
                .pairwise_configs
                .get(&owner)
                .and_then(|config| config.pq_transport.as_ref())
                .is_some_and(|pq| !pq.application_keys.contains_key(&expected)),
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
        }) {
            self.pending_addresses.remove(&address);
            return Err(NetworkError::Dial(error.to_string()));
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

    /// Drain one pending message-protocol event.
    pub fn poll_message_event(&mut self) -> Option<MessageEvent> {
        match self.message_events.try_recv() {
            Ok(event) => Some(event),
            Err(tokio_mpsc::error::TryRecvError::Empty)
            | Err(tokio_mpsc::error::TryRecvError::Disconnected) => None,
        }
    }

    /// Drain one pending MLS setup-protocol event.
    pub fn poll_setup_event(&mut self) -> Option<SetupEvent> {
        match self.setup_events.try_recv() {
            Ok(event) => Some(event),
            Err(tokio_mpsc::error::TryRecvError::Empty)
            | Err(tokio_mpsc::error::TryRecvError::Disconnected) => None,
        }
    }

    /// Drain one pending file-protocol event.
    pub fn poll_file_event(&mut self) -> Option<FileEvent> {
        match self.file_events.try_recv() {
            Ok(event) => Some(event),
            Err(tokio_mpsc::error::TryRecvError::Empty)
            | Err(tokio_mpsc::error::TryRecvError::Disconnected) => None,
        }
    }

    /// Drain one pending control-protocol event.
    pub fn poll_control_event(&mut self) -> Option<ControlEvent> {
        match self.control_events.try_recv() {
            Ok(event) => Some(event),
            Err(tokio_mpsc::error::TryRecvError::Empty)
            | Err(tokio_mpsc::error::TryRecvError::Disconnected) => None,
        }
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
            Ok(state) => {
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

/// Derive a QUIC listener from the configured direct TCP listener. A listener
/// explicitly configured as `/quic-v1` is left alone; a TCP listener becomes a
/// UDP listener with the same port. This is address derivation only and does not
/// make the configured peer an authority on any cryptographic identity.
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
    if let Some(pq) = &config.pq_transport {
        if pq.application_keys.is_empty() {
            return Err(NetworkError::InvalidConfig(
                "pinned PQ transport requires at least one local ML-DSA-65 application key"
                    .to_owned(),
            ));
        }
        if config.relay_mode != RelayMode::Off
            || !config.relay_servers.is_empty()
            || config.dial_policy == DialPolicy::RelayOnly
        {
            return Err(NetworkError::InvalidConfig(
                "pinned PQ transport does not support relay paths; disable relay mode and relay-only routing"
                    .to_owned(),
            ));
        }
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

#[allow(clippy::too_many_arguments)]
fn run_worker(
    keypair: libp2p::identity::Keypair,
    identity: Identity,
    config: NetworkConfig,
    mut commands: tokio_mpsc::Receiver<Command>,
    events: tokio_mpsc::Sender<ConnectionState>,
    message_events: tokio_mpsc::Sender<MessageEvent>,
    setup_events: tokio_mpsc::Sender<SetupEvent>,
    file_events: tokio_mpsc::Sender<FileEvent>,
    control_events: tokio_mpsc::Sender<ControlEvent>,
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
            if config.pq_transport.is_none()
                && let Some(quic_addr) = quic_listen_addr(&config.listen_addr)
                && let Err(error) = swarm.listen_on(quic_addr)
            {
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
                            for action in pq.handle_event(event, local_peer_id, unix_time_seconds()) {
                                match action {
                                    pq_auth::Action::Respond { channel, bytes } => {
                                        let _ = swarm.behaviour_mut().pq_auth.send_response(channel, bytes);
                                    }
                                    pq_auth::Action::Authenticated {
                                        connection_id,
                                        peer,
                                    } => {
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
                            if !pq.can_receive(event_connection) {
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
                            if !pq.can_receive(event_connection) {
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
                            );
                        }
                        SwarmEvent::Behaviour(BehaviourEvent::Setup(event)) => {
                            let (event_peer, event_connection) = application_event_connection(&event);
                            if !pq.can_receive(event_connection) {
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
                            );
                        }
                        SwarmEvent::Behaviour(BehaviourEvent::Files(event)) => {
                            let (event_peer, event_connection) = application_event_connection(&event);
                            if !pq.can_receive(event_connection) {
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
                            );
                        }
                        SwarmEvent::Behaviour(BehaviourEvent::Control(event)) => {
                            let (event_peer, event_connection) = application_event_connection(&event);
                            if !pq.can_receive(event_connection) {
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
                command = commands.recv() => {
                    match command {
                        Some(Command::Dial { address, expected }) => {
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
                        Some(Command::SendMessage { owner, id, peer, bytes }) => {
                            if !connected.contains(&peer) {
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
                                    if swarm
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
                        Some(Command::SendSetup { owner, id, peer, bytes }) => {
                            if !connected.contains(&peer) {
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
                                    if swarm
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
                        Some(Command::SendFile { owner, id, peer, bytes }) => {
                            if !connected.contains(&peer) {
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
                                    if swarm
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
                        Some(Command::SendControl { owner, id, peer, bytes }) => {
                            if !connected.contains(&peer) {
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
                                    if swarm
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

fn build_swarm(
    keypair: &libp2p::identity::Keypair,
    identity: &Identity,
    config: &NetworkConfig,
    discovery_events: &tokio_mpsc::Sender<DiscoveryEvent>,
    tor_parts: Option<tor::runtime::TorTransportParts>,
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

    // Direct TCP/QUIC transports are constructed only inside the explicit
    // direct route below. Managed Tor and external SOCKS5 never instantiate a
    // direct transport object, so no construction-time or retry path can reuse
    // one after a privacy-mode selection.
    let transport: libp2p::core::transport::Boxed<(PeerId, StreamMuxerBox)> =
        if config.transport_mode.is_managed_tor() {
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
            )?
        } else if config.transport_mode.uses_external_socks5() {
            // Fail closed on a missing proxy in `validate_config`; never build
            // a direct TCP fallback transport in external SOCKS5 route mode.
            let proxy = config
                .socks5_proxy
                .ok_or_else(|| "external SOCKS5 route requires a proxy address".to_owned())?;
            if let Some(pq_config) = config.pq_transport.clone() {
                let security = PqNoiseConfig::new(keypair, identity.clone(), pq_config)?;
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
                let noise_proxy =
                    libp2p::noise::Config::new(keypair).map_err(|error| error.to_string())?;
                PerIpPendingTransport::new(
                    socks5::Socks5OnlyTransport::new(proxy)
                        .upgrade(libp2p::core::upgrade::Version::V1Lazy)
                        .authenticate(noise_proxy)
                        .multiplex(libp2p::yamux::Config::default())
                        .map(|(peer, connection), _| (peer, StreamMuxerBox::new(connection))),
                    config.max_connections_per_ip,
                )
                .boxed()
            }
        } else {
            // The standard builder applies libp2p's connection limits only after
            // the transport emits an inbound connection. Wrap direct transports so
            // one source IP cannot occupy the whole pre-authentication budget with
            // stalled sockets before authentication. Default QUIC uses the pinned
            // libp2p-tls stack with X25519MLKEM768, but its PeerId authentication
            // remains classical; pinned PQ mode omits QUIC.
            if let Some(pq_config) = config.pq_transport.clone() {
                let security = PqNoiseConfig::new(keypair, identity.clone(), pq_config)?;
                PerIpPendingTransport::new(
                    libp2p::tcp::tokio::Transport::new(Default::default())
                        .upgrade(libp2p::core::upgrade::Version::V1Lazy)
                        .authenticate(security)
                        .multiplex(libp2p::yamux::Config::default())
                        .map(|(peer, connection), _| (peer, StreamMuxerBox::new(connection))),
                    config.max_connections_per_ip,
                )
                .boxed()
            } else {
                let noise_direct =
                    libp2p::noise::Config::new(keypair).map_err(|error| error.to_string())?;
                let tcp_transport = libp2p::tcp::tokio::Transport::new(Default::default())
                    .upgrade(libp2p::core::upgrade::Version::V1Lazy)
                    .authenticate(noise_direct)
                    .multiplex(libp2p::yamux::Config::default())
                    .map(|(peer, connection), _| (peer, StreamMuxerBox::new(connection)));
                let quic_transport =
                    libp2p::quic::tokio::Transport::new(libp2p::quic::Config::new(keypair))
                        .map(|(peer, connection), _| (peer, StreamMuxerBox::new(connection)));
                PerIpPendingTransport::new(
                    libp2p::core::transport::OrTransport::new(tcp_transport, quic_transport).map(
                        |connection, _| match connection {
                            libp2p::futures::future::Either::Left(connection)
                            | libp2p::futures::future::Either::Right(connection) => connection,
                        },
                    ),
                    config.max_connections_per_ip,
                )
                .boxed()
            }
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

    let swarm = if config.pq_transport.is_some() || config.transport_mode.is_managed_tor() {
        // Pinned PQ and managed-Tor modes deliberately omit the relay transport. Validation
        // rejects relay configuration in this mode, so no classical-only path
        // is constructed.
        SwarmBuilder::with_existing_identity(keypair.clone())
            .with_tokio()
            .with_other_transport(move |_| transport)
            .map_err(|never| -> String { match never {} })?
            .with_behaviour(|key| make_behaviour(key, None))
            .map_err(|never| -> String { match never {} })?
            .with_swarm_config(std::convert::identity)
            .with_connection_timeout(connection_timeout)
            .build()
    } else {
        // The relay transport is present so client behaviour can be opted in.
        // With the behaviour toggled off it never dials or listens on a relay.
        SwarmBuilder::with_existing_identity(keypair.clone())
            .with_tokio()
            .with_other_transport(move |_| transport)
            .map_err(|never| -> String { match never {} })?
            .with_relay_client(libp2p::noise::Config::new, libp2p::yamux::Config::default)
            .map_err(|error| error.to_string())?
            .with_behaviour(|key, relay_client| make_behaviour(key, Some(relay_client)))
            .map_err(|never| -> String { match never {} })?
            .with_swarm_config(std::convert::identity)
            .with_connection_timeout(connection_timeout)
            .build()
    };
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
    events: &tokio_mpsc::Sender<MessageEvent>,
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
                emit_message(
                    events,
                    MessageEvent::RequestReceived {
                        response_id,
                        peer,
                        bytes: request,
                    },
                );
            }
            request_response::Message::Response {
                request_id,
                response,
            } => {
                if let Some(id) = outbound_by_swarm.remove(&(owner, request_id)) {
                    outbound_ids.remove(&(owner, id));
                    emit_message(
                        events,
                        MessageEvent::ResponseReceived {
                            request_id: id,
                            peer,
                            bytes: response,
                        },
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
    events: &tokio_mpsc::Sender<SetupEvent>,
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
                emit_setup(
                    events,
                    SetupEvent::RequestReceived {
                        response_id,
                        peer,
                        bytes: request,
                    },
                );
            }
            request_response::Message::Response {
                request_id,
                response,
            } => {
                if let Some(id) = outbound_by_swarm.remove(&(owner, request_id)) {
                    outbound_ids.remove(&(owner, id));
                    emit_setup(
                        events,
                        SetupEvent::ResponseReceived {
                            request_id: id,
                            peer,
                            bytes: response,
                        },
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
    events: &tokio_mpsc::Sender<FileEvent>,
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
    events: &tokio_mpsc::Sender<FileEvent>,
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
                emit_file(
                    events,
                    FileEvent::RequestReceived {
                        response_id,
                        peer,
                        bytes: request,
                    },
                );
            }
            request_response::Message::Response {
                request_id,
                response,
            } => {
                if let Some(id) = outbound_by_swarm.remove(&(owner, request_id)) {
                    outbound_ids.remove(&(owner, id));
                    emit_file(
                        events,
                        FileEvent::ResponseReceived {
                            request_id: id,
                            peer,
                            bytes: response,
                        },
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
    events: &tokio_mpsc::Sender<ControlEvent>,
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
                emit_control(
                    events,
                    ControlEvent::RequestReceived {
                        response_id,
                        peer,
                        bytes: request,
                    },
                );
            }
            request_response::Message::Response {
                request_id,
                response,
            } => {
                if let Some(id) = outbound_by_swarm.remove(&(owner, request_id)) {
                    outbound_ids.remove(&(owner, id));
                    emit_control(
                        events,
                        ControlEvent::ResponseReceived {
                            request_id: id,
                            peer,
                            bytes: response,
                        },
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

fn emit_message(events: &tokio_mpsc::Sender<MessageEvent>, event: MessageEvent) {
    // Dropping a stale projection is safe; the GUI or application can poll for
    // the latest protocol state. No message bytes are logged here.
    let _ = events.try_send(event);
}

fn emit_setup(events: &tokio_mpsc::Sender<SetupEvent>, event: SetupEvent) {
    // Dropping a stale projection is safe; setup requests are retried by the
    // application, which polls for the latest protocol state. No KeyPackage,
    // Welcome, or signature bytes are logged here.
    let _ = events.try_send(event);
}

fn emit_file(events: &tokio_mpsc::Sender<FileEvent>, event: FileEvent) {
    // Dropping a stale file projection is safe; transfer state is driven by
    // authenticated frames and local acknowledgements, not by queue pressure.
    // No file bytes or content keys are logged here.
    let _ = events.try_send(event);
}

fn emit_control(events: &tokio_mpsc::Sender<ControlEvent>, event: ControlEvent) {
    // Control frames are opaque and never written to logs by the worker.
    let _ = events.try_send(event);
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

fn error_chain_messages(error: &(dyn std::error::Error + 'static)) -> Vec<String> {
    let mut parts = Vec::new();
    let mut current = Some(error);
    while let Some(cause) = current {
        let message = cause.to_string();
        if !message.is_empty() {
            parts.push(message);
        }
        current = cause.source();
    }
    parts
}

fn pinned_pq_reason(parts: &[String]) -> Option<String> {
    parts
        .iter()
        .find(|part| {
            part.contains("no pinned")
                || part.contains("PQ authentication")
                || part.contains("invalid PQ transport")
        })
        .cloned()
}

fn incoming_error_reason(error: &libp2p::swarm::ListenError) -> String {
    if let libp2p::swarm::ListenError::Denied { cause } = error
        && let Some(exceeded) = cause.downcast_ref::<libp2p::connection_limits::Exceeded>()
    {
        return truncate_reason(&exceeded.to_string());
    }
    if let libp2p::swarm::ListenError::Transport(error) = error {
        let parts = error_chain_messages(error);
        if let Some(pq_reason) = pinned_pq_reason(&parts) {
            return truncate_reason(&format!("PQ transport rejected: {pq_reason}"));
        }
        if !parts.is_empty() {
            return truncate_reason(&parts.join(": "));
        }
    }
    truncate_reason(&error.to_string())
}

fn dial_error_reason(error: &libp2p::swarm::DialError) -> String {
    if let libp2p::swarm::DialError::Transport(errors) = error {
        let parts: Vec<String> = errors
            .iter()
            .flat_map(|(_, error)| error_chain_messages(error))
            .collect();
        if let Some(pq_reason) = pinned_pq_reason(&parts) {
            return truncate_reason(&format!("PQ transport rejected: {pq_reason}"));
        }
        if !parts.is_empty() {
            return truncate_reason(&parts.join(": "));
        }
    }
    truncate_reason(&error.to_string())
}

#[cfg(test)]
mod tests {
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
        let result = build_swarm(&keypair, &identity, &config, &tx, None);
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
        let onion = format!(
            "/onion3/25njqamcweflpvkl73j4szahhihoc4xt3ktcgjnpaingr5yhkenl5sid:443/p2p/{peer}"
        );
        let direct = format!("/ip4/127.0.0.1/tcp/4001/p2p/{peer}");

        assert!(Network::parse_address_for_mode(&onion, TransportPrivacyMode::ManagedTor).is_ok());
        assert!(
            Network::parse_address_for_mode(&onion, TransportPrivacyMode::ExternalSocks5).is_err()
        );
        assert!(Network::parse_address_for_mode(&onion, TransportPrivacyMode::Direct).is_err());
        assert!(
            Network::parse_address_for_mode(&direct, TransportPrivacyMode::ManagedTor).is_err()
        );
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
        let peer =
            libp2p::identity::Keypair::from_protobuf_encoding(&identity.export_keypair_bytes())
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
                    Multiaddr::from_str("/ip4/127.0.0.1/tcp/4001")
                        .expect("address without peer id")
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
        assert!(
            validate_config(&NetworkConfig {
                relay_mode: RelayMode::Client,
                relay_servers: vec![direct],
                ..NetworkConfig::direct()
            })
            .is_ok()
        );
        assert!(
            validate_config(&NetworkConfig {
                relay_mode: RelayMode::Server,
                ..NetworkConfig::direct()
            })
            .is_ok()
        );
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
        let relay =
            Multiaddr::from_str(&format!("/ip4/127.0.0.1/tcp/4001/p2p/{peer}")).expect("relay");

        assert!(validate_config(&relay_only_config(relay.clone())).is_ok());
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
            validate_relayed_peer_address(&circuit, std::slice::from_ref(&relay))
                .expect("destination"),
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
        assert!(
            validate_relayed_peer_address(&extra_suffix, std::slice::from_ref(&relay)).is_err()
        );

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
            Ok(Command::Dial { address, expected }) => {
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
        let peer_id =
            libp2p::identity::Keypair::from_protobuf_encoding(&peer.export_keypair_bytes())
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
        let event = received.try_recv().expect("failed event");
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
        let second_relationship =
            PairwiseRelationshipId::generate().expect("second relationship id");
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
            relationship_id: PairwiseRelationshipId::from_bytes(&[7u8; 16])
                .expect("relationship id"),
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
            relationship_id: PairwiseRelationshipId::from_bytes(&[11u8; 16])
                .expect("relationship id"),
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
            relationship_id: PairwiseRelationshipId::from_bytes(&[9u8; 16])
                .expect("relationship id"),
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
}
