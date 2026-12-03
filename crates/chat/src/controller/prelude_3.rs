/// How to interpret a transport response for one outbound file frame.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum FileRequestKind {
    Offer {
        peer: PeerId,
        transfer_id: [u8; 16],
        owner: RequestOwner,
        transport_peer: PeerId,
    },
    Chunk {
        peer: PeerId,
        transfer_id: [u8; 16],
        index: u32,
        owner: RequestOwner,
        transport_peer: PeerId,
    },
    Manifest {
        peer: PeerId,
        transfer_id: [u8; 16],
        owner: RequestOwner,
        transport_peer: PeerId,
    },
}

impl FileRequestKind {
    fn peer(self) -> PeerId {
        match self {
            Self::Offer { peer, .. } | Self::Chunk { peer, .. } | Self::Manifest { peer, .. } => {
                peer
            }
        }
    }

    fn route(self) -> (RequestOwner, PeerId) {
        match self {
            Self::Offer {
                owner,
                transport_peer,
                ..
            }
            | Self::Chunk {
                owner,
                transport_peer,
                ..
            }
            | Self::Manifest {
                owner,
                transport_peer,
                ..
            } => (owner, transport_peer),
        }
    }
}

/// In-memory route snapshot used for one file exchange. It contains only the
/// pairwise signer and the attested remote pin; no global identity is copied
/// into the frame path.
struct PairwiseFileRoute {
    owner: RequestOwner,
    transport_peer: PeerId,
    local_identity: Identity,
    /// Present for pairwise-routed transfers; absent for the global path.
    remote_application_key: Option<Vec<u8>>,
}

impl PairwiseFileRoute {
    fn is_global(&self) -> bool {
        matches!(self.owner, RequestOwner::Global)
    }
}

/// Inactivity deadline for one active file transfer. Only the public transfer
/// ID and a monotonic deadline are retained; no file bytes or keys are stored.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct TransferDeadline {
    transfer_id: [u8; 16],
    expires_at: Instant,
}

#[derive(Debug, Clone, Copy)]
struct RedialConfig {
    max_attempts: u32,
    base_delay: Duration,
    max_delay: Duration,
}

impl From<&NetworkConfig> for RedialConfig {
    fn from(config: &NetworkConfig) -> Self {
        Self {
            max_attempts: config.max_redial_attempts,
            base_delay: config.redial_base_delay,
            max_delay: config.redial_max_delay,
        }
    }
}

#[derive(Debug, Clone, Copy)]
enum ConnectionAction {
    Connected(PeerId),
    Disconnected(PeerId),
    DialFailed(PeerId),
}

#[derive(Debug, Clone)]
enum RedialSlot {
    Idle,
    Suppressed,
    Scheduled {
        attempt: u32,
        delay: Duration,
        deadline: Instant,
    },
    Dialing {
        attempt: u32,
    },
    Exhausted {
        attempts: u32,
    },
}

/// Bounded in-memory replay guard for verified setup and group-control frames.
/// Only `(PeerId, SHA-256 digest)` pairs are retained; no KeyPackage, Welcome,
/// commit, signature, or other frame bytes are stored.
const MAX_SETUP_REPLAY_ENTRIES: usize = 512;

#[derive(Debug, Default)]
struct SetupReplayCache {
    seen: HashSet<(PeerId, [u8; 32])>,
    order: VecDeque<(PeerId, [u8; 32])>,
}

impl SetupReplayCache {
    /// Record one authenticated frame. Returns `false` when the exact frame
    /// from the same authenticated peer was already seen in the current window.
    fn remember(&mut self, peer: PeerId, bytes: &[u8]) -> bool {
        let digest: [u8; 32] = Sha256::digest(bytes).into();
        let key = (peer, digest);
        if !self.seen.insert(key) {
            return false;
        }
        self.order.push_back(key);
        while self.order.len() > MAX_SETUP_REPLAY_ENTRIES {
            if let Some(evicted) = self.order.pop_front() {
                self.seen.remove(&evicted);
            }
        }
        true
    }
}

/// Owns the Swarm, MLS sessions, and decrypted view model for the application.
/// Public methods are safe to call from a GUI frame; all blocking libp2p work
/// stays inside the network worker thread.
pub struct MessengerController {
    identity: Identity,
    network: Network,
    conversations: HashMap<[u8; 16], ConversationState>,
    peer_conversations: HashMap<PeerId, [u8; 16]>,
    pending_key_packages: HashMap<([u8; 16], TransactionId), PendingKeyPackage>,
    pending_channel_key_packages: HashMap<ChannelScope, PendingChannelKeyPackage>,
    channel_groups: HashMap<[u8; 16], ChannelGroupState>,
    pending_channel_setups: HashMap<ChannelScope, PendingChannelMemberSetup>,
    pending_channel_policy_acks: HashMap<[u8; 16], PendingChannelPolicyAck>,
    outstanding_setup: HashMap<p2p_network::SetupRequestId, OutgoingSetup>,
    outstanding_pairwise_endpoint_announcements: HashMap<p2p_network::SetupRequestId, PeerId>,
    group_requests: HashMap<p2p_network::SetupRequestId, GroupRequest>,
    outstanding_messages: HashMap<MessageRequestId, [u8; 16]>,
    message_conversations: HashMap<[u8; 16], [u8; 16]>,
    /// Non-default channel messages are composed in a derived group, so their
    /// message IDs map back to the parent channel for display and receipts.
    message_channel_routes: HashMap<[u8; 16], [u8; 16]>,
    pending_receipts: HashMap<[u8; 16], BTreeSet<PeerId>>,
    applied_commits: HashMap<[u8; 16], HashSet<Vec<u8>>>,
    setup_replay: SetupReplayCache,
    offline_queue: VecDeque<QueuedMessage>,
    redial_config: RedialConfig,
    dialed_addresses: HashMap<PeerId, Multiaddr>,
    redial: HashMap<PeerId, RedialSlot>,
    connected_peers: BTreeSet<PeerId>,
    messages: Vec<ChatMessage>,
    active: Option<[u8; 16]>,
    active_channel: HashMap<[u8; 16], [u8; 16]>,
    file_config: FileConfig,
    security_config: SecurityConfig,
    outgoing_files: HashMap<PeerId, OutgoingFile>,
    incoming_files: HashMap<PeerId, IncomingFile>,
    file_requests: HashMap<FileRequestId, FileRequestKind>,
    outgoing_file_routes: HashMap<(PeerId, [u8; 16]), (RequestOwner, PeerId)>,
    transfer_timeout: Duration,
    transfer_deadlines: HashMap<PeerId, TransferDeadline>,
    storage: Option<Session>,
    /// Outstanding locally generated offers, keyed by the contact they bind.
    /// Bounded by the vault contact cap.
    verification_offers: HashMap<PeerId, VerificationOffer>,
    trust_policy: ContactTrustPolicy,
    key_refresh_policy: KeyRefreshPolicy,
    /// Monotonic throttle for due-key checks. Not persisted: key age itself is
    /// persisted in each encrypted conversation record.
    next_refresh_check: Option<Instant>,
    next_group_retry_check: Option<Instant>,
    last_group_retry: Option<[u8; 16]>,
    /// Strict all-contact policy. Stored pairwise enrollments are sticky even when false.
    pairwise_routing_enabled: bool,
    /// Logical peer -> (request owner, pairwise transport peer). Only populated
    /// for activated pairwise routes with a registered worker.
    pairwise_route_owners: HashMap<PeerId, (RequestOwner, PeerId)>,
    last_error: Option<String>,
}
