// Application-level controller for MLS setup and messaging.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet, VecDeque};
use std::fmt;
use std::path::Path;
use std::time::{Duration, Instant};

use libp2p::Multiaddr;
use libp2p::PeerId as SwarmPeerId;
use libp2p::multiaddr::Protocol;
use libp2p_identity::PeerId;
use p2p_files::{
    FileConfig, FileEnvelope, FileMessage, FileTransferInfo, IncomingFile, OutgoingFile,
    ReleaseApproval, ReleasedFile, TransferDirection,
};
use p2p_groups::{
    ChannelGroupBinding, ChannelKeyPackage, ChannelWelcome, GroupOperation, MlsChannelGroup,
    MlsConversation, MlsKeyPackage, channel_group_id,
};
use p2p_identity::{
    ContactOnionRoute, ContactPayload, ContactTrustState, Identity, LocalOnionRotation,
    PairwiseEndpointAnnouncement, PairwiseIdentityRecord, PairwiseIdentityState,
    PairwiseRelationshipId, PairwiseRemotePeerRecord, PairwiseRouteRecord, TrustChangeReason,
    TrustedContactRecord, VerificationOffer, VerificationSummary, decode_onion_binding_proof,
    decode_onion_rotation_proof, decode_verification_offer, decode_verification_response,
    encode_onion_binding_proof, encode_onion_rotation_proof, encode_verification_offer,
    encode_verification_response, evaluate_contact_proof, new_verification_offer, sas_matches,
    unix_time_seconds, verify_verification_response,
};
use p2p_messaging::{DeliveryState, EnvelopeV4, MessageKind, ReceiptStatus, random_id};
use p2p_network::{
    ConnectionState, FileEvent, FileRequestId, FileResponseId, MessageEvent, MessageRequestId,
    Network, NetworkConfig, NetworkPrivacyStatus, PairwiseTransportKeypair, PqTransportConfig,
    RequestOwner, SetupEvent, SetupResponseId, TorEvent, TorStatus, hsid_from_onion_address,
};
use p2p_security::{ScanRequest, ScanStatus, SecurityConfig};
use p2p_storage::{ControlRecordOutcome, GLOBAL_PROVIDER_GROUP, Session};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::channel::{
    ChannelFrame, ChannelFrameKind, DEFAULT_CHANNEL_ID, MAX_CHANNEL_MEMBERS,
    MAX_CHANNEL_NAME_BYTES, MAX_CHANNELS_PER_GROUP,
};
use crate::setup::{ChannelScope, TransactionId};
use crate::{ChatError, SetupEnvelope, SetupMessage};

/// Default maximum quiet period for one active file transfer. The timer is
/// reset by authenticated progress, so a slow transfer with steady
/// acknowledgements is not interrupted.
pub const DEFAULT_FILE_TRANSFER_TIMEOUT: Duration = Duration::from_secs(300);

/// Upper bound accepted by [`MessengerController::start_with_transfer_timeout`].
pub const MAX_FILE_TRANSFER_TIMEOUT: Duration = Duration::from_secs(3600);

/// How far a 1:1 MLS setup has progressed. A `Joined` status on the inviter
/// requires a verified WelcomeAck; on the joiner it requires a verified
/// Welcome that OpenMLS accepted.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ConversationStatus {
    KeyPackageRequested,
    KeyPackageReceived,
    WelcomeSent,
    Joined,
    Failed(String),
}

impl ConversationStatus {
    /// Honest, user-facing text. It never claims verification or delivery.
    pub fn description(&self) -> &str {
        match self {
            Self::KeyPackageRequested => "KeyPackage requested (not joined)",
            Self::KeyPackageReceived => "KeyPackage received (not joined)",
            Self::WelcomeSent => "Welcome sent (join not acknowledged)",
            Self::Joined => "MLS group joined",
            Self::Failed(reason) => reason,
        }
    }
}

/// Local policy for beginning a conversation with a peer that has no completed
/// out-of-band contact verification. The library default preserves existing
/// callers and never labels such a peer as trusted; the desktop application
/// opts into `RequireVerified`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum ContactTrustPolicy {
    #[default]
    AllowUnverified,
    RequireVerified,
}

impl ContactTrustPolicy {
    pub fn description(self) -> &'static str {
        match self {
            Self::AllowUnverified => {
                "Setup allowed without human verification; peer is not trusted"
            }
            Self::RequireVerified => "Setup requires completed out-of-band verification",
        }
    }
}

/// Minimum interval between automatic refresh *checks*. This is independent of
/// the key-age policy: it bounds how often a burst of transport events may
/// start a commit, without speeding up or delaying the age threshold itself.
const REFRESH_CHECK_INTERVAL: Duration = Duration::from_secs(2);

/// Local maximum age before a key refresh is due. The throttled automatic check
/// in `MessengerController::poll()` and explicit administrative refresh APIs use
/// the same bound. This is a scheduling policy, not a post-compromise-security
/// guarantee. By default it waits for all members; an explicit opt-in can
/// start an Update with offline members, but application sends remain blocked
/// until all acknowledgements arrive. It never removes or re-adds members.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct KeyRefreshPolicy {
    max_key_age: Duration,
    allow_offline_start: bool,
}

impl KeyRefreshPolicy {
    pub const MIN: Duration = Duration::from_secs(60 * 60);
    pub const MAX: Duration = Duration::from_secs(30 * 24 * 60 * 60);

    /// Reject zero, sub-hour, and month-plus ages so a caller cannot accidentally
    /// disable the bound or create a near-continuous commit stream.
    pub fn new(max_key_age: Duration) -> Result<Self, ChatError> {
        if max_key_age < Self::MIN || max_key_age > Self::MAX {
            return Err(ChatError::InvalidKeyRefreshPolicy);
        }
        Ok(Self {
            max_key_age,
            allow_offline_start: false,
        })
    }

    /// Explicitly permit an automatic Update to start with an offline member.
    /// This may suspend group sends until that member reconnects.
    #[must_use]
    pub fn with_offline_start(mut self, allow: bool) -> Self {
        self.allow_offline_start = allow;
        self
    }

    pub fn allows_offline_start(self) -> bool {
        self.allow_offline_start
    }

    pub fn max_key_age_secs(self) -> u64 {
        self.max_key_age.as_secs()
    }
}

impl Default for KeyRefreshPolicy {
    fn default() -> Self {
        Self {
            max_key_age: Duration::from_secs(24 * 60 * 60),
            allow_offline_start: false,
        }
    }
}

/// Honest redial intent for one saved user address. This is never a connection
/// claim; only [`MessengerController::connection_state`] reports observed state.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RedialState {
    /// No user-supplied address is saved for this peer.
    NoSavedAddress,
    /// An address is saved, but no retry is pending or in progress.
    Idle,
    /// The user disconnected; no automatic redial will run.
    Suppressed,
    /// A bounded automatic retry is waiting for its delay.
    Scheduled {
        attempt: u32,
        delay: Duration,
        remaining: Duration,
    },
    /// A bounded automatic retry was handed to the dial queue.
    Dialing { attempt: u32 },
    /// The configured retry limit was reached.
    Exhausted { attempts: u32 },
}

impl RedialState {
    pub fn description(&self) -> String {
        match self {
            Self::NoSavedAddress => "No saved address".to_owned(),
            Self::Idle => "Address saved (no retry pending)".to_owned(),
            Self::Suppressed => "Automatic redial stopped by user disconnect".to_owned(),
            Self::Scheduled {
                attempt, remaining, ..
            } => format!("Redial {attempt} scheduled in {} ms", remaining.as_millis()),
            Self::Dialing { attempt } => format!("Redial {attempt} in progress"),
            Self::Exhausted { attempts } => {
                format!("Redial limit reached ({attempts} attempts)")
            }
        }
    }
}

/// Public snapshot of one local MLS conversation. `peer` remains the single
/// remote peer shown by the legacy 1:1 view; `members` and `admin` describe the
/// real MLS group. Every field is observed local state, never a delivery claim.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConversationInfo {
    pub conversation_id: [u8; 16],
    pub peer: PeerId,
    pub admin: PeerId,
    pub members: Vec<PeerId>,
    pub epoch: u64,
    pub status: ConversationStatus,
    pub pending_operation: Option<GroupOperation>,
    pub channels: Vec<ChannelInfo>,
    pub active_channel: Option<[u8; 16]>,
}

/// Where a channel's text and delivery receipts are encrypted. This is a
/// transport observation, not a complete channel access-control claim: policy
/// frames and the default channel always stay on the parent MLS group.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ChannelGroupStatus {
    /// The default channel uses the parent MLS group; all parent members have
    /// its keys.
    DefaultOnParent,
    /// A non-default channel's bound derived MLS group has converged.
    DerivedReady,
    /// A derived group exists but bound setup is not complete.
    DerivedSettingUp { awaited: usize },
    /// A non-default channel has no derived group yet.
    Missing,
}

impl ChannelGroupStatus {
    /// Whether text and receipts for this channel are currently encryptable by
    /// the controller. This says nothing about parent policy confidentiality.
    pub fn is_ready_for_text(self) -> bool {
        matches!(self, Self::DefaultOnParent | Self::DerivedReady)
    }
}

/// Public snapshot of one channel inside a joined MLS group. Parent policy
/// receipts and derived text-group readiness are deliberately separate: the
/// first is an application-policy observation, the second is the actual
/// transport boundary for non-default text. Neither is a complete ACL claim.
#[derive(Clone, PartialEq, Eq)]
pub struct ChannelInfo {
    pub channel_id: [u8; 16],
    pub name: String,
    pub creator: PeerId,
    pub members: Vec<PeerId>,
    pub revision: u32,
    /// False while a local policy change is waiting for member receipts.
    pub policy_acknowledged: bool,
    /// Where channel text/receipts are encrypted and whether that group is
    /// ready. Default traffic remains on the parent group.
    pub group_status: ChannelGroupStatus,
}

impl fmt::Debug for ChannelInfo {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ChannelInfo")
            .field("channel_id", &hex(&self.channel_id))
            .field("name_len", &self.name.len())
            .field("name", &"<redacted>")
            .field("creator", &self.creator.to_string())
            .field("members", &self.members.len())
            .field("revision", &self.revision)
            .field("policy_acknowledged", &self.policy_acknowledged)
            .field("group_status", &self.group_status)
            .finish_non_exhaustive()
    }
}

/// Encrypted application-policy snapshot for one joined conversation. This is
/// `CHN1` application state, not an OpenMLS provider entry; it is stored under
/// the group blind index with a distinct authenticated label. The label remains
/// `/v1` so existing records stay readable; the authenticated record version is
/// `/v2` and adds pending receipts, queued ciphertext, and sequence state.
const PERSISTED_CONVERSATION_LABEL: &str = "p2p.app.conversation/v1";
const PERSISTED_CONVERSATION_V1: u8 = 1;
const PERSISTED_CONVERSATION_VERSION: u8 = 2;
/// Durable replay outcomes for non-repeatable group requests. These live in
/// the reserved global provider bucket so they survive restart without being
/// mistaken for a conversation by `mls_group_ids()`.
const PERSISTED_GROUP_ACK_LABEL: &str = "p2p.app.group-ack/v1";
const GROUP_ACK_VERSION: u8 = 2;
const GROUP_ACK_COMMIT_CODE: u8 = 1;
const GROUP_ACK_WELCOME_CODE: u8 = 2;
const GROUP_ACK_CHANNEL_COMMIT_CODE: u8 = 3;
const GROUP_ACK_CHANNEL_WELCOME_CODE: u8 = 4;
/// Encrypted application binding for one derived channel group. It is stored
/// under the derived group ID with a distinct authenticated label, so parent
/// policy restore and channel-group restore cannot consume each other's record.
const PERSISTED_CHANNEL_GROUP_LABEL: &str = "p2p.app.channel-group/v1";
const PERSISTED_CHANNEL_GROUP_VERSION: u8 = 1;

const MAX_PENDING_RECEIPTS: usize = 64;
const MAX_OFFLINE_QUEUE: usize = 16;
const MAX_QUEUED_ENVELOPE_BYTES: usize = 8 * 1024;
const MAX_PENDING_OPERATION_BYTES: usize = 16 * 1024;

/// Local lifetime for a ciphertext-only offline queue entry. The timestamp is
/// produced by this device, never accepted from a peer, and is not a promise of
/// delivery or deletion on any remote service.
const OFFLINE_QUEUE_TTL_SECS: u64 = 24 * 60 * 60;

const OUTGOING_QUEUED_CODE: u8 = 2;
const OUTGOING_SENT_CODE: u8 = 3;

fn default_next_sequence() -> u64 {
    1
}

/// A missing timestamp is unknown, not evidence of a fresh key.
fn default_last_key_refresh() -> u64 {
    0
}

#[derive(Serialize, Deserialize)]
struct PersistedChannel {
    id: [u8; 16],
    name: String,
    creator: Vec<u8>,
    members: Vec<Vec<u8>>,
    revision: u32,
    #[serde(default)]
    last_frame_id: Option<[u8; 16]>,
}

#[derive(Serialize, Deserialize)]
struct PersistedReceiptExpectation {
    message_id: [u8; 16],
    peers: Vec<Vec<u8>>,
}

#[derive(Serialize, Deserialize)]
struct PersistedOutgoing {
    message_id: [u8; 16],
    state_code: u8,
}

#[derive(Serialize, Deserialize)]
struct PersistedQueuedMessage {
    peer: Vec<u8>,
    conversation_id: [u8; 16],
    message_id: [u8; 16],
    envelope_bytes: Vec<u8>,
    #[serde(default)]
    queued_at: u64,
    #[serde(default)]
    expires_at: u64,
}

#[derive(Serialize, Deserialize)]
struct PersistedPendingDetail {
    transaction_id: [u8; 16],
    operation: u8,
    target: Option<Vec<u8>>,
    commit: Vec<u8>,
    awaited: Vec<(Vec<u8>, bool)>,
    welcome_target: Option<Vec<u8>>,
    welcome: Option<Vec<u8>>,
    welcome_acked: bool,
}

#[derive(Serialize, Deserialize)]
#[serde(untagged)]
enum PersistedPendingOperation {
    Flag(bool),
    Detail(PersistedPendingDetail),
}

impl PersistedPendingOperation {
    fn is_pending(&self) -> bool {
        match self {
            Self::Flag(pending) => *pending,
            Self::Detail(_) => true,
        }
    }
}

/// Encrypted outcome of one already-applied group request. A replayed commit or
/// Welcome is answered from this record without touching MLS state again.
#[derive(Serialize, Deserialize)]
struct PersistedGroupAck {
    version: u8,
    response: u8,
    conversation_id: [u8; 16],
    transaction_id: [u8; 16],
    operation: u8,
    accepted: bool,
    /// Present in version 2 records. A parent group ack and a channel ack are
    /// never interchangeable, even when all other fields are identical.
    #[serde(default)]
    channel_id: Option<[u8; 16]>,
}

#[derive(Serialize, Deserialize)]
struct PersistedConversation {
    version: u8,
    conversation_id: [u8; 16],
    peer: Vec<u8>,
    admin: Vec<u8>,
    members: Vec<Vec<u8>>,
    status_code: u8,
    status_reason: Option<String>,
    channels: Vec<PersistedChannel>,
    active_channel: Option<[u8; 16]>,
    /// v1 stores only a flag; v2 stores the authenticated operation payload.
    pending_operation: PersistedPendingOperation,
    /// Present only in v2. A missing epoch on a v2 record fails decode.
    #[serde(default)]
    epoch: Option<u64>,
    #[serde(default = "default_next_sequence")]
    next_sequence: u64,
    #[serde(default)]
    outgoing: Vec<PersistedOutgoing>,
    #[serde(default)]
    receipts: Vec<PersistedReceiptExpectation>,
    #[serde(default)]
    queued: Vec<PersistedQueuedMessage>,
    /// Local wall-clock start of the current MLS key age. Legacy records are
    /// assigned an unknown (zero) timestamp; no peer supplies this value.
    #[serde(default = "default_last_key_refresh")]
    last_key_refresh: u64,
}

/// Encrypted snapshot for one non-default channel group. It binds the derived
/// group ID to its parent conversation, channel ID, policy revision, MLS epoch,
/// membership, and pending ciphertext state. Decrypted text is never stored.
#[derive(Serialize, Deserialize)]
struct PersistedChannelGroup {
    version: u8,
    group_id: [u8; 16],
    parent_conversation_id: [u8; 16],
    channel_id: [u8; 16],
    channel_revision: u32,
    epoch: u64,
    next_sequence: u64,
    /// Members present in the derived MLS group.
    members: Vec<Vec<u8>>,
    /// Members allowed by the parent `CHN1` policy.
    allowed_members: Vec<Vec<u8>>,
    awaited: Vec<Vec<u8>>,
    ready: bool,
    outgoing: Vec<PersistedOutgoing>,
    receipts: Vec<PersistedReceiptExpectation>,
    queued: Vec<PersistedChannelQueuedMessage>,
}

#[derive(Serialize, Deserialize)]
struct PersistedChannelQueuedMessage {
    peer: Vec<u8>,
    conversation_id: [u8; 16],
    channel_id: [u8; 16],
    message_id: [u8; 16],
    envelope_bytes: Vec<u8>,
    #[serde(default)]
    queued_at: u64,
    #[serde(default)]
    expires_at: u64,
}

struct RestoredConversations {
    conversations: HashMap<[u8; 16], ConversationState>,
    peer_conversations: HashMap<PeerId, [u8; 16]>,
    active_channel: HashMap<[u8; 16], [u8; 16]>,
    active: Option<[u8; 16]>,
    pending_receipts: HashMap<[u8; 16], BTreeSet<PeerId>>,
    message_conversations: HashMap<[u8; 16], [u8; 16]>,
    message_channel_routes: HashMap<[u8; 16], [u8; 16]>,
    channel_groups: HashMap<[u8; 16], ChannelGroupState>,
    offline_queue: VecDeque<QueuedMessage>,
}

impl RestoredConversations {
    fn empty() -> Self {
        Self {
            conversations: HashMap::new(),
            peer_conversations: HashMap::new(),
            active_channel: HashMap::new(),
            active: None,
            pending_receipts: HashMap::new(),
            message_conversations: HashMap::new(),
            message_channel_routes: HashMap::new(),
            channel_groups: HashMap::new(),
            offline_queue: VecDeque::new(),
        }
    }
}

impl PersistedConversation {
    fn from_state(
        state: &ConversationState,
        peer: PeerId,
        active_channel: Option<[u8; 16]>,
        pending_receipts: &HashMap<[u8; 16], BTreeSet<PeerId>>,
        message_conversations: &HashMap<[u8; 16], [u8; 16]>,
        message_channel_routes: &HashMap<[u8; 16], [u8; 16]>,
        offline_queue: &VecDeque<QueuedMessage>,
    ) -> Self {
        let (status_code, status_reason) = status_code(&state.status);
        let conversation_id = state.conversation.id();
        let queued_ids: HashSet<[u8; 16]> = offline_queue
            .iter()
            .filter(|item| {
                item.conversation_id == conversation_id && item.channel_id == DEFAULT_CHANNEL_ID
            })
            .map(|item| item.message_id)
            .collect();
        let mut outgoing = Vec::new();
        let mut receipts = Vec::new();
        for (message_id, peers) in pending_receipts {
            // Non-default channel state belongs to the derived group record.
            if message_conversations.get(message_id) != Some(&conversation_id)
                || message_channel_routes.contains_key(message_id)
                || !matches!(
                    state.conversation.delivery_state(message_id),
                    Some(DeliveryState::Queued)
                        | Some(DeliveryState::SentToPeer)
                        | Some(DeliveryState::Composed)
                )
            {
                continue;
            }
            outgoing.push(PersistedOutgoing {
                message_id: *message_id,
                state_code: if queued_ids.contains(message_id) {
                    OUTGOING_QUEUED_CODE
                } else {
                    OUTGOING_SENT_CODE
                },
            });
            receipts.push(PersistedReceiptExpectation {
                message_id: *message_id,
                peers: peers.iter().map(|peer| peer.to_bytes().to_vec()).collect(),
            });
        }
        outgoing.sort_by_key(|item| item.message_id);
        receipts.sort_by_key(|item| item.message_id);
        let pending_operation = match &state.pending_operation {
            None => PersistedPendingOperation::Flag(false),
            Some(operation) => PersistedPendingOperation::Detail(PersistedPendingDetail {
                transaction_id: operation.transaction_id,
                operation: operation.operation.code(),
                target: operation.target.map(|peer| peer.to_bytes().to_vec()),
                commit: operation.commit.clone(),
                awaited: operation
                    .awaited
                    .iter()
                    .map(|(peer, acked)| (peer.to_bytes().to_vec(), *acked))
                    .collect(),
                welcome_target: operation
                    .welcome_target
                    .map(|peer| peer.to_bytes().to_vec()),
                welcome: operation.welcome.clone(),
                welcome_acked: operation.welcome_acked,
            }),
        };
        Self {
            version: PERSISTED_CONVERSATION_VERSION,
            conversation_id,
            peer: peer.to_bytes().to_vec(),
            admin: state.admin.to_bytes().to_vec(),
            members: state
                .members
                .iter()
                .map(|peer| peer.to_bytes().to_vec())
                .collect(),
            status_code,
            status_reason,
            channels: state
                .channels
                .iter()
                .map(|(id, channel)| PersistedChannel {
                    id: *id,
                    name: channel.name.clone(),
                    creator: channel.creator.to_bytes().to_vec(),
                    members: channel
                        .members
                        .iter()
                        .map(|peer| peer.to_bytes().to_vec())
                        .collect(),
                    revision: channel.revision,
                    last_frame_id: channel.last_frame_id,
                })
                .collect(),
            active_channel,
            pending_operation,
            epoch: Some(state.conversation.epoch()),
            next_sequence: state.conversation.next_sequence(),
            outgoing,
            receipts,
            queued: offline_queue
                .iter()
                .filter(|item| {
                    item.conversation_id == conversation_id && item.channel_id == DEFAULT_CHANNEL_ID
                })
                .map(|item| PersistedQueuedMessage {
                    peer: item.peer.to_bytes().to_vec(),
                    conversation_id: item.conversation_id,
                    message_id: item.message_id,
                    envelope_bytes: item.envelope_bytes.clone(),
                    queued_at: item.queued_at,
                    expires_at: item.expires_at,
                })
                .collect(),
            last_key_refresh: state.last_key_refresh,
        }
    }

    fn decode(bytes: &[u8]) -> Result<Self, ChatError> {
        let decoded: Self = serde_json::from_slice(bytes)
            .map_err(|_| ChatError::MlsRestore("invalid encrypted conversation metadata"))?;
        if !(decoded.version == PERSISTED_CONVERSATION_V1
            || decoded.version == PERSISTED_CONVERSATION_VERSION)
            || decoded.version == PERSISTED_CONVERSATION_V1 && decoded.epoch.is_some()
            || decoded.version == PERSISTED_CONVERSATION_VERSION && decoded.epoch.is_none()
            || decoded.next_sequence == 0
            || decoded.channels.len() > MAX_CHANNELS_PER_GROUP
            || decoded.members.len() > MAX_CHANNEL_MEMBERS
            || decoded.receipts.len() > MAX_PENDING_RECEIPTS
            || decoded.outgoing.len() > MAX_PENDING_RECEIPTS
            || decoded.queued.len() > MAX_OFFLINE_QUEUE
        {
            return Err(ChatError::MlsRestore(
                "unsupported restored conversation metadata",
            ));
        }
        let mut ids = std::collections::BTreeSet::new();
        for channel in &decoded.channels {
            if !ids.insert(channel.id)
                || channel.name.len() > MAX_CHANNEL_NAME_BYTES
                || channel.members.len() > MAX_CHANNEL_MEMBERS
            {
                return Err(ChatError::MlsRestore("invalid restored channel metadata"));
            }
        }
        if decoded
            .queued
            .iter()
            .any(|item| item.envelope_bytes.len() > MAX_QUEUED_ENVELOPE_BYTES)
        {
            return Err(ChatError::MlsRestore(
                "restored queued envelope is too large",
            ));
        }
        Ok(decoded)
    }
}
