impl PersistedChannelGroup {
    #[allow(clippy::too_many_arguments)]
    fn from_state(
        state: &ConversationState,
        group_state: &ChannelGroupState,
        pending_receipts: &HashMap<[u8; 16], BTreeSet<PeerId>>,
        message_conversations: &HashMap<[u8; 16], [u8; 16]>,
        message_channel_routes: &HashMap<[u8; 16], [u8; 16]>,
        offline_queue: &VecDeque<QueuedMessage>,
    ) -> Result<Self, ChatError> {
        let parent_conversation_id = state.conversation.id();
        let channel_id = group_state.binding.channel_id();
        let channel = state
            .channels
            .get(&channel_id)
            .ok_or(ChatError::ChannelNotFound)?;
        let group_id = group_state.binding.group_id();
        let queued_ids: HashSet<[u8; 16]> = offline_queue
            .iter()
            .filter(|item| {
                item.conversation_id == parent_conversation_id && item.channel_id == channel_id
            })
            .map(|item| item.message_id)
            .collect();
        let mut outgoing = Vec::new();
        let mut receipts = Vec::new();
        for (message_id, peers) in pending_receipts {
            if message_conversations.get(message_id) != Some(&parent_conversation_id)
                || message_channel_routes.get(message_id) != Some(&channel_id)
                || !matches!(
                    group_state.group.delivery_state(message_id),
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
        let queued = offline_queue
            .iter()
            .filter(|item| {
                item.conversation_id == parent_conversation_id && item.channel_id == channel_id
            })
            .map(|item| PersistedChannelQueuedMessage {
                peer: item.peer.to_bytes().to_vec(),
                conversation_id: item.conversation_id,
                channel_id: item.channel_id,
                message_id: item.message_id,
                envelope_bytes: item.envelope_bytes.clone(),
                queued_at: item.queued_at,
                expires_at: item.expires_at,
            })
            .collect();
        Ok(Self {
            version: PERSISTED_CHANNEL_GROUP_VERSION,
            group_id,
            parent_conversation_id,
            channel_id,
            channel_revision: channel.revision,
            epoch: group_state.group.epoch(),
            next_sequence: group_state.group.next_sequence(),
            members: group_state
                .group
                .members()?
                .into_iter()
                .map(|peer| peer.to_bytes().to_vec())
                .collect(),
            allowed_members: channel
                .members
                .iter()
                .map(|peer| peer.to_bytes().to_vec())
                .collect(),
            awaited: group_state
                .awaited
                .iter()
                .map(|peer| peer.to_bytes().to_vec())
                .collect(),
            ready: group_state.ready,
            outgoing,
            receipts,
            queued,
        })
    }

    fn decode(bytes: &[u8]) -> Result<Self, ChatError> {
        let decoded: Self = serde_json::from_slice(bytes)
            .map_err(|_| ChatError::MlsRestore("invalid encrypted channel group metadata"))?;
        if decoded.version != PERSISTED_CHANNEL_GROUP_VERSION
            || decoded.next_sequence == 0
            || decoded.members.is_empty()
            || decoded.members.len() > MAX_CHANNEL_MEMBERS
            || decoded.allowed_members.is_empty()
            || decoded.allowed_members.len() > MAX_CHANNEL_MEMBERS
            || decoded.awaited.len() > MAX_CHANNEL_MEMBERS
            || decoded.outgoing.len() > MAX_PENDING_RECEIPTS
            || decoded.receipts.len() > MAX_PENDING_RECEIPTS
            || decoded.queued.len() > MAX_OFFLINE_QUEUE
            || decoded
                .queued
                .iter()
                .any(|item| item.envelope_bytes.len() > MAX_QUEUED_ENVELOPE_BYTES)
        {
            return Err(ChatError::MlsRestore(
                "unsupported restored channel group metadata",
            ));
        }
        Ok(decoded)
    }
}

fn parse_persisted_peer(bytes: &[u8]) -> Result<PeerId, ChatError> {
    PeerId::from_bytes(bytes).map_err(|_| ChatError::MlsRestore("invalid restored peer id"))
}

/// Rebuild a pending MLS operation only if every field agrees with the restored
/// group. Removed targets are intentionally absent from `members`; added
/// targets are present because the member was inserted before the snapshot.
fn restore_pending_operation(
    detail: &PersistedPendingDetail,
    members: &BTreeSet<PeerId>,
    local: &PeerId,
) -> Result<PendingOperation, ChatError> {
    let operation = GroupOperation::from_code(detail.operation).ok_or(ChatError::MlsRestore(
        "restored group operation code is invalid",
    ))?;
    if detail.commit.is_empty() || detail.commit.len() > MAX_PENDING_OPERATION_BYTES {
        return Err(ChatError::MlsRestore("restored MLS commit is invalid"));
    }
    if detail
        .welcome
        .as_ref()
        .is_some_and(|welcome| welcome.is_empty() || welcome.len() > MAX_PENDING_OPERATION_BYTES)
    {
        return Err(ChatError::MlsRestore("restored MLS Welcome is invalid"));
    }
    if detail.awaited.len() > MAX_CHANNEL_MEMBERS {
        return Err(ChatError::MlsRestore(
            "restored acknowledgement set is too large",
        ));
    }
    let target = detail
        .target
        .as_ref()
        .map(|bytes| parse_persisted_peer(bytes))
        .transpose()?;
    let welcome_target = detail
        .welcome_target
        .as_ref()
        .map(|bytes| parse_persisted_peer(bytes))
        .transpose()?;
    let mut awaited = BTreeMap::new();
    for (encoded, acked) in &detail.awaited {
        let peer = parse_persisted_peer(encoded)?;
        if peer == *local || !members.contains(&peer) || awaited.insert(peer, *acked).is_some() {
            return Err(ChatError::MlsRestore(
                "restored acknowledgement peer is inconsistent",
            ));
        }
    }

    match operation {
        GroupOperation::Add => {
            let target = target.ok_or(ChatError::MlsRestore(
                "restored add operation has no target",
            ))?;
            if target == *local
                || !members.contains(&target)
                || welcome_target != Some(target)
                || awaited.contains_key(&target)
                || (!detail.welcome_acked && detail.welcome.is_none())
            {
                return Err(ChatError::MlsRestore(
                    "restored add operation is inconsistent",
                ));
            }
        }
        GroupOperation::Remove => {
            let target = target.ok_or(ChatError::MlsRestore(
                "restored remove operation has no target",
            ))?;
            if target == *local
                || members.contains(&target)
                || welcome_target.is_some()
                || detail.welcome.is_some()
                || !detail.welcome_acked
            {
                return Err(ChatError::MlsRestore(
                    "restored remove operation is inconsistent",
                ));
            }
        }
        GroupOperation::Update => {
            if target.is_some()
                || welcome_target.is_some()
                || detail.welcome.is_some()
                || !detail.welcome_acked
            {
                return Err(ChatError::MlsRestore(
                    "restored update operation is inconsistent",
                ));
            }
        }
    }
    if detail.welcome_acked && awaited.values().all(|acked| *acked) {
        return Err(ChatError::MlsRestore(
            "restored operation was already complete",
        ));
    }
    Ok(PendingOperation {
        transaction_id: detail.transaction_id,
        operation,
        target,
        commit: detail.commit.clone(),
        awaited,
        welcome_target,
        welcome: detail.welcome.clone(),
        welcome_acked: detail.welcome_acked,
    })
}

fn status_code(status: &ConversationStatus) -> (u8, Option<String>) {
    match status {
        ConversationStatus::KeyPackageRequested => (1, None),
        ConversationStatus::KeyPackageReceived => (2, None),
        ConversationStatus::WelcomeSent => (3, None),
        ConversationStatus::Joined => (4, None),
        ConversationStatus::Failed(reason) => (5, Some(reason.clone())),
    }
}

fn status_from_code(code: u8, reason: Option<String>) -> Result<ConversationStatus, ChatError> {
    match (code, reason) {
        (1, None) => Ok(ConversationStatus::KeyPackageRequested),
        (2, None) => Ok(ConversationStatus::KeyPackageReceived),
        (3, None) => Ok(ConversationStatus::WelcomeSent),
        (4, None) => Ok(ConversationStatus::Joined),
        (5, Some(reason)) if !reason.is_empty() => Ok(ConversationStatus::Failed(reason)),
        _ => Err(ChatError::MlsRestore(
            "invalid restored conversation status",
        )),
    }
}

/// Whether a displayed line was composed locally or received from the peer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MessageOrigin {
    Local,
    Remote,
}

/// A decrypted text message held only in memory for display. Plaintext is
/// redacted from `Debug` so logs and diagnostics cannot leak message bodies.
#[derive(Clone, PartialEq, Eq)]
pub struct ChatMessage {
    pub message_id: [u8; 16],
    pub channel_id: [u8; 16],
    pub peer: PeerId,
    pub text: String,
    pub origin: MessageOrigin,
    /// `None` for incoming messages. `SentToPeer` is never shown as delivered.
    pub delivery: Option<DeliveryState>,
}

impl fmt::Debug for ChatMessage {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ChatMessage")
            .field("message_id", &hex(&self.message_id))
            .field("channel_id", &hex(&self.channel_id))
            .field("peer", &self.peer.to_string())
            .field("origin", &self.origin)
            .field("delivery", &self.delivery)
            .field("text_len", &self.text.len())
            .field("text", &"<redacted>")
            .finish_non_exhaustive()
    }
}

struct PendingOperation {
    /// Fresh random ID chosen by the local admin; every request, Welcome,
    /// commit, and acknowledgement for this operation carries it.
    transaction_id: TransactionId,
    operation: GroupOperation,
    target: Option<PeerId>,
    commit: Vec<u8>,
    awaited: BTreeMap<PeerId, bool>,
    welcome_target: Option<PeerId>,
    welcome: Option<Vec<u8>>,
    welcome_acked: bool,
}

impl fmt::Debug for PendingOperation {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PendingOperation")
            .field("transaction_id", &hex(&self.transaction_id))
            .field("operation", &self.operation)
            .field("target", &self.target)
            .field("awaited", &self.awaited)
            .field("welcome_target", &self.welcome_target)
            .field("welcome_acked", &self.welcome_acked)
            .field("commit_len", &self.commit.len())
            .field("commit", &"<mls-commit>")
            .finish_non_exhaustive()
    }
}

struct ChannelState {
    name: String,
    creator: PeerId,
    members: BTreeSet<PeerId>,
    revision: u32,
    /// Last locally composed policy frame; receipts clear this pending state.
    last_frame_id: Option<[u8; 16]>,
}

/// An independent MLS group for one non-default channel. `awaited` tracks the
/// peers whose bound setup has not been acknowledged yet; `ready` gates channel
/// ciphertext until the local group contains every allowed member.
#[derive(Debug)]
struct ChannelGroupState {
    binding: ChannelGroupBinding,
    group: MlsChannelGroup,
    awaited: BTreeSet<PeerId>,
    ready: bool,
}

/// How far one allowed peer's channel-group setup has progressed. The admin
/// adds peers sequentially so every member converges on the same epoch.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ChannelMemberSetupStage {
    KeyPackageRequested,
    WelcomeSent,
}

/// No derived `Debug`: Welcome and commit bytes are sensitive setup state and
/// must never enter diagnostics through a container dump.
struct PendingChannelMemberSetup {
    channel_id: [u8; 16],
    peer: PeerId,
    scope: ChannelScope,
    stage: ChannelMemberSetupStage,
    welcome: Vec<u8>,
    commit: Vec<u8>,
    welcome_acked: bool,
    commit_acks: BTreeSet<PeerId>,
    required_commit_acks: BTreeSet<PeerId>,
}

/// A policy frame whose receipts gate creation or recreation of a channel MLS
/// group. Setup starts only after every parent-group member has acknowledged
/// the policy, so a member cannot receive a channel request before it knows the
/// channel exists.
#[derive(Debug, Clone, Copy)]
struct PendingChannelPolicyAck {
    conversation_id: [u8; 16],
    channel_id: [u8; 16],
    recreate: bool,
}

impl ConversationState {
    fn new(conversation: MlsConversation, admin: PeerId, members: BTreeSet<PeerId>) -> Self {
        let mut state = Self {
            conversation,
            admin,
            members,
            status: ConversationStatus::Joined,
            pending_operation: None,
            channels: BTreeMap::new(),
            last_key_refresh: unix_time_seconds(),
        };
        state.channels.insert(
            DEFAULT_CHANNEL_ID,
            ChannelState {
                name: "general".to_owned(),
                creator: admin,
                members: state.members.clone(),
                revision: 0,
                last_frame_id: None,
            },
        );
        state
    }

    fn sync_default_channel(&mut self) {
        if let Some(channel) = self.channels.get_mut(&DEFAULT_CHANNEL_ID) {
            channel.members = self.members.clone();
        }
    }

    fn prune_removed_members(&mut self) {
        for channel in self.channels.values_mut() {
            channel
                .members
                .retain(|member| self.members.contains(member));
        }
    }

    fn apply_channel_frame(
        &mut self,
        sender: PeerId,
        frame: ChannelFrame,
    ) -> Result<Option<([u8; 16], String)>, ChatError> {
        let channel_id = frame.channel_id;
        match frame.kind {
            ChannelFrameKind::Text { text } => {
                let channel = self
                    .channels
                    .get(&channel_id)
                    .ok_or(ChatError::ChannelNotFound)?;
                if !self.members.contains(&sender) || !channel.members.contains(&sender) {
                    return Err(ChatError::NotChannelMember);
                }
                Ok(Some((channel_id, text)))
            }
            ChannelFrameKind::Create { name, members } => {
                if sender != self.admin {
                    return Err(ChatError::NotAdmin);
                }
                if self.channels.contains_key(&channel_id) {
                    return Err(ChatError::ChannelAlreadyExists);
                }
                if self.channels.len() >= MAX_CHANNELS_PER_GROUP {
                    return Err(ChatError::ChannelLimit);
                }
                if frame.revision != 1 || !members.iter().all(|peer| self.members.contains(peer)) {
                    return Err(ChatError::ChannelRevisionConflict);
                }
                self.channels.insert(
                    channel_id,
                    ChannelState {
                        name,
                        creator: sender,
                        members: members.into_iter().collect(),
                        revision: frame.revision,
                        last_frame_id: None,
                    },
                );
                Ok(None)
            }
            ChannelFrameKind::Rename { name } => {
                if sender != self.admin {
                    return Err(ChatError::NotAdmin);
                }
                let channel = self
                    .channels
                    .get_mut(&channel_id)
                    .ok_or(ChatError::ChannelNotFound)?;
                if frame.revision != channel.revision.saturating_add(1) {
                    return Err(ChatError::ChannelRevisionConflict);
                }
                channel.name = name;
                channel.revision = frame.revision;
                channel.last_frame_id = None;
                Ok(None)
            }
            ChannelFrameKind::SetMembers { members } => {
                if sender != self.admin {
                    return Err(ChatError::NotAdmin);
                }
                if !members.iter().all(|peer| self.members.contains(peer)) {
                    return Err(ChatError::NotChannelMember);
                }
                let channel = self
                    .channels
                    .get_mut(&channel_id)
                    .ok_or(ChatError::ChannelNotFound)?;
                if frame.revision != channel.revision.saturating_add(1) {
                    return Err(ChatError::ChannelRevisionConflict);
                }
                channel.members = members.into_iter().collect();
                channel.revision = frame.revision;
                channel.last_frame_id = None;
                Ok(None)
            }
        }
    }
}

struct ConversationState {
    conversation: MlsConversation,
    admin: PeerId,
    members: BTreeSet<PeerId>,
    status: ConversationStatus,
    pending_operation: Option<PendingOperation>,
    channels: BTreeMap<[u8; 16], ChannelState>,
    /// Local clock only. Persisted inside encrypted conversation metadata and
    /// reset only by an explicit MLS Update or a deliberate local restore.
    last_key_refresh: u64,
}

impl fmt::Debug for ConversationState {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ConversationState")
            .field("conversation", &self.conversation)
            .field("admin", &self.admin.to_string())
            .field("members", &self.members)
            .field("channel_count", &self.channels.len())
            .field("status", &self.status)
            .field("pending_operation", &self.pending_operation)
            .field("last_key_refresh", &self.last_key_refresh)
            .finish_non_exhaustive()
    }
}

/// Which setup request produced a retained KeyPackage provider.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum PendingKeyPackageKind {
    Conversation,
    GroupJoin,
}

struct PendingKeyPackage {
    peer: PeerId,
    kind: PendingKeyPackageKind,
    key_package: MlsKeyPackage,
    /// Keep the exact encoded response so an identical duplicate request can
    /// be answered idempotently without regenerating or replacing the provider.
    response_bytes: Vec<u8>,
}

/// A channel KeyPackage retained until its bound Welcome arrives. The scope is
/// the map key, so a response or Welcome from another channel cannot reach it.
/// No derived `Debug`: the retained package and response bytes are sensitive.
struct PendingChannelKeyPackage {
    peer: PeerId,
    key_package: ChannelKeyPackage,
    response_bytes: Vec<u8>,
}

/// What kind of response completes one locally initiated setup request.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum OutgoingSetupKind {
    KeyPackageRequest,
    Welcome,
    GroupJoinRequest,
    ChannelKeyPackageRequest,
    ChannelWelcome,
}

#[derive(Debug, Clone)]
struct OutgoingSetup {
    conversation_id: [u8; 16],
    transaction_id: TransactionId,
    kind: OutgoingSetupKind,
    scope: Option<ChannelScope>,
}

impl OutgoingSetupKind {
    fn from_message(message: &SetupMessage) -> Result<Self, ChatError> {
        match message {
            SetupMessage::KeyPackageRequest { .. } => Ok(Self::KeyPackageRequest),
            SetupMessage::Welcome { .. } => Ok(Self::Welcome),
            SetupMessage::GroupJoinRequest { .. } => Ok(Self::GroupJoinRequest),
            SetupMessage::ChannelKeyPackageRequest { .. } => Ok(Self::ChannelKeyPackageRequest),
            SetupMessage::ChannelWelcome { .. } => Ok(Self::ChannelWelcome),
            _ => Err(ChatError::InvalidSetup(
                "unexpected outbound setup request type",
            )),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum GroupRequestKind {
    Welcome,
    Commit,
}

#[derive(Debug, Clone, Copy)]
struct GroupRequest {
    conversation_id: [u8; 16],
    channel_scope: Option<ChannelScope>,
    transaction_id: TransactionId,
    peer: PeerId,
    operation: GroupOperation,
    kind: GroupRequestKind,
}

/// State change from an inbound setup request plus the response to hand back
/// to the transport. Keeping these together lets validation reject a frame
/// before any group state is touched while still sending rejection acks.
struct RequestOutcome {
    response: Option<SetupMessage>,
    rejection: Option<ChatError>,
}

impl RequestOutcome {
    fn respond(message: SetupMessage) -> Self {
        Self {
            response: Some(message),
            rejection: None,
        }
    }

    fn respond_and_reject(message: SetupMessage, error: ChatError) -> Self {
        Self {
            response: Some(message),
            rejection: Some(error),
        }
    }
}

/// One signed MLS ciphertext envelope waiting for a reconnect. The plaintext
/// display text lives only in `ChatMessage`; this queue never copies it.
#[derive(Clone, PartialEq, Eq)]
struct QueuedMessage {
    peer: PeerId,
    conversation_id: [u8; 16],
    channel_id: [u8; 16],
    message_id: [u8; 16],
    queued_at: u64,
    expires_at: u64,
    envelope_bytes: Vec<u8>,
}

impl fmt::Debug for QueuedMessage {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("QueuedMessage")
            .field("peer", &self.peer.to_string())
            .field("conversation_id", &hex(&self.conversation_id))
            .field("channel_id", &hex(&self.channel_id))
            .field("message_id", &hex(&self.message_id))
            .field("queued_at", &self.queued_at)
            .field("expires_at", &self.expires_at)
            .field("envelope_len", &self.envelope_bytes.len())
            .field("envelope_bytes", &"<mls-ciphertext>")
            .finish_non_exhaustive()
    }
}

fn offline_expiry_elapsed(expires_at: u64, now: u64) -> bool {
    expires_at != 0 && expires_at <= now
}

impl QueuedMessage {
    fn is_expired(&self, now: u64) -> bool {
        offline_expiry_elapsed(self.expires_at, now)
    }
}

/// Records written before expiry existed receive a fresh local lifetime on
/// restore instead of being silently kept forever or instantly discarded.
fn restored_offline_expiry(expires_at: u64, now: u64) -> u64 {
    if expires_at == 0 {
        now.saturating_add(OFFLINE_QUEUE_TTL_SECS)
    } else {
        expires_at
    }
}

/// Drop locally expired ciphertext and report conversations whose encrypted
/// record must be rewritten. No peer timestamp is consulted.
fn prune_expired_offline_queue(queue: &mut VecDeque<QueuedMessage>, now: u64) -> HashSet<[u8; 16]> {
    let mut kept = VecDeque::with_capacity(queue.len());
    let mut changed = HashSet::new();
    while let Some(item) = queue.pop_front() {
        if item.is_expired(now) {
            changed.insert(item.conversation_id);
        } else {
            kept.push_back(item);
        }
    }
    *queue = kept;
    changed
}

/// Only an already MLS-authenticated receipt for the exact peer and message may
/// delete a queued envelope; a transport acknowledgement is never sufficient.
fn remove_verified_receipt_from_queue(
    queue: &mut VecDeque<QueuedMessage>,
    peer: &PeerId,
    message_id: &[u8; 16],
) -> bool {
    let before = queue.len();
    queue.retain(|item| !(item.peer == *peer && item.message_id == *message_id));
    queue.len() != before
}
