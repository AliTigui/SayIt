include!("controller/prelude_1.rs");
include!("controller/prelude_2.rs");
include!("controller/prelude_3.rs");

include!("controller/impl_startup.rs");
include!("controller/impl_pairwise.rs");
include!("controller/impl_trust.rs");
include!("controller/impl_network.rs");
include!("controller/impl_conversations.rs");
include!("controller/impl_files.rs");
include!("controller/impl_state.rs");
include!("controller/impl_setup.rs");
include!("controller/impl_setup_channel.rs");
include!("controller/impl_file_transfer.rs");
include!("controller/impl_messaging.rs");

impl fmt::Debug for MessengerController {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("MessengerController")
            .field("peer", &self.identity.peer_id().to_string())
            .field("connection", self.network.state())
            .field("conversations", &self.conversations)
            .field("pending_key_packages", &self.pending_key_packages.len())
            .field("messages", &self.messages.len())
            .field("offline_queue", &self.offline_queue.len())
            .field("saved_addresses", &self.dialed_addresses.len())
            .field("active", &self.active)
            .finish_non_exhaustive()
    }
}

fn backoff_delay(config: &RedialConfig, attempt: u32) -> Duration {
    let exponent = attempt.saturating_sub(1).min(32);
    (0..exponent).fold(config.base_delay, |delay, _| {
        delay.saturating_mul(2).min(config.max_delay)
    })
}

fn address_peer(address: &Multiaddr) -> Result<PeerId, ChatError> {
    let swarm_peer = address
        .iter()
        .find_map(|protocol| match protocol {
            Protocol::P2p(peer) => Some(peer),
            _ => None,
        })
        .ok_or_else(|| ChatError::InvalidPeerId("address must end in /p2p/<peer-id>".to_owned()))?;
    identity_peer(swarm_peer)
}

fn identity_peer(peer: SwarmPeerId) -> Result<PeerId, ChatError> {
    peer.to_string()
        .parse::<PeerId>()
        .map_err(|error| ChatError::InvalidPeerId(error.to_string()))
}

fn swarm_peer(peer: &PeerId) -> Result<SwarmPeerId, ChatError> {
    peer.to_string()
        .parse::<SwarmPeerId>()
        .map_err(|error| ChatError::InvalidPeerId(error.to_string()))
}

fn frame_members(frame: &ChannelFrame) -> Result<BTreeSet<PeerId>, ChatError> {
    match &frame.kind {
        ChannelFrameKind::Create { members, .. } | ChannelFrameKind::SetMembers { members } => {
            Ok(members.iter().copied().collect())
        }
        _ => Err(ChatError::InvalidChannelFrame("frame has no member set")),
    }
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

#[cfg(test)]
mod tests {
    include!("controller/tests_1.rs");
    include!("controller/tests_2.rs");
    include!("controller/tests_3.rs");
    include!("controller/tests_4.rs");
    include!("controller/tests_5.rs");
}
