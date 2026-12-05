/// Display names are labels, never authorization credentials.
pub fn contact_name(contacts: &[TrustedContactRecord], peer: p2p_chat::PeerId) -> String {
    contacts
        .iter()
        .find(|contact| contact.peer() == peer)
        .and_then(|contact| contact.display_name())
        .map(|name| {
            name.chars()
                .filter(|character| {
                    !character.is_control()
                        && !matches!(character, '\u{202a}'..='\u{202e}' | '\u{2066}'..='\u{2069}')
                })
                .collect()
        })
        .unwrap_or_else(|| {
            format!(
                "Contact {}",
                peer.to_string()
                    .chars()
                    .rev()
                    .take(8)
                    .collect::<String>()
                    .chars()
                    .rev()
                    .collect::<String>()
            )
        })
}

pub fn composer_block_reason(info: &ConversationInfo) -> Option<&'static str> {
    if info.status != p2p_chat::ConversationStatus::Joined {
        return Some("Connecting your encrypted chat…");
    }
    if info.pending_operation.is_some() {
        return Some("Waiting for members to confirm the chat update…");
    }
    let Some(channel) = info
        .channels
        .iter()
        .find(|channel| Some(channel.channel_id) == info.active_channel)
    else {
        return Some("Choose a channel in Chat details.");
    };
    if !channel.group_status.is_ready_for_text() {
        return Some("Setting up this encrypted channel…");
    }
    None
}

pub fn delivery_label(state: p2p_chat::DeliveryState) -> &'static str {
    use p2p_chat::DeliveryState;
    match state {
        DeliveryState::Composed => "Sending…",
        DeliveryState::Queued => "Waiting for connection",
        DeliveryState::SentToPeer => "Sent",
        DeliveryState::Delivered => "Delivered",
        DeliveryState::Read => "Read",
        DeliveryState::Failed => "Not sent",
    }
}

impl NetworkOptions {
    /// One encrypted setting avoids inconsistent mode/proxy pairs after a crash.
    /// Only the route controls currently exposed by the desktop are persisted.
    pub fn saved_value(&self) -> Result<String, String> {
        self.to_config()?;
        let mode = match self.transport_mode {
            TransportPrivacyMode::ManagedTor => "managed-tor",
            TransportPrivacyMode::Direct => "direct",
            TransportPrivacyMode::ExternalSocks5 | TransportPrivacyMode::TorRequired => {
                "external-socks5"
            }
        };
        Ok(format!("{mode}\n{}", self.socks5_proxy.trim()))
    }

    pub fn from_saved_value(value: &str) -> Result<Self, String> {
        let (mode, proxy) = value
            .split_once('\n')
            .ok_or("Invalid saved network settings")?;
        let transport_mode = match mode {
            "managed-tor" => TransportPrivacyMode::ManagedTor,
            "direct" => TransportPrivacyMode::Direct,
            "external-socks5" => TransportPrivacyMode::ExternalSocks5,
            _ => return Err("Unknown saved network route".to_owned()),
        };
        let options = Self {
            transport_mode,
            socks5_proxy: proxy.to_owned(),
            ..Self::default()
        };
        options.to_config()?;
        Ok(options)
    }
}
