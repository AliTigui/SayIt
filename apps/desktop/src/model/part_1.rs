// UI state and pure helpers. This module has no GUI-toolkit dependency so it
// can be unit-tested on any host, including machines without display libraries.

use std::net::SocketAddr;

use std::str::FromStr;

use p2p_chat::{
    ChannelGroupStatus, ContactTrustPolicy, ConversationInfo, SecurityConfig, TrustedContactRecord,
    parse_address,
};

use p2p_core::AppInfo;

use p2p_identity::{ContactOnionRoute, LocalOnionRotation};

use p2p_network::{
    DialPolicy, NetworkConfig, NetworkPrivacyStatus, RelayMode, TorStatus, TransportPrivacyMode,
};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Theme {
    Light,
    Dark,
}

pub fn next_theme(current: Theme) -> Theme {
    match current {
        Theme::Light => Theme::Dark,
        Theme::Dark => Theme::Light,
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StatusRow {
    pub label: &'static str,
    pub value: String,
}

/// The only operation allowed to run during a frame. Argon2id runs on a worker
/// thread so the GUI never blocks.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VaultOperation {
    Creating,
    Unlocking,
}

/// Public-only snapshot of an unlocked vault. No passwords, private keys, or
/// other private material ever cross into the view model.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UnlockedInfo {
    pub peer_id: String,
    pub fingerprint: String,
    pub profile_id: String,
    pub kdf_summary: String,
}

/// Observed state of the local encrypted vault. This projects real storage
/// state; it never implies that networking or messaging is implemented.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum VaultState {
    Missing,
    Locked,
    Busy(VaultOperation),
    Unlocked(UnlockedInfo),
    Failed {
        operation: VaultOperation,
        message: String,
    },
}

/// User-editable network settings. A fresh install defaults to the embedded
/// Arti Tor client with a v3 onion service; direct transport and external
/// SOCKS5 are explicit opt-ins. Every optional discovery/relay field is off or
/// empty by default. These are local configuration values, not observed
/// capabilities.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NetworkOptions {
    pub transport_mode: TransportPrivacyMode,
    pub socks5_proxy: String,
    pub enable_identify: bool,
    pub enable_ping: bool,
    pub enable_mdns: bool,
    pub enable_kad: bool,
    pub kad_bootstrap_peers: String,
    pub dial_policy: DialPolicy,
    pub relay_mode: RelayMode,
    pub relay_servers: String,
    pub enable_autonat: bool,
    pub enable_dcutr: bool,
}

impl NetworkOptions {
    /// Explicit direct-route settings for callers that deliberately accept
    /// direct IP exposure. This is not the GUI default.
    pub fn direct() -> Self {
        Self {
            transport_mode: TransportPrivacyMode::Direct,
            ..Self::default()
        }
    }
}

impl Default for NetworkOptions {
    fn default() -> Self {
        Self {
            transport_mode: TransportPrivacyMode::ManagedTor,
            socks5_proxy: String::new(),
            enable_identify: false,
            enable_ping: false,
            enable_mdns: false,
            enable_kad: false,
            kad_bootstrap_peers: String::new(),
            dial_policy: DialPolicy::DirectAllowed,
            relay_mode: RelayMode::Off,
            relay_servers: String::new(),
            enable_autonat: false,
            enable_dcutr: false,
        }
    }
}

impl NetworkOptions {
    /// Convert the text fields to a validated worker configuration. Only
    /// user-supplied direct addresses are accepted; discovery and relay peers
    /// are never defaulted or auto-dialed by the GUI.
    pub fn to_config(&self) -> Result<NetworkConfig, String> {
        let kad_bootstrap_peers: Vec<_> = self
            .kad_bootstrap_peers
            .split(|ch: char| ch.is_whitespace() || ch == ',')
            .filter(|value| !value.is_empty())
            .map(parse_address)
            .collect::<Result<_, _>>()
            .map_err(|error| format!("Invalid Kademlia bootstrap address: {error}"))?;
        let relay_servers: Vec<_> = self
            .relay_servers
            .split(|ch: char| ch.is_whitespace() || ch == ',')
            .filter(|value| !value.is_empty())
            .map(parse_address)
            .collect::<Result<_, _>>()
            .map_err(|error| format!("Invalid relay server address: {error}"))?;

        let socks5_proxy = if self.socks5_proxy.trim().is_empty() {
            None
        } else {
            Some(SocketAddr::from_str(self.socks5_proxy.trim()).map_err(|_| {
                "SOCKS5 proxy must be an IP address and port, not a hostname".to_owned()
            })?)
        };

        if self.transport_mode.uses_external_socks5() && socks5_proxy.is_none() {
            return Err(
                "External SOCKS5 route requires a proxy IP address and port; direct fallback is disabled"
                    .to_owned(),
            );
        }
        if !self.transport_mode.uses_external_socks5() && socks5_proxy.is_some() {
            return Err("SOCKS5 proxy requires an external SOCKS5 route mode".to_owned());
        }
        if self.transport_mode.is_managed_tor()
            && (self.enable_mdns
                || self.enable_kad
                || self.enable_autonat
                || self.enable_dcutr
                || !self.kad_bootstrap_peers.trim().is_empty()
                || !self.relay_servers.trim().is_empty()
                || self.relay_mode != RelayMode::Off
                || self.dial_policy == DialPolicy::RelayOnly)
        {
            return Err(
                "managed Tor disables direct discovery, relays, AutoNAT, DCUtR and relay-only routing"
                    .to_owned(),
            );
        }
        if self.transport_mode.uses_external_socks5()
            && (self.enable_mdns || self.enable_autonat || self.enable_dcutr)
        {
            return Err("external SOCKS5 route disables mDNS, AutoNAT and DCUtR".to_owned());
        }
        if self.transport_mode.uses_external_socks5() && self.relay_mode == RelayMode::Server {
            return Err(
                "external SOCKS5 route cannot serve as a relay; no listener can accept reservations"
                    .to_owned(),
            );
        }

        if self.enable_kad && kad_bootstrap_peers.is_empty() {
            return Err(
                "Kademlia requires at least one user-supplied bootstrap address".to_owned(),
            );
        }
        if !self.enable_kad && !kad_bootstrap_peers.is_empty() {
            return Err("Kademlia bootstrap addresses require Kademlia to be enabled".to_owned());
        }
        if self.relay_mode == RelayMode::Client && relay_servers.is_empty() {
            return Err(
                "Relay-client mode requires at least one user-supplied relay address".to_owned(),
            );
        }
        if self.relay_mode != RelayMode::Client && !relay_servers.is_empty() {
            return Err("Relay server addresses require relay-client mode".to_owned());
        }
        if self.dial_policy == DialPolicy::RelayOnly && self.relay_mode != RelayMode::Client {
            return Err("Relay-only routing requires relay-client mode".to_owned());
        }
        if self.dial_policy == DialPolicy::RelayOnly && self.enable_dcutr {
            return Err("Relay-only routing disables DCUtR hole punching".to_owned());
        }

        Ok(NetworkConfig {
            transport_mode: self.transport_mode,
            socks5_proxy,
            dial_policy: self.dial_policy,
            enable_identify: self.enable_identify,
            enable_ping: self.enable_ping,
            enable_mdns: self.enable_mdns,
            enable_kad: self.enable_kad,
            relay_mode: self.relay_mode,
            enable_autonat: self.enable_autonat,
            enable_dcutr: self.enable_dcutr,
            kad_bootstrap_peers,
            relay_servers,
            ..NetworkConfig::default()
        })
    }

    /// Whether direct discovery controls are permitted by the selected route.
    /// Privacy-preserving routes reject these settings at validation, so the UI
    /// must not invite the user to enable them.
    pub fn supports_direct_discovery(&self) -> bool {
        !self.transport_mode.uses_external_socks5() && !self.transport_mode.is_managed_tor()
    }

    /// Route semantics shown next to the selector. SOCKS5 is never presented
    /// as verified Tor or as an anonymity guarantee.
    pub fn route_semantics(&self) -> &'static str {
        match self.transport_mode {
            TransportPrivacyMode::ManagedTor => {
                "Embedded Arti Tor: peer traffic uses onion streams only; Tor use is observable, Arti maturity is limited, and anonymity is not verified."
            }
            TransportPrivacyMode::ExternalSocks5 | TransportPrivacyMode::TorRequired => {
                "External SOCKS5: a local proxy is required, but its Tor identity and anonymity properties are NOT verified."
            }
            TransportPrivacyMode::Direct => {
                "Direct TCP (QUIC disabled): peer connections expose your IP address; this is an explicit non-private route."
            }
        }
    }
}

/// Always-visible route label. Observed Arti status is not an anonymity proof,
/// so every route says plainly that it is configured rather than verified.
pub fn route_status_label(mode: TransportPrivacyMode) -> &'static str {
    match mode {
        TransportPrivacyMode::ManagedTor => {
            "Route: Embedded Arti Tor + onion service (configured; anonymity not verified)"
        }
        TransportPrivacyMode::ExternalSocks5 => {
            "Route: External SOCKS5 (Tor not verified; anonymity not verified)"
        }
        TransportPrivacyMode::TorRequired => {
            "Route: External SOCKS5 legacy alias (Tor not verified; anonymity not verified)"
        }
        TransportPrivacyMode::Direct => "Route: Direct TCP (IP exposed; not anonymous)",
    }
}

/// Scope notice placed next to the displayed SAS. The transcript contains only
/// key material; it has no route, onion, proxy, or IP input.
pub fn contact_verification_scope_notice() -> &'static str {
    "SAS compares key material from the out-of-band verification transcript only. It does not verify Tor, the onion address, the network route, IP hiding, traffic-analysis resistance, or real-world identity."
}

/// Public network observations passed from the real Swarm worker. The GUI
/// never invents a connection, a listening address, or an optional capability.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NetworkInfo {
    pub connection: String,
    pub listen_addresses: Vec<String>,
    pub connected_peers: usize,
    pub privacy: NetworkPrivacyStatus,
    /// Arti-derived status when the managed Tor route is active.
    pub tor: Option<TorStatus>,
}

/// Short, visible copy for the file affordance. The native build opens an OS
/// picker; feature-only builds say so instead of offering a dead control.
pub fn file_picker_hint() -> &'static str {
    if cfg!(feature = "native") {
        "Choose a file from your device"
    } else {
        "File picker requires the native build"
    }
}

/// One-line default file explanation. Longer safety boundaries stay in the
/// collapsed details panel so the normal send flow is not a setup checklist.
pub fn file_send_summary() -> &'static str {
    "Files are encrypted and stay quarantined until you explicitly approve them."
}

/// Detailed network wording is opt-in so the default screen stays calm. All
/// values remain off/empty unless the user changes them explicitly.
pub fn network_settings_details() -> &'static str {
    "A fresh install uses the embedded Arti Tor client with a persistent v3 onion service; startup fails closed and networking stays off if Arti cannot initialize. Direct TCP and external SOCKS5 are explicit opt-ins; QUIC is disabled for the pinned PQ transport. Discovery candidates are advisory only: never auto-dialed, trusted, or fingerprint-verified. Relay-only routing avoids direct peer connections, but relay operators still see IPs, timing, and sizes and can deny service; file transfer over a relay is disabled. An external SOCKS5 route requires a local proxy address and removes direct listeners and DNS lookups from this app; a configured SOCKS5 proxy is policy only and the proxy itself is not established as Tor, and timing correlation remains possible. In managed Tor mode all dials and listeners are Arti onion streams only; there is no SOCKS5 fallback. Bootstrapping and onion publication are reported from real Arti status APIs, not simulated. Tor limitations remain: the ISP/local network sees Tor use, entry guards see your source IP, traffic correlation is possible, a stable onion identity is correlatable, Tor is not end-to-end encryption, endpoints can be compromised, and timing/volume analysis remains. Arti onion services are maturity-limited and this is not a production anonymity claim. Application v4 hides sender, conversation, sequence, timestamp, and message kind inside encrypted MLS state, but the network still observes timing, direction, volume, and coarse size. Wire bytes carry no transferable long-term-key authorship proof; recipients with MLS state can still attribute messages. Apply settings to save them in the encrypted vault and restart connections. Restarting clears session-only message text and active transfers."
}

fn channel_group_label(status: ChannelGroupStatus) -> String {
    match status {
        ChannelGroupStatus::DefaultOnParent => "default text on parent MLS group".to_owned(),
        ChannelGroupStatus::DerivedReady => "derived text group ready".to_owned(),
        ChannelGroupStatus::DerivedSettingUp { awaited } => {
            format!("derived text group setting up ({awaited} acknowledgement(s) outstanding)")
        }
        ChannelGroupStatus::Missing => "derived text group not started".to_owned(),
    }
}

fn channel_group_access(status: ChannelGroupStatus) -> String {
    match status {
        ChannelGroupStatus::DefaultOnParent => {
            "default text uses parent MLS group · all parent members hold its keys · not a complete ACL".to_owned()
        }
        ChannelGroupStatus::DerivedReady => {
            "non-default text and receipts use a ready derived MLS group · parent policy stays on parent group · not a complete ACL".to_owned()
        }
        ChannelGroupStatus::DerivedSettingUp { awaited } => format!(
            "derived MLS group setting up · {awaited} acknowledgement(s) outstanding · non-default text blocked · parent policy stays on parent group"
        ),
        ChannelGroupStatus::Missing => {
            "derived MLS group not started · non-default text blocked · parent policy stays on parent group".to_owned()
        }
    }
}

/// Statuses are observations, not aspirations. Vault state, connection state,
/// and file integrity come from real workers and verified frames. With no
/// controller attached this keeps the fail-closed default: no scanner and an
/// empty release allowlist.
pub fn security_rows(
    state: &VaultState,
    network: Option<&NetworkInfo>,
    group: Option<&ConversationInfo>,
) -> Vec<StatusRow> {
    security_rows_with_scanner(state, network, group, None)
}

/// Same status view with the controller's actual scanner configuration. A
/// configured adapter is never described as clean or safe; only a per-transfer
/// result from `SecurityConfig::scan` can change that, and release still needs
/// a non-empty explicit allowlist.
pub fn security_rows_with_scanner(
    state: &VaultState,
    network: Option<&NetworkInfo>,
    group: Option<&ConversationInfo>,
    security: Option<&SecurityConfig>,
) -> Vec<StatusRow> {
    let (vault, identity, fingerprint, key_protection) = match state {
        VaultState::Missing => (
            "Not created".to_owned(),
            "Not available (no vault)".to_owned(),
            "Available after vault creation".to_owned(),
            "Not active".to_owned(),
        ),
        VaultState::Locked => (
            "Locked".to_owned(),
            "Not available (vault locked)".to_owned(),
            "Available after unlock".to_owned(),
            "Not active".to_owned(),
        ),
        VaultState::Busy(VaultOperation::Creating) => (
            "Creating (Argon2id running)".to_owned(),
            "Not available (vault creating)".to_owned(),
            "Available after creation".to_owned(),
            "Being derived".to_owned(),
        ),
        VaultState::Busy(VaultOperation::Unlocking) => (
            "Unlocking (Argon2id running)".to_owned(),
            "Not available (vault unlocking)".to_owned(),
            "Available after unlock".to_owned(),
            "Being verified".to_owned(),
        ),
        VaultState::Unlocked(info) => (
            format!("Unlocked · {}", truncate(&info.profile_id, 16)),
            truncate(&info.peer_id, 18).to_owned(),
            info.fingerprint.clone(),
            info.kdf_summary.clone(),
        ),
        VaultState::Failed { .. } => (
            "Last operation failed".to_owned(),
            "Not available (vault locked)".to_owned(),
            "Available after unlock".to_owned(),
            "Not active".to_owned(),
        ),
    };

    let message_encryption = match state {
        VaultState::Unlocked(_) => {
            "MLS available (joined groups restored from encrypted vault when present)".to_owned()
        }
        VaultState::Missing | VaultState::Locked | VaultState::Failed { .. } => {
            "Not active (vault locked)".to_owned()
        }
        VaultState::Busy(_) => "Available after unlock".to_owned(),
    };

    let connection = network
        .map(|info| info.connection.clone())
        .unwrap_or_else(|| "Not started".to_owned());
    let listening = match network {
        Some(info) if !info.listen_addresses.is_empty() => info.listen_addresses.join(" · "),
        Some(_) => "None reported".to_owned(),
        None => "Not started".to_owned(),
    };

    let default_privacy = NetworkPrivacyStatus::default();
    let privacy = network
        .map(|info| &info.privacy)
        .unwrap_or(&default_privacy);
    let enabled = |value: bool| if value { "on" } else { "off" };
    let bootstrap_services = if privacy.kad_bootstrap_peers == 0 && privacy.relay_servers == 0 {
        "None configured".to_owned()
    } else {
        format!(
            "{} user-supplied Kademlia bootstrap peer(s) · {} user-supplied relay server(s)",
            privacy.kad_bootstrap_peers, privacy.relay_servers
        )
    };
    let optional_capabilities = format!(
        "identify {} · ping {} · mDNS {} · Kademlia {} · AutoNAT {} · DCUtR {}",
        enabled(privacy.identify_enabled),
        enabled(privacy.ping_enabled),
        enabled(privacy.mdns_enabled),
        enabled(privacy.kad_enabled),
        enabled(privacy.autonat_enabled),
        enabled(privacy.dcutr_enabled)
    );
    let discovery_candidates = format!(
        "{} mDNS candidate(s) · {} Kademlia route(s) · advisory only",
        privacy.discovered_candidates, privacy.kad_routes
    );
    let relay_configuration = format!(
        "{} · {} configured relay server(s)",
        privacy.relay_mode.description(),
        privacy.relay_servers
    );
    let relay_observations = format!(
        "{} reservation event(s) observed since startup · {} circuit event(s) observed since startup · {} relayed connection(s) live at last observation · no trust implied",
        privacy.relay_reservations, privacy.relay_circuits, privacy.relayed_connections
    );

    let (group_control, pending_group_change) = match group {
        Some(info) => {
            let admin = truncate(&info.admin.to_string(), 14).to_owned();
            let pending = info
                .pending_operation
                .map(|operation| format!("{} (awaiting acknowledgements)", operation.description()))
                .unwrap_or_else(|| "none".to_owned());
            (
                format!(
                    "Admin {admin} · {} members in local view",
                    info.members.len()
                ),
                pending,
            )
        }
        None => (
            "No active MLS group".to_owned(),
            "none (no group operation)".to_owned(),
        ),
    };

    let (active_channel, channel_policy, channel_access) = match group {
        Some(info) => {
            let selected = info.active_channel.and_then(|id| {
                info.channels
                    .iter()
                    .find(|channel| channel.channel_id == id)
            });
            let active_channel = match selected {
                Some(channel) => format!(
                    "#{} · revision {} · {}",
                    truncate(&channel.name, 16),
                    channel.revision,
                    channel_group_label(channel.group_status)
                ),
                None => "No channel selected".to_owned(),
            };
            let channel_policy = match selected {
                Some(channel) => format!(
                    "parent MLS group (CHN1) · {} allowed members · policy {}",
                    channel.members.len(),
                    if channel.policy_acknowledged {
                        "acknowledged"
                    } else {
                        "awaiting receipts"
                    }
                ),
                None => "none (no channel selected)".to_owned(),
            };
            let channel_access = match selected {
                Some(channel) => channel_group_access(channel.group_status),
                None => format!(
                    "{} channels in local view · default text uses parent MLS group · parent policy metadata is not a complete ACL",
                    info.channels.len()
                ),
            };
            (active_channel, channel_policy, channel_access)
        }
        None => (
            "No channel selected".to_owned(),
            "none (no active MLS group)".to_owned(),
            "none (no active MLS group)".to_owned(),
        ),
    };

    let scanner_status = match security.and_then(SecurityConfig::scanner) {
        None => "No scanner configured".to_owned(),
        Some(_) => {
            "Scanner adapter configured; status is per transfer and no result is assumed".to_owned()
        }
    };
    let release_status = match security.map(SecurityConfig::release_policy) {
        Some(policy) if !policy.allowed_extensions.is_empty() => format!(
            "{} explicitly allowed extension(s); each release still requires an explicit no-threat independent scanner result and structural validation",
            policy.allowed_extensions.len()
        ),
        _ => "Release allowlist empty (all releases denied)".to_owned(),
    };

    let tor_status = network.and_then(|info| info.tor.as_ref());
    let anonymity = if privacy.transport_mode.is_managed_tor() {
        match tor_status {
            Some(tor) => format!(
                "Embedded Arti v3 onion service: bootstrap {}% (ready: {}, blocked: {}), onion state {}, descriptor {}. The ISP/local network sees Tor use, entry guards see your source IP, traffic correlation is possible, a stable onion identity is correlatable, Tor is not end-to-end encryption, endpoint compromise and timing/volume analysis remain. Arti onion services are maturity-limited; this is not a production anonymity claim.",
                tor.bootstrap_percent,
                enabled(tor.bootstrap_ready),
                enabled(tor.bootstrap_blocked),
                tor.onion_state,
                if tor.onion_published {
                    "published"
                } else {
                    "not published"
                },
            ),
            None => "Embedded Arti Tor selected; no Arti status has been observed yet".to_owned(),
        }
    } else {
        "No managed Tor, onion service, I2P, or mixnet in this route; an external SOCKS5 proxy is policy only, may hide IP from a direct peer, but Tor identity and reachability are not established, and peers or relays can observe timing, volume, and coarse size metadata"
            .to_owned()
    };

    let mut rows = vec![
        StatusRow {
            label: "Connection",
            value: connection,
        },
        StatusRow {
            label: "Listening",
            value: listening,
        },
        StatusRow {
            label: "Local vault",
            value: vault,
        },
        StatusRow {
            label: "Local identity",
            value: identity,
        },
        StatusRow {
            label: "Fingerprint",
            value: fingerprint,
        },
        StatusRow {
            label: "Key protection",
            value: key_protection,
        },
        StatusRow {
            label: "Message encryption",
            value: message_encryption,
        },
        StatusRow {
            label: "Key agreement",
            value: "MLS 0x0051 (ML-KEM-768 / ML-DSA-65); transport uses classical Noise plus a separate pinned PQ handshake; QUIC is disabled. Independent validation pending.".to_owned(),
        },
        StatusRow {
            label: "Message metadata",
            value: "Application v4 keeps sender, conversation, sequence, timestamp, and kind inside encrypted MLS state; relays and proxies still observe IP, timing, volume, and coarse size".to_owned(),
        },
        StatusRow {
            label: "Authorship deniability",
            value: "No transferable long-term-key authorship proof in wire bytes; group members with MLS state can still attribute messages".to_owned(),
        },
        StatusRow {
            label: "Group control",
            value: group_control,
        },
        StatusRow {
            label: "Pending group change",
            value: pending_group_change,
        },
        StatusRow {
            label: "Active channel",
            value: active_channel,
        },
        StatusRow {
            label: "Channel policy",
            value: channel_policy,
        },
        StatusRow {
            label: "Channel access",
            value: channel_access,
        },
        StatusRow {
            label: "File scanner",
            value: scanner_status,
        },
        StatusRow {
            label: "Release allowlist",
            value: release_status,
        },
        StatusRow {
            label: "File format validation",
            value: "Structural TXT / PNG / GIF only (not malware detection)".to_owned(),
        },
        StatusRow {
            label: "Attachment storage",
            value: "Ciphertext at rest in the encrypted vault".to_owned(),
        },
        StatusRow {
            label: "Quarantine deletion",
            value: "Retain by default; explicit request only where enabled".to_owned(),
        },
        StatusRow {
            label: "Transport mode",
            value: privacy.transport_mode.description().to_owned(),
        },
        StatusRow {
            label: "SOCKS5 proxy",
            value: if privacy.socks5_proxy_configured {
                "Configured (policy only; proxy identity and reachability not established)".to_owned()
            } else {
                "Not configured".to_owned()
            },
        },
        StatusRow {
            label: "Route policy",
            value: privacy.dial_policy.description().to_owned(),
        },
        StatusRow {
            label: "Bootstrap services",
            value: bootstrap_services,
        },
        StatusRow {
            label: "Optional capabilities",
            value: optional_capabilities,
        },
        StatusRow {
            label: "Discovery candidates",
            value: discovery_candidates,
        },
        StatusRow {
            label: "Relay configuration",
            value: relay_configuration,
        },
        StatusRow {
            label: "Relay observations",
            value: relay_observations,
        },
        StatusRow {
            label: "NAT observation",
            value: privacy.nat_description().to_owned(),
        },
        StatusRow {
            label: "Identify observation",
            value: format!(
                "{} identify event(s) observed since startup · transport metadata only",
                privacy.identified_peers
            ),
        },
        StatusRow {
            label: "Anonymity limits",
            value: anonymity,
        },
    ];
    if let Some(tor) = tor_status {
        rows.push(StatusRow {
            label: "Tor bootstrap",
            value: format!(
                "{}% from Arti bootstrap status · ready {} · blocked {}",
                tor.bootstrap_percent,
                enabled(tor.bootstrap_ready),
                enabled(tor.bootstrap_blocked)
            ),
        });
        rows.push(StatusRow {
            label: "Onion service",
            value: format!(
                "state {} · descriptor {}",
                tor.onion_state,
                if tor.onion_published {
                    "published"
                } else {
                    "not published"
                }
            ),
        });
        rows.push(StatusRow {
            label: "Local onion address",
            value: tor
                .onion_address
                .clone()
                .unwrap_or_else(|| "Not published by Arti yet; no address is invented".to_owned()),
        });
    }
    rows
}

/// Public-only trust status derived from locally stored contact records. No
/// connection, discovery, certificate, or proxy state can appear as trust here.
pub fn contact_trust_rows(
    policy: ContactTrustPolicy,
    records: &[TrustedContactRecord],
) -> Vec<StatusRow> {
    let mut rows = vec![
        StatusRow {
            label: "Contact policy",
            value: policy.description().to_owned(),
        },
        StatusRow {
            label: "Contact records",
            value: format!(
                "{} encrypted local record(s); connection and discovery events never change trust",
                records.len()
            ),
        },
    ];
    if records.is_empty() {
        rows.push(StatusRow {
            label: "Contact trust",
            value: "No contacts imported".to_owned(),
        });
        return rows;
    }
    for record in records {
        let name = record.display_name().unwrap_or("unnamed contact");
        let fingerprint = record
            .fingerprint()
            .map(|value| truncate(value.as_ref(), 22).to_owned())
            .unwrap_or_else(|_| "unavailable".to_owned());
        let verified = if record.verified_at() == 0 {
            "no local verification time".to_owned()
        } else {
            format!("local verification time {}", record.verified_at())
        };
        rows.push(StatusRow {
            label: "Contact trust",
            value: format!(
                "{} · {name} · {fingerprint} · {} · {} · {verified}",
                truncate(&record.peer().to_string(), 14),
                record.state().description(),
                record.reason().description()
            ),
        });
    }
    rows
}

/// Route-only status rows. These never appear in the contact trust panel and
/// deliberately say that the configured route is not an anonymity proof.
pub fn onion_rotation_rows(
    local: Option<&LocalOnionRotation>,
    routes: &[ContactOnionRoute],
) -> Vec<StatusRow> {
    let mut rows = vec![StatusRow {
        label: "Local onion rotation",
        value: match local {
            Some(rotation) => format!(
                "{} · generation {} · updated at {} · configured route; anonymity not verified",
                rotation.state().description(),
                rotation.generation(),
                rotation.updated_at()
            ),
            None => "No explicit rotation recorded; persistent identity may be linkable".to_owned(),
        },
    }];
    if let Some(rotation) = local
        && let Some(generation) = rotation.proposed_generation()
    {
        rows.push(StatusRow {
            label: "Local successor",
            value: format!(
                "generation {generation} signed but not published; no automatic activation"
            ),
        });
    }
    if routes.is_empty() {
        rows.push(StatusRow {
            label: "Contact route",
            value: "No signed contact route recorded".to_owned(),
        });
        return rows;
    }
    for route in routes {
        let suffix = match route.proposed_generation() {
            Some(generation) => format!(" · successor generation {generation} staged"),
            None => String::new(),
        };
        rows.push(StatusRow {
            label: "Contact route",
            value: format!(
                "{} · {} · generation {}{suffix} · configured route; anonymity not verified",
                truncate(&route.peer().to_string(), 14),
                route.state().description(),
                route.generation()
            ),
        });
    }
    rows
}

fn truncate(value: &str, max_chars: usize) -> &str {
    match value.char_indices().nth(max_chars) {
        Some((byte_index, _)) => &value[..byte_index],
        None => value,
    }
}

pub fn runtime_banner(info: &AppInfo, state: &VaultState, network: Option<&NetworkInfo>) -> String {
    let vault = match state {
        VaultState::Missing => "no local vault",
        VaultState::Locked => "vault locked",
        VaultState::Busy(_) => "vault operation in progress",
        VaultState::Unlocked(_) => "vault unlocked",
        VaultState::Failed { .. } => "vault operation failed",
    };
    let networking = match network {
        Some(info) if info.connected_peers > 0 => "peer-to-peer connected",
        Some(_) => "peer-to-peer listening",
        None => "networking not started",
    };
    format!(
        "Native Rust runtime · v{} · {} · {vault} · {networking}",
        info.version, info.protocol
    )
}
