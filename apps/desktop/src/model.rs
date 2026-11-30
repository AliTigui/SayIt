//! UI state and pure helpers. This module has no GUI-toolkit dependency so it
//! can be unit-tested on any host, including machines without display libraries.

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
                "Direct TCP/QUIC: peer connections expose your IP address; this is an explicit non-private route."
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
        TransportPrivacyMode::Direct => "Route: Direct TCP/QUIC (IP exposed; not anonymous)",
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
    "A fresh install uses the embedded Arti Tor client with a persistent v3 onion service; startup fails closed and networking stays off if Arti cannot initialize. Direct TCP/QUIC, external SOCKS5, relays, discovery, AutoNAT and DCUtR are explicit opt-ins. Discovery candidates are advisory only: never auto-dialed, trusted, or fingerprint-verified. Relay-only routing avoids direct peer connections, but relay operators still see IPs, timing, and sizes and can deny service; file transfer over a relay is disabled. An external SOCKS5 route requires a local proxy address and removes direct listeners and DNS lookups from this app; a configured SOCKS5 proxy is policy only and the proxy itself is not established as Tor, and timing correlation remains possible. In managed Tor mode all dials and listeners are Arti onion streams only; there is no SOCKS5 fallback. Bootstrapping and onion publication are reported from real Arti status APIs, not simulated. Tor limitations remain: the ISP/local network sees Tor use, entry guards see your source IP, traffic correlation is possible, a stable onion identity is correlatable, Tor is not end-to-end encryption, endpoints can be compromised, and timing/volume analysis remains. Arti onion services are maturity-limited and this is not a production anonymity claim. MLS v3 hides sender, conversation, sequence, timestamp, and message kind inside encrypted MLS state, but the network still observes timing, direction, volume, and coarse size. Wire bytes carry no transferable long-term-key authorship proof; recipients with MLS state can still attribute messages. Settings apply when the network worker starts: lock and unlock the vault after changing them."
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
            value: "MLS_192_MLKEM768_AES256GCM_SHA384_MLDSA65 (0x0051); setup/file signatures use ML-DSA-65 and direct QUIC negotiates X25519MLKEM768; TCP/Noise and TLS PeerId authentication remain classical".to_owned(),
        },
        StatusRow {
            label: "Message metadata",
            value: "MLS v3 keeps sender, conversation, sequence, timestamp, and kind inside encrypted state; relays and proxies still observe IP, timing, volume, and coarse size".to_owned(),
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

#[cfg(test)]
mod tests {
    use super::*;
    use p2p_chat::{ChannelInfo, ConversationStatus, GroupOperation};
    use p2p_identity::{ContactTrustState, Identity, TrustChangeReason};

    #[test]
    fn theme_toggles() {
        assert_eq!(next_theme(Theme::Dark), Theme::Light);
        assert_eq!(next_theme(Theme::Light), Theme::Dark);
    }

    fn unlocked_info() -> UnlockedInfo {
        UnlockedInfo {
            peer_id: "12D3KooWExamplePeerIdValue123456789".to_owned(),
            fingerprint:
                "P2PMSGR-ED25519-ABCDEFGH-IJKLMNOP-QRSTUVWX-YZ234567-89ABCDEF-GHIJKLMN-OPQR"
                    .to_owned(),
            profile_id: "0123456789abcdef0123456789abcdef".to_owned(),
            kdf_summary: "Argon2id · 64 MiB · t=3 · p=1".to_owned(),
        }
    }

    fn network_info(connected_peers: usize) -> NetworkInfo {
        NetworkInfo {
            connection: format!("Connected ({connected_peers})"),
            listen_addresses: vec!["/ip4/127.0.0.1/tcp/4001".to_owned()],
            connected_peers,
            privacy: NetworkPrivacyStatus::default(),
            tor: None,
        }
    }

    #[test]
    fn security_rows_report_real_vault_and_network_state() {
        let info = unlocked_info();
        let network = network_info(1);
        let rows = security_rows(&VaultState::Unlocked(info.clone()), Some(&network), None);

        assert_eq!(rows.len(), 31);
        assert!(
            rows.iter()
                .any(|row| row.label == "Fingerprint" && row.value == info.fingerprint)
        );
        assert!(rows.iter().any(|row| row.value.contains("Unlocked")));
        assert!(rows.iter().any(|row| row.label == "Key protection"));
        assert!(rows.iter().any(|row| {
            row.label == "File format validation"
                && row.value.contains("TXT / PNG / GIF")
                && row.value.contains("not malware detection")
        }));
        assert!(rows.iter().any(|row| {
            row.label == "Attachment storage" && row.value.contains("Ciphertext at rest")
        }));
        assert!(rows.iter().any(|row| {
            row.label == "Quarantine deletion"
                && row.value.contains("Retain by default")
                && row.value.contains("explicit request")
        }));
        assert!(
            rows.iter()
                .any(|row| row.label == "Message encryption" && row.value.contains("MLS available"))
        );
        assert!(rows.iter().any(|row| {
            row.label == "Key agreement"
                && row.value.contains("0x0051")
                && row.value.contains("ML-DSA-65")
                && row.value.contains("X25519MLKEM768")
                && row.value.contains("classical")
        }));
        assert!(rows.iter().any(|row| {
            row.label == "Message metadata" && row.value.contains("MLS v3 keeps sender")
        }));
        assert!(rows.iter().any(|row| {
            row.label == "Authorship deniability"
                && row.value.contains("group members with MLS state")
        }));
        assert!(
            rows.iter()
                .any(|row| row.label == "Connection" && row.value == network.connection)
        );
        assert!(
            rows.iter()
                .any(|row| row.label == "Listening" && row.value.contains("tcp/4001"))
        );
        for row in rows.iter().filter(|row| {
            matches!(
                row.label,
                "Message encryption"
                    | "Key agreement"
                    | "Message metadata"
                    | "Authorship deniability"
                    | "Group control"
                    | "Pending group change"
                    | "Active channel"
                    | "Channel policy"
                    | "Channel access"
                    | "File scanner"
                    | "Release allowlist"
                    | "File format validation"
                    | "Attachment storage"
                    | "Quarantine deletion"
                    | "Bootstrap services"
                    | "Optional capabilities"
                    | "Discovery candidates"
                    | "Relay configuration"
                    | "Relay observations"
                    | "NAT observation"
                    | "Identify observation"
                    | "Anonymity limits"
            )
        }) {
            let value = row.value.to_lowercase();
            assert!(!value.contains("connected"));
            assert!(!value.contains("verified"));
            assert!(!value.contains("clean"));
        }
    }

    #[derive(Debug)]
    struct StubScanner;

    impl p2p_chat::FileScanner for StubScanner {
        fn scan(&self, _request: &p2p_chat::ScanRequest<'_>) -> p2p_chat::ScanResult {
            p2p_chat::ScanResult::Unavailable
        }
    }

    #[test]
    fn scanner_rows_reflect_configuration_without_implying_a_clean_result() {
        let default_rows = security_rows_with_scanner(
            &VaultState::Unlocked(unlocked_info()),
            None,
            None,
            Some(&SecurityConfig::default()),
        );
        let scanner = default_rows
            .iter()
            .find(|row| row.label == "File scanner")
            .expect("scanner row");
        assert_eq!(scanner.value, "No scanner configured");
        let allowlist = default_rows
            .iter()
            .find(|row| row.label == "Release allowlist")
            .expect("allowlist row");
        assert_eq!(
            allowlist.value,
            "Release allowlist empty (all releases denied)"
        );

        let configured = SecurityConfig::new(
            Some(std::sync::Arc::new(StubScanner)),
            p2p_chat::ReleasePolicy::new(1024, vec!["txt".to_owned()]),
        );
        let rows = security_rows_with_scanner(
            &VaultState::Unlocked(unlocked_info()),
            None,
            None,
            Some(&configured),
        );
        let scanner = rows
            .iter()
            .find(|row| row.label == "File scanner")
            .expect("scanner row");
        assert!(scanner.value.contains("adapter configured"));
        assert!(scanner.value.contains("no result is assumed"));
        let allowlist = rows
            .iter()
            .find(|row| row.label == "Release allowlist")
            .expect("allowlist row");
        assert!(allowlist.value.contains("1 explicitly allowed extension"));
        let joined = rows
            .iter()
            .map(|row| row.value.to_ascii_lowercase())
            .collect::<Vec<_>>()
            .join("\n");
        assert!(!joined.contains("malware-free"));
        assert!(!joined.contains("safe"));
    }

    #[test]
    fn group_rows_report_local_admin_members_and_pending_operation() {
        let peer = Identity::generate().expect("peer identity").peer_id();
        let group = ConversationInfo {
            conversation_id: [4u8; 16],
            peer,
            admin: peer,
            members: vec![peer],
            epoch: 6,
            status: ConversationStatus::Joined,
            pending_operation: Some(GroupOperation::Add),
            channels: vec![ChannelInfo {
                channel_id: [9u8; 16],
                name: "general".to_owned(),
                creator: peer,
                members: vec![peer],
                revision: 2,
                policy_acknowledged: false,
                group_status: ChannelGroupStatus::DefaultOnParent,
            }],
            active_channel: Some([9u8; 16]),
        };
        let rows = security_rows(&VaultState::Unlocked(unlocked_info()), None, Some(&group));
        assert_eq!(rows.len(), 31);
        let control = rows
            .iter()
            .find(|row| row.label == "Group control")
            .expect("group control row");
        assert!(control.value.contains("Admin"));
        assert!(control.value.contains("1 members in local view"));
        let pending = rows
            .iter()
            .find(|row| row.label == "Pending group change")
            .expect("pending group row");
        assert!(pending.value.contains("member added"));
        assert!(pending.value.contains("awaiting acknowledgements"));
        let channel = rows
            .iter()
            .find(|row| row.label == "Active channel")
            .expect("active channel row");
        assert!(channel.value.contains("general"));
        assert!(channel.value.contains("revision 2"));
        assert!(channel.value.contains("default text on parent MLS group"));
        let policy = rows
            .iter()
            .find(|row| row.label == "Channel policy")
            .expect("channel policy row");
        assert!(policy.value.contains("parent MLS group (CHN1)"));
        assert!(policy.value.contains("policy awaiting receipts"));
        let access = rows
            .iter()
            .find(|row| row.label == "Channel access")
            .expect("channel access row");
        assert!(access.value.contains("all parent members hold its keys"));
        assert!(access.value.contains("not a complete ACL"));
    }

    #[test]
    fn default_channel_status_reports_parent_group_without_acl_claim() {
        let peer = Identity::generate().expect("peer identity").peer_id();
        let group = ConversationInfo {
            conversation_id: [10u8; 16],
            peer,
            admin: peer,
            members: vec![peer],
            epoch: 1,
            status: ConversationStatus::Joined,
            pending_operation: None,
            channels: vec![ChannelInfo {
                channel_id: [11u8; 16],
                name: "general".to_owned(),
                creator: peer,
                members: vec![peer],
                revision: 1,
                policy_acknowledged: true,
                group_status: ChannelGroupStatus::DefaultOnParent,
            }],
            active_channel: Some([11u8; 16]),
        };
        let rows = security_rows(&VaultState::Unlocked(unlocked_info()), None, Some(&group));
        let active = rows
            .iter()
            .find(|row| row.label == "Active channel")
            .expect("active channel row");
        assert!(active.value.contains("default text on parent MLS group"));
        let policy = rows
            .iter()
            .find(|row| row.label == "Channel policy")
            .expect("channel policy row");
        assert!(policy.value.contains("parent MLS group (CHN1)"));
        assert!(policy.value.contains("policy acknowledged"));
        let access = rows
            .iter()
            .find(|row| row.label == "Channel access")
            .expect("channel access row");
        assert!(access.value.contains("all parent members hold its keys"));
        assert!(access.value.contains("not a complete ACL"));
    }

    #[test]
    fn derived_channel_reports_ready_group_and_parent_policy_boundary() {
        let peer = Identity::generate().expect("peer identity").peer_id();
        let group = ConversationInfo {
            conversation_id: [12u8; 16],
            peer,
            admin: peer,
            members: vec![peer],
            epoch: 2,
            status: ConversationStatus::Joined,
            pending_operation: None,
            channels: vec![ChannelInfo {
                channel_id: [13u8; 16],
                name: "ops".to_owned(),
                creator: peer,
                members: vec![peer],
                revision: 1,
                policy_acknowledged: true,
                group_status: ChannelGroupStatus::DerivedReady,
            }],
            active_channel: Some([13u8; 16]),
        };
        let rows = security_rows(&VaultState::Unlocked(unlocked_info()), None, Some(&group));
        let active = rows
            .iter()
            .find(|row| row.label == "Active channel")
            .expect("active channel row");
        assert!(active.value.contains("derived text group ready"));
        let policy = rows
            .iter()
            .find(|row| row.label == "Channel policy")
            .expect("channel policy row");
        assert!(policy.value.contains("parent MLS group (CHN1)"));
        assert!(policy.value.contains("1 allowed members"));
        let access = rows
            .iter()
            .find(|row| row.label == "Channel access")
            .expect("channel access row");
        assert!(
            access
                .value
                .contains("non-default text and receipts use a ready derived MLS group")
        );
        assert!(access.value.contains("parent policy stays on parent group"));
        assert!(access.value.contains("not a complete ACL"));
    }

    #[test]
    fn derived_channel_setup_status_does_not_claim_readiness() {
        let peer = Identity::generate().expect("peer identity").peer_id();
        let group = ConversationInfo {
            conversation_id: [14u8; 16],
            peer,
            admin: peer,
            members: vec![peer],
            epoch: 3,
            status: ConversationStatus::Joined,
            pending_operation: None,
            channels: vec![ChannelInfo {
                channel_id: [15u8; 16],
                name: "ops".to_owned(),
                creator: peer,
                members: vec![peer],
                revision: 1,
                policy_acknowledged: false,
                group_status: ChannelGroupStatus::DerivedSettingUp { awaited: 2 },
            }],
            active_channel: Some([15u8; 16]),
        };
        let rows = security_rows(&VaultState::Unlocked(unlocked_info()), None, Some(&group));
        let active = rows
            .iter()
            .find(|row| row.label == "Active channel")
            .expect("active channel row");
        assert!(
            active
                .value
                .contains("setting up (2 acknowledgement(s) outstanding)")
        );
        assert!(!active.value.contains("ready"));
        let policy = rows
            .iter()
            .find(|row| row.label == "Channel policy")
            .expect("channel policy row");
        assert!(policy.value.contains("policy awaiting receipts"));
        let access = rows
            .iter()
            .find(|row| row.label == "Channel access")
            .expect("channel access row");
        assert!(access.value.contains("2 acknowledgement(s) outstanding"));
        assert!(access.value.contains("non-default text blocked"));
        assert!(!access.value.contains("text and receipts use a ready"));
    }

    #[test]
    fn absent_network_never_claims_a_connection() {
        let rows = security_rows(&VaultState::Unlocked(unlocked_info()), None, None);
        let connection = rows
            .iter()
            .find(|row| row.label == "Connection")
            .expect("connection row");
        assert_eq!(connection.value, "Not started");
        let listening = rows
            .iter()
            .find(|row| row.label == "Listening")
            .expect("listening row");
        assert_eq!(listening.value, "Not started");
    }

    #[test]
    fn locked_and_missing_states_expose_no_identity() {
        for state in [VaultState::Missing, VaultState::Locked] {
            let rows = security_rows(&state, None, None);
            let identity = rows
                .iter()
                .find(|row| row.label == "Local identity")
                .expect("identity row");
            assert!(identity.value.contains("Not available"));
            let fingerprint = rows
                .iter()
                .find(|row| row.label == "Fingerprint")
                .expect("fingerprint row");
            assert!(fingerprint.value.contains("Available after"));
        }
    }

    #[test]
    fn failed_state_keeps_the_identity_hidden() {
        let state = VaultState::Failed {
            operation: VaultOperation::Unlocking,
            message: "incorrect password or damaged vault".to_owned(),
        };
        let rows = security_rows(&state, None, None);
        let identity = rows
            .iter()
            .find(|row| row.label == "Local identity")
            .expect("identity row");
        assert!(identity.value.contains("Not available"));
        let encryption = rows
            .iter()
            .find(|row| row.label == "Message encryption")
            .expect("encryption row");
        assert_eq!(encryption.value, "Not active (vault locked)");
        assert!(
            runtime_banner(&p2p_core::app_info(), &state, None).contains("vault operation failed")
        );
    }

    #[test]
    fn truncate_handles_short_and_unicode_strings() {
        assert_eq!(truncate("abc", 5), "abc");
        assert_eq!(truncate("abcdef", 3), "abc");
        assert_eq!(truncate("a📱b", 2), "a📱");
    }

    #[test]
    fn banner_uses_real_build_info_and_observed_states() {
        let info = p2p_core::app_info();
        let banner = runtime_banner(&info, &VaultState::Missing, None);
        assert!(banner.contains(&info.version));
        assert!(banner.contains(&info.protocol));
        assert!(banner.contains("no local vault"));
        assert!(banner.contains("networking not started"));

        let unlocked = runtime_banner(
            &info,
            &VaultState::Unlocked(unlocked_info()),
            Some(&network_info(2)),
        );
        assert!(unlocked.contains("vault unlocked"));
        assert!(unlocked.contains("peer-to-peer connected"));
        assert!(!unlocked.contains("not persisted"));
    }

    fn direct_address() -> String {
        let peer = Identity::generate().expect("peer identity").peer_id();
        format!("/ip4/127.0.0.1/tcp/4001/p2p/{peer}")
    }

    #[test]
    fn network_options_default_uses_embedded_tor_and_no_direct_fallback() {
        let config = NetworkOptions::default()
            .to_config()
            .expect("fresh install uses embedded Arti Tor");
        assert_eq!(config.transport_mode, TransportPrivacyMode::ManagedTor);
        assert!(config.socks5_proxy.is_none());
        assert!(config.tor.onion_service_enabled);
        assert!(!config.enable_mdns);
        assert!(!config.enable_kad);
        assert!(!config.enable_autonat);
        assert!(!config.enable_dcutr);
        assert_eq!(config.relay_mode, RelayMode::Off);
        assert!(config.kad_bootstrap_peers.is_empty());
        assert!(config.relay_servers.is_empty());
    }

    #[test]
    fn discovery_controls_follow_the_selected_route() {
        let external = NetworkOptions {
            transport_mode: TransportPrivacyMode::ExternalSocks5,
            ..NetworkOptions::default()
        };

        assert!(
            !NetworkOptions::default().supports_direct_discovery(),
            "managed Tor rejects direct discovery"
        );
        assert!(
            !external.supports_direct_discovery(),
            "external SOCKS5 rejects direct discovery"
        );
        assert!(
            NetworkOptions::direct().supports_direct_discovery(),
            "explicit direct route permits direct discovery controls"
        );
    }

    #[test]
    fn route_semantics_never_presents_socks5_as_tor() {
        let managed = NetworkOptions::default().route_semantics();
        let socks = NetworkOptions {
            transport_mode: TransportPrivacyMode::ExternalSocks5,
            ..NetworkOptions::default()
        }
        .route_semantics();
        let legacy = NetworkOptions {
            transport_mode: TransportPrivacyMode::TorRequired,
            ..NetworkOptions::default()
        }
        .route_semantics();
        let direct = NetworkOptions::direct().route_semantics();

        assert!(managed.contains("Embedded Arti Tor"));
        assert!(managed.contains("anonymity is not verified"));
        assert!(socks.contains("NOT verified"));
        assert!(legacy.contains("NOT verified"));
        assert!(direct.contains("expose your IP"));
        assert!(!socks.contains("verified Tor"));
        assert!(!legacy.contains("anonymity guarantee"));
    }

    #[test]
    fn route_status_labels_never_claim_verified_anonymity() {
        for mode in [
            TransportPrivacyMode::ManagedTor,
            TransportPrivacyMode::ExternalSocks5,
            TransportPrivacyMode::TorRequired,
            TransportPrivacyMode::Direct,
        ] {
            let label = route_status_label(mode);
            assert!(label.starts_with("Route: "), "{label}");
            assert!(
                label.contains("anonymity not verified") || label.contains("not anonymous"),
                "{label}"
            );
            assert!(!label.contains("verified Tor"), "{label}");
            assert!(!label.contains("anonymous route"), "{label}");
        }
        assert!(
            route_status_label(TransportPrivacyMode::ManagedTor)
                .contains("configured; anonymity not verified")
        );
        assert!(
            route_status_label(TransportPrivacyMode::ExternalSocks5)
                .contains("Tor not verified; anonymity not verified")
        );
    }

    #[test]
    fn sas_scope_notice_excludes_route_and_anonymity_claims() {
        let notice = contact_verification_scope_notice();
        assert!(notice.contains("SAS compares key material"));
        assert!(notice.contains("out-of-band verification transcript"));
        for excluded in [
            "does not verify Tor",
            "onion address",
            "network route",
            "IP hiding",
            "traffic-analysis resistance",
            "real-world identity",
        ] {
            assert!(notice.contains(excluded), "missing boundary: {excluded}");
        }
    }

    #[test]
    fn network_options_direct_opt_in_is_explicit() {
        let config = NetworkOptions::direct()
            .to_config()
            .expect("explicit direct config");
        assert!(!config.enable_identify);
        assert!(!config.enable_ping);
        assert!(!config.enable_mdns);
        assert!(!config.enable_kad);
        assert!(!config.enable_autonat);
        assert!(!config.enable_dcutr);
        assert!(config.kad_bootstrap_peers.is_empty());
        assert!(config.relay_servers.is_empty());
        assert_eq!(config.relay_mode, RelayMode::Off);
        assert_eq!(config.transport_mode, TransportPrivacyMode::Direct);
        assert!(config.socks5_proxy.is_none());
        assert_eq!(config.dial_policy, DialPolicy::DirectAllowed);
    }

    #[test]
    fn network_options_validate_user_supplied_addresses() {
        let address = direct_address();
        let kad = NetworkOptions {
            enable_kad: true,
            kad_bootstrap_peers: format!("{address}, {address}"),
            ..NetworkOptions::direct()
        };
        assert_eq!(
            kad.to_config()
                .expect("valid bootstrap addresses")
                .kad_bootstrap_peers
                .len(),
            2
        );

        let no_peer = NetworkOptions {
            enable_kad: true,
            kad_bootstrap_peers: "/ip4/127.0.0.1/tcp/4001".to_owned(),
            ..NetworkOptions::direct()
        };
        assert!(no_peer.to_config().is_err());

        let circuit = NetworkOptions {
            relay_mode: RelayMode::Client,
            relay_servers: format!("{address}/p2p-circuit"),
            ..NetworkOptions::direct()
        };
        assert!(circuit.to_config().is_err());
    }

    #[test]
    fn network_options_socks5_route_requires_an_ip_literal_proxy() {
        let valid = NetworkOptions {
            transport_mode: TransportPrivacyMode::ExternalSocks5,
            socks5_proxy: "127.0.0.1:9050".to_owned(),
            ..NetworkOptions::direct()
        };
        let config = valid.to_config().expect("valid proxy route");
        assert_eq!(config.transport_mode, TransportPrivacyMode::ExternalSocks5);
        assert_eq!(
            config.socks5_proxy,
            Some("127.0.0.1:9050".parse().expect("proxy socket addr"))
        );

        assert!(
            NetworkOptions {
                transport_mode: TransportPrivacyMode::ExternalSocks5,
                ..NetworkOptions::direct()
            }
            .to_config()
            .is_err()
        );
        assert!(
            NetworkOptions {
                transport_mode: TransportPrivacyMode::ExternalSocks5,
                socks5_proxy: "localhost:9050".to_owned(),
                ..NetworkOptions::direct()
            }
            .to_config()
            .is_err()
        );
        assert!(
            NetworkOptions {
                transport_mode: TransportPrivacyMode::ExternalSocks5,
                socks5_proxy: "127.0.0.1:9050".to_owned(),
                enable_mdns: true,
                ..NetworkOptions::direct()
            }
            .to_config()
            .is_err()
        );
        assert!(
            NetworkOptions {
                socks5_proxy: "127.0.0.1:9050".to_owned(),
                ..NetworkOptions::direct()
            }
            .to_config()
            .is_err()
        );
    }

    #[test]
    fn network_options_relay_only_rejects_direct_and_conflicting_settings() {
        let address = direct_address();
        let valid = NetworkOptions {
            dial_policy: DialPolicy::RelayOnly,
            relay_mode: RelayMode::Client,
            relay_servers: address.clone(),
            ..NetworkOptions::direct()
        };
        let config = valid.to_config().expect("valid relay-only config");
        assert_eq!(config.dial_policy, DialPolicy::RelayOnly);
        assert_eq!(config.relay_servers.len(), 1);

        assert!(
            NetworkOptions {
                dial_policy: DialPolicy::RelayOnly,
                relay_servers: address,
                ..NetworkOptions::direct()
            }
            .to_config()
            .is_err()
        );
        assert!(
            NetworkOptions {
                dial_policy: DialPolicy::RelayOnly,
                relay_mode: RelayMode::Client,
                relay_servers: direct_address(),
                enable_dcutr: true,
                ..NetworkOptions::direct()
            }
            .to_config()
            .is_err()
        );
    }

    #[test]
    fn network_options_require_addresses_for_kad_and_relay_client() {
        assert!(
            NetworkOptions {
                enable_kad: true,
                ..NetworkOptions::direct()
            }
            .to_config()
            .is_err()
        );
        assert!(
            NetworkOptions {
                relay_mode: RelayMode::Client,
                ..NetworkOptions::direct()
            }
            .to_config()
            .is_err()
        );
        let address = direct_address();
        let relay = NetworkOptions {
            relay_mode: RelayMode::Client,
            relay_servers: address,
            ..NetworkOptions::direct()
        };
        assert!(relay.to_config().is_ok());

        let unused = NetworkOptions {
            kad_bootstrap_peers: direct_address(),
            ..NetworkOptions::direct()
        };
        assert!(unused.to_config().is_err());
    }

    #[test]
    fn privacy_rows_distinguish_configuration_from_observation() {
        let mut network = network_info(0);
        network.privacy = NetworkPrivacyStatus {
            identify_enabled: true,
            mdns_enabled: true,
            kad_enabled: true,
            kad_bootstrap_peers: 1,
            relay_mode: RelayMode::Client,
            relay_servers: 1,
            discovered_candidates: 2,
            kad_routes: 3,
            relay_reservations: 1,
            relay_circuits: 1,
            identified_peers: 4,
            relayed_connections: 5,
            ..NetworkPrivacyStatus::default()
        };
        let rows = security_rows(&VaultState::Unlocked(unlocked_info()), Some(&network), None);
        assert_eq!(rows.len(), 31);
        let value = |label: &'static str| {
            rows.iter()
                .find(|row| row.label == label)
                .expect("status row")
                .value
                .clone()
        };
        assert!(value("Transport mode").contains("External SOCKS5 required by default"));
        assert!(value("Transport mode").contains("Tor not verified"));
        assert!(value("Transport mode").contains("no direct fallback"));
        assert_eq!(value("SOCKS5 proxy"), "Not configured");
        assert!(value("Key agreement").contains("0x0051"));
        assert!(value("Key agreement").contains("ML-DSA-65"));
        assert!(value("Key agreement").contains("X25519MLKEM768"));
        assert!(value("Key agreement").contains("PeerId authentication remain classical"));
        assert!(value("Message metadata").contains("relays and proxies still observe IP"));
        assert!(value("Authorship deniability").contains("No transferable"));
        assert!(value("Route policy").contains("Direct allowed"));
        assert!(value("Route policy").contains("not anonymous"));
        assert!(value("Bootstrap services").contains("1 user-supplied"));
        assert!(value("Optional capabilities").contains("identify on"));
        assert!(value("Optional capabilities").contains("ping off"));
        assert!(value("Discovery candidates").contains("2 mDNS candidate(s)"));
        assert!(value("Discovery candidates").contains("advisory only"));
        assert!(value("Relay configuration").contains("reservation not implied"));
        assert!(
            value("Relay observations").contains("1 reservation event(s) observed since startup")
        );
        assert!(value("Relay observations").contains("1 circuit event(s) observed since startup"));
        assert!(value("Relay observations").contains("5 relayed connection(s) live"));
        assert!(
            value("Identify observation").contains("4 identify event(s) observed since startup")
        );
        assert!(value("NAT observation").contains("no AutoNAT observation"));
        assert!(
            value("Anonymity limits").contains("No managed Tor, onion service, I2P, or mixnet")
        );
        assert!(
            value("Anonymity limits").contains("Tor identity and reachability are not established")
        );
    }

    #[test]
    fn tor_rows_show_real_arti_status_and_never_claim_anonymity() {
        let mut network = network_info(0);
        network.privacy.transport_mode = TransportPrivacyMode::ManagedTor;
        network.tor = Some(TorStatus {
            bootstrap_percent: 64,
            bootstrap_ready: false,
            bootstrap_blocked: true,
            onion_state: "DegradedReachable".to_owned(),
            onion_published: true,
            onion_address: Some("example.onion".to_owned()),
            local_hsid: None,
            services: Vec::new(),
        });
        let rows = security_rows(&VaultState::Unlocked(unlocked_info()), Some(&network), None);
        assert_eq!(rows.len(), 34);
        let value = |label: &'static str| {
            rows.iter()
                .find(|row| row.label == label)
                .unwrap_or_else(|| panic!("missing row {label}"))
                .value
                .clone()
        };
        assert!(value("Transport mode").contains("Embedded Arti Tor"));
        assert!(!value("Transport mode").contains("Tor not verified"));
        assert!(value("Anonymity limits").contains("bootstrap 64%"));
        assert!(value("Anonymity limits").contains("ready: off"));
        assert!(value("Anonymity limits").contains("blocked: on"));
        assert!(value("Anonymity limits").contains("onion state DegradedReachable"));
        assert!(value("Anonymity limits").contains("descriptor published"));
        assert!(value("Anonymity limits").contains("traffic correlation is possible"));
        assert!(value("Anonymity limits").contains("not a production anonymity claim"));
        assert!(value("Tor bootstrap").contains("64% from Arti bootstrap status"));
        assert!(value("Onion service").contains("state DegradedReachable"));
        assert_eq!(value("Local onion address"), "example.onion");
        let all_values = rows
            .iter()
            .map(|row| row.value.to_ascii_lowercase())
            .collect::<Vec<_>>()
            .join("\n");
        for claim in [
            "verified anonymity",
            "anonymity is verified",
            "anonymous route",
            "traffic-analysis resistance is provided",
            "sas verified this route",
        ] {
            assert!(
                !all_values.contains(claim),
                "Tor status must not claim verification: {claim}"
            );
        }
    }

    #[test]
    fn file_picker_copy_does_not_ask_for_a_manual_path() {
        let hint = file_picker_hint();
        assert!(!hint.contains("path"));
        assert!(hint.contains("Choose a file") || hint.contains("native build"));
        assert!(file_send_summary().contains("quarantined"));
    }

    #[test]
    fn contact_trust_rows_show_four_states_without_private_material() {
        use p2p_identity::{
            accept_verification_offer, new_verification_offer, unix_time_seconds,
            verify_verification_response,
        };

        let alice = Identity::generate().expect("alice");
        let bob = Identity::generate().expect("bob");
        let changed_peer = Identity::generate().expect("changed");
        let compromised_peer = Identity::generate().expect("compromised");

        let mut verified = TrustedContactRecord::new_unverified(
            bob.peer_id(),
            bob.public_key_bytes(),
            Some("verified contact".to_owned()),
        )
        .expect("verified record");
        let offer = new_verification_offer(&alice, bob.peer_id(), unix_time_seconds())
            .expect("verification offer");
        let response =
            accept_verification_offer(&bob, &offer, unix_time_seconds()).expect("response");
        let summary =
            verify_verification_response(&offer, &response, unix_time_seconds()).expect("summary");
        verified
            .apply_verified(&summary, unix_time_seconds())
            .expect("apply verification");

        let mut changed = TrustedContactRecord::new_unverified(
            changed_peer.peer_id(),
            changed_peer.public_key_bytes(),
            None,
        )
        .expect("changed record");
        changed.mark_changed(TrustChangeReason::RootChanged);
        let mut compromised = TrustedContactRecord::new_unverified(
            compromised_peer.peer_id(),
            compromised_peer.public_key_bytes(),
            None,
        )
        .expect("compromised record");
        compromised.mark_compromised();
        let unverified =
            TrustedContactRecord::new_unverified(alice.peer_id(), alice.public_key_bytes(), None)
                .expect("unverified record");

        let rows = contact_trust_rows(
            ContactTrustPolicy::RequireVerified,
            &[verified, unverified, changed, compromised],
        );
        assert_eq!(rows.len(), 6);
        assert!(
            rows[0]
                .value
                .contains("requires completed out-of-band verification")
        );
        let trust = rows
            .iter()
            .filter(|row| row.label == "Contact trust")
            .map(|row| row.value.as_str())
            .collect::<Vec<_>>();
        assert_eq!(trust.len(), 4);
        assert!(trust[0].contains(ContactTrustState::Verified.description()));
        assert!(trust[1].contains(ContactTrustState::Unverified.description()));
        assert!(trust[2].contains(ContactTrustState::Changed.description()));
        assert!(trust[3].contains(ContactTrustState::Compromised.description()));
        let joined = trust.join("\n");
        assert!(!joined.contains("private"));
        assert!(!joined.contains("seed"));
        let all_values = rows
            .iter()
            .map(|row| row.value.to_ascii_lowercase())
            .collect::<Vec<_>>()
            .join("\n");
        for route_term in ["tor", "socks", "onion", "route", "anonymity", "ip hiding"] {
            assert!(
                !all_values.contains(route_term),
                "contact trust must not imply a route claim: {route_term}"
            );
        }
    }

    #[test]
    fn network_details_keep_the_bounded_non_claims() {
        let details = network_settings_details();
        assert!(details.contains("explicit opt-ins"));
        assert!(details.contains("advisory only"));
        assert!(details.contains("relay"));
        assert!(details.contains("maturity-limited"));
        assert!(details.contains("not a production anonymity claim"));
        assert!(details.contains("MLS v3 hides sender"));
        assert!(
            details.contains("Wire bytes carry no transferable long-term-key authorship proof")
        );
        assert!(details.contains("configured SOCKS5 proxy is policy only"));
    }

    #[test]
    fn onion_rotation_rows_separate_route_state_from_trust() {
        let contact = Identity::generate().expect("contact identity");
        let now = p2p_identity::unix_time_seconds();
        let local = p2p_identity::LocalOnionRotation::new([7u8; 32], now).expect("local rotation");
        let binding = contact
            .sign_onion_binding([7u8; 32], now)
            .expect("binding proof");
        let route = p2p_identity::ContactOnionRoute::from_binding(
            &binding,
            &contact.pq_proof_bytes(),
            &contact.peer_id(),
            now,
        )
        .expect("contact route");
        let rows = onion_rotation_rows(Some(&local), &[route]);
        let values = rows
            .iter()
            .map(|row| row.value.as_str())
            .collect::<Vec<_>>()
            .join("\n");
        assert!(values.contains("configured route; anonymity not verified"));
        assert!(values.contains("generation 1"));
        assert!(!values.contains("SAS"));
        assert!(!values.contains("verified contact"));
        assert!(!values.contains("Tor verified"));
        assert!(!values.contains("malware"));
    }
}
