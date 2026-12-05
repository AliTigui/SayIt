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
        fingerprint: "P2PMSGR-ED25519-ABCDEFGH-IJKLMNOP-QRSTUVWX-YZ234567-89ABCDEF-GHIJKLMN-OPQR"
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
            && row.value.contains("ML-KEM-768")
            && row.value.contains("separate pinned PQ handshake")
            && row.value.contains("QUIC is disabled")
            && row.value.contains("classical")
    }));
    assert!(rows.iter().any(|row| {
        row.label == "Message metadata" && row.value.contains("v4 keeps sender")
    }));
    assert!(rows.iter().any(|row| {
        row.label == "Authorship deniability" && row.value.contains("group members with MLS state")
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
    assert!(runtime_banner(&p2p_core::app_info(), &state, None).contains("vault operation failed"));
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
    assert!(value("Key agreement").contains("ML-KEM-768"));
    assert!(value("Key agreement").contains("classical Noise"));
    assert!(value("Key agreement").contains("separate pinned PQ handshake"));
    assert!(value("Key agreement").contains("QUIC is disabled"));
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
    assert!(value("Relay observations").contains("1 reservation event(s) observed since startup"));
    assert!(value("Relay observations").contains("1 circuit event(s) observed since startup"));
    assert!(value("Relay observations").contains("5 relayed connection(s) live"));
    assert!(value("Identify observation").contains("4 identify event(s) observed since startup"));
    assert!(value("NAT observation").contains("no AutoNAT observation"));
    assert!(value("Anonymity limits").contains("No managed Tor, onion service, I2P, or mixnet"));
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
