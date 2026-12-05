fn validate_bridge_mode(mode: &TorBridgeMode) -> Result<(), NetworkError> {
    let TorBridgeMode::Bridges { lines, transports } = mode else {
        return Ok(());
    };
    if lines.is_empty() || lines.len() > 16 {
        return Err(NetworkError::InvalidConfig(
            "bridge mode requires 1..=16 single-line bridge definitions".to_owned(),
        ));
    }
    if transports.is_empty() || transports.len() > 8 {
        return Err(NetworkError::InvalidConfig(
            "bridge mode requires 1..=8 pluggable transport definitions".to_owned(),
        ));
    }

    let mut required = BTreeSet::new();
    for raw_line in lines {
        let line = raw_line.trim();
        if line.is_empty() || line.len() > 1024 || line.lines().count() != 1 {
            return Err(NetworkError::InvalidConfig(
                "bridge lines must be single, bounded, non-empty lines".to_owned(),
            ));
        }
        let bridge: BridgeConfigBuilder = line.parse().map_err(|error| {
            NetworkError::InvalidConfig(format!("invalid bridge line: {error}"))
        })?;
        let name = bridge.get_transport().ok_or_else(|| {
            NetworkError::InvalidConfig(
                "bridge mode requires an explicit pluggable transport name".to_owned(),
            )
        })?;
        let protocol = name
            .parse::<TransportId>()
            .ok()
            .and_then(|id| id.into_pluggable())
            .ok_or_else(|| {
                NetworkError::InvalidConfig(format!(
                    "bridge line requires PT protocol {name:?}, not a direct transport"
                ))
            })?;
        bridge.build().map_err(|error| {
            NetworkError::InvalidConfig(format!("invalid bridge configuration: {error}"))
        })?;
        required.insert(protocol.as_ref().to_owned());
    }

    let mut provided = BTreeSet::new();
    for transport in transports {
        if transport.protocols.is_empty() || transport.protocols.len() > 8 {
            return Err(NetworkError::InvalidConfig(
                "each pluggable transport requires 1..=8 protocol names".to_owned(),
            ));
        }
        for raw in &transport.protocols {
            let protocol = raw.parse::<PtTransportName>().map_err(|error| {
                NetworkError::InvalidConfig(format!("invalid PT protocol {raw:?}: {error}"))
            })?;
            if !provided.insert(protocol.as_ref().to_owned()) {
                return Err(NetworkError::InvalidConfig(format!(
                    "duplicate PT protocol name {raw:?}"
                )));
            }
        }
        if !transport.binary_path.is_absolute() {
            return Err(NetworkError::InvalidConfig(
                "PT binary path must be absolute and literal".to_owned(),
            ));
        }
        let metadata = std::fs::metadata(&transport.binary_path).map_err(|error| {
            NetworkError::InvalidConfig(format!(
                "cannot inspect PT binary {:?}: {error}",
                transport.binary_path
            ))
        })?;
        if !metadata.is_file() {
            return Err(NetworkError::InvalidConfig(
                "PT binary path is not a regular file".to_owned(),
            ));
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            if metadata.permissions().mode() & 0o111 == 0 {
                return Err(NetworkError::InvalidConfig(
                    "PT binary is not executable".to_owned(),
                ));
            }
        }
        if transport.arguments.len() > 16
            || transport
                .arguments
                .iter()
                .any(|arg| arg.len() > 256 || arg.contains('\0'))
        {
            return Err(NetworkError::InvalidConfig(
                "PT arguments are bounded and must not contain NUL bytes".to_owned(),
            ));
        }
    }
    for protocol in required {
        if !provided.contains(&protocol) {
            return Err(NetworkError::InvalidConfig(format!(
                "bridge line requires PT protocol {protocol:?} with no configured binary"
            )));
        }
    }
    Ok(())
}

fn verify_onion_identity_pin(expected: Option<&str>, actual: &str) -> Result<(), String> {
    let Some(expected) = expected else {
        return Ok(());
    };
    let expected = HsId::from_str(expected.trim())
        .map_err(|error| format!("invalid expected onion continuity pin: {error}"))?;
    let expected = expected.display_unredacted().to_string();
    if expected != actual {
        return Err(
            "local onion identity changed; Arti keystore does not match the continuity pin"
                .to_owned(),
        );
    }
    Ok(())
}

fn build_client_config(
    data_dir: &Path,
    bridge_mode: &TorBridgeMode,
) -> Result<arti_client::TorClientConfig, String> {
    let mistrust = Mistrust::builder()
        .trust_no_group_id()
        .ignore_environment()
        .build()
        .map_err(|error| error.to_string())?;
    mistrust
        .verifier()
        .make_directory(data_dir)
        .map_err(|error| error.to_string())?;
    let state_dir = data_dir.join("state");
    let cache_dir = data_dir.join("cache");
    mistrust
        .verifier()
        .make_directory(&state_dir)
        .map_err(|error| error.to_string())?;
    mistrust
        .verifier()
        .make_directory(&cache_dir)
        .map_err(|error| error.to_string())?;

    let mut builder = TorClientConfigBuilder::from_directories(&state_dir, &cache_dir);
    builder
        .storage()
        .permissions()
        .trust_no_group_id()
        .ignore_environment();
    builder
        .storage()
        .keystore()
        .enabled(TorBoolOrAuto::Explicit(true));

    match bridge_mode {
        TorBridgeMode::Disabled => {
            // Explicitly refuse any bridge inherited from a config source.
            builder.bridges().enabled(TorBoolOrAuto::Explicit(false));
        }
        TorBridgeMode::Bridges { lines, transports } => {
            // `true` makes Arti fail if the bridge list is empty. All entries
            // were already parsed and validated before client construction.
            builder.bridges().enabled(TorBoolOrAuto::Explicit(true));
            builder.bridges().set_bridges(Vec::new());
            for raw_line in lines {
                let bridge: BridgeConfigBuilder = raw_line
                    .trim()
                    .parse()
                    .map_err(|error| format!("invalid Arti bridge line: {error}"))?;
                builder.bridges().bridges().push(bridge);
            }
            builder.bridges().set_transports(Vec::new());
            for transport in transports {
                let protocols = transport
                    .protocols
                    .iter()
                    .map(|raw| {
                        raw.parse::<PtTransportName>()
                            .map_err(|error| format!("invalid PT protocol {raw:?}: {error}"))
                    })
                    .collect::<Result<Vec<_>, _>>()?;
                let mut pt = TransportConfigBuilder::default();
                pt.protocols(protocols)
                    .path(CfgPath::new_literal(transport.binary_path.clone()))
                    .arguments(transport.arguments.clone())
                    .run_on_startup(true);
                builder.bridges().transports().push(pt);
            }
            // Defense in depth: Arti excludes direct guard fallback in bridge
            // mode; also remove compiled-in direct directory cache addresses.
            builder.tor_network().set_fallback_caches(Vec::new());
        }
    }

    builder
        .build()
        .map_err(|error| format!("Arti configuration is invalid: {error}"))
}

fn build_service_config(nickname: &str, enabled: bool) -> Result<OnionServiceConfig, String> {
    let nickname = HsNickname::from_str(nickname)
        .map_err(|error| format!("invalid Arti onion service nickname: {error}"))?;
    let mut builder = OnionServiceConfigBuilder::default();
    builder.nickname(nickname).enabled(enabled);
    builder
        .build()
        .map_err(|error| format!("invalid Arti onion service configuration: {error}"))
}

struct StatusUpdate {
    status: TorStatus,
    event: TorEvent,
}

fn from_bootstrap_status(status: &arti_client::status::BootstrapStatus) -> StatusUpdate {
    let percent = bootstrap_percent(status);
    let ready = status.ready_for_traffic();
    let blocked = status.blocked().is_some();
    StatusUpdate {
        status: TorStatus {
            bootstrap_percent: percent,
            bootstrap_ready: ready,
            bootstrap_blocked: blocked,
            ..TorStatus::default()
        },
        event: TorEvent::Bootstrap {
            percent,
            ready,
            blocked,
        },
    }
}

fn bootstrap_status(client: &Client) -> StatusUpdate {
    from_bootstrap_status(&client.bootstrap_status())
}

/// Merge a bootstrap update into the shared status snapshot. Arti's bootstrap
/// stream is independent of the onion-service stream, so replacing the whole
/// snapshot would erase the local onion address and service state published by
/// the service task.
fn apply_bootstrap_status(status_tx: &watch::Sender<TorStatus>, update: &TorStatus) {
    status_tx.send_if_modified(|current| {
        if current.bootstrap_percent == update.bootstrap_percent
            && current.bootstrap_ready == update.bootstrap_ready
            && current.bootstrap_blocked == update.bootstrap_blocked
        {
            return false;
        }
        current.bootstrap_percent = update.bootstrap_percent;
        current.bootstrap_ready = update.bootstrap_ready;
        current.bootstrap_blocked = update.bootstrap_blocked;
        true
    });
}

fn truncate_status_reason(reason: &str) -> String {
    const MAX: usize = 240;
    if reason.chars().count() <= MAX {
        return reason.to_owned();
    }
    let mut text: String = reason.chars().take(MAX.saturating_sub(1)).collect();
    text.push('…');
    text
}

fn bootstrap_percent(status: &arti_client::status::BootstrapStatus) -> u8 {
    if status.ready_for_traffic() {
        100
    } else {
        (status.as_frac().clamp(0.0, 1.0) * 100.0).round() as u8
    }
}

fn onion_status(status: &tor_hsservice::status::OnionServiceStatus) -> StatusUpdate {
    from_onion_status(status)
}

fn upsert_service_status(
    current: &mut TorStatus,
    nickname: &str,
    update: impl FnOnce(&mut TorServiceStatus),
) {
    if let Some(service) = current
        .services
        .iter_mut()
        .find(|service| service.nickname == nickname)
    {
        update(service);
    } else {
        let mut service = TorServiceStatus {
            nickname: nickname.to_owned(),
            onion_state: "Unknown".to_owned(),
            onion_published: false,
            onion_address: None,
            local_hsid: None,
        };
        update(&mut service);
        current.services.push(service);
    }
}

fn apply_onion_status_for_service(
    current: &mut TorStatus,
    nickname: &str,
    primary_nickname: &str,
    update: &TorStatus,
) -> bool {
    let mut changed = false;
    if nickname == primary_nickname
        && (current.onion_state != update.onion_state
            || current.onion_published != update.onion_published)
    {
        current.onion_state = update.onion_state.clone();
        current.onion_published = update.onion_published;
        changed = true;
    }
    let previous = current
        .services
        .iter()
        .find(|service| service.nickname == nickname)
        .cloned();
    upsert_service_status(current, nickname, |service| {
        if service.onion_state != update.onion_state
            || service.onion_published != update.onion_published
        {
            service.onion_state = update.onion_state.clone();
            service.onion_published = update.onion_published;
        }
    });
    let after = current
        .services
        .iter()
        .find(|service| service.nickname == nickname)
        .cloned();
    changed || previous != after
}

fn from_onion_status(status: &tor_hsservice::status::OnionServiceStatus) -> StatusUpdate {
    let state = status.state();
    let published = matches!(
        state,
        tor_hsservice::status::State::Running | tor_hsservice::status::State::DegradedReachable
    );
    let label = format!("{state:?}");
    StatusUpdate {
        status: TorStatus {
            onion_state: label.clone(),
            onion_published: published,
            ..TorStatus::default()
        },
        event: TorEvent::Onion {
            state: label,
            published,
        },
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn default_config_is_app_private_and_service_enabled() {
        let config = ManagedTorConfig::default();
        config.validate().expect("default config");
        assert!(config.onion_service_enabled);
        assert_eq!(config.service_port, 443);
        assert!(
            config
                .data_dir()
                .expect("app-local data dir")
                .ends_with(Path::new("p2p-messenger").join("tor"))
        );
    }

    #[test]
    fn additional_service_config_rejects_invalid_shape_and_multi_service_activation() {
        let valid = ManagedOnionServiceConfig {
            nickname: "peer-a".to_owned(),
            service_port: 444,
            enabled: true,
            expected_onion_address: None,
        };

        let duplicate_nickname = ManagedTorConfig {
            additional_services: vec![
                valid.clone(),
                ManagedOnionServiceConfig {
                    nickname: "peer-a".to_owned(),
                    service_port: 445,
                    enabled: true,
                    expected_onion_address: None,
                },
            ],
            ..ManagedTorConfig::default()
        };
        assert!(matches!(
            duplicate_nickname.validate(),
            Err(NetworkError::InvalidConfig(reason)) if reason.contains("duplicate managed Tor service nickname")
        ));

        let duplicate_port = ManagedTorConfig {
            additional_services: vec![ManagedOnionServiceConfig {
                nickname: "peer-a".to_owned(),
                service_port: 443,
                enabled: true,
                expected_onion_address: None,
            }],
            ..ManagedTorConfig::default()
        };
        assert!(matches!(
            duplicate_port.validate(),
            Err(NetworkError::InvalidConfig(reason)) if reason.contains("duplicate managed Tor service port")
        ));

        let bad_pin = ManagedTorConfig {
            additional_services: vec![ManagedOnionServiceConfig {
                expected_onion_address: Some("not-a-valid-onion".to_owned()),
                ..valid.clone()
            }],
            ..ManagedTorConfig::default()
        };
        assert!(matches!(
            bad_pin.validate(),
            Err(NetworkError::InvalidConfig(reason)) if reason.contains("continuity pin")
        ));

        let duplicate_pin =
            "25njqamcweflpvkl73j4szahhihoc4xt3ktcgjnpaingr5yhkenl5sid.onion".to_owned();
        let duplicate_pin_config = ManagedTorConfig {
            expected_onion_address: Some(duplicate_pin.clone()),
            additional_services: vec![ManagedOnionServiceConfig {
                expected_onion_address: Some(duplicate_pin),
                ..valid.clone()
            }],
            ..ManagedTorConfig::default()
        };
        assert!(matches!(
            duplicate_pin_config.validate(),
            Err(NetworkError::InvalidConfig(reason)) if reason.contains("duplicate managed Tor onion continuity pin")
        ));

        let too_many = ManagedTorConfig {
            additional_services: (0..9)
                .map(|index| ManagedOnionServiceConfig {
                    nickname: format!("peer-{index}"),
                    service_port: 5000 + index as u16,
                    enabled: true,
                    expected_onion_address: None,
                })
                .collect(),
            ..ManagedTorConfig::default()
        };
        assert!(matches!(
            too_many.validate(),
            Err(NetworkError::InvalidConfig(reason)) if reason.contains("at most 8")
        ));

        let unsupported = ManagedTorConfig {
            additional_services: vec![valid.clone()],
            ..ManagedTorConfig::default()
        };
        assert!(matches!(
            unsupported.validate(),
            Err(NetworkError::InvalidConfig(reason))
                if reason.contains("allow_additional_services_groundwork=true")
        ));

        let allowed_groundwork = ManagedTorConfig {
            additional_services: vec![valid],
            allow_additional_services_groundwork: true,
            ..ManagedTorConfig::default()
        };
        allowed_groundwork
            .validate()
            .expect("explicit multi-service groundwork should validate");
    }

    #[test]
    fn rejects_unsafe_service_configuration() {
        let mut config = ManagedTorConfig {
            service_port: 0,
            ..ManagedTorConfig::default()
        };
        assert!(config.validate().is_err());
        config.service_port = 443;
        config.service_nickname = "../escape".to_owned();
        assert!(config.validate().is_err());
    }

    #[test]
    fn disabled_onion_service_and_invalid_continuity_pin_fail_closed() {
        let disabled = ManagedTorConfig {
            onion_service_enabled: false,
            ..ManagedTorConfig::default()
        };
        assert!(
            matches!(disabled.validate(), Err(NetworkError::InvalidConfig(_))),
            "managed Tor has no implemented outbound-only mode"
        );

        let bad_pin = ManagedTorConfig {
            expected_onion_address: Some("example.onion".to_owned()),
            ..ManagedTorConfig::default()
        };
        assert!(matches!(
            bad_pin.validate(),
            Err(NetworkError::InvalidConfig(reason)) if reason.contains("continuity pin")
        ));
    }

    #[test]
    fn onion_continuity_pin_detects_a_replaced_keystore() {
        let expected = "25njqamcweflpvkl73j4szahhihoc4xt3ktcgjnpaingr5yhkenl5sid.onion";
        let different = "77btvh6pvcbq3vk3r36wavjifjlmnxzu5cre5rwbj6zsjx7aoj7ytbad.onion";
        assert!(verify_onion_identity_pin(Some(expected), expected).is_ok());
        assert!(
            verify_onion_identity_pin(Some(expected), different)
                .unwrap_err()
                .contains("continuity pin")
        );
        assert!(verify_onion_identity_pin(None, different).is_ok());
    }

    fn obfs4_bridge_line() -> String {
        "Bridge obfs4 192.0.2.55:38114 \
         7DD62766BF2052432051D7B7E08A22F7E34A4543 \
         cert=QUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUE= iat-mode=0"
            .to_owned()
    }

    fn obfs4_transport() -> ManagedPtTransport {
        ManagedPtTransport {
            protocols: vec!["obfs4".to_owned()],
            // A locally installed executable is required. `/bin/true` stands in
            // for the operator-supplied PT binary in this validation-only test.
            binary_path: PathBuf::from("/bin/true"),
            arguments: Vec::new(),
        }
    }

    #[test]
    fn bridge_mode_defaults_to_disabled_and_rejects_incomplete_configurations() {
        assert_eq!(
            ManagedTorConfig::default().bridge_mode,
            TorBridgeMode::Disabled
        );

        let empty = ManagedTorConfig {
            bridge_mode: TorBridgeMode::Bridges {
                lines: Vec::new(),
                transports: Vec::new(),
            },
            ..ManagedTorConfig::default()
        };
        assert!(matches!(
            empty.validate(),
            Err(NetworkError::InvalidConfig(_))
        ));

        let direct = ManagedTorConfig {
            bridge_mode: TorBridgeMode::Bridges {
                lines: vec![
                    "Bridge 192.0.2.55:38114 7DD62766BF2052432051D7B7E08A22F7E34A4543".to_owned(),
                ],
                transports: vec![obfs4_transport()],
            },
            ..ManagedTorConfig::default()
        };
        assert!(
            matches!(&direct.validate(), Err(NetworkError::InvalidConfig(reason)) if reason.contains("PT protocol")),
            "direct bridges are not PT censorship circumvention"
        );

        let missing_binary = ManagedTorConfig {
            bridge_mode: TorBridgeMode::Bridges {
                lines: vec![obfs4_bridge_line()],
                transports: Vec::new(),
            },
            ..ManagedTorConfig::default()
        };
        assert!(matches!(
            missing_binary.validate(),
            Err(NetworkError::InvalidConfig(_))
        ));

        let relative_binary = ManagedTorConfig {
            bridge_mode: TorBridgeMode::Bridges {
                lines: vec![obfs4_bridge_line()],
                transports: vec![ManagedPtTransport {
                    binary_path: PathBuf::from("obfs4proxy"),
                    ..obfs4_transport()
                }],
            },
            ..ManagedTorConfig::default()
        };
        assert!(matches!(
            relative_binary.validate(),
            Err(NetworkError::InvalidConfig(_))
        ));
    }

    #[test]
    fn valid_pt_bridge_configuration_is_accepted_and_applied() {
        let config = ManagedTorConfig {
            bridge_mode: TorBridgeMode::Bridges {
                lines: vec![obfs4_bridge_line()],
                transports: vec![obfs4_transport()],
            },
            ..ManagedTorConfig::default()
        };
        config.validate().expect("valid PT bridge configuration");

        // Building the client config must also succeed; no separate bridge-less
        // client is constructed on this path.
        let data_dir = std::env::temp_dir().join(format!(
            "p2p-messenger-pt-config-test-{}",
            std::process::id()
        ));
        let built = build_client_config(&data_dir, &config.bridge_mode);
        let _ = std::fs::remove_dir_all(&data_dir);
        assert!(built.is_ok(), "Arti PT config build failed: {built:?}");
    }

    #[test]
    fn unsupported_rotation_is_rejected_instead_of_silently_using_persistent_identity() {
        let rotating = OnionIdentityLifecycle::Rotating {
            interval_days: 30,
            grace_period_hours: 48,
        };
        let config = ManagedTorConfig {
            identity_lifecycle: rotating,
            ..ManagedTorConfig::default()
        };
        assert!(matches!(
            config.validate(),
            Err(NetworkError::InvalidConfig(_))
        ));
        assert!(!rotating.is_supported());

        let ephemeral_config = ManagedTorConfig {
            identity_lifecycle: OnionIdentityLifecycle::Ephemeral,
            ..ManagedTorConfig::default()
        };
        ephemeral_config
            .validate()
            .expect("Ephemeral lifecycle should be accepted");
        ManagedTorConfig::default()
            .validate()
            .expect("persistent lifecycle");
    }

    #[test]
    fn bootstrap_updates_preserve_onion_status_fields() {
        let (tx, rx) = watch::channel(TorStatus {
            onion_address: Some("example.onion".to_owned()),
            local_hsid: Some([7; 32]),
            onion_state: "DegradedReachable".to_owned(),
            onion_published: true,
            ..TorStatus::default()
        });
        apply_bootstrap_status(
            &tx,
            &TorStatus {
                bootstrap_percent: 64,
                bootstrap_ready: false,
                bootstrap_blocked: true,
                ..TorStatus::default()
            },
        );
        let status = rx.borrow().clone();
        assert_eq!(status.bootstrap_percent, 64);
        assert!(!status.bootstrap_ready);
        assert!(status.bootstrap_blocked);
        assert_eq!(status.onion_address.as_deref(), Some("example.onion"));
        assert_eq!(status.local_hsid, Some([7; 32]));
        assert_eq!(status.onion_state, "DegradedReachable");
        assert!(status.onion_published);
    }

    #[test]
    fn onion_status_updates_service_snapshot_and_mirrors_legacy_fields() {
        let (tx, rx) = watch::channel(TorStatus::default());
        let update = TorStatus {
            onion_state: "Running".to_owned(),
            onion_published: true,
            ..TorStatus::default()
        };
        let changed = tx.send_if_modified(|current| {
            apply_onion_status_for_service(current, "svc", "svc", &update)
        });
        assert!(changed);
        let status = rx.borrow().clone();
        assert_eq!(status.onion_state, "Running");
        assert!(status.onion_published);
        assert_eq!(status.services.len(), 1);
        assert_eq!(status.services[0].nickname, "svc");
        assert_eq!(status.services[0].onion_state, "Running");
        assert!(status.services[0].onion_published);
    }

    #[test]
    fn non_primary_onion_status_does_not_mirror_legacy_fields() {
        let (tx, rx) = watch::channel(TorStatus {
            onion_state: "Running".to_owned(),
            onion_published: true,
            ..TorStatus::default()
        });
        let update = TorStatus {
            onion_state: "DegradedReachable".to_owned(),
            onion_published: true,
            ..TorStatus::default()
        };
        let changed = tx.send_if_modified(|current| {
            apply_onion_status_for_service(current, "peer-a", "p2p-messenger", &update)
        });
        assert!(changed);
        let status = rx.borrow().clone();
        assert_eq!(status.onion_state, "Running");
        assert!(status.onion_published);
        assert_eq!(status.services.len(), 1);
        assert_eq!(status.services[0].nickname, "peer-a");
        assert_eq!(status.services[0].onion_state, "DegradedReachable");
    }

    #[test]
    fn bootstrap_updates_do_not_notify_when_unchanged() {
        let (tx, rx) = watch::channel(TorStatus::default());
        apply_bootstrap_status(&tx, &TorStatus::default());
        assert!(!rx.has_changed().unwrap_or(false));
        apply_bootstrap_status(
            &tx,
            &TorStatus {
                bootstrap_percent: 12,
                ..TorStatus::default()
            },
        );
        assert!(rx.has_changed().unwrap_or(false));
    }

    #[test]
    fn status_error_reasons_are_bounded() {
        let reason = truncate_status_reason(&"x".repeat(1_000));
        assert!(reason.chars().count() <= 240);
        assert!(reason.ends_with('…'));
    }

    /// Explicit opt-in integration check. Normal `cargo test` skips it; it is
    /// not evidence in unit-test results. Run only with a real network and a
    /// generous timeout:
    ///
    /// `cargo test -p p2p-network --lib opt_in_real_arti -- --ignored`
    ///
    /// Arti requires a private, non-group-writable parent directory. Use the
    /// home directory rather than the possibly sticky/world-writable system
    /// temp directory, and create it with explicit restrictive permissions.
    #[tokio::test]
    #[ignore = "requires real Tor network bootstrap and onion publication"]
    async fn opt_in_real_arti_bootstrap_and_onion_publication() {
        use std::fs;
        use std::path::PathBuf;
        use std::time::{Duration, SystemTime, UNIX_EPOCH};

        const TIMEOUT: Duration = Duration::from_secs(600);

        let unique = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("system clock")
            .as_nanos();
        let parent = std::env::var_os("HOME")
            .map(PathBuf::from)
            .unwrap_or_else(std::env::temp_dir);
        let data_dir = parent.join(format!(
            ".p2p-messenger-arti-optin-{}-{unique}",
            std::process::id()
        ));
        #[cfg(unix)]
        {
            use std::os::unix::fs::DirBuilderExt;
            fs::DirBuilder::new()
                .mode(0o700)
                .create(&data_dir)
                .expect("private Arti opt-in directory");
        }
        #[cfg(not(unix))]
        fs::create_dir(&data_dir).expect("private Arti opt-in directory");
        let config = ManagedTorConfig {
            data_dir: Some(data_dir.clone()),
            ..ManagedTorConfig::default()
        };
        let (status_tx, mut status_rx) = watch::channel(TorStatus::default());
        let (event_tx, _event_rx) = tokio::sync::mpsc::channel(16);

        let runtime = TorRuntime::start(&config, &status_tx, event_tx)
            .await
            .expect("real Arti client initialization");
        let observed = tokio::time::timeout(TIMEOUT, async {
            loop {
                let status = status_rx.borrow_and_update().clone();
                if status.bootstrap_ready
                    && status.onion_published
                    && status.onion_address.is_some()
                {
                    return status;
                }
                status_rx.changed().await.expect("status watch stayed open");
            }
        })
        .await
        .unwrap_or_else(|_| {
            let status = status_rx.borrow();
            panic!(
                "real Arti bootstrap/onion publication did not complete within {:?}: \
                 bootstrap_percent={}, bootstrap_ready={}, bootstrap_blocked={}, onion_state={}",
                TIMEOUT,
                status.bootstrap_percent,
                status.bootstrap_ready,
                status.bootstrap_blocked,
                status.onion_state
            )
        });

        assert!(
            observed
                .onion_address
                .as_deref()
                .is_some_and(|a| a.ends_with(".onion"))
        );
        assert!(observed.local_hsid.is_some());
        drop(runtime);
        let _ = fs::remove_dir_all(&data_dir);
    }
}
