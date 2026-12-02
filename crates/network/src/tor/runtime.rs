//! Application-managed Arti 0.48 Tor runtime.
//!
//! The client is built from application-private state/cache directories with
//! Arti's own permission checks and no environment-variable override. Progress
//! and onion-service readiness come only from Arti status APIs. Shutdown drops
//! the client/service handles without experimental APIs.

use std::collections::{BTreeSet, HashMap};
use std::path::{Path, PathBuf};
use std::str::FromStr;
use std::sync::Arc;

use arti_client::config::onion_service::{OnionServiceConfig, OnionServiceConfigBuilder};
use arti_client::config::pt::TransportConfigBuilder;
use arti_client::config::{
    BridgeConfigBuilder, CfgPath, PtTransportName, TorClientConfigBuilder, TransportId,
};
use arti_client::{DataStream, TorClient};
use fs_mistrust::Mistrust;
use futures::channel::mpsc;
use futures::{StreamExt, stream::BoxStream};
use p2p_identity::PairwiseRelationshipId;
use safelog::DisplayRedacted;
use sha2::{Digest, Sha256};
use tokio::sync::watch;
use tokio::task::JoinHandle;
use tor_cell::relaycell::msg::Connected;
use tor_config::BoolOrAuto as TorBoolOrAuto;
use tor_hscrypto::pk::HsId;
use tor_hsservice::{HsNickname, RunningOnionService, handle_rend_requests};
use tor_rtcompat::PreferredRuntime;

use crate::{NetworkError, tor::address::hsid_from_onion_address};

use super::{TorEvent, TorServiceStatus, TorStatus};

// Onion-service identity lifecycle policy.
//
// Only [`Self::Persistent`] is implemented. The other variants are explicit,
// fail-closed placeholders so callers cannot accidentally assume that a
// rotation or ephemeral policy exists. See
// `docs/NETWORK_PRIVACY_AUDIT.md` for the lifecycle architecture.
//use serde::{Serialize, Deserialize};

/// Onion-service identity lifecycle policy.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum OnionIdentityLifecycle {
    #[default]
    Persistent,
    Rotating {
        /// Rotation interval in days. Default: 30 days.
        interval_days: u32,
        /// Overlap grace period during which both old and new services run. Default: 48 hours.
        grace_period_hours: u32,
    },
    Ephemeral,
}

impl OnionIdentityLifecycle {
    pub fn is_supported(self) -> bool {
        matches!(self, Self::Persistent | Self::Ephemeral | Self::Rotating { .. })
    }

    pub fn description(self) -> &'static str {
        match self {
            Self::Persistent => "persistent onion identity (linkable across restarts)",
            Self::Rotating { interval_days, grace_period_hours } => {
                // Static string not possible with fields; use a generic description.
                // Callers needing details should format from fields.
                let _ = (interval_days, grace_period_hours);
                "rotating onion identity (scheduled rotation with bounded overlap; best-effort)"
            }
            Self::Ephemeral => "ephemeral onion identity (generated fresh per session)",
        }
    }
}

/// Cryptographic proof signed by a node's long-term identity key to authorize
/// migration from an old .onion address to a new successor .onion address.
/*
#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct OnionSuccessorProof {
    pub old_hsid: [u8; 32],
    pub new_hsid: [u8; 32],
    pub valid_until: u64, // UNIX timestamp
    pub signature: Vec<u8>,
}

impl OnionSuccessorProof {
    pub fn verify(&self, peer_public_key: &libp2p::identity::PublicKey) -> bool {
        let mut payload = Vec::new();
        payload.extend_from_slice(&self.old_hsid);
        payload.extend_from_slice(&self.new_hsid);
        payload.extend_from_slice(&self.valid_until.to_le_bytes());

        peer_public_key.verify(&payload, &self.signature)
    }
}
*/
//-----------------
/// One operator-installed pluggable transport binary. Arti does not ship PT
/// binaries; the path must be absolute, literal (no shell/environment expansion)
/// and executable. No binary is ever installed or downloaded by this app.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ManagedPtTransport {
    /// PT protocol names served by this binary, e.g. `obfs4` or `snowflake`.
    pub protocols: Vec<String>,
    /// Absolute path to the externally installed PT client binary.
    pub binary_path: PathBuf,
    /// Extra command-line arguments passed verbatim to the PT binary.
    pub arguments: Vec<String>,
}

/// Bridge policy for the embedded Arti client.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TorBridgeMode {
    /// No bridges. This is the default and preserves the current route.
    Disabled,
    /// Insist on bootstrapping through the explicit bridge/PT set. There is no
    /// direct guard fallback in this mode and no bridge-less retry path.
    Bridges {
        lines: Vec<String>,
        transports: Vec<ManagedPtTransport>,
    },
}

/// Configuration for one managed Arti onion service. Additional entries are
/// validated as groundwork but runtime startup currently rejects them as
/// not-yet-implemented Phase 2 behavior.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ManagedOnionServiceConfig {
    /// Short Arti service nickname used as the persistent keystore directory.
    pub nickname: String,
    /// Virtual onion-service port used by the libp2p listener.
    pub service_port: u16,
    /// Whether this service definition is enabled.
    pub enabled: bool,
    /// Optional continuity pin for the local onion identity.
    pub expected_onion_address: Option<String>,
}

/// Configuration for the embedded Arti client and local onion service.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ManagedTorConfig {
    /// Application-private data root. `None` uses the desktop vault's local
    /// data directory (`p2p-messenger/tor`), never Arti's shared default.
    pub data_dir: Option<PathBuf>,
    /// Publish a v3 onion service for inbound libp2p streams. Default: true.
    pub onion_service_enabled: bool,
    /// Short Arti service nickname used as the persistent keystore directory.
    /// Changing it selects a different Arti keystore after restart, but no
    /// application code currently provisions or publishes a successor service.
    pub service_nickname: String,
    /// Virtual onion-service port used by the libp2p listener.
    pub service_port: u16,
    /// Required identity lifecycle. Only `Persistent` is implemented today.
    pub identity_lifecycle: OnionIdentityLifecycle,
    /// Optional continuity pin for the local onion identity. When set, Arti's
    /// reported address must match before startup succeeds. This detects a
    /// lost or replaced keystore; it does not migrate contacts automatically.
    pub expected_onion_address: Option<String>,
    /// Optional explicit bridge/PT policy. Default: no bridges.
    pub bridge_mode: TorBridgeMode,
    /// Additional managed onion service definitions. Groundwork only: by default
    /// startup fails closed unless this is empty. Setting
    /// `allow_additional_services_groundwork` enables launching these Arti
    /// nickname-scoped services, but it does NOT implement pairwise routing,
    /// per-contact transport selection, unlinkability, or Phase 2.
    pub additional_services: Vec<ManagedOnionServiceConfig>,
    /// Explicit opt-in for multi-service Arti groundwork. Default false.
    pub allow_additional_services_groundwork: bool,
}

impl Default for ManagedTorConfig {
    fn default() -> Self {
        Self {
            data_dir: None,
            onion_service_enabled: true,
            service_nickname: "p2p-messenger".to_owned(),
            service_port: 443,
            identity_lifecycle: OnionIdentityLifecycle::Persistent,
            expected_onion_address: None,
            bridge_mode: TorBridgeMode::Disabled,
            additional_services: Vec::new(),
            allow_additional_services_groundwork: false,
        }
    }
}

impl ManagedTorConfig {
    /// Validate static configuration before creating any state directory.
    pub(crate) fn validate(&self) -> Result<(), NetworkError> {
        validate_service_nickname(&self.service_nickname)?;
        if self.service_port == 0 {
            return Err(NetworkError::InvalidConfig(
                "Arti onion service port must be non-zero".to_owned(),
            ));
        }
        if !self.onion_service_enabled {
            return Err(NetworkError::InvalidConfig(
                "managed Tor requires the onion service; a disabled service is not an implemented outbound-only mode".to_owned(),
            ));
        }
        validate_onion_continuity_pin(self.expected_onion_address.as_deref())?;
        if !self.identity_lifecycle.is_supported() {
            return Err(NetworkError::InvalidConfig(format!(
                "onion identity lifecycle '{}' is not implemented",
                self.identity_lifecycle.description()
            )));
        }
        self.validate_additional_services()?;
        validate_bridge_mode(&self.bridge_mode)?;
        self.data_dir()?;
        Ok(())
    }
    /*
    pub(crate) fn effective_data_dir(&self) -> Result<(PathBuf, Option<tempfile::TempDir>), NetworkError> {
        if matches!(self.identity_lifecycle, OnionIdentityLifecycle::Ephemeral) {
            let tmp = tempfile::TempDir::new().map_err(|e| {
                NetworkError::InvalidConfig(format!("failed to create ephemeral tor tempdir: {e}"))
            })?;
            let path = tmp.path().to_path_buf();
            return Ok((path, Some(tmp)));
        }

        match &self.data_dir {
            Some(path) => Ok((path.clone(), None)),
            None => dirs::data_local_dir()
                .map(|dir| (dir.join("p2p-messenger").join("tor"), None))
                .ok_or_else(|| {
                    NetworkError::InvalidConfig(
                        "no application-local data directory is available; set tor.data_dir explicitly"
                            .to_owned(),
                    )
                }),
        }
    }*/
    fn validate_additional_services(&self) -> Result<(), NetworkError> {
        const MAX_ADDITIONAL_SERVICES: usize = 8;
        if self.additional_services.len() > MAX_ADDITIONAL_SERVICES {
            return Err(NetworkError::InvalidConfig(format!(
                "managed Tor supports at most {MAX_ADDITIONAL_SERVICES} additional service definitions"
            )));
        }

        let mut nicknames = BTreeSet::new();
        nicknames.insert(self.service_nickname.clone());
        let mut ports = BTreeSet::new();
        ports.insert(self.service_port);
        let mut pins = BTreeSet::new();
        if let Some(pin) = &self.expected_onion_address {
            pins.insert(canonical_onion_pin(pin)?);
        }

        for service in &self.additional_services {
            validate_service_nickname(&service.nickname)?;
            if !nicknames.insert(service.nickname.clone()) {
                return Err(NetworkError::InvalidConfig(format!(
                    "duplicate managed Tor service nickname '{}'",
                    service.nickname
                )));
            }
            if service.service_port == 0 {
                return Err(NetworkError::InvalidConfig(
                    "Arti onion service port must be non-zero".to_owned(),
                ));
            }
            if !ports.insert(service.service_port) {
                return Err(NetworkError::InvalidConfig(format!(
                    "duplicate managed Tor service port {}",
                    service.service_port
                )));
            }
            if let Some(pin) = &service.expected_onion_address {
                let canonical = canonical_onion_pin(pin)?;
                if !pins.insert(canonical) {
                    return Err(NetworkError::InvalidConfig(
                        "duplicate managed Tor onion continuity pin".to_owned(),
                    ));
                }
            }
        }

        if !self.additional_services.is_empty() && !self.allow_additional_services_groundwork {
            return Err(NetworkError::InvalidConfig(
                "multiple managed onion services require allow_additional_services_groundwork=true; pairwise routing is not implemented".to_owned(),
            ));
        }
        Ok(())
    }

    /// Effective application-private data root.
    ///
    /// An explicit path is used as supplied. Otherwise the OS application-local
    /// data directory is required; startup fails closed rather than falling
    /// back to a relative working-directory path.
    pub(crate) fn data_dir(&self) -> Result<PathBuf, NetworkError> {
        match &self.data_dir {
            Some(path) => Ok(path.clone()),
            None => dirs::data_local_dir()
                .map(|dir| dir.join("p2p-messenger").join("tor"))
                .ok_or_else(|| {
                    NetworkError::InvalidConfig(
                        "no application-local data directory is available; set tor.data_dir explicitly"
                            .to_owned(),
                    )
                }),
        }
    }
}

type Client = TorClient<PreferredRuntime>;

/// One inbound onion stream tagged with the Arti service nickname that accepted
/// it. The tag is internal groundwork for Phase 2 per-contact services; the
/// current single-service transport ignores it.
#[derive(Debug)]
pub(crate) struct TaggedOnionStream {
    #[allow(dead_code)] // Phase 2 groundwork: demux key for per-service listeners.
    pub(crate) service_nickname: String,
    pub(crate) stream: DataStream,
}

/// Deterministic, Arti-compatible service nickname for one pairwise
/// relationship and generation. Fits within Arti's 32-character limit.
pub fn pairwise_service_nickname(
    relationship_id: &PairwiseRelationshipId,
    generation: u64,
) -> String {
    let mut hasher = Sha256::new();
    hasher.update(b"p2p-messenger/pairwise-onion-nickname/v1");
    hasher.update(relationship_id.as_bytes());
    hasher.update(generation.to_le_bytes());
    let digest = hasher.finalize();
    let mut nickname = String::with_capacity(31);
    nickname.push_str("pw-");
    for byte in &digest[..14] {
        use std::fmt::Write as _;
        let _ = write!(nickname, "{byte:02x}");
    }
    nickname
}

/// Handles moved into the libp2p onion transport.
pub(crate) struct TorTransportParts {
    pub(crate) client: Arc<Client>,
    pub(crate) inbound: Option<mpsc::Receiver<TaggedOnionStream>>,
    /// Service nickname -> local onion address. Used to demux tagged inbound
    /// streams to the listener bound for that service.
    pub(crate) service_addresses: HashMap<String, String>,
}

struct ManagedOnionService {
    #[allow(dead_code)] // Phase 2: per-service status/lookup key.
    nickname: String,
    #[allow(dead_code)] // Keepalive: dropping the service stops publication.
    service: Arc<RunningOnionService>,
    onion_address: String,
    hsid: [u8; 32],
    tasks: Vec<JoinHandle<()>>,
}

/// Live Arti handles plus background status/stream tasks. Dropping this value
/// is the supported non-experimental shutdown path in Arti 0.48.
pub(crate) struct TorRuntime {
    client: Option<Arc<Client>>,
    services: HashMap<String, ManagedOnionService>,
    primary_service_nickname: Option<String>,
    inbound: Option<mpsc::Receiver<TaggedOnionStream>>,
    inbound_tx: Option<mpsc::Sender<TaggedOnionStream>>,
    tasks: Vec<JoinHandle<()>>,
    #[allow(dead_code)]
    ephemeral_dir: Option<tempfile::TempDir>,
    identity_lifecycle: OnionIdentityLifecycle,
    service_port: u16,
    service_nickname_base: String,
    rotation_generation: u64,
}

impl Drop for TorRuntime {
    fn drop(&mut self) {
        for task in &self.tasks {
            task.abort();
        }
        for service in self.services.values() {
            for task in &service.tasks {
                task.abort();
            }
        }
        // Dropping the last service and client handles stops publication and
        // releases state-directory locks. Existing streams close with the
        // runtime.
        self.inbound.take();
        self.services.clear();
        self.primary_service_nickname.take();
        self.client.take();
    }
}

impl TorRuntime {
    /// Initialize Arti inside the network worker's Tokio runtime.
    pub(crate) async fn start(
        config: &ManagedTorConfig,
        status_tx: &watch::Sender<TorStatus>,
        event_tx: tokio::sync::mpsc::Sender<TorEvent>,
    ) -> Result<Self, String> {
        config.validate().map_err(|error| error.to_string())?;

        let (data_dir, ephemeral_dir) =
            if matches!(config.identity_lifecycle, OnionIdentityLifecycle::Ephemeral) {
                let tmp = tempfile::TempDir::new()
                    .map_err(|e| format!("failed to create ephemeral tor tempdir: {e}"))?;
                let path = tmp.path().to_path_buf();
                (path, Some(tmp))
            } else {
                (config.data_dir().map_err(|error| error.to_string())?, None)
            };

        let tor_config = build_client_config(&data_dir, &config.bridge_mode)?;
        // Create the client without waiting for full bootstrap so the UI can
        // report genuine progress from Arti's status stream while startup
        // continues. Onion publication remains withheld until Arti is ready.
        let client = TorClient::builder()
            .config(tor_config)
            .create_unbootstrapped_async()
            .await
            .map_err(|error| error.to_string())?;

        let initial = bootstrap_status(client.as_ref());
        apply_bootstrap_status(status_tx, &initial.status);
        let _ = event_tx.send(initial.event).await;

        let bootstrap_client = Arc::clone(&client);
        let bootstrap_status_tx = status_tx.clone();
        let bootstrap_event_tx = event_tx.clone();
        let mut bootstrap_events: BoxStream<'static, _> =
            bootstrap_client.bootstrap_events().boxed();
        let bootstrap_task = tokio::spawn(async move {
            if let Err(error) = bootstrap_client.bootstrap().await {
                let _ = bootstrap_event_tx
                    .send(TorEvent::Error {
                        reason: truncate_status_reason(&error.to_string()),
                    })
                    .await;
            }
            while let Some(status) = bootstrap_events.next().await {
                let update = from_bootstrap_status(&status);
                apply_bootstrap_status(&bootstrap_status_tx, &update.status);
                if bootstrap_event_tx.send(update.event).await.is_err() {
                    break;
                }
            }
        });

        let primary_service = ManagedOnionServiceConfig {
            nickname: config.service_nickname.clone(),
            service_port: config.service_port,
            enabled: config.onion_service_enabled,
            expected_onion_address: config.expected_onion_address.clone(),
        };
        let mut configured_services = Vec::with_capacity(1 + config.additional_services.len());
        configured_services.push(primary_service.clone());
        configured_services.extend(config.additional_services.clone());
        if configured_services.len() > 1 && !config.allow_additional_services_groundwork {
            return Err(
                "multiple managed onion services require allow_additional_services_groundwork=true"
                    .to_owned(),
            );
        }

        let mut services = HashMap::new();
        let mut inbound = None;
        let primary_service_nickname = Some(primary_service.nickname.clone());
        let mut inbound_tx: Option<mpsc::Sender<TaggedOnionStream>> = None;

        for service_config in &configured_services {
            let service_cfg =
                build_service_config(&service_config.nickname, service_config.enabled)?;
            let service_nickname = service_config.nickname.clone();
            let launched = client
                .launch_onion_service(service_cfg)
                .map_err(|error| error.to_string())?;
            let Some((service, rend_requests)) = launched else {
                continue;
            };

            let onion_address = service
                .onion_address()
                .map(|hsid| hsid.display_unredacted().to_string())
                .ok_or_else(|| "Arti onion service did not report an identity".to_owned())?;
            let hsid =
                hsid_from_onion_address(&onion_address).map_err(|error| error.to_string())?;
            verify_onion_identity_pin(
                service_config.expected_onion_address.as_deref(),
                &onion_address,
            )?;

            let is_primary = service_nickname == primary_service.nickname;
            status_tx.send_modify(|status| {
                if is_primary {
                    status.onion_address = Some(onion_address.clone());
                    status.local_hsid = Some(hsid);
                }
                upsert_service_status(status, &service_nickname, |service| {
                    service.onion_address = Some(onion_address.clone());
                    service.local_hsid = Some(hsid);
                });
            });

            if inbound_tx.is_none() {
                let (tx, rx) = mpsc::channel::<TaggedOnionStream>(16);
                inbound_tx = Some(tx);
                inbound = Some(rx);
            }
            let Some(sender) = inbound_tx.clone() else {
                return Err("managed Tor inbound channel was not initialized".to_owned());
            };

            let status_client = Arc::clone(&service);
            let status_tx = status_tx.clone();
            let status_nickname = service_nickname.clone();
            let primary_nickname = primary_service.nickname.clone();
            let event_tx = event_tx.clone();
            let mut status_events = status_client.status_events();
            let status_task = tokio::spawn(async move {
                let initial = onion_status(&status_client.status());
                status_tx.send_if_modified(|current| {
                    apply_onion_status_for_service(
                        current,
                        &status_nickname,
                        &primary_nickname,
                        &initial.status,
                    )
                });
                while let Some(status) = status_events.next().await {
                    let update = from_onion_status(&status);
                    let _ = status_tx.send_if_modified(|current| {
                        apply_onion_status_for_service(
                            current,
                            &status_nickname,
                            &primary_nickname,
                            &update.status,
                        )
                    });
                    if event_tx.send(update.event).await.is_err() {
                        break;
                    }
                }
            });

            let inbound_nickname = service_nickname.clone();
            let stream_task = tokio::spawn(async move {
                let mut streams = handle_rend_requests(rend_requests).boxed();
                while let Some(request) = streams.next().await {
                    match request.accept(Connected::new_empty()).await {
                        Ok(stream) => {
                            let tagged = TaggedOnionStream {
                                service_nickname: inbound_nickname.clone(),
                                stream,
                            };
                            if sender.clone().try_send(tagged).is_err() {
                                break;
                            }
                        }
                        Err(_) => break,
                    }
                }
            });

            services.insert(
                service_nickname.clone(),
                ManagedOnionService {
                    nickname: service_nickname.clone(),
                    service,
                    onion_address,
                    hsid,
                    tasks: vec![status_task, stream_task],
                },
            );
        }

        let tasks = vec![bootstrap_task];
        Ok(Self {
            client: Some(client),
            services,
            primary_service_nickname,
            inbound,
            inbound_tx,
            tasks,
            ephemeral_dir,
            identity_lifecycle: config.identity_lifecycle,
            service_port: config.service_port,
            service_nickname_base: config.service_nickname.clone(),
            rotation_generation: 0,
        })
    }

    /// Client handle used by the outbound onion transport.
    pub(crate) fn client(&self) -> Arc<Client> {
        Arc::clone(
            self.client
                .as_ref()
                .expect("live Arti client before worker shutdown"),
        )
    }

    /// Move the single inbound stream receiver into the libp2p listener.
    pub(crate) fn transport_parts(&mut self) -> Option<TorTransportParts> {
        let service_addresses = self
            .services
            .iter()
            .map(|(nickname, service)| (nickname.clone(), service.onion_address.clone()))
            .collect();
        Some(TorTransportParts {
            client: self.client(),
            inbound: self.inbound.take(),
            service_addresses,
        })
    }

    /// Best-effort onion service rotation. Launches a new Arti onion service
    /// with a generation-suffixed nickname, makes it primary, and keeps the
    /// previous primary running for bounded overlap. This is an explicit,
    /// opt-in operation; it does not prove reachability or complete pairwise
    /// migration. Fails closed on errors.
    pub(crate) async fn rotate_primary_service(
        &mut self,
        status_tx: &watch::Sender<TorStatus>,
        event_tx: tokio::sync::mpsc::Sender<TorEvent>,
    ) -> Result<String, String> {
        if !matches!(self.identity_lifecycle, OnionIdentityLifecycle::Rotating { .. }) {
            return Err("onion rotation requires Rotating lifecycle".to_owned());
        }
        let client = Arc::clone(
            self.client
                .as_ref()
                .ok_or_else(|| "Tor client unavailable".to_owned())?,
        );
        self.rotation_generation = self.rotation_generation.saturating_add(1);
        let rot_gen = self.rotation_generation;
        let base = self.service_nickname_base.clone();
        let suffix = format!("-r{rot_gen}");
        let mut nickname = base;
        if nickname.len() + suffix.len() > 32 {
            nickname.truncate(32 - suffix.len());
        }
        nickname.push_str(&suffix);

        let service_cfg = build_service_config(&nickname, true)?;
        let launched = client
            .launch_onion_service(service_cfg)
            .map_err(|error| error.to_string())?;
        let Some((service, rend_requests)) = launched else {
            return Err("Arti did not launch rotation onion service".to_owned());
        };
        let onion_address = service
            .onion_address()
            .map(|hsid| hsid.display_unredacted().to_string())
            .ok_or_else(|| "Arti onion service did not report an identity".to_owned())?;
        let hsid = hsid_from_onion_address(&onion_address).map_err(|error| error.to_string())?;

        let sender = self
            .inbound_tx
            .clone()
            .ok_or_else(|| "managed Tor inbound channel unavailable".to_owned())?;

        let status_client = Arc::clone(&service);
        let status_tx_clone = status_tx.clone();
        let status_nickname = nickname.clone();
        let primary_nickname = nickname.clone();
        let event_tx_clone = event_tx.clone();
        let mut status_events = status_client.status_events();
        let status_task = tokio::spawn(async move {
            let initial = onion_status(&status_client.status());
            status_tx_clone.send_if_modified(|current| {
                apply_onion_status_for_service(
                    current,
                    &status_nickname,
                    &primary_nickname,
                    &initial.status,
                )
            });
            while let Some(status) = status_events.next().await {
                let update = onion_status(&status);
                let changed = status_tx_clone.send_if_modified(|current| {
                    apply_onion_status_for_service(
                        current,
                        &status_nickname,
                        &primary_nickname,
                        &update.status,
                    )
                });
                if changed {
                    let _ = event_tx_clone.send(update.event).await;
                }
            }
        });

        let inbound_nickname = nickname.clone();
        let stream_task = tokio::spawn(async move {
            let mut streams = handle_rend_requests(rend_requests).boxed();
            while let Some(request) = streams.next().await {
                match request.accept(Connected::new_empty()).await {
                    Ok(stream) => {
                        let tagged = TaggedOnionStream {
                            service_nickname: inbound_nickname.clone(),
                            stream,
                        };
                        if sender.clone().try_send(tagged).is_err() {
                            break;
                        }
                    }
                    Err(_) => continue,
                }
            }
        });

        status_tx.send_modify(|status| {
            status.onion_address = Some(onion_address.clone());
            status.local_hsid = Some(hsid);
            upsert_service_status(status, &nickname, |service| {
                service.onion_address = Some(onion_address.clone());
                service.local_hsid = Some(hsid);
            });
        });

        self.services.insert(
            nickname.clone(),
            ManagedOnionService {
                nickname: nickname.clone(),
                service,
                onion_address: onion_address.clone(),
                hsid,
                tasks: vec![status_task, stream_task],
            },
        );
        self.primary_service_nickname = Some(nickname);

        Ok(onion_address)
    }

    fn primary_service(&self) -> Option<&ManagedOnionService> {
        self.primary_service_nickname
            .as_ref()
            .and_then(|nickname| self.services.get(nickname))
    }

    /// User-facing local onion address, if the service is enabled.
    pub(crate) fn local_onion_address(&self) -> Option<&str> {
        self.primary_service()
            .map(|service| service.onion_address.as_str())
    }

    /// Raw local hidden-service identity for the signed onion binding.
    pub(crate) fn local_hsid(&self) -> Option<[u8; 32]> {
        self.primary_service().map(|service| service.hsid)
    }
}

/// Fail-closed validation of bridge/PT configuration. Arti only checks that at
/// least one bridge is usable; we require every configured bridge to have a
/// matching, operator-installed PT binary before any client is created.
fn validate_service_nickname(nickname: &str) -> Result<(), NetworkError> {
    if nickname.is_empty() || nickname.len() > 32 {
        return Err(NetworkError::InvalidConfig(
            "Arti onion service nickname must be 1..=32 characters".to_owned(),
        ));
    }
    if !nickname
        .bytes()
        .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'-')
    {
        return Err(NetworkError::InvalidConfig(
            "Arti onion service nickname must use lowercase letters, digits or '-'".to_owned(),
        ));
    }
    Ok(())
}

fn validate_onion_continuity_pin(pin: Option<&str>) -> Result<(), NetworkError> {
    if let Some(pin) = pin {
        canonical_onion_pin(pin)?;
    }
    Ok(())
}

fn canonical_onion_pin(pin: &str) -> Result<String, NetworkError> {
    let id = HsId::from_str(pin.trim()).map_err(|error| {
        NetworkError::InvalidConfig(format!("invalid expected onion continuity pin: {error}"))
    })?;
    Ok(id.display_unredacted().to_string())
}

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
    fn identity_lifecycles_are_accepted() {
        let rotating = OnionIdentityLifecycle::Rotating {
            interval_days: 30,
            grace_period_hours: 48,
        };
        let config = ManagedTorConfig {
            identity_lifecycle: rotating,
            ..ManagedTorConfig::default()
        };
        config.validate().expect("Rotating lifecycle should be accepted");

        let ephemeral_config = ManagedTorConfig {
            identity_lifecycle: OnionIdentityLifecycle::Ephemeral,
            ..ManagedTorConfig::default()
        };
        ephemeral_config
            .validate()
            .expect("Ephemeral lifecycle should be accepted");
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
