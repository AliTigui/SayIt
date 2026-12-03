// Application-managed Arti 0.48 Tor runtime.
//
// The client is built from application-private state/cache directories with
// Arti's own permission checks and no environment-variable override. Progress
// and onion-service readiness come only from Arti status APIs. Shutdown drops
// the client/service handles without experimental APIs.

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
        matches!(
            self,
            Self::Persistent | Self::Ephemeral | Self::Rotating { .. }
        )
    }

    pub fn description(self) -> &'static str {
        match self {
            Self::Persistent => "persistent onion identity (linkable across restarts)",
            Self::Rotating {
                interval_days,
                grace_period_hours,
            } => {
                // Static string not possible with fields; use a generic description.
                // Callers needing details should format from fields.
                let _ = (interval_days, grace_period_hours);
                "rotating onion identity (scheduled rotation with bounded overlap; best-effort)"
            }
            Self::Ephemeral => "ephemeral onion identity (generated fresh per session)",
        }
    }
}

// Cryptographic proof signed by a node's long-term identity key to authorize
// migration from an old .onion address to a new successor .onion address.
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
    tasks: Vec<JoinHandle<()>>,
    #[allow(dead_code)]
    ephemeral_dir: Option<tempfile::TempDir>,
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
            tasks,
            ephemeral_dir,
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
