// Encrypted local vault for the P2P messenger.
//
// A vault stores one profile. Its random 32-byte master key is wrapped by an
// Argon2id-derived KEK; all other keys are HKDF subkeys of that master key.
// Sensitive columns contain only XChaCha20-Poly1305 ciphertext, and lookup
// keys are HMAC blind indexes. The password is never stored or logged.

use std::ffi::OsString;

use std::fmt;

use std::fs;

use std::io::{self, Write};

use std::path::{Path, PathBuf};

use std::time::{SystemTime, UNIX_EPOCH};

use libp2p_identity::PeerId;

use p2p_crypto::{
    ARGON2_ID_V1, Argon2Params, CryptoError, KEY_LEN, Purpose, SALT_LEN, Subkeys, decrypt_bytes,
    derive_kek, encrypt_bytes, fresh_salt, unwrap_key, wrap_key,
};

use p2p_identity::{
    ContactOnionRoute, Identity, IdentityError, LocalOnionRotation, MAX_CONTACT_ONION_ROUTE_BYTES,
    MAX_LOCAL_ONION_ROTATION_BYTES, MAX_PAIRWISE_IDENTITY_RECORD_BYTES,
    MAX_PAIRWISE_REMOTE_PEER_BYTES, MAX_PAIRWISE_ROUTE_RECORD_BYTES,
    MAX_TRUSTED_CONTACT_RECORD_BYTES, PairwiseIdentityRecord, PairwiseIdentityState,
    PairwiseRelationshipId, PairwiseRemotePeerRecord, PairwiseRouteRecord, PairwiseRouteState,
    TrustedContactRecord,
};

use rusqlite::{Connection, OptionalExtension, params};

use sha2::{Digest, Sha256};

use thiserror::Error;

use zeroize::Zeroizing;

pub use attachments::{AttachmentInfo, MAX_ATTACHMENT_BYTES};

pub use control_log::{
    ControlLogState, ControlRecordOutcome, MAX_CONTROL_LOG_ENTRIES, MAX_CONTROL_PEER_BYTES,
};

pub use mls_provider::{MlsProviderError, StagedMlsProvider};

pub use mls_state::{
    GLOBAL_PROVIDER_GROUP, MAX_MLS_GROUPS, MAX_MLS_STATE_BYTES, MAX_MLS_STATE_ENTRIES,
    MlsStateEntry,
};

const DATABASE_NAME: &str = "profile.db";

const MASTER_AAD: &[u8] = b"p2p-messenger/master-key-wrap/v1";

const DURESS_AAD: &[u8] = b"p2p-messenger/duress-key-wrap/v1";

const IDENTITY_AAD: &[u8] = b"p2p-messenger/local-identity/v1";

const USERNAME_AAD: &[u8] = b"p2p-messenger/local-username/v1";

const SETTING_AAD: &[u8] = b"p2p-messenger/setting/v1";

const MESSAGE_AAD: &[u8] = b"p2p-messenger/message/v1";

const MESSAGE_ID_INDEX: &[u8] = b"p2p-messenger/message-id/v1";

const CONVERSATION_INDEX: &[u8] = b"p2p-messenger/conversation-id/v1";

const TRUSTED_CONTACT_INDEX: &[u8] = b"p2p-messenger/trusted-contact-id/v1";

const TRUSTED_CONTACT_AAD: &[u8] = b"p2p-messenger/trusted-contact/v1";

const ONION_ROUTE_INDEX: &[u8] = b"p2p-messenger/onion-route-id/v1";

const ONION_ROUTE_AAD: &[u8] = b"p2p-messenger/onion-route/v1";

const LOCAL_ONION_ROTATION_AAD: &[u8] = b"p2p-messenger/local-onion-rotation/v1";

const PAIRWISE_IDENTITY_INDEX: &[u8] = b"p2p-messenger/pairwise-identity-id/v1";

const PAIRWISE_IDENTITY_AAD: &[u8] = b"p2p-messenger/pairwise-identity/v1";

const PAIRWISE_ROUTE_INDEX: &[u8] = b"p2p-messenger/pairwise-route-id/v1";

const PAIRWISE_ROUTE_AAD: &[u8] = b"p2p-messenger/pairwise-route/v1";

const PAIRWISE_REMOTE_PEER_INDEX: &[u8] = b"p2p-messenger/pairwise-remote-peer-id/v1";

const PAIRWISE_REMOTE_PEER_AAD: &[u8] = b"p2p-messenger/pairwise-remote-peer/v1";

/// Bounded number of locally stored contact records. This prevents a hostile
/// import loop from filling the vault with encrypted public proofs.
pub const MAX_TRUSTED_CONTACTS: usize = 256;

/// Bounded number of pairwise credentials. A relationship id is one row, so a
/// rotated generation replaces rather than duplicates that row.
pub const MAX_PAIRWISE_IDENTITIES: usize = 256;

/// Bounded number of pairwise route bindings. One relationship id is one row,
/// so an explicit successor replaces rather than duplicates that row.
pub const MAX_PAIRWISE_ROUTES: usize = 256;

/// Bounded number of bound remote pairwise peer endpoints.
pub const MAX_PAIRWISE_REMOTE_PEERS: usize = 256;

/// One MiB wire envelope plus framing overhead. Oversized rows are rejected
/// before they reach SQLite.
const MAX_STORED_MESSAGE_BYTES: usize = 1024 * 1024 + 1024;

/// Legacy MLS rows were encrypted under the general DB key.
const MLS_KEY_VERSION_LEGACY: i64 = 0;

/// New vaults protect MLS rows with the dedicated `Purpose::MlsState` key.
const MLS_KEY_VERSION_DEDICATED: i64 = 1;

const LEGACY_MLS_SALT_LABEL: &[u8] = b"p2p-messenger/v1/legacy-mls-state-salt";

/// Errors from the local vault. Authentication failures are intentionally
/// generic so they cannot be used to distinguish wrong passwords from damage.
#[derive(Debug, Error)]
pub enum StorageError {
    #[error("a vault already exists at this location")]
    VaultExists,
    #[error("no vault exists at this location")]
    VaultNotFound,
    #[error("unsafe filesystem path")]
    UnsafePath,
    #[error("password cannot be empty")]
    EmptyPassword,
    #[error("username cannot be empty")]
    EmptyUsername,
    #[error("stored profile is invalid: {0}")]
    InvalidProfile(String),
    #[error("attachment is empty or too large")]
    InvalidAttachmentSize,
    #[error("encrypted attachment record is invalid: {0}")]
    InvalidAttachment(String),
    #[error("encrypted attachment was not found")]
    AttachmentNotFound,
    #[error("incorrect password or damaged vault")]
    AuthenticationFailed,
    #[error("database error: {0}")]
    Database(#[from] rusqlite::Error),
    #[error("authenticated control log is invalid: {0}")]
    ControlLogIntegrity(String),
    #[error("authenticated control log is full")]
    ControlLogFull,
    #[error("vault rollback was detected")]
    RollbackDetected,
    #[error("encrypted MLS state is invalid: {0}")]
    MlsStateIntegrity(String),
    #[error("encrypted MLS state store is full")]
    MlsStateFull,
    #[error("encrypted trusted contact record is invalid: {0}")]
    TrustedContactIntegrity(String),
    #[error("trusted contact store is full")]
    TrustedContactFull,
    #[error("encrypted pairwise identity record is invalid: {0}")]
    PairwiseIdentityIntegrity(String),
    #[error("pairwise identity store is full")]
    PairwiseIdentityFull,
    #[error("pairwise identity generation or state would be downgraded")]
    PairwiseIdentityDowngrade,
    #[error("encrypted pairwise route record is invalid: {0}")]
    PairwiseRouteIntegrity(String),
    #[error("pairwise route store is full")]
    PairwiseRouteFull,
    #[error("pairwise route generation or state would be downgraded")]
    PairwiseRouteDowngrade,
    #[error("multiple active pairwise records match one selector")]
    PairwiseAmbiguous,
    #[error("vault auto-delete expiry has passed; local vault data was removed")]
    VaultExpired,
    #[error("duress password entered; local vault data was removed")]
    DuressTriggered,
    #[error("filesystem error: {0}")]
    Io(#[from] io::Error),
    #[error("cryptographic error: {0}")]
    Crypto(#[from] CryptoError),
    #[error("identity error: {0}")]
    Identity(#[from] IdentityError),
}

/// A vault located in a local directory. No network or remote service is used.
#[derive(Clone)]
pub struct Vault {
    directory: PathBuf,
}

impl fmt::Debug for Vault {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Vault")
            .field("directory", &"<redacted local path>")
            .finish_non_exhaustive()
    }
}

impl Vault {
    /// Open (or prepare) a vault directory with restrictive permissions.
    pub fn open(directory: impl Into<PathBuf>) -> Result<Self, StorageError> {
        let directory = directory.into();
        reject_vault_path_symlinks(&directory)?;
        fs::create_dir_all(&directory)?;
        reject_vault_path_symlinks(&directory)?;
        restrict_directory(&directory)?;
        Ok(Self { directory })
    }

    pub fn directory(&self) -> &Path {
        &self.directory
    }

    pub fn database_path(&self) -> PathBuf {
        self.directory.join(DATABASE_NAME)
    }

    pub fn exists(&self) -> bool {
        self.database_path().is_file()
    }

    /// Best-effort local wipe of all vault data in this directory.
    ///
    /// This overwrites regular files with 0xFF before deletion as
    /// defense-in-depth, then removes the vault directory contents. It is not a
    /// secure-erasure guarantee on SSD, copy-on-write, journaling, snapshot, or
    /// backup storage. It removes local vault data only.
    pub fn wipe(&self) -> Result<(), StorageError> {
        reject_vault_path_symlinks(&self.directory)?;
        best_effort_wipe_vault_dir(&self.directory)?;
        Ok(())
    }

    /// Create the profile and return its first unlocked session.
    pub fn create(
        &self,
        username: &str,
        password: &str,
        identity: &Identity,
    ) -> Result<Session, StorageError> {
        self.create_with_options(username, password, identity, None, 0)
    }

    /// Create a profile with optional local protection options.
    ///
    /// `duress_password`, when set, is a separate password that unlocks a
    /// duress path: entering it wipes local vault data best-effort and returns
    /// [`StorageError::DuressTriggered`]. It does not unlock the real vault.
    /// `expires_at_unix` is an absolute Unix timestamp in seconds; 0 disables
    /// auto-delete. Auto-delete is a local policy check on unlock, not a
    /// secure-erasure guarantee on all storage media.
    pub fn create_with_options(
        &self,
        username: &str,
        password: &str,
        identity: &Identity,
        duress_password: Option<&str>,
        expires_at_unix: i64,
    ) -> Result<Session, StorageError> {
        if self.exists() {
            return Err(StorageError::VaultExists);
        }
        if username.trim().is_empty() {
            return Err(StorageError::EmptyUsername);
        }
        if password.is_empty() {
            return Err(StorageError::EmptyPassword);
        }
        if let Some(duress) = duress_password {
            if duress.is_empty() {
                return Err(StorageError::EmptyPassword);
            }
            if duress == password {
                return Err(StorageError::InvalidProfile(
                    "duress password must differ from vault password".to_owned(),
                ));
            }
        }
        if expires_at_unix < 0 {
            return Err(StorageError::InvalidProfile(
                "expires_at must be >= 0".to_owned(),
            ));
        }

        let profile_id = random_bytes::<16>()?;
        let kdf_salt = fresh_salt()?;
        let params = Argon2Params::RECOMMENDED;
        let mut salts = [[0u8; SALT_LEN]; Purpose::ALL.len()];
        for salt in &mut salts {
            *salt = fresh_salt()?;
        }
        let master = Zeroizing::new(random_bytes::<KEY_LEN>()?);

        let kek = derive_kek(password, &kdf_salt, params)?;
        let wrapped_master = wrap_key(&master, &kek, &master_aad(&profile_id, &kdf_salt, params))?;
        let subkeys = Subkeys::new(master, salts);

        let (duress_kdf_salt, duress_kdf_params, duress_wrapped_master) =
            if let Some(duress) = duress_password {
                let duress_salt = fresh_salt()?;
                let duress_params = Argon2Params::RECOMMENDED;
                let duress_kek = derive_kek(duress, &duress_salt, duress_params)?;
                let duress_marker = Zeroizing::new(random_bytes::<KEY_LEN>()?);
                let duress_wrap = wrap_key(
                    &duress_marker,
                    &duress_kek,
                    &tagged_aad(DURESS_AAD, &profile_id),
                )?;
                let mut duress_blob = Vec::with_capacity(1 + 12);
                duress_blob.push(ARGON2_ID_V1);
                duress_blob.extend_from_slice(&duress_params.to_bytes());
                (
                    Some(duress_salt.to_vec()),
                    Some(duress_blob),
                    Some(duress_wrap),
                )
            } else {
                (None, None, None)
            };

        let identity_bytes = identity.export_bundle_bytes()?;
        let encrypted_identity = encrypt_bytes(
            &subkeys.derive(Purpose::Identity),
            &identity_bytes,
            &tagged_aad(IDENTITY_AAD, &profile_id),
        )?;
        let encrypted_username = encrypt_bytes(
            &subkeys.derive(Purpose::Db),
            username.as_bytes(),
            &tagged_aad(USERNAME_AAD, &profile_id),
        )?;

        let mut kdf_blob = Vec::with_capacity(1 + 12);
        kdf_blob.push(ARGON2_ID_V1);
        kdf_blob.extend_from_slice(&params.to_bytes());

        let mut conn = self.open_connection()?;
        run_migrations(&mut conn)?;
        conn.execute(
            "INSERT INTO profile (
                id, profile_id, username, kdf_salt, kdf_params, wrapped_master,
                subkey_salts, encrypted_identity, mls_key_version, created_at,
                duress_kdf_salt, duress_kdf_params, duress_wrapped_master, expires_at
             ) VALUES (1, ?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13)",
            params![
                profile_id.to_vec(),
                encrypted_username,
                kdf_salt.to_vec(),
                kdf_blob,
                wrapped_master,
                flatten_salts(&salts),
                encrypted_identity,
                MLS_KEY_VERSION_DEDICATED,
                0i64, // Unused legacy creation time is removed by V17.
                duress_kdf_salt,
                duress_kdf_params,
                duress_wrapped_master,
                0i64, // Legacy plaintext expiry is no longer authoritative.
            ],
        )?;
        restrict_file(&self.database_path())?;
        let attachment_dir = self.directory.join(attachments::ATTACHMENT_DIR);
        fs::create_dir_all(&attachment_dir)?;
        restrict_directory(&attachment_dir)?;

        let mut session = Session {
            conn,
            subkeys,
            profile_id,
            identity: identity.clone(),
            params,
            attachment_dir,
            vault_dir: self.directory.clone(),
            mls_key_version: MLS_KEY_VERSION_DEDICATED,
        };
        session.initialize_control_log()?;
        session.migrate_private_times()?;
        session.migrate_record_integrity(Some(expires_at_unix))?;
        session.migrate_pairwise_enrollment()?;
        session.migrate_contact_metadata()?;
        session.pairwise_identities()?;
        Ok(session)
    }

    /// Unlock an existing vault. Argon2id runs on the calling thread, so GUI
    /// callers must dispatch this to a worker.
    ///
    /// After successful password and policy authentication, if expiry has passed, local vault data
    /// is wiped best-effort and [`StorageError::VaultExpired`] is returned. If
    /// a duress password is configured and entered, local vault data is wiped
    /// best-effort and [`StorageError::DuressTriggered`] is returned. Wiping is
    /// defense-in-depth and not a secure-erasure guarantee on all storage media.
    pub fn unlock(&self, password: &str) -> Result<Session, StorageError> {
        if !self.exists() {
            return Err(StorageError::VaultNotFound);
        }
        if password.is_empty() {
            return Err(StorageError::EmptyPassword);
        }

        let mut conn = self.open_connection()?;
        run_migrations(&mut conn)?;
        let record = read_profile(&conn)?;

        let kek = derive_kek(password, &record.kdf_salt, record.params)?;
        let master = match unwrap_key(
            &record.wrapped_master,
            &kek,
            &master_aad(&record.profile_id, &record.kdf_salt, record.params),
        ) {
            Ok(master) => master,
            Err(_) => {
                if self.is_duress_password(&record, password) {
                    drop(conn);
                    let _ = self.wipe();
                    return Err(StorageError::DuressTriggered);
                }
                return Err(StorageError::AuthenticationFailed);
            }
        };
        let params = if record.params.is_weaker_than(Argon2Params::RECOMMENDED) {
            // Upgrade legacy vaults on the first successful unlock. The master
            // key is already authenticated; only its password wrap is changed.
            rewrap_weak_kdf(&mut conn, &record, password, &master)?
        } else {
            record.params
        };
        let subkeys = Subkeys::new(master, record.subkey_salts);

        let identity_plaintext = decrypt_bytes(
            &subkeys.derive(Purpose::Identity),
            &record.encrypted_identity,
            &tagged_aad(IDENTITY_AAD, &record.profile_id),
        )
        .map_err(|_| StorageError::AuthenticationFailed)?;
        let identity = Identity::import_bundle_bytes(&identity_plaintext)?;
        let attachment_dir = self.directory.join(attachments::ATTACHMENT_DIR);
        fs::create_dir_all(&attachment_dir)?;
        restrict_directory(&attachment_dir)?;

        let mut session = Session {
            conn,
            subkeys,
            profile_id: record.profile_id,
            identity,
            params,
            attachment_dir,
            vault_dir: self.directory.clone(),
            mls_key_version: record.mls_key_version,
        };
        session.verify_control_log()?;
        session.verify_mls_state()?;
        session.migrate_private_times()?;
        session.migrate_record_integrity(None)?;
        session.migrate_pairwise_enrollment()?;
        session.migrate_contact_metadata()?;
        session.pairwise_identities()?;
        let expiry = session.verified_expiry()?;
        if expiry > 0 && now_seconds()? >= expiry {
            drop(session);
            self.wipe()?;
            return Err(StorageError::VaultExpired);
        }
        Ok(session)
    }

    fn is_duress_password(&self, record: &ProfileRecord, password: &str) -> bool {
        let (Some(salt), Some(params_blob), Some(wrapped)) = (
            record.duress_kdf_salt.as_ref(),
            record.duress_kdf_params.as_ref(),
            record.duress_wrapped_master.as_ref(),
        ) else {
            return false;
        };
        let Ok(salt) = <[u8; SALT_LEN]>::try_from(salt.as_slice()) else {
            return false;
        };
        if params_blob.first().copied() != Some(ARGON2_ID_V1) {
            return false;
        }
        let Ok(params) = Argon2Params::from_bytes(&params_blob[1..]) else {
            return false;
        };
        let Ok(kek) = derive_kek(password, &salt, params) else {
            return false;
        };
        unwrap_key(wrapped, &kek, &tagged_aad(DURESS_AAD, &record.profile_id)).is_ok()
    }

    fn open_connection(&self) -> Result<Connection, StorageError> {
        open_connection(&self.database_path())
    }
}

/// Re-wrap an already authenticated master key with stronger KDF parameters.
/// The update is atomic and guarded by the exact old header so a concurrent
/// password change cannot be overwritten.
fn rewrap_weak_kdf(
    conn: &mut Connection,
    record: &ProfileRecord,
    password: &str,
    master: &Zeroizing<[u8; KEY_LEN]>,
) -> Result<Argon2Params, StorageError> {
    let password = Zeroizing::new(password.to_owned());
    let params = Argon2Params::RECOMMENDED;
    let salt = fresh_salt()?;
    let kek = derive_kek(password.as_str(), &salt, params)?;
    let wrapped_master = wrap_key(master, &kek, &master_aad(&record.profile_id, &salt, params))?;
    let mut kdf_blob = Vec::with_capacity(1 + 12);
    kdf_blob.push(ARGON2_ID_V1);
    kdf_blob.extend_from_slice(&params.to_bytes());

    let transaction = conn.transaction()?;
    let changed = transaction.execute(
        "UPDATE profile SET kdf_salt = ?1, kdf_params = ?2, wrapped_master = ?3
         WHERE id = 1 AND kdf_salt = ?4 AND kdf_params = ?5 AND wrapped_master = ?6",
        params![
            salt.to_vec(),
            kdf_blob,
            wrapped_master,
            record.kdf_salt.to_vec(),
            {
                let mut old = vec![ARGON2_ID_V1];
                old.extend_from_slice(&record.params.to_bytes());
                old
            },
            record.wrapped_master.clone(),
        ],
    )?;
    if changed != 1 {
        return Err(StorageError::RollbackDetected);
    }
    transaction.commit()?;
    Ok(params)
}

fn open_connection(path: &Path) -> Result<Connection, StorageError> {
    reject_database_symlinks(path)?;
    let conn = Connection::open(path)?;
    conn.execute_batch(
        "PRAGMA journal_mode = WAL;
         PRAGMA secure_delete = ON;
         PRAGMA temp_store = MEMORY;
         PRAGMA foreign_keys = ON;
         PRAGMA busy_timeout = 5000;",
    )?;
    reject_database_symlinks(path)?;
    restrict_database_files(path)?;
    Ok(conn)
}

/// An unlocked vault session. Dropping it does not delete any data.
pub struct Session {
    conn: Connection,
    subkeys: Subkeys,
    profile_id: [u8; 16],
    identity: Identity,
    params: Argon2Params,
    attachment_dir: PathBuf,
    vault_dir: PathBuf,
    /// Which HKDF purpose protects this vault's MLS rows. Legacy vaults stay
    /// on `Db`; new vaults use the dedicated `MlsState` purpose.
    pub(crate) mls_key_version: i64,
}
