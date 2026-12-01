//! Encrypted local vault for the P2P messenger.
//!
//! A vault stores one profile. Its random 32-byte master key is wrapped by an
//! Argon2id-derived KEK; all other keys are HKDF subkeys of that master key.
//! Sensitive columns contain only XChaCha20-Poly1305 ciphertext, and lookup
//! keys are HMAC blind indexes. The password is never stored or logged.

#![forbid(unsafe_code)]

mod attachments;
mod control_log;
mod mls_provider;
mod mls_state;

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
                now_seconds()?,
                duress_kdf_salt,
                duress_kdf_params,
                duress_wrapped_master,
                expires_at_unix,
            ],
        )?;
        restrict_file(&self.database_path())?;
        let attachment_dir = self.directory.join(attachments::ATTACHMENT_DIR);
        fs::create_dir_all(&attachment_dir)?;
        restrict_directory(&attachment_dir)?;

        let session = Session {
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
        Ok(session)
    }

    /// Unlock an existing vault. Argon2id runs on the calling thread, so GUI
    /// callers must dispatch this to a worker.
    ///
    /// If the vault has an auto-delete expiry that has passed, local vault data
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

        let now = now_seconds()?;
        if record.expires_at > 0 && now >= record.expires_at {
            drop(conn);
            let _ = self.wipe();
            return Err(StorageError::VaultExpired);
        }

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

        let session = Session {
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

impl Session {
    pub fn identity(&self) -> &Identity {
        &self.identity
    }

    pub fn kdf_params(&self) -> Argon2Params {
        self.params
    }

    pub fn profile_id_hex(&self) -> String {
        self.profile_id
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect()
    }

    /// Open an independent connection to the same vault with the same derived
    /// subkeys. Callers can keep one session for attachments while giving the
    /// chat controller a separate session for the durable control log.
    pub fn try_clone(&self) -> Result<Self, StorageError> {
        Ok(Self {
            conn: open_connection(&self.vault_dir.join(DATABASE_NAME))?,
            subkeys: self.subkeys.clone(),
            profile_id: self.profile_id,
            identity: self.identity.clone(),
            params: self.params,
            attachment_dir: self.attachment_dir.clone(),
            vault_dir: self.vault_dir.clone(),
            mls_key_version: self.mls_key_version,
        })
    }

    /// Store a setting. The key is stored only as an HMAC blind index and the
    /// value only as authenticated ciphertext.
    pub fn set_setting(&self, key: &str, value: &str) -> Result<(), StorageError> {
        if key.is_empty() {
            return Err(StorageError::InvalidProfile("empty setting key".to_owned()));
        }
        let blind_index = self.subkeys.blind_index(key.as_bytes()).to_vec();
        let ciphertext = encrypt_bytes(
            &self.subkeys.derive(Purpose::Db),
            value.as_bytes(),
            &tagged_aad(SETTING_AAD, &self.profile_id),
        )?;
        self.conn.execute(
            "INSERT INTO settings (blind_index, ciphertext) VALUES (?1, ?2)
             ON CONFLICT(blind_index) DO UPDATE SET ciphertext = excluded.ciphertext",
            params![blind_index, ciphertext],
        )?;
        Ok(())
    }

    pub fn get_setting(&self, key: &str) -> Result<Option<String>, StorageError> {
        let blind_index = self.subkeys.blind_index(key.as_bytes()).to_vec();
        let ciphertext: Option<Vec<u8>> = self
            .conn
            .query_row(
                "SELECT ciphertext FROM settings WHERE blind_index = ?1",
                params![blind_index],
                |row| row.get(0),
            )
            .optional()?;
        match ciphertext {
            None => Ok(None),
            Some(ciphertext) => {
                let plaintext = decrypt_bytes(
                    &self.subkeys.derive(Purpose::Db),
                    &ciphertext,
                    &tagged_aad(SETTING_AAD, &self.profile_id),
                )?;
                String::from_utf8(plaintext.to_vec())
                    .map(Some)
                    .map_err(|_| StorageError::InvalidProfile("setting is not UTF-8".to_owned()))
            }
        }
    }

    fn trusted_contact_blind_index(&self, peer: &PeerId) -> Vec<u8> {
        let mut input = TRUSTED_CONTACT_INDEX.to_vec();
        input.extend_from_slice(&peer.to_bytes());
        self.subkeys.blind_index(&input).to_vec()
    }

    fn trusted_contact_aad(&self) -> Vec<u8> {
        tagged_aad(TRUSTED_CONTACT_AAD, &self.profile_id)
    }

    /// Persist a public-only trusted-contact record. The record is encrypted
    /// with a profile-bound AAD and looked up by a PeerId blind index; a row
    /// relocated to a different blind index fails closed on read.
    pub fn store_trusted_contact(&self, record: &TrustedContactRecord) -> Result<(), StorageError> {
        let bytes = record.to_bytes()?;
        if bytes.len() > MAX_TRUSTED_CONTACT_RECORD_BYTES {
            return Err(StorageError::TrustedContactIntegrity(
                "record exceeds storage bound".to_owned(),
            ));
        }
        let peer = record.peer();
        let blind_index = self.trusted_contact_blind_index(&peer);
        let exists: bool = self.conn.query_row(
            "SELECT EXISTS(SELECT 1 FROM trusted_contacts WHERE blind_index = ?1)",
            params![blind_index],
            |row| row.get::<_, i64>(0).map(|value| value != 0),
        )?;
        if !exists {
            let count: i64 =
                self.conn
                    .query_row("SELECT COUNT(*) FROM trusted_contacts", [], |row| {
                        row.get(0)
                    })?;
            if usize::try_from(count).unwrap_or(usize::MAX) >= MAX_TRUSTED_CONTACTS {
                return Err(StorageError::TrustedContactFull);
            }
        }
        let ciphertext = encrypt_bytes(
            &self.subkeys.derive(Purpose::Db),
            &bytes,
            &self.trusted_contact_aad(),
        )?;
        self.conn.execute(
            "INSERT INTO trusted_contacts (blind_index, ciphertext, state, updated_at)
             VALUES (?1, ?2, ?3, ?4)
             ON CONFLICT(blind_index) DO UPDATE SET
                 ciphertext = excluded.ciphertext,
                 state = excluded.state,
                 updated_at = excluded.updated_at",
            params![
                blind_index,
                ciphertext,
                record.state() as u8,
                now_seconds()?
            ],
        )?;
        Ok(())
    }

    /// Read one trusted-contact record. Any damaged, misbound, or malformed
    /// record is an integrity failure; it is never treated as unverified data.
    pub fn trusted_contact(
        &self,
        peer: &PeerId,
    ) -> Result<Option<TrustedContactRecord>, StorageError> {
        let blind_index = self.trusted_contact_blind_index(peer);
        let ciphertext: Option<Vec<u8>> = self
            .conn
            .query_row(
                "SELECT ciphertext FROM trusted_contacts WHERE blind_index = ?1",
                params![blind_index],
                |row| row.get(0),
            )
            .optional()?;
        match ciphertext {
            None => Ok(None),
            Some(ciphertext) => {
                let plaintext = decrypt_bytes(
                    &self.subkeys.derive(Purpose::Db),
                    &ciphertext,
                    &self.trusted_contact_aad(),
                )?;
                let record = TrustedContactRecord::from_bytes(&plaintext)
                    .map_err(|error| StorageError::TrustedContactIntegrity(error.to_string()))?;
                if record.peer() != *peer {
                    return Err(StorageError::TrustedContactIntegrity(
                        "record is bound to another PeerId".to_owned(),
                    ));
                }
                Ok(Some(record))
            }
        }
    }

    /// Read all locally stored contact records, in last-update order.
    pub fn trusted_contacts(&self) -> Result<Vec<TrustedContactRecord>, StorageError> {
        let mut statement = self.conn.prepare(
            "SELECT blind_index, ciphertext, state FROM trusted_contacts ORDER BY updated_at, blind_index",
        )?;
        let rows = statement.query_map([], |row| {
            Ok((
                row.get::<_, Vec<u8>>(0)?,
                row.get::<_, Vec<u8>>(1)?,
                row.get::<_, i64>(2)?,
            ))
        })?;
        let mut records = Vec::new();
        for row in rows {
            let (blind_index, ciphertext, state) = row?;
            let plaintext = decrypt_bytes(
                &self.subkeys.derive(Purpose::Db),
                &ciphertext,
                &tagged_aad(TRUSTED_CONTACT_AAD, &self.profile_id),
            )?;
            let record = TrustedContactRecord::from_bytes(&plaintext)
                .map_err(|error| StorageError::TrustedContactIntegrity(error.to_string()))?;
            let expected_index = self.trusted_contact_blind_index(&record.peer());
            if blind_index != expected_index || i64::from(record.state() as u8) != state {
                return Err(StorageError::TrustedContactIntegrity(
                    "record is bound to another blind index or state".to_owned(),
                ));
            }
            // Re-binding to the exact peer AAD is checked separately on the
            // single-record path; here the blind index already binds the peer.
            records.push(record);
        }
        Ok(records)
    }

    fn contact_route_blind_index(&self, peer: &PeerId) -> Vec<u8> {
        let mut input = ONION_ROUTE_INDEX.to_vec();
        input.extend_from_slice(&peer.to_bytes());
        self.subkeys.blind_index(&input).to_vec()
    }

    fn contact_route_aad(&self) -> Vec<u8> {
        tagged_aad(ONION_ROUTE_AAD, &self.profile_id)
    }

    /// Persist encrypted routing state for one contact. This method never
    /// reads, writes, or changes a trusted-contact record.
    pub fn store_contact_onion_route(&self, route: &ContactOnionRoute) -> Result<(), StorageError> {
        let bytes = route
            .to_bytes()
            .map_err(|error| StorageError::TrustedContactIntegrity(error.to_string()))?;
        if bytes.len() > MAX_CONTACT_ONION_ROUTE_BYTES {
            return Err(StorageError::TrustedContactIntegrity(
                "contact route exceeds storage bound".to_owned(),
            ));
        }
        let blind_index = self.contact_route_blind_index(&route.peer());
        let exists: bool = self.conn.query_row(
            "SELECT EXISTS(SELECT 1 FROM contact_onion_routes WHERE blind_index = ?1)",
            params![blind_index],
            |row| row.get::<_, i64>(0).map(|value| value != 0),
        )?;
        if !exists {
            let count: i64 =
                self.conn
                    .query_row("SELECT COUNT(*) FROM contact_onion_routes", [], |row| {
                        row.get(0)
                    })?;
            if usize::try_from(count).unwrap_or(usize::MAX) >= MAX_TRUSTED_CONTACTS {
                return Err(StorageError::TrustedContactFull);
            }
        }
        let ciphertext = encrypt_bytes(
            &self.subkeys.derive(Purpose::Db),
            &bytes,
            &self.contact_route_aad(),
        )?;
        self.conn.execute(
            "INSERT INTO contact_onion_routes
                (blind_index, ciphertext, state, generation, updated_at)
             VALUES (?1, ?2, ?3, ?4, ?5)
             ON CONFLICT(blind_index) DO UPDATE SET
                ciphertext = excluded.ciphertext,
                state = excluded.state,
                generation = excluded.generation,
                updated_at = excluded.updated_at",
            params![
                blind_index,
                ciphertext,
                route.state() as u8,
                route.generation().min(i64::MAX as u64) as i64,
                now_seconds()?,
            ],
        )?;
        Ok(())
    }

    /// Read encrypted routing state for one contact. Damaged or relocated
    /// records fail closed; no route is inferred from connection events.
    pub fn contact_onion_route(
        &self,
        peer: &PeerId,
    ) -> Result<Option<ContactOnionRoute>, StorageError> {
        let blind_index = self.contact_route_blind_index(peer);
        let row: Option<(Vec<u8>, i64, i64)> = self
            .conn
            .query_row(
                "SELECT ciphertext, state, generation FROM contact_onion_routes
                 WHERE blind_index = ?1",
                params![blind_index],
                |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
            )
            .optional()?;
        let Some((ciphertext, state, generation)) = row else {
            return Ok(None);
        };
        let plaintext = decrypt_bytes(
            &self.subkeys.derive(Purpose::Db),
            &ciphertext,
            &self.contact_route_aad(),
        )?;
        let route = ContactOnionRoute::from_bytes(&plaintext)
            .map_err(|error| StorageError::TrustedContactIntegrity(error.to_string()))?;
        if route.peer() != *peer
            || i64::from(route.state() as u8) != state
            || route.generation().min(i64::MAX as u64) as i64 != generation
        {
            return Err(StorageError::TrustedContactIntegrity(
                "contact route is bound to another peer, state, or generation".to_owned(),
            ));
        }
        Ok(Some(route))
    }

    /// Read all encrypted contact routes, in last-update order.
    pub fn contact_onion_routes(&self) -> Result<Vec<ContactOnionRoute>, StorageError> {
        let mut statement = self.conn.prepare(
            "SELECT blind_index, ciphertext, state, generation FROM contact_onion_routes
             ORDER BY updated_at, blind_index",
        )?;
        let rows = statement.query_map([], |row| {
            Ok((
                row.get::<_, Vec<u8>>(0)?,
                row.get::<_, Vec<u8>>(1)?,
                row.get::<_, i64>(2)?,
                row.get::<_, i64>(3)?,
            ))
        })?;
        let mut routes = Vec::new();
        for row in rows {
            let (blind_index, ciphertext, state, generation) = row?;
            let plaintext = decrypt_bytes(
                &self.subkeys.derive(Purpose::Db),
                &ciphertext,
                &self.contact_route_aad(),
            )?;
            let route = ContactOnionRoute::from_bytes(&plaintext)
                .map_err(|error| StorageError::TrustedContactIntegrity(error.to_string()))?;
            let expected_index = self.contact_route_blind_index(&route.peer());
            if blind_index != expected_index
                || i64::from(route.state() as u8) != state
                || route.generation().min(i64::MAX as u64) as i64 != generation
            {
                return Err(StorageError::TrustedContactIntegrity(
                    "contact route is bound to another blind index, state, or generation"
                        .to_owned(),
                ));
            }
            routes.push(route);
        }
        Ok(routes)
    }

    /// Persist the single explicit local rotation state.
    pub fn store_local_onion_rotation(
        &self,
        rotation: &LocalOnionRotation,
    ) -> Result<(), StorageError> {
        let bytes = rotation
            .to_bytes()
            .map_err(|error| StorageError::TrustedContactIntegrity(error.to_string()))?;
        if bytes.len() > MAX_LOCAL_ONION_ROTATION_BYTES {
            return Err(StorageError::TrustedContactIntegrity(
                "local onion rotation exceeds storage bound".to_owned(),
            ));
        }
        let ciphertext = encrypt_bytes(
            &self.subkeys.derive(Purpose::Db),
            &bytes,
            &tagged_aad(LOCAL_ONION_ROTATION_AAD, &self.profile_id),
        )?;
        self.conn.execute(
            "INSERT INTO local_onion_rotation (id, ciphertext, state, generation, updated_at)
             VALUES (1, ?1, ?2, ?3, ?4)
             ON CONFLICT(id) DO UPDATE SET
                ciphertext = excluded.ciphertext,
                state = excluded.state,
                generation = excluded.generation,
                updated_at = excluded.updated_at",
            params![
                ciphertext,
                rotation.state() as u8,
                rotation.generation().min(i64::MAX as u64) as i64,
                now_seconds()?,
            ],
        )?;
        Ok(())
    }

    /// Read the single explicit local rotation state, if one was recorded.
    pub fn local_onion_rotation(&self) -> Result<Option<LocalOnionRotation>, StorageError> {
        let row: Option<(Vec<u8>, i64, i64)> = self
            .conn
            .query_row(
                "SELECT ciphertext, state, generation FROM local_onion_rotation WHERE id = 1",
                [],
                |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
            )
            .optional()?;
        let Some((ciphertext, state, generation)) = row else {
            return Ok(None);
        };
        let plaintext = decrypt_bytes(
            &self.subkeys.derive(Purpose::Db),
            &ciphertext,
            &tagged_aad(LOCAL_ONION_ROTATION_AAD, &self.profile_id),
        )?;
        let rotation = LocalOnionRotation::from_bytes(&plaintext)
            .map_err(|error| StorageError::TrustedContactIntegrity(error.to_string()))?;
        if i64::from(rotation.state() as u8) != state
            || rotation.generation().min(i64::MAX as u64) as i64 != generation
        {
            return Err(StorageError::TrustedContactIntegrity(
                "local onion rotation is bound to another state or generation".to_owned(),
            ));
        }
        Ok(Some(rotation))
    }

    fn pairwise_identity_blind_index(&self, id: &PairwiseRelationshipId) -> Vec<u8> {
        let mut input = PAIRWISE_IDENTITY_INDEX.to_vec();
        input.extend_from_slice(id.as_bytes());
        self.subkeys.blind_index(&input).to_vec()
    }

    fn pairwise_identity_aad(&self) -> Vec<u8> {
        tagged_aad(PAIRWISE_IDENTITY_AAD, &self.profile_id)
    }

    fn decode_pairwise_identity(
        &self,
        blind_index: &[u8],
        ciphertext: &[u8],
        state: i64,
        generation: i64,
    ) -> Result<PairwiseIdentityRecord, StorageError> {
        let plaintext = decrypt_bytes(
            &self.subkeys.derive(Purpose::Identity),
            ciphertext,
            &self.pairwise_identity_aad(),
        )?;
        let record = PairwiseIdentityRecord::from_bytes(&plaintext)
            .map_err(|error| StorageError::PairwiseIdentityIntegrity(error.to_string()))?;
        let expected_index = self.pairwise_identity_blind_index(record.relationship_id());
        if blind_index != expected_index
            || i64::from(record.state() as u8) != state
            || record.generation().min(i64::MAX as u64) as i64 != generation
        {
            return Err(StorageError::PairwiseIdentityIntegrity(
                "pairwise identity is bound to another blind index, state, or generation"
                    .to_owned(),
            ));
        }
        Ok(record)
    }

    /// Persist a private pairwise credential. The complete derived bundle is
    /// encrypted with the dedicated `Purpose::Identity` key and a distinct AAD;
    /// the blind index is also domain-separated from contact and route records.
    /// Storing an older generation or a same-generation state rollback fails
    /// closed.
    pub fn store_pairwise_identity(
        &self,
        record: &PairwiseIdentityRecord,
    ) -> Result<(), StorageError> {
        let bytes = record
            .to_bytes()
            .map_err(|error| StorageError::PairwiseIdentityIntegrity(error.to_string()))?;
        if bytes.len() > MAX_PAIRWISE_IDENTITY_RECORD_BYTES {
            return Err(StorageError::PairwiseIdentityIntegrity(
                "pairwise identity exceeds storage bound".to_owned(),
            ));
        }
        let blind_index = self.pairwise_identity_blind_index(record.relationship_id());
        let updated_at = now_seconds()?;
        // Serialize read-check-write so two sessions cannot race a stale
        // generation or an illegal state transition past the downgrade guard.
        let transaction = self.conn.unchecked_transaction()?;
        let existing: Option<(Vec<u8>, i64, i64)> = transaction
            .query_row(
                "SELECT ciphertext, state, generation FROM pairwise_identities
                 WHERE blind_index = ?1",
                params![blind_index],
                |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
            )
            .optional()?;

        let mut is_new = true;
        if let Some((ciphertext, state, generation)) = existing {
            is_new = false;
            let stored =
                self.decode_pairwise_identity(&blind_index, &ciphertext, state, generation)?;
            if record.generation() < stored.generation()
                || (record.generation() == stored.generation()
                    && (record.state() as u8) < (stored.state() as u8))
            {
                return Err(StorageError::PairwiseIdentityDowngrade);
            }
        }
        if is_new {
            let count: i64 =
                transaction.query_row("SELECT COUNT(*) FROM pairwise_identities", [], |row| {
                    row.get(0)
                })?;
            if usize::try_from(count).unwrap_or(usize::MAX) >= MAX_PAIRWISE_IDENTITIES {
                return Err(StorageError::PairwiseIdentityFull);
            }
        }

        let ciphertext = encrypt_bytes(
            &self.subkeys.derive(Purpose::Identity),
            &bytes,
            &self.pairwise_identity_aad(),
        )?;
        transaction.execute(
            "INSERT INTO pairwise_identities (blind_index, ciphertext, state, generation, updated_at)
             VALUES (?1, ?2, ?3, ?4, ?5)
             ON CONFLICT(blind_index) DO UPDATE SET
                 ciphertext = excluded.ciphertext,
                 state = excluded.state,
                 generation = excluded.generation,
                 updated_at = excluded.updated_at",
            params![
                blind_index,
                ciphertext,
                record.state() as u8,
                record.generation().min(i64::MAX as u64) as i64,
                updated_at,
            ],
        )?;
        transaction.commit()?;
        Ok(())
    }

    /// Read one pairwise credential by its random relationship id. Damaged or
    /// relocated rows fail closed instead of becoming unverified credentials.
    pub fn pairwise_identity(
        &self,
        id: &PairwiseRelationshipId,
    ) -> Result<Option<PairwiseIdentityRecord>, StorageError> {
        let blind_index = self.pairwise_identity_blind_index(id);
        let row: Option<(Vec<u8>, i64, i64)> = self
            .conn
            .query_row(
                "SELECT ciphertext, state, generation FROM pairwise_identities
                 WHERE blind_index = ?1",
                params![blind_index],
                |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
            )
            .optional()?;
        match row {
            None => Ok(None),
            Some((ciphertext, state, generation)) => {
                let record =
                    self.decode_pairwise_identity(&blind_index, &ciphertext, state, generation)?;
                if record.relationship_id() != id {
                    return Err(StorageError::PairwiseIdentityIntegrity(
                        "pairwise identity is bound to another relationship".to_owned(),
                    ));
                }
                Ok(Some(record))
            }
        }
    }

    /// Read all pairwise credentials in last-update order.
    pub fn pairwise_identities(&self) -> Result<Vec<PairwiseIdentityRecord>, StorageError> {
        let mut statement = self.conn.prepare(
            "SELECT blind_index, ciphertext, state, generation FROM pairwise_identities
             ORDER BY updated_at, blind_index",
        )?;
        let rows = statement.query_map([], |row| {
            Ok((
                row.get::<_, Vec<u8>>(0)?,
                row.get::<_, Vec<u8>>(1)?,
                row.get::<_, i64>(2)?,
                row.get::<_, i64>(3)?,
            ))
        })?;
        let mut records = Vec::new();
        for row in rows {
            let (blind_index, ciphertext, state, generation) = row?;
            records.push(self.decode_pairwise_identity(
                &blind_index,
                &ciphertext,
                state,
                generation,
            )?);
        }
        Ok(records)
    }

    /// Find the active pairwise credential for one peer, if one exists. If a
    /// peer has multiple active generations, the highest generation wins;
    /// revoked or superseded records are never returned by this lookup.
    pub fn active_pairwise_identity(
        &self,
        peer: &PeerId,
    ) -> Result<Option<PairwiseIdentityRecord>, StorageError> {
        let mut candidates = self.pairwise_identities()?;
        candidates.retain(|record| {
            record.peer() == *peer && record.state() == p2p_identity::PairwiseIdentityState::Active
        });
        candidates.sort_by_key(PairwiseIdentityRecord::generation);
        Ok(candidates.pop())
    }

    /// Strict Phase 2 selector for one logical contact. Invalid active records
    /// and ambiguous matches fail closed instead of silently selecting a
    /// generation. The Phase 1 highest-generation helper above is unchanged.
    pub fn select_active_pairwise_identity(
        &self,
        peer: &PeerId,
        now: u64,
    ) -> Result<Option<PairwiseIdentityRecord>, StorageError> {
        self.select_active_pairwise_identity_by(now, |record| record.peer() == *peer)
    }

    /// Strict transport-to-logical translation input. The returned record keeps
    /// the relationship id, generation, logical peer, and pairwise transport
    /// peer so callers can apply existing trust/MLS/frame verification.
    pub fn select_active_pairwise_identity_by_transport(
        &self,
        transport: &PeerId,
        now: u64,
    ) -> Result<Option<PairwiseIdentityRecord>, StorageError> {
        self.select_active_pairwise_identity_by(now, |record| record.pairwise_peer() == *transport)
    }

    fn select_active_pairwise_identity_by<F>(
        &self,
        now: u64,
        predicate: F,
    ) -> Result<Option<PairwiseIdentityRecord>, StorageError>
    where
        F: Fn(&PairwiseIdentityRecord) -> bool,
    {
        let mut matches = Vec::new();
        for record in self.pairwise_identities()? {
            if !predicate(&record) || record.state() != PairwiseIdentityState::Active {
                continue;
            }
            record.validate_active_at(now)?;
            if record.pairwise_peer() == record.peer() {
                return Err(StorageError::PairwiseIdentityIntegrity(
                    "pairwise transport peer equals the logical contact".to_owned(),
                ));
            }
            matches.push(record);
        }
        match matches.len() {
            0 => Ok(None),
            1 => Ok(matches.pop()),
            _ => Err(StorageError::PairwiseAmbiguous),
        }
    }

    /// Explicitly delete one relationship's credential. No rotation or route
    /// state is inferred from deletion.
    pub fn delete_pairwise_identity(
        &self,
        id: &PairwiseRelationshipId,
    ) -> Result<(), StorageError> {
        let blind_index = self.pairwise_identity_blind_index(id);
        self.conn.execute(
            "DELETE FROM pairwise_identities WHERE blind_index = ?1",
            params![blind_index],
        )?;
        Ok(())
    }

    fn pairwise_route_blind_index(&self, id: &PairwiseRelationshipId) -> Vec<u8> {
        let mut input = PAIRWISE_ROUTE_INDEX.to_vec();
        input.extend_from_slice(id.as_bytes());
        self.subkeys.blind_index(&input).to_vec()
    }

    fn pairwise_route_aad(&self, generation: u64, state: u8) -> Vec<u8> {
        let mut aad = tagged_aad(PAIRWISE_ROUTE_AAD, &self.profile_id);
        aad.extend_from_slice(&generation.to_le_bytes());
        aad.push(state);
        aad
    }

    fn decode_pairwise_route(
        &self,
        blind_index: &[u8],
        ciphertext: &[u8],
        state: i64,
        generation: i64,
    ) -> Result<PairwiseRouteRecord, StorageError> {
        let generation = u64::try_from(generation).map_err(|_| {
            StorageError::PairwiseRouteIntegrity("invalid pairwise route generation".to_owned())
        })?;
        let state = u8::try_from(state).map_err(|_| {
            StorageError::PairwiseRouteIntegrity("invalid pairwise route state".to_owned())
        })?;
        let plaintext = decrypt_bytes(
            &self.subkeys.derive(Purpose::Identity),
            ciphertext,
            &self.pairwise_route_aad(generation, state),
        )?;
        let record = PairwiseRouteRecord::from_bytes(&plaintext)
            .map_err(|error| StorageError::PairwiseRouteIntegrity(error.to_string()))?;
        if blind_index != self.pairwise_route_blind_index(record.relationship_id())
            || record.generation() != generation
            || record.state() as u8 != state
        {
            return Err(StorageError::PairwiseRouteIntegrity(
                "pairwise route is bound to another blind index, state, or generation".to_owned(),
            ));
        }
        Ok(record)
    }

    fn pairwise_route_credential(
        &self,
        id: &PairwiseRelationshipId,
    ) -> Result<PairwiseIdentityRecord, StorageError> {
        self.pairwise_identity(id)?.ok_or_else(|| {
            StorageError::PairwiseRouteIntegrity(
                "pairwise route has no matching relationship credential".to_owned(),
            )
        })
    }

    /// Persist one pairwise onion-route binding. The route must be signed by
    /// the active pairwise credential for the same relationship and generation.
    /// V7/V8/V9 domains are untouched; this uses a new blind-index/AAD domain
    /// with the existing `Purpose::Identity` key.
    pub fn store_pairwise_route(
        &self,
        route: &PairwiseRouteRecord,
        credential: &PairwiseIdentityRecord,
        now: u64,
    ) -> Result<(), StorageError> {
        credential.validate_active_at(now)?;
        route.validate_with_identity(credential, now)?;
        let bytes = route
            .to_bytes()
            .map_err(|error| StorageError::PairwiseRouteIntegrity(error.to_string()))?;
        if bytes.len() > MAX_PAIRWISE_ROUTE_RECORD_BYTES {
            return Err(StorageError::PairwiseRouteIntegrity(
                "pairwise route exceeds storage bound".to_owned(),
            ));
        }
        let blind_index = self.pairwise_route_blind_index(route.relationship_id());
        let updated_at = now_seconds()?;
        let transaction = self.conn.unchecked_transaction()?;
        let existing: Option<(Vec<u8>, i64, i64)> = transaction
            .query_row(
                "SELECT ciphertext, state, generation FROM pairwise_routes
                 WHERE blind_index = ?1",
                params![blind_index],
                |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
            )
            .optional()?;

        let mut is_new = true;
        if let Some((ciphertext, state, generation)) = existing {
            is_new = false;
            let stored =
                self.decode_pairwise_route(&blind_index, &ciphertext, state, generation)?;
            if route.generation() < stored.generation()
                || (route.generation() == stored.generation()
                    && (route.state() as u8) < (stored.state() as u8))
            {
                return Err(StorageError::PairwiseRouteDowngrade);
            }
        }
        if is_new {
            let count: i64 =
                transaction
                    .query_row("SELECT COUNT(*) FROM pairwise_routes", [], |row| row.get(0))?;
            if usize::try_from(count).unwrap_or(usize::MAX) >= MAX_PAIRWISE_ROUTES {
                return Err(StorageError::PairwiseRouteFull);
            }
        }

        let ciphertext = encrypt_bytes(
            &self.subkeys.derive(Purpose::Identity),
            &bytes,
            &self.pairwise_route_aad(route.generation(), route.state() as u8),
        )?;
        transaction.execute(
            "INSERT INTO pairwise_routes (blind_index, ciphertext, state, generation, updated_at)
             VALUES (?1, ?2, ?3, ?4, ?5)
             ON CONFLICT(blind_index) DO UPDATE SET
                 ciphertext = excluded.ciphertext,
                 state = excluded.state,
                 generation = excluded.generation,
                 updated_at = excluded.updated_at",
            params![
                blind_index,
                ciphertext,
                route.state() as u8,
                route.generation().min(i64::MAX as u64) as i64,
                updated_at,
            ],
        )?;
        transaction.commit()?;
        Ok(())
    }

    /// Read one pairwise route binding. Signature and credential checks fail
    /// closed; revoked routes can still be read but never returned by the
    /// active transport lookup below.
    pub fn pairwise_route(
        &self,
        id: &PairwiseRelationshipId,
        now: u64,
    ) -> Result<Option<PairwiseRouteRecord>, StorageError> {
        let blind_index = self.pairwise_route_blind_index(id);
        let row: Option<(Vec<u8>, i64, i64)> = self
            .conn
            .query_row(
                "SELECT ciphertext, state, generation FROM pairwise_routes WHERE blind_index = ?1",
                params![blind_index],
                |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
            )
            .optional()?;
        match row {
            None => Ok(None),
            Some((ciphertext, state, generation)) => {
                let route =
                    self.decode_pairwise_route(&blind_index, &ciphertext, state, generation)?;
                if route.relationship_id() != id {
                    return Err(StorageError::PairwiseRouteIntegrity(
                        "pairwise route is bound to another relationship".to_owned(),
                    ));
                }
                let credential = self.pairwise_route_credential(id)?;
                route.validate_with_identity(&credential, now)?;
                Ok(Some(route))
            }
        }
    }

    /// Read all pairwise route bindings in last-update order.
    pub fn pairwise_routes(&self, now: u64) -> Result<Vec<PairwiseRouteRecord>, StorageError> {
        let mut statement = self.conn.prepare(
            "SELECT blind_index, ciphertext, state, generation FROM pairwise_routes
             ORDER BY updated_at, blind_index",
        )?;
        let rows = statement.query_map([], |row| {
            Ok((
                row.get::<_, Vec<u8>>(0)?,
                row.get::<_, Vec<u8>>(1)?,
                row.get::<_, i64>(2)?,
                row.get::<_, i64>(3)?,
            ))
        })?;
        let mut records = Vec::new();
        for row in rows {
            let (blind_index, ciphertext, state, generation) = row?;
            let route = self.decode_pairwise_route(&blind_index, &ciphertext, state, generation)?;
            let credential = self.pairwise_route_credential(route.relationship_id())?;
            route.validate_with_identity(&credential, now)?;
            records.push(route);
        }
        Ok(records)
    }

    /// Strict transport-to-logical route lookup. An authenticated pairwise
    /// transport peer maps to exactly one active signed route or fails closed.
    pub fn active_pairwise_route_for_transport(
        &self,
        transport: &PeerId,
        now: u64,
    ) -> Result<Option<PairwiseRouteRecord>, StorageError> {
        let mut matches = Vec::new();
        for route in self.pairwise_routes(now)? {
            if route.pairwise_peer() != *transport || route.state() != PairwiseRouteState::Active {
                continue;
            }
            let credential = self.pairwise_route_credential(route.relationship_id())?;
            route.validate_active_with_identity(&credential, now)?;
            matches.push(route);
        }
        match matches.len() {
            0 => Ok(None),
            1 => Ok(matches.pop()),
            _ => Err(StorageError::PairwiseAmbiguous),
        }
    }

    /// Explicitly delete one pairwise route binding. No credential state is
    /// inferred from deletion.
    pub fn delete_pairwise_route(&self, id: &PairwiseRelationshipId) -> Result<(), StorageError> {
        let blind_index = self.pairwise_route_blind_index(id);
        self.conn.execute(
            "DELETE FROM pairwise_routes WHERE blind_index = ?1",
            params![blind_index],
        )?;
        Ok(())
    }

    fn pairwise_remote_peer_blind_index(&self, id: &PairwiseRelationshipId) -> Vec<u8> {
        let mut input = PAIRWISE_REMOTE_PEER_INDEX.to_vec();
        input.extend_from_slice(id.as_bytes());
        self.subkeys.blind_index(&input).to_vec()
    }

    fn pairwise_remote_peer_aad(&self, generation: u64) -> Vec<u8> {
        let mut aad = tagged_aad(PAIRWISE_REMOTE_PEER_AAD, &self.profile_id);
        aad.extend_from_slice(&generation.to_le_bytes());
        aad
    }

    fn decode_pairwise_remote_peer(
        &self,
        blind_index: &[u8],
        ciphertext: &[u8],
        generation: i64,
    ) -> Result<PairwiseRemotePeerRecord, StorageError> {
        let generation = u64::try_from(generation).map_err(|_| {
            StorageError::PairwiseRouteIntegrity(
                "invalid pairwise remote peer generation".to_owned(),
            )
        })?;
        let plaintext = decrypt_bytes(
            &self.subkeys.derive(Purpose::Identity),
            ciphertext,
            &self.pairwise_remote_peer_aad(generation),
        )?;
        let record = PairwiseRemotePeerRecord::from_bytes(&plaintext)
            .map_err(|error| StorageError::PairwiseRouteIntegrity(error.to_string()))?;
        if blind_index != self.pairwise_remote_peer_blind_index(record.relationship_id())
            || record.generation() != generation
        {
            return Err(StorageError::PairwiseRouteIntegrity(
                "pairwise remote peer is bound to another blind index or generation".to_owned(),
            ));
        }
        Ok(record)
    }

    /// Persist a signed binding from an active pairwise relationship to the
    /// remote contact's pairwise transport identity. Rejects generation
    /// downgrade and duplicate remote transport peers across relationships.
    pub fn store_pairwise_remote_peer(
        &self,
        record: &PairwiseRemotePeerRecord,
        credential: &PairwiseIdentityRecord,
        now: u64,
    ) -> Result<(), StorageError> {
        credential.validate_active_at(now)?;
        record.validate_with_identity(credential, now)?;
        let bytes = record
            .to_bytes()
            .map_err(|error| StorageError::PairwiseRouteIntegrity(error.to_string()))?;
        if bytes.len() > MAX_PAIRWISE_REMOTE_PEER_BYTES {
            return Err(StorageError::PairwiseRouteIntegrity(
                "pairwise remote peer exceeds storage bound".to_owned(),
            ));
        }

        // Reject cross-relationship aliasing of the same remote transport peer.
        for existing in self.pairwise_remote_peers(now)? {
            if existing.relationship_id() != record.relationship_id()
                && existing.remote_transport_peer() == record.remote_transport_peer()
            {
                return Err(StorageError::PairwiseAmbiguous);
            }
        }

        let blind_index = self.pairwise_remote_peer_blind_index(record.relationship_id());
        let updated_at = now_seconds()?;
        let transaction = self.conn.unchecked_transaction()?;
        let existing: Option<(Vec<u8>, i64)> = transaction
            .query_row(
                "SELECT ciphertext, generation FROM pairwise_remote_peers WHERE blind_index = ?1",
                params![blind_index],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )
            .optional()?;

        let mut is_new = true;
        if let Some((ciphertext, generation)) = existing {
            is_new = false;
            let stored = self.decode_pairwise_remote_peer(&blind_index, &ciphertext, generation)?;
            if record.generation() < stored.generation()
                || record.remote_generation() < stored.remote_generation()
            {
                return Err(StorageError::PairwiseRouteDowngrade);
            }
            if record.remote_generation() == stored.remote_generation()
                && (record.remote_transport_peer() != stored.remote_transport_peer()
                    || record.remote_pq_application_key() != stored.remote_pq_application_key()
                    || record.remote_address() != stored.remote_address())
            {
                return Err(StorageError::PairwiseRouteDowngrade);
            }
        }
        if is_new {
            let count: i64 =
                transaction.query_row("SELECT COUNT(*) FROM pairwise_remote_peers", [], |row| {
                    row.get(0)
                })?;
            if usize::try_from(count).unwrap_or(usize::MAX) >= MAX_PAIRWISE_REMOTE_PEERS {
                return Err(StorageError::PairwiseRouteFull);
            }
        }

        let ciphertext = encrypt_bytes(
            &self.subkeys.derive(Purpose::Identity),
            &bytes,
            &self.pairwise_remote_peer_aad(record.generation()),
        )?;
        transaction.execute(
            "INSERT INTO pairwise_remote_peers (blind_index, ciphertext, generation, updated_at)
             VALUES (?1, ?2, ?3, ?4)
             ON CONFLICT(blind_index) DO UPDATE SET
                 ciphertext = excluded.ciphertext,
                 generation = excluded.generation,
                 updated_at = excluded.updated_at",
            params![
                blind_index,
                ciphertext,
                record.generation().min(i64::MAX as u64) as i64,
                updated_at,
            ],
        )?;
        transaction.commit()?;
        Ok(())
    }

    pub fn pairwise_remote_peer(
        &self,
        id: &PairwiseRelationshipId,
        now: u64,
    ) -> Result<Option<PairwiseRemotePeerRecord>, StorageError> {
        let blind_index = self.pairwise_remote_peer_blind_index(id);
        let row: Option<(Vec<u8>, i64)> = self
            .conn
            .query_row(
                "SELECT ciphertext, generation FROM pairwise_remote_peers WHERE blind_index = ?1",
                params![blind_index],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )
            .optional()?;
        match row {
            None => Ok(None),
            Some((ciphertext, generation)) => {
                let record =
                    self.decode_pairwise_remote_peer(&blind_index, &ciphertext, generation)?;
                if record.relationship_id() != id {
                    return Err(StorageError::PairwiseRouteIntegrity(
                        "pairwise remote peer is bound to another relationship".to_owned(),
                    ));
                }
                let credential = self.pairwise_route_credential(id)?;
                record.validate_with_identity(&credential, now)?;
                Ok(Some(record))
            }
        }
    }

    pub fn pairwise_remote_peers(
        &self,
        now: u64,
    ) -> Result<Vec<PairwiseRemotePeerRecord>, StorageError> {
        let mut statement = self.conn.prepare(
            "SELECT blind_index, ciphertext, generation FROM pairwise_remote_peers
             ORDER BY updated_at, blind_index",
        )?;
        let rows = statement.query_map([], |row| {
            Ok((
                row.get::<_, Vec<u8>>(0)?,
                row.get::<_, Vec<u8>>(1)?,
                row.get::<_, i64>(2)?,
            ))
        })?;
        let mut records = Vec::new();
        for row in rows {
            let (blind_index, ciphertext, generation) = row?;
            let record = self.decode_pairwise_remote_peer(&blind_index, &ciphertext, generation)?;
            let credential = self.pairwise_route_credential(record.relationship_id())?;
            record.validate_with_identity(&credential, now)?;
            records.push(record);
        }
        Ok(records)
    }

    /// Find the active local relationship binding for one remote pairwise
    /// transport identity. Ambiguous aliases fail closed; callers must never
    /// guess which contact owns a transport peer.
    pub fn select_active_pairwise_remote_peer_by_transport(
        &self,
        transport: &PeerId,
        now: u64,
    ) -> Result<Option<PairwiseRemotePeerRecord>, StorageError> {
        let mut matches = Vec::new();
        for record in self.pairwise_remote_peers(now)? {
            if record.remote_transport_peer() != *transport {
                continue;
            }
            let credential = self.pairwise_route_credential(record.relationship_id())?;
            if credential.state() != PairwiseIdentityState::Active {
                continue;
            }
            credential.validate_active_at(now)?;
            let Some(route) = self.pairwise_route(record.relationship_id(), now)? else {
                continue;
            };
            if route.state() != PairwiseRouteState::Active
                || route.pairwise_peer() != credential.pairwise_peer()
            {
                continue;
            }
            matches.push(record);
        }
        match matches.len() {
            0 => Ok(None),
            1 => Ok(matches.pop()),
            _ => Err(StorageError::PairwiseAmbiguous),
        }
    }

    pub fn delete_pairwise_remote_peer(
        &self,
        id: &PairwiseRelationshipId,
    ) -> Result<(), StorageError> {
        let blind_index = self.pairwise_remote_peer_blind_index(id);
        self.conn.execute(
            "DELETE FROM pairwise_remote_peers WHERE blind_index = ?1",
            params![blind_index],
        )?;
        Ok(())
    }

    /// Persist one opaque message envelope. The caller supplies only bytes it
    /// has already authenticated at the application layer; this method stores
    /// them as XChaCha20-Poly1305 ciphertext with blind indexes for lookup.
    /// No plaintext message bytes reach SQLite, WAL, or SHM files.
    pub fn store_message(
        &self,
        conversation_id: &[u8; 16],
        message_id: &[u8; 16],
        envelope: &[u8],
    ) -> Result<(), StorageError> {
        if envelope.is_empty() || envelope.len() > MAX_STORED_MESSAGE_BYTES {
            return Err(StorageError::InvalidProfile(
                "message envelope length is outside safe bounds".to_owned(),
            ));
        }
        let ciphertext = encrypt_bytes(
            &self.subkeys.derive(Purpose::Db),
            envelope,
            &message_aad(&self.profile_id, conversation_id),
        )?;
        self.conn.execute(
            "INSERT INTO messages (message_bi, conversation_bi, ciphertext, inserted_at)
             VALUES (?1, ?2, ?3, ?4)
             ON CONFLICT(message_bi) DO NOTHING",
            params![
                self.subkeys
                    .blind_index(&index_input(MESSAGE_ID_INDEX, conversation_id, message_id))
                    .to_vec(),
                self.subkeys
                    .blind_index(&index_input(CONVERSATION_INDEX, conversation_id, &[]))
                    .to_vec(),
                ciphertext,
                now_seconds()?,
            ],
        )?;
        Ok(())
    }

    /// Load opaque message envelopes for one conversation. Decryption uses the
    /// same profile-bound AAD as `store_message`; a wrong vault cannot read them.
    pub fn messages_for_conversation(
        &self,
        conversation_id: &[u8; 16],
    ) -> Result<Vec<Vec<u8>>, StorageError> {
        let conversation_bi = self
            .subkeys
            .blind_index(&index_input(CONVERSATION_INDEX, conversation_id, &[]))
            .to_vec();
        let mut statement = self.conn.prepare(
            "SELECT ciphertext FROM messages WHERE conversation_bi = ?1 ORDER BY inserted_at, rowid",
        )?;
        let rows = statement.query_map(params![conversation_bi], |row| row.get::<_, Vec<u8>>(0))?;
        let mut messages = Vec::new();
        for row in rows {
            let plaintext = decrypt_bytes(
                &self.subkeys.derive(Purpose::Db),
                &row?,
                &message_aad(&self.profile_id, conversation_id),
            )?;
            messages.push(plaintext.to_vec());
        }
        Ok(messages)
    }

    /// Re-wrap the same master key with a fresh salt and the new password.
    /// No application data is re-encrypted.
    pub fn expires_at_unix(&self) -> Result<i64, StorageError> {
        Ok(read_profile(&self.conn)?.expires_at)
    }

    pub fn has_duress_password(&self) -> Result<bool, StorageError> {
        let record = read_profile(&self.conn)?;
        Ok(record.duress_kdf_salt.is_some()
            && record.duress_kdf_params.is_some()
            && record.duress_wrapped_master.is_some())
    }

    /// Set or replace the local auto-delete expiry. `expires_at_unix == 0`
    /// disables auto-delete. Expiry is enforced on unlock; it is a local
    /// policy, not a secure-erasure guarantee.
    pub fn set_expires_at_unix(&self, expires_at_unix: i64) -> Result<(), StorageError> {
        if expires_at_unix < 0 {
            return Err(StorageError::InvalidProfile(
                "expires_at must be >= 0".to_owned(),
            ));
        }
        self.conn.execute(
            "UPDATE profile SET expires_at = ?1 WHERE id = 1",
            params![expires_at_unix],
        )?;
        Ok(())
    }

    /// Configure or replace the duress password. Requires the current vault
    /// password. Entering the duress password during unlock wipes local vault
    /// data best-effort and returns [`StorageError::DuressTriggered`].
    pub fn set_duress_password(
        &self,
        current_password: &str,
        duress_password: &str,
    ) -> Result<(), StorageError> {
        if duress_password.is_empty() {
            return Err(StorageError::EmptyPassword);
        }
        let record = read_profile(&self.conn)?;
        let current_password = Zeroizing::new(current_password.to_owned());
        let old_kek = derive_kek(current_password.as_str(), &record.kdf_salt, record.params)
            .map_err(|_| StorageError::AuthenticationFailed)?;
        unwrap_key(
            &record.wrapped_master,
            &old_kek,
            &master_aad(&record.profile_id, &record.kdf_salt, record.params),
        )
        .map_err(|_| StorageError::AuthenticationFailed)?;
        // Reject if same as current vault password - we can't easily check
        // against current password here except by comparing, but we got it.
        if current_password.as_str() == duress_password {
            return Err(StorageError::InvalidProfile(
                "duress password must differ from vault password".to_owned(),
            ));
        }
        let duress_salt = fresh_salt()?;
        let duress_params = Argon2Params::RECOMMENDED;
        let duress_kek = derive_kek(duress_password, &duress_salt, duress_params)?;
        let duress_marker = Zeroizing::new(random_bytes::<KEY_LEN>()?);
        let duress_wrap = wrap_key(
            &duress_marker,
            &duress_kek,
            &tagged_aad(DURESS_AAD, &record.profile_id),
        )?;
        let mut duress_blob = Vec::with_capacity(1 + 12);
        duress_blob.push(ARGON2_ID_V1);
        duress_blob.extend_from_slice(&duress_params.to_bytes());
        self.conn.execute(
            "UPDATE profile SET duress_kdf_salt = ?1, duress_kdf_params = ?2, duress_wrapped_master = ?3 WHERE id = 1",
            params![duress_salt.to_vec(), duress_blob, duress_wrap],
        )?;
        Ok(())
    }

    pub fn clear_duress_password(&self, current_password: &str) -> Result<(), StorageError> {
        let record = read_profile(&self.conn)?;
        let current_password = Zeroizing::new(current_password.to_owned());
        let old_kek = derive_kek(current_password.as_str(), &record.kdf_salt, record.params)
            .map_err(|_| StorageError::AuthenticationFailed)?;
        unwrap_key(
            &record.wrapped_master,
            &old_kek,
            &master_aad(&record.profile_id, &record.kdf_salt, record.params),
        )
        .map_err(|_| StorageError::AuthenticationFailed)?;
        self.conn.execute(
            "UPDATE profile SET duress_kdf_salt = NULL, duress_kdf_params = NULL, duress_wrapped_master = NULL WHERE id = 1",
            [],
        )?;
        Ok(())
    }

    /// Best-effort wipe of all local vault data. Consumes the session.
    /// Not a secure-erasure guarantee on SSD/CoW/journaling/snapshot storage.
    pub fn destroy(self) -> Result<(), StorageError> {
        let dir = self.vault_dir.clone();
        drop(self.conn);
        best_effort_wipe_vault_dir(&dir)?;
        Ok(())
    }

    pub fn change_password(
        &mut self,
        current_password: &str,
        new_password: &str,
    ) -> Result<(), StorageError> {
        if new_password.is_empty() {
            return Err(StorageError::EmptyPassword);
        }
        let current_password = Zeroizing::new(current_password.to_owned());
        let new_password = Zeroizing::new(new_password.to_owned());
        let record = read_profile(&self.conn)?;
        let old_kek = derive_kek(current_password.as_str(), &record.kdf_salt, record.params)
            .map_err(|_| StorageError::AuthenticationFailed)?;
        let master = unwrap_key(
            &record.wrapped_master,
            &old_kek,
            &master_aad(&record.profile_id, &record.kdf_salt, record.params),
        )
        .map_err(|_| StorageError::AuthenticationFailed)?;

        // A password change is also an opportunity to upgrade weak vaults.
        // Never downgrade a vault that already uses stronger parameters.
        let new_params = if record.params.is_weaker_than(Argon2Params::RECOMMENDED) {
            Argon2Params::RECOMMENDED
        } else {
            record.params
        };
        let new_salt = fresh_salt()?;
        let new_kek = derive_kek(new_password.as_str(), &new_salt, new_params)?;
        let wrapped_master = wrap_key(
            &master,
            &new_kek,
            &master_aad(&record.profile_id, &new_salt, new_params),
        )?;
        let mut kdf_blob = vec![ARGON2_ID_V1];
        kdf_blob.extend_from_slice(&new_params.to_bytes());
        let mut old_kdf_blob = vec![ARGON2_ID_V1];
        old_kdf_blob.extend_from_slice(&record.params.to_bytes());

        // Guard the exact authenticated header so a concurrent password change
        // cannot be silently overwritten by this one.
        let transaction = self.conn.transaction()?;
        let changed = transaction.execute(
            "UPDATE profile SET kdf_salt = ?1, kdf_params = ?2, wrapped_master = ?3
             WHERE id = 1 AND kdf_salt = ?4 AND kdf_params = ?5 AND wrapped_master = ?6",
            params![
                new_salt.to_vec(),
                kdf_blob,
                wrapped_master,
                record.kdf_salt.to_vec(),
                old_kdf_blob,
                record.wrapped_master.clone(),
            ],
        )?;
        if changed != 1 {
            return Err(StorageError::RollbackDetected);
        }
        transaction.commit()?;
        self.params = new_params;
        Ok(())
    }
}

impl fmt::Debug for Session {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Session")
            .field("profile_id", &self.profile_id_hex())
            .field("peer_id", &self.identity.peer_id().to_string())
            .field("subkeys", &self.subkeys)
            .finish()
    }
}

struct ProfileRecord {
    profile_id: [u8; 16],
    kdf_salt: [u8; SALT_LEN],
    params: Argon2Params,
    wrapped_master: Vec<u8>,
    subkey_salts: [[u8; SALT_LEN]; Purpose::ALL.len()],
    encrypted_identity: Vec<u8>,
    mls_key_version: i64,
    duress_kdf_salt: Option<Vec<u8>>,
    duress_kdf_params: Option<Vec<u8>>,
    duress_wrapped_master: Option<Vec<u8>>,
    expires_at: i64,
}

fn read_profile(conn: &Connection) -> Result<ProfileRecord, StorageError> {
    let row = conn
        .query_row(
            "SELECT profile_id, kdf_salt, kdf_params, wrapped_master, subkey_salts,
                    encrypted_identity, mls_key_version,
                    duress_kdf_salt, duress_kdf_params, duress_wrapped_master, expires_at
             FROM profile WHERE id = 1",
            [],
            |row| {
                Ok((
                    row.get::<_, Vec<u8>>(0)?,
                    row.get::<_, Vec<u8>>(1)?,
                    row.get::<_, Vec<u8>>(2)?,
                    row.get::<_, Vec<u8>>(3)?,
                    row.get::<_, Vec<u8>>(4)?,
                    row.get::<_, Vec<u8>>(5)?,
                    row.get::<_, i64>(6)?,
                    row.get::<_, Option<Vec<u8>>>(7)?,
                    row.get::<_, Option<Vec<u8>>>(8)?,
                    row.get::<_, Option<Vec<u8>>>(9)?,
                    row.get::<_, i64>(10)?,
                ))
            },
        )
        .optional()?
        .ok_or_else(|| StorageError::InvalidProfile("missing profile row".to_owned()))?;

    let kdf_id = row.2.first().copied();
    if kdf_id != Some(ARGON2_ID_V1) {
        return Err(StorageError::InvalidProfile(format!(
            "unsupported KDF id: {kdf_id:?}"
        )));
    }
    let params = Argon2Params::from_bytes(&row.2[1..])?;
    if row.6 != MLS_KEY_VERSION_LEGACY && row.6 != MLS_KEY_VERSION_DEDICATED {
        return Err(StorageError::InvalidProfile(
            "unsupported MLS key version".to_owned(),
        ));
    }
    let current_salt_count = Purpose::ALL.len() * SALT_LEN;
    let legacy_salt_count = (Purpose::ALL.len() - 1) * SALT_LEN;
    if row.4.len() != current_salt_count && row.4.len() != legacy_salt_count {
        return Err(StorageError::InvalidProfile(
            "bad subkey salt count".to_owned(),
        ));
    }
    let mut first_salt = [0u8; SALT_LEN];
    first_salt.copy_from_slice(&row.4[..SALT_LEN]);
    let derived_mls_salt = legacy_mls_salt(&first_salt);
    let mut subkey_salts = [[0u8; SALT_LEN]; Purpose::ALL.len()];
    for (index, salt) in subkey_salts.iter_mut().enumerate() {
        let start = index * SALT_LEN;
        if start + SALT_LEN <= row.4.len() {
            salt.copy_from_slice(&row.4[start..start + SALT_LEN]);
        } else {
            *salt = derived_mls_salt;
        }
    }

    Ok(ProfileRecord {
        profile_id: fixed::<16>(&row.0, "profile id")?,
        kdf_salt: fixed::<SALT_LEN>(&row.1, "KDF salt")?,
        params,
        wrapped_master: row.3,
        subkey_salts,
        encrypted_identity: row.5,
        mls_key_version: row.6,
        duress_kdf_salt: row.7,
        duress_kdf_params: row.8,
        duress_wrapped_master: row.9,
        expires_at: row.10,
    })
}

/// Deterministic stand-in for the missing MLS-purpose salt in legacy profiles.
/// Salts are public, so deriving this from the first stored salt does not add
/// secrecy; it only keeps `Subkeys::derive` well-defined for all purposes.
fn legacy_mls_salt(first_salt: &[u8; SALT_LEN]) -> [u8; SALT_LEN] {
    let mut hasher = Sha256::new();
    hasher.update(LEGACY_MLS_SALT_LABEL);
    hasher.update(first_salt);
    let digest = hasher.finalize();
    let mut salt = [0u8; SALT_LEN];
    salt.copy_from_slice(&digest[..SALT_LEN]);
    salt
}

fn fixed<const N: usize>(bytes: &[u8], label: &str) -> Result<[u8; N], StorageError> {
    bytes
        .try_into()
        .map_err(|_| StorageError::InvalidProfile(format!("bad {label} length")))
}

fn flatten_salts(salts: &[[u8; SALT_LEN]; Purpose::ALL.len()]) -> Vec<u8> {
    salts.iter().flat_map(|salt| salt.iter().copied()).collect()
}

fn tagged_aad(tag: &[u8], profile_id: &[u8; 16]) -> Vec<u8> {
    let mut aad = Vec::with_capacity(tag.len() + profile_id.len());
    aad.extend_from_slice(tag);
    aad.extend_from_slice(profile_id);
    aad
}

fn message_aad(profile_id: &[u8; 16], conversation_id: &[u8; 16]) -> Vec<u8> {
    let mut aad = tagged_aad(MESSAGE_AAD, profile_id);
    aad.extend_from_slice(conversation_id);
    aad
}

pub(crate) fn index_input(label: &[u8], first: &[u8; 16], second: &[u8]) -> Vec<u8> {
    let mut input = Vec::with_capacity(label.len() + first.len() + second.len());
    input.extend_from_slice(label);
    input.extend_from_slice(first);
    input.extend_from_slice(second);
    input
}

fn master_aad(profile_id: &[u8; 16], salt: &[u8; SALT_LEN], params: Argon2Params) -> Vec<u8> {
    let mut aad = tagged_aad(MASTER_AAD, profile_id);
    aad.extend_from_slice(salt);
    aad.extend_from_slice(&[ARGON2_ID_V1]);
    aad.extend_from_slice(&params.to_bytes());
    aad
}

fn random_bytes<const N: usize>() -> Result<[u8; N], StorageError> {
    let mut bytes = [0u8; N];
    getrandom::fill(&mut bytes).map_err(|_| CryptoError::Randomness)?;
    Ok(bytes)
}

fn now_seconds() -> Result<i64, StorageError> {
    Ok(i64::try_from(
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_err(|_| StorageError::InvalidProfile("system clock before epoch".to_owned()))?
            .as_secs(),
    )
    .unwrap_or(i64::MAX))
}

const SCHEMA_V1: &str = "
CREATE TABLE profile (
    id INTEGER PRIMARY KEY CHECK (id = 1),
    profile_id BLOB NOT NULL,
    username BLOB NOT NULL,
    kdf_salt BLOB NOT NULL,
    kdf_params BLOB NOT NULL,
    wrapped_master BLOB NOT NULL,
    subkey_salts BLOB NOT NULL,
    encrypted_identity BLOB NOT NULL,
    created_at INTEGER NOT NULL
);

CREATE TABLE settings (
    blind_index BLOB PRIMARY KEY,
    ciphertext BLOB NOT NULL
);
";

const SCHEMA_V2: &str = "
CREATE TABLE messages (
    message_bi BLOB PRIMARY KEY,
    conversation_bi BLOB NOT NULL,
    ciphertext BLOB NOT NULL,
    inserted_at INTEGER NOT NULL
);

CREATE INDEX messages_by_conversation ON messages(conversation_bi, inserted_at);
";

const SCHEMA_V3: &str = "
CREATE TABLE attachments (
    attachment_bi BLOB PRIMARY KEY,
    wrapped_key BLOB NOT NULL,
    encrypted_metadata BLOB NOT NULL,
    inserted_at INTEGER NOT NULL
);
";

const SCHEMA_V4: &str = "
CREATE TABLE control_log (
    sequence INTEGER PRIMARY KEY CHECK (sequence > 0),
    record_bi BLOB NOT NULL UNIQUE,
    ciphertext BLOB NOT NULL,
    chain_hash BLOB NOT NULL
);

CREATE TABLE control_state (
    id INTEGER PRIMARY KEY CHECK (id = 1),
    sequence INTEGER NOT NULL CHECK (sequence >= 0),
    chain BLOB NOT NULL
);

INSERT INTO control_state (id, sequence, chain) VALUES (1, 0, zeroblob(32));
";

const SCHEMA_V5: &str = "
CREATE TABLE mls_groups (
    group_bi BLOB PRIMARY KEY,
    ciphertext BLOB NOT NULL,
    epoch INTEGER NOT NULL CHECK (epoch >= 0),
    chain BLOB NOT NULL
);

CREATE TABLE mls_state (
    group_bi BLOB NOT NULL,
    entity_bi BLOB NOT NULL,
    epoch INTEGER NOT NULL CHECK (epoch >= 0),
    ciphertext BLOB NOT NULL,
    chain_hash BLOB NOT NULL,
    PRIMARY KEY (group_bi, entity_bi),
    FOREIGN KEY (group_bi) REFERENCES mls_groups(group_bi)
);

CREATE INDEX mls_state_by_group ON mls_state(group_bi, entity_bi);
";

/// P4: record which HKDF purpose protects MLS provider state. Existing
/// profiles default to 0 (`Purpose::Db`); newly created profiles use 1
/// (`Purpose::MlsState`). The profile keeps its original salt blob so legacy
/// ciphertext stays readable without a risky bulk re-encryption of chained and
/// anchored records.
const SCHEMA_V6: &str = "
ALTER TABLE profile ADD COLUMN mls_key_version INTEGER NOT NULL DEFAULT 0;
";

/// Encrypted, bounded contact-trust records. The state column is a local index
/// only; authoritative trust state lives in the authenticated ciphertext.
const SCHEMA_V7: &str = "
CREATE TABLE trusted_contacts (
    blind_index BLOB PRIMARY KEY,
    ciphertext BLOB NOT NULL,
    state INTEGER NOT NULL CHECK (state BETWEEN 0 AND 3),
    updated_at INTEGER NOT NULL
);
";

/// Encrypted per-contact onion routing state. It is deliberately separate
/// from trusted-contact records: a route update must never touch trust state
/// or SAS verification time. The state and generation columns are local
/// indexes only; authoritative values live in the authenticated ciphertext.
const SCHEMA_V8: &str = "
CREATE TABLE contact_onion_routes (
    blind_index BLOB PRIMARY KEY,
    ciphertext BLOB NOT NULL,
    state INTEGER NOT NULL CHECK (state BETWEEN 0 AND 2),
    generation INTEGER NOT NULL CHECK (generation > 0),
    updated_at INTEGER NOT NULL
);

CREATE TABLE local_onion_rotation (
    id INTEGER PRIMARY KEY CHECK (id = 1),
    ciphertext BLOB NOT NULL,
    state INTEGER NOT NULL CHECK (state BETWEEN 0 AND 3),
    generation INTEGER NOT NULL CHECK (generation > 0),
    updated_at INTEGER NOT NULL
);
";

/// Encrypted pairwise credentials. This table is additive: existing trusted
/// contacts, routes, and MLS groups remain readable. The state and generation
/// columns are local indexes only; authoritative values live in ciphertext.
const SCHEMA_V9: &str = "
CREATE TABLE pairwise_identities (
    blind_index BLOB PRIMARY KEY,
    ciphertext BLOB NOT NULL,
    state INTEGER NOT NULL CHECK (state BETWEEN 0 AND 2),
    generation INTEGER NOT NULL CHECK (generation > 0),
    updated_at INTEGER NOT NULL
);
";

/// Encrypted pairwise onion-route bindings. This is additive: V7/V8/V9 rows,
/// blind indexes, AADs, and keys are not modified. One relationship id is one
/// row; an explicit successor generation replaces that row.
const SCHEMA_V10: &str = "
CREATE TABLE pairwise_routes (
    blind_index BLOB PRIMARY KEY,
    ciphertext BLOB NOT NULL,
    state INTEGER NOT NULL CHECK (state BETWEEN 0 AND 2),
    generation INTEGER NOT NULL CHECK (generation > 0),
    updated_at INTEGER NOT NULL
);
";

/// Encrypted remote pairwise peer bindings. Additive to V7/V8/V9/V10.
const SCHEMA_V11: &str = "
CREATE TABLE pairwise_remote_peers (
    blind_index BLOB PRIMARY KEY,
    ciphertext BLOB NOT NULL,
    generation INTEGER NOT NULL CHECK (generation > 0),
    updated_at INTEGER NOT NULL
);
";

/// Remove endpoint rows written before the remote peer was authenticated by
/// the verified contact root. They cannot safely be upgraded from local-only
/// signatures and must be announced again by the contact.
const SCHEMA_V12: &str = "
DELETE FROM pairwise_remote_peers;
";

/// Optional duress password and local auto-delete expiry. Duress columns are
/// null when not configured. `expires_at` is a Unix timestamp in seconds; 0
/// means no expiry. These are local vault-protection features, not anonymity
/// or secure-erasure guarantees.
const SCHEMA_V13: &str = "
ALTER TABLE profile ADD COLUMN duress_kdf_salt BLOB;
ALTER TABLE profile ADD COLUMN duress_kdf_params BLOB;
ALTER TABLE profile ADD COLUMN duress_wrapped_master BLOB;
ALTER TABLE profile ADD COLUMN expires_at INTEGER NOT NULL DEFAULT 0;
";

const MIGRATIONS: &[&str] = &[
    SCHEMA_V1, SCHEMA_V2, SCHEMA_V3, SCHEMA_V4, SCHEMA_V5, SCHEMA_V6, SCHEMA_V7, SCHEMA_V8,
    SCHEMA_V9, SCHEMA_V10, SCHEMA_V11, SCHEMA_V12, SCHEMA_V13,
];

fn run_migrations(conn: &mut Connection) -> Result<(), StorageError> {
    let transaction = conn.transaction()?;
    transaction.execute_batch(
        "CREATE TABLE IF NOT EXISTS migrations (
            version INTEGER PRIMARY KEY,
            applied_at INTEGER NOT NULL
        );",
    )?;
    let current: i64 = transaction.query_row(
        "SELECT COALESCE(MAX(version), 0) FROM migrations",
        [],
        |row| row.get(0),
    )?;
    for (offset, sql) in MIGRATIONS.iter().enumerate() {
        let version = i64::try_from(offset + 1).expect("migration count fits in i64");
        if version > current {
            transaction.execute_batch(sql)?;
            transaction.execute(
                "INSERT INTO migrations (version, applied_at) VALUES (?1, ?2)",
                params![version, now_seconds()?],
            )?;
        }
    }
    transaction.commit()?;
    Ok(())
}

#[cfg(unix)]
fn reject_symlink(path: &Path) -> Result<(), StorageError> {
    match fs::symlink_metadata(path) {
        Ok(metadata) if metadata.file_type().is_symlink() => Err(StorageError::UnsafePath),
        Ok(_) => Ok(()),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(error) => Err(error.into()),
    }
}

#[cfg(windows)]
fn reject_symlink(path: &Path) -> Result<(), StorageError> {
    use std::os::windows::fs::MetadataExt;

    // Windows junctions and other reparse points can redirect a vault path
    // just as a Unix symlink can. Check the no-follow metadata for the
    // reparse-point bit rather than resolving the target.
    const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0000_0400;
    match fs::symlink_metadata(path) {
        Ok(metadata) if metadata.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0 => {
            Err(StorageError::UnsafePath)
        }
        Ok(_) => Ok(()),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(error) => Err(error.into()),
    }
}

#[cfg(not(any(unix, windows)))]
fn reject_symlink(_path: &Path) -> Result<(), StorageError> {
    Ok(())
}

/// Reject symlinks or Windows reparse points in the vault directory's ancestor
/// chain, not only at the final component. A redirected parent can move vault
/// creation outside the directory the user selected. The check is repeated
/// after creation to close the ordinary create-time race; a concurrent local
/// attacker remains out of scope because the OS is already trusted.
fn reject_vault_path_symlinks(path: &Path) -> Result<(), StorageError> {
    reject_symlink(path)?;
    for ancestor in path.ancestors().skip(1) {
        if ancestor.as_os_str().is_empty() {
            continue;
        }
        reject_symlink(ancestor)?;
    }
    Ok(())
}

fn reject_database_symlinks(path: &Path) -> Result<(), StorageError> {
    reject_symlink(path)?;
    for suffix in ["-wal", "-shm"] {
        let mut name = OsString::from(path.as_os_str());
        name.push(suffix);
        reject_symlink(&PathBuf::from(name))?;
    }
    Ok(())
}

/// Best-effort local file overwrite before removal.
///
/// Defense-in-depth only, **not** a secure-erasure guarantee. On SSDs, NVMe,
/// copy-on-write filesystems, journaling filesystems, snapshots, backups, VMs,
/// or OS caches, previous data may remain recoverable. The primary protection
/// for this vault is cryptographic: data at rest is encrypted, and key-wrapping
/// material is overwritten before file removal.
///
/// This routine overwrites file contents with a random pass then a zero pass,
/// fsyncs, then removes the file. Symlinks are removed without following.
fn best_effort_wipe_file(path: &Path) -> io::Result<()> {
    let metadata = match fs::symlink_metadata(path) {
        Ok(metadata) => metadata,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(()),
        Err(error) => return Err(error),
    };
    if metadata.file_type().is_symlink() {
        return fs::remove_file(path);
    }
    if !metadata.is_file() {
        return Ok(());
    }
    let len = metadata.len();
    if len > 0 {
        // Random pass, then zero pass. Best-effort only.
        overwrite_file_pass(path, len, true)?;
        overwrite_file_pass(path, len, false)?;
    }
    fs::remove_file(path)
}

fn overwrite_file_pass(path: &Path, len: u64, random: bool) -> io::Result<()> {
    let mut file = fs::OpenOptions::new().write(true).open(path)?;
    let mut buf = [0u8; 8192];
    let mut remaining = len;
    while remaining > 0 {
        let chunk = std::cmp::min(remaining, buf.len() as u64) as usize;
        if random {
            // Best-effort randomness; if CSPRNG fails, fall back to 0xFF.
            if getrandom::fill(&mut buf[..chunk]).is_err() {
                buf[..chunk].fill(0xFF);
            }
        } else {
            buf[..chunk].fill(0);
        }
        file.write_all(&buf[..chunk])?;
        remaining -= chunk as u64;
    }
    file.sync_all()?;
    Ok(())
}

/// Best-effort local vault directory wipe. See [`best_effort_wipe_file`].
fn best_effort_wipe_vault_dir(directory: &Path) -> io::Result<()> {
    if !directory.exists() {
        return Ok(());
    }
    // Walk bottom-up, wiping regular files. Do not follow symlinks.
    let mut stack = vec![directory.to_path_buf()];
    let mut dirs = Vec::new();
    while let Some(dir) = stack.pop() {
        dirs.push(dir.clone());
        for entry in fs::read_dir(&dir)? {
            let entry = entry?;
            let path = entry.path();
            let metadata = fs::symlink_metadata(&path)?;
            if metadata.file_type().is_symlink() || metadata.is_file() {
                best_effort_wipe_file(&path)?;
            } else if metadata.is_dir() {
                stack.push(path);
            }
        }
    }
    dirs.sort_by_key(|p| std::cmp::Reverse(p.components().count()));
    for dir in &dirs {
        // Best-effort fsync of directory entries before removal.
        #[cfg(unix)]
        if let Ok(d) = fs::File::open(dir) {
            let _ = d.sync_all();
        }
        if dir.exists() {
            let _ = fs::remove_dir(dir);
        }
    }
    #[cfg(unix)]
    if let Ok(d) = fs::File::open(directory.parent().unwrap_or(directory)) {
        let _ = d.sync_all();
    }
    Ok(())
}

fn restrict_directory(path: &Path) -> io::Result<()> {
    p2p_platform_acl::restrict_private_directory(path)
}

/// Restrict the database and any SQLite WAL/SHM sidecars created by an open.
/// These files can contain recently written ciphertext and row structure.
fn restrict_database_files(path: &Path) -> io::Result<()> {
    restrict_file(path)?;
    for suffix in ["-wal", "-shm"] {
        let mut name = OsString::from(path.as_os_str());
        name.push(suffix);
        let sidecar = PathBuf::from(name);
        // SQLite creates WAL/SHM lazily. Create them here before restricting so
        // a sidecar that appears after open cannot inherit permissive modes.
        if !sidecar.exists() {
            create_sidecar(&sidecar)?;
        }
        restrict_file(&sidecar)?;
    }
    Ok(())
}

#[cfg(unix)]
fn create_sidecar(path: &Path) -> io::Result<()> {
    use std::os::unix::fs::OpenOptionsExt;
    fs::OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(false)
        .mode(0o600)
        .open(path)
        .map(|_| ())
}

#[cfg(not(unix))]
fn create_sidecar(path: &Path) -> io::Result<()> {
    fs::OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(false)
        .open(path)
        .map(|_| ())
}

fn restrict_file(path: &Path) -> io::Result<()> {
    p2p_platform_acl::restrict_private_file(path)
}

#[cfg(test)]
mod path_hardening_tests {
    use super::*;

    #[cfg(unix)]
    #[test]
    fn vault_ancestor_symlinks_are_rejected_before_vault_creation() {
        let root = tempfile::tempdir().expect("tempdir");
        let real = root.path().join("real");
        fs::create_dir(&real).expect("real directory");
        let link = root.path().join("link");
        std::os::unix::fs::symlink(&real, &link).expect("symlink");

        assert!(matches!(
            reject_vault_path_symlinks(&link.join("vault")),
            Err(StorageError::UnsafePath)
        ));
        assert!(reject_vault_path_symlinks(&real.join("vault")).is_ok());
    }

    #[cfg(unix)]
    #[test]
    fn database_sidecar_symlinks_are_rejected() {
        let root = tempfile::tempdir().expect("tempdir");
        let database = root.path().join("vault.sqlite3");
        fs::write(&database, b"ciphertext").expect("database");
        assert!(reject_database_symlinks(&database).is_ok());

        let sidecar = root.path().join("vault.sqlite3-wal");
        std::os::unix::fs::symlink(&database, &sidecar).expect("sidecar symlink");
        assert!(matches!(
            reject_database_symlinks(&database),
            Err(StorageError::UnsafePath)
        ));
    }

    // Windows reparse-point behavior (junctions, symlinks, mount points) is
    // intentionally not emulated on Linux. Add a Windows CI job that creates a
    // junction ancestor and asserts UnsafePath before relying on this helper on
    // Windows.
}
