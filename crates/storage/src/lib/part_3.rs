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
}

fn read_profile(conn: &Connection) -> Result<ProfileRecord, StorageError> {
    let row = conn
        .query_row(
            "SELECT profile_id, kdf_salt, kdf_params, wrapped_master, subkey_salts,
                    encrypted_identity, mls_key_version,
                    duress_kdf_salt, duress_kdf_params, duress_wrapped_master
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
    if current > metadata::VERSION {
        return Err(StorageError::InvalidProfile("unsupported future vault schema".to_owned()));
    }
    for (offset, sql) in MIGRATIONS.iter().enumerate() {
        let version = i64::try_from(offset + 1).expect("migration count fits in i64");
        if version > current {
            transaction.execute_batch(sql)?;
            transaction.execute(
                "INSERT INTO migrations (version, applied_at) VALUES (?1, ?2)",
                params![version, 0i64],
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
    for suffix in ["-wal", "-shm", "-journal"] {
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
