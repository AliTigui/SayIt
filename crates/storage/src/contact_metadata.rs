//! V17 metadata minimization. No new keys or crypto primitives.
use super::{Session, StorageError, TRUSTED_CONTACT_AAD, fixed, tagged_aad};
use p2p_crypto::{Purpose, decrypt_bytes};
use p2p_identity::TrustedContactRecord;
use rusqlite::{TransactionBehavior, types::Value};

pub(super) const TRUST_TIME: &[u8] = b"p2p-messenger/metadata/trusted_contacts/v1";
pub(super) const CONTACT_ROUTE_TIME: &[u8] = b"p2p-messenger/metadata/contact_onion_routes/v1";
pub(super) const PAIRWISE_ID_TIME: &[u8] = b"p2p-messenger/metadata/pairwise_identities/v1";
pub(super) const PAIRWISE_ROUTE_TIME: &[u8] = b"p2p-messenger/metadata/pairwise_routes/v1";
pub(super) const REMOTE_PEER_TIME: &[u8] = b"p2p-messenger/metadata/pairwise_remote_peers/v1";

const MIGRATION_START: &str = "
ALTER TABLE trusted_contacts RENAME TO trusted_contacts_v16;
CREATE TABLE trusted_contacts (
    blind_index BLOB PRIMARY KEY,
    ciphertext BLOB NOT NULL,
    encrypted_updated_at BLOB NOT NULL CHECK (typeof(encrypted_updated_at) = 'blob' AND length(encrypted_updated_at) = 48)
);
ALTER TABLE contact_onion_routes RENAME TO contact_onion_routes_v16;
CREATE TABLE contact_onion_routes (
    blind_index BLOB PRIMARY KEY,
    ciphertext BLOB NOT NULL,
    state INTEGER NOT NULL CHECK (state BETWEEN 0 AND 2),
    generation INTEGER NOT NULL CHECK (generation > 0),
    encrypted_updated_at BLOB NOT NULL CHECK (typeof(encrypted_updated_at) = 'blob' AND length(encrypted_updated_at) = 48)
);
ALTER TABLE pairwise_identities RENAME TO pairwise_identities_v16;
CREATE TABLE pairwise_identities (
    blind_index BLOB PRIMARY KEY,
    ciphertext BLOB NOT NULL,
    state INTEGER NOT NULL CHECK (state BETWEEN 0 AND 2),
    generation INTEGER NOT NULL CHECK (generation > 0),
    encrypted_updated_at BLOB NOT NULL CHECK (typeof(encrypted_updated_at) = 'blob' AND length(encrypted_updated_at) = 48)
);
ALTER TABLE pairwise_routes RENAME TO pairwise_routes_v16;
CREATE TABLE pairwise_routes (
    blind_index BLOB PRIMARY KEY,
    ciphertext BLOB NOT NULL,
    state INTEGER NOT NULL CHECK (state BETWEEN 0 AND 2),
    generation INTEGER NOT NULL CHECK (generation > 0),
    encrypted_updated_at BLOB NOT NULL CHECK (typeof(encrypted_updated_at) = 'blob' AND length(encrypted_updated_at) = 48)
);
ALTER TABLE pairwise_remote_peers RENAME TO pairwise_remote_peers_v16;
CREATE TABLE pairwise_remote_peers (
    blind_index BLOB PRIMARY KEY,
    ciphertext BLOB NOT NULL,
    generation INTEGER NOT NULL CHECK (generation > 0),
    encrypted_updated_at BLOB NOT NULL CHECK (typeof(encrypted_updated_at) = 'blob' AND length(encrypted_updated_at) = 48)
);
";

const MIGRATION_FINISH: &str = "
DROP TABLE trusted_contacts_v16;
DROP TABLE contact_onion_routes_v16;
DROP TABLE pairwise_identities_v16;
DROP TABLE pairwise_routes_v16;
DROP TABLE pairwise_remote_peers_v16;
ALTER TABLE profile DROP COLUMN created_at;
ALTER TABLE local_onion_rotation DROP COLUMN updated_at;
UPDATE migrations SET applied_at = 0;
INSERT INTO migrations(version, applied_at) VALUES (17, 0);
";

impl Session {
    pub(super) fn seal_update_time(
        &self,
        tag: &[u8],
        index: &[u8],
        time: i64,
    ) -> Result<Vec<u8>, StorageError> {
        super::metadata::seal_time(
            &self.subkeys.derive(Purpose::Db),
            &self.profile_id,
            tag,
            &fixed::<32>(index, "metadata blind index")?,
            None,
            time,
        )
    }
    pub(super) fn open_update_time(
        &self,
        tag: &[u8],
        index: &[u8],
        time: &[u8],
    ) -> Result<i64, StorageError> {
        super::metadata::open_time(
            &self.subkeys.derive(Purpose::Db),
            &self.profile_id,
            tag,
            &fixed::<32>(index, "metadata blind index")?,
            None,
            time,
        )
    }

    pub(super) fn migrate_contact_metadata(&mut self) -> Result<(), StorageError> {
        let subkeys = self.subkeys.clone();
        let key = subkeys.derive(Purpose::Db);
        let profile = self.profile_id;
        let tx = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        let version: i64 = tx.query_row("SELECT MAX(version) FROM migrations", [], |r| r.get(0))?;
        if version == 17 {
            tx.commit()?;
            return Ok(());
        }
        if version != 16 {
            return Err(StorageError::InvalidProfile(
                "unsupported contact metadata migration".to_owned(),
            ));
        }
        tx.execute_batch(MIGRATION_START)?;
        // Only fixed internal table names and column lists enter SQL. Preserve
        // rowids and existing payload ciphertext. Legacy timestamps were not
        // authenticated; this does not establish their historical accuracy.
        for (table, tag, extra, extra_count) in [
            ("trusted_contacts", TRUST_TIME, "", 0usize),
            (
                "contact_onion_routes",
                CONTACT_ROUTE_TIME,
                ", state, generation",
                2,
            ),
            (
                "pairwise_identities",
                PAIRWISE_ID_TIME,
                ", state, generation",
                2,
            ),
            (
                "pairwise_routes",
                PAIRWISE_ROUTE_TIME,
                ", state, generation",
                2,
            ),
            ("pairwise_remote_peers", REMOTE_PEER_TIME, ", generation", 1),
        ] {
            let legacy_extra = if table == "trusted_contacts" {
                ", state"
            } else {
                extra
            };
            let query = format!(
                "SELECT rowid, blind_index, ciphertext, updated_at{legacy_extra} FROM {table}_v16 ORDER BY rowid"
            );
            let placeholders = (1..=4 + extra_count)
                .map(|n| format!("?{n}"))
                .collect::<Vec<_>>()
                .join(",");
            let insert = format!(
                "INSERT INTO {table}(rowid, blind_index, ciphertext, encrypted_updated_at{extra}) VALUES ({placeholders})"
            );
            let mut source = tx.prepare(&query)?;
            let mut rows = source.query([])?;
            let mut target = tx.prepare(&insert)?;
            while let Some(row) = rows.next()? {
                let rowid: i64 = row.get(0)?;
                let index: Vec<u8> = row.get(1)?;
                let ciphertext: Vec<u8> = row.get(2)?;
                let timestamp: i64 = row.get(3)?;
                let id = fixed::<32>(&index, "metadata blind index")?;
                if table == "trusted_contacts" {
                    // Verify the old redundant trust index before discarding it.
                    let plaintext = decrypt_bytes(
                        &key,
                        &ciphertext,
                        &tagged_aad(TRUSTED_CONTACT_AAD, &profile),
                    )?;
                    let record = TrustedContactRecord::from_bytes(&plaintext)
                        .map_err(|err| StorageError::TrustedContactIntegrity(err.to_string()))?;
                    let mut input = super::TRUSTED_CONTACT_INDEX.to_vec();
                    input.extend_from_slice(&record.peer().to_bytes());
                    let state: i64 = row.get(4)?;
                    if subkeys.blind_index(&input).as_slice() != index.as_slice()
                        || i64::from(record.state() as u8) != state
                    {
                        return Err(StorageError::TrustedContactIntegrity(
                            "legacy contact index or state mismatch".to_owned(),
                        ));
                    }
                }
                let time = super::metadata::seal_time(&key, &profile, tag, &id, None, timestamp)?;
                let mut values = vec![
                    Value::Integer(rowid),
                    Value::Blob(index),
                    Value::Blob(ciphertext),
                    Value::Blob(time),
                ];
                for n in 0..extra_count {
                    values.push(Value::Integer(row.get(4 + n)?));
                }
                target.execute(rusqlite::params_from_iter(values))?;
            }
        }
        tx.execute_batch(MIGRATION_FINISH)?;
        let check: String = tx.query_row("PRAGMA integrity_check", [], |r| r.get(0))?;
        if check != "ok" {
            return Err(StorageError::InvalidProfile(
                "contact metadata migration integrity failure".to_owned(),
            ));
        }
        tx.commit()?;
        // Best effort only; snapshots and physical media may retain old pages.
        let _checkpoint = self
            .conn
            .query_row("PRAGMA wal_checkpoint(TRUNCATE)", [], |r| {
                Ok((
                    r.get::<_, i64>(0)?,
                    r.get::<_, i64>(1)?,
                    r.get::<_, i64>(2)?,
                ))
            });
        Ok(())
    }
}
