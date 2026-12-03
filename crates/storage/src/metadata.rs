//! V14: encrypt local insertion times without changing existing payload AAD,
//! blind indexes, attachment filenames, or MLS/control-log anchors.
use super::{Session, StorageError, fixed, tagged_aad};
use p2p_crypto::{KEY_LEN, NONCE_LEN, TAG_LEN, decrypt_bytes, encrypt_bytes};
use rusqlite::{TransactionBehavior, params};

pub(super) const VERSION: i64 = 17;
const TIMES_VERSION: i64 = 14;
pub(super) const MESSAGE_TIME: &[u8] = b"p2p-messenger/message-insertion-time/v1";
pub(super) const ATTACHMENT_TIME: &[u8] = b"p2p-messenger/attachment-insertion-time/v1";

// Keep rowids explicitly during migration: they break equal-time ties in the
// existing public API. Renaming the columns also prevents old writers from
// accidentally inserting plaintext timestamps into the upgraded tables.
const MIGRATION_START: &str = "
DROP INDEX messages_by_conversation;
ALTER TABLE messages RENAME TO messages_v13;
ALTER TABLE attachments RENAME TO attachments_v13;
CREATE TABLE messages (
    message_bi BLOB PRIMARY KEY,
    conversation_bi BLOB NOT NULL,
    ciphertext BLOB NOT NULL,
    encrypted_inserted_at BLOB NOT NULL CHECK (
        typeof(encrypted_inserted_at) = 'blob' AND length(encrypted_inserted_at) = 48)
);
CREATE INDEX messages_by_conversation ON messages(conversation_bi);
CREATE TABLE attachments (
    attachment_bi BLOB PRIMARY KEY,
    wrapped_key BLOB NOT NULL,
    encrypted_metadata BLOB NOT NULL,
    encrypted_inserted_at BLOB NOT NULL CHECK (
        typeof(encrypted_inserted_at) = 'blob' AND length(encrypted_inserted_at) = 48)
);
";

const MIGRATION_FINISH: &str = "
DROP TABLE messages_v13;
DROP TABLE attachments_v13;
INSERT INTO migrations (version, applied_at) VALUES (14, 0);
";

fn timestamp_aad(
    tag: &[u8],
    profile: &[u8; 16],
    row: &[u8; 32],
    conversation: Option<&[u8; 32]>,
) -> Vec<u8> {
    let mut aad = tagged_aad(tag, profile);
    aad.extend_from_slice(row);
    if let Some(conversation) = conversation {
        aad.extend_from_slice(conversation);
    }
    aad
}

pub(super) fn seal_time(
    key: &[u8; KEY_LEN],
    profile: &[u8; 16],
    tag: &[u8],
    row: &[u8; 32],
    conversation: Option<&[u8; 32]>,
    timestamp: i64,
) -> Result<Vec<u8>, StorageError> {
    Ok(encrypt_bytes(
        key,
        &timestamp.to_le_bytes(),
        &timestamp_aad(tag, profile, row, conversation),
    )?)
}

pub(super) fn open_time(
    key: &[u8; KEY_LEN],
    profile: &[u8; 16],
    tag: &[u8],
    row: &[u8; 32],
    conversation: Option<&[u8; 32]>,
    ciphertext: &[u8],
) -> Result<i64, StorageError> {
    if ciphertext.len() != NONCE_LEN + TAG_LEN + 8 {
        return Err(StorageError::InvalidProfile(
            "invalid encrypted insertion time length".to_owned(),
        ));
    }
    let plain = decrypt_bytes(
        key,
        ciphertext,
        &timestamp_aad(tag, profile, row, conversation),
    )?;
    Ok(i64::from_le_bytes(fixed::<8>(&plain, "insertion time")?))
}

impl Session {
    /// Run only after master-key authentication and existing anchor checks.
    /// All schema/data changes roll back together on any conversion failure.
    pub(super) fn migrate_private_times(&mut self) -> Result<(), StorageError> {
        let key = self.subkeys.derive(p2p_crypto::Purpose::Db);
        let profile = self.profile_id;
        let tx = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        let version: i64 = tx.query_row(
            "SELECT COALESCE(MAX(version), 0) FROM migrations",
            [],
            |r| r.get(0),
        )?;
        if (TIMES_VERSION..=VERSION).contains(&version) {
            tx.commit()?;
            return Ok(());
        }
        if version != TIMES_VERSION - 1 {
            return Err(StorageError::InvalidProfile(
                "unsupported metadata migration version".to_owned(),
            ));
        }
        tx.execute_batch(MIGRATION_START)?;
        {
            let mut source = tx.prepare("SELECT rowid, message_bi, conversation_bi, ciphertext, inserted_at FROM messages_v13 ORDER BY rowid")?;
            let mut rows = source.query([])?;
            let mut target = tx.prepare("INSERT INTO messages (rowid, message_bi, conversation_bi, ciphertext, encrypted_inserted_at) VALUES (?1, ?2, ?3, ?4, ?5)")?;
            while let Some(row) = rows.next()? {
                let rowid: i64 = row.get(0)?;
                let id = fixed::<32>(&row.get::<_, Vec<u8>>(1)?, "message blind index")?;
                let conversation =
                    fixed::<32>(&row.get::<_, Vec<u8>>(2)?, "conversation blind index")?;
                let ciphertext: Vec<u8> = row.get(3)?;
                let timestamp: i64 = row.get(4)?;
                let encrypted = seal_time(
                    &key,
                    &profile,
                    MESSAGE_TIME,
                    &id,
                    Some(&conversation),
                    timestamp,
                )?;
                target.execute(params![
                    rowid,
                    id.to_vec(),
                    conversation.to_vec(),
                    ciphertext,
                    encrypted
                ])?;
            }
        }
        {
            let mut source = tx.prepare("SELECT rowid, attachment_bi, wrapped_key, encrypted_metadata, inserted_at FROM attachments_v13 ORDER BY rowid")?;
            let mut rows = source.query([])?;
            let mut target = tx.prepare("INSERT INTO attachments (rowid, attachment_bi, wrapped_key, encrypted_metadata, encrypted_inserted_at) VALUES (?1, ?2, ?3, ?4, ?5)")?;
            while let Some(row) = rows.next()? {
                let rowid: i64 = row.get(0)?;
                let id = fixed::<32>(&row.get::<_, Vec<u8>>(1)?, "attachment blind index")?;
                let wrapped: Vec<u8> = row.get(2)?;
                let metadata: Vec<u8> = row.get(3)?;
                let timestamp: i64 = row.get(4)?;
                let encrypted = seal_time(&key, &profile, ATTACHMENT_TIME, &id, None, timestamp)?;
                target.execute(params![rowid, id.to_vec(), wrapped, metadata, encrypted])?;
            }
        }
        // Check both newly built tables and their indexes before committing.
        // This checks SQLite structure, not legacy payload authenticity.
        for sql in [
            "PRAGMA integrity_check(messages)",
            "PRAGMA integrity_check(attachments)",
        ] {
            let result: String = tx.query_row(sql, [], |r| r.get(0))?;
            if result != "ok" {
                return Err(StorageError::InvalidProfile(
                    "metadata migration integrity check failed".to_owned(),
                ));
            }
        }
        tx.execute_batch(MIGRATION_FINISH)?;
        tx.commit()?;
        // Best-effort only: a concurrent reader may prevent truncation. Old
        // pages, snapshots and backups cannot be guaranteed securely erased.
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn encrypted_timestamp_authenticates_profile_row_conversation_and_purpose() {
        let key = [1u8; KEY_LEN];
        let profile = [2u8; 16];
        let row = [3u8; 32];
        let conversation = [4u8; 32];
        let time = 1_700_000_001;
        let encrypted = seal_time(
            &key,
            &profile,
            MESSAGE_TIME,
            &row,
            Some(&conversation),
            time,
        )
        .unwrap();
        assert_eq!(encrypted.len(), 48);
        assert_eq!(
            open_time(
                &key,
                &profile,
                MESSAGE_TIME,
                &row,
                Some(&conversation),
                &encrypted
            )
            .unwrap(),
            time
        );
        assert!(
            open_time(
                &key,
                &[9; 16],
                MESSAGE_TIME,
                &row,
                Some(&conversation),
                &encrypted
            )
            .is_err()
        );
        assert!(
            open_time(
                &key,
                &profile,
                MESSAGE_TIME,
                &[9; 32],
                Some(&conversation),
                &encrypted
            )
            .is_err()
        );
        assert!(
            open_time(
                &key,
                &profile,
                MESSAGE_TIME,
                &row,
                Some(&[9; 32]),
                &encrypted
            )
            .is_err()
        );
        assert!(open_time(&key, &profile, ATTACHMENT_TIME, &row, None, &encrypted).is_err());
        assert!(
            open_time(
                &[9; KEY_LEN],
                &profile,
                MESSAGE_TIME,
                &row,
                Some(&conversation),
                &encrypted
            )
            .is_err()
        );
        let mut damaged = encrypted.clone();
        damaged[24] ^= 1;
        assert!(
            open_time(
                &key,
                &profile,
                MESSAGE_TIME,
                &row,
                Some(&conversation),
                &damaged
            )
            .is_err()
        );
        assert!(
            open_time(
                &key,
                &profile,
                MESSAGE_TIME,
                &row,
                Some(&conversation),
                &encrypted[..47]
            )
            .is_err()
        );
        let second = seal_time(
            &key,
            &profile,
            MESSAGE_TIME,
            &row,
            Some(&conversation),
            time,
        )
        .unwrap();
        assert_ne!(encrypted, second);
    }
}
