//! V15: bind opaque message ciphertext to its indexed row and authenticate
//! expiry policy before any destructive action. No new crypto primitive.
use super::{Session, StorageError, fixed, tagged_aad};
use p2p_crypto::{KEY_LEN, Purpose, decrypt_bytes, encrypt_bytes};
use rusqlite::{TransactionBehavior, params};
use sha2::{Digest, Sha256};

const RECORD_AAD: &[u8] = b"p2p-messenger/message-record-integrity/v1";
const EXPIRY_AAD: &[u8] = b"p2p-messenger/vault-expiry/v1";
// A negative sentinel is never interpreted as an expiry. Legacy unsigned
// nonzero policies require explicit reconfirmation by the unlocked owner.
const LEGACY_UNCONFIRMED: i64 = -1;
const MIGRATION_START: &str = "
DROP INDEX messages_by_conversation;
ALTER TABLE messages RENAME TO messages_v14;
CREATE TABLE messages (
    message_bi BLOB PRIMARY KEY,
    conversation_bi BLOB NOT NULL,
    ciphertext BLOB NOT NULL,
    encrypted_inserted_at BLOB NOT NULL CHECK (
        typeof(encrypted_inserted_at) = 'blob' AND length(encrypted_inserted_at) = 48),
    record_auth BLOB NOT NULL CHECK (typeof(record_auth) = 'blob' AND length(record_auth) = 72)
);
CREATE INDEX messages_by_conversation ON messages(conversation_bi);
CREATE TABLE authenticated_expiry (
    id INTEGER PRIMARY KEY CHECK (id = 1),
    policy BLOB NOT NULL CHECK (typeof(policy) = 'blob' AND length(policy) = 48)
);
";
const MIGRATION_FINISH: &str = "
DROP TABLE messages_v14;
UPDATE profile SET expires_at = 0 WHERE id = 1;
INSERT INTO migrations(version, applied_at) VALUES (15, 0);
";

fn record_aad(profile: &[u8; 16], row: &[u8; 32], conversation: &[u8; 32]) -> Vec<u8> {
    let mut aad = tagged_aad(RECORD_AAD, profile);
    aad.extend_from_slice(row);
    aad.extend_from_slice(conversation);
    aad
}
fn digest(ciphertext: &[u8], time: &[u8]) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update((ciphertext.len() as u64).to_le_bytes());
    h.update(ciphertext);
    h.update(time);
    h.finalize().into()
}
pub(super) fn seal_record(
    key: &[u8; KEY_LEN],
    profile: &[u8; 16],
    row: &[u8; 32],
    conversation: &[u8; 32],
    ciphertext: &[u8],
    time: &[u8],
) -> Result<Vec<u8>, StorageError> {
    Ok(encrypt_bytes(
        key,
        &digest(ciphertext, time),
        &record_aad(profile, row, conversation),
    )?)
}
pub(super) fn verify_record(
    key: &[u8; KEY_LEN],
    profile: &[u8; 16],
    row: &[u8; 32],
    conversation: &[u8; 32],
    ciphertext: &[u8],
    time: &[u8],
    auth: &[u8],
) -> Result<(), StorageError> {
    let value = decrypt_bytes(key, auth, &record_aad(profile, row, conversation))?;
    if value.as_slice() != digest(ciphertext, time).as_slice() {
        return Err(StorageError::AuthenticationFailed);
    }
    Ok(())
}
fn seal_expiry(
    key: &[u8; KEY_LEN],
    profile: &[u8; 16],
    expiry: i64,
) -> Result<Vec<u8>, StorageError> {
    Ok(encrypt_bytes(
        key,
        &expiry.to_le_bytes(),
        &tagged_aad(EXPIRY_AAD, profile),
    )?)
}
impl Session {
    pub(super) fn migrate_record_integrity(
        &mut self,
        new_expiry: Option<i64>,
    ) -> Result<(), StorageError> {
        let key = self.subkeys.derive(Purpose::Db);
        let profile = self.profile_id;
        let tx = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        let version: i64 = tx.query_row("SELECT MAX(version) FROM migrations", [], |r| r.get(0))?;
        if (15..=17).contains(&version) {
            tx.commit()?;
            return Ok(());
        }
        if version != 14 {
            return Err(StorageError::InvalidProfile(
                "unsupported record integrity migration".to_owned(),
            ));
        }
        let legacy: i64 = tx.query_row("SELECT expires_at FROM profile WHERE id=1", [], |r| {
            r.get(0)
        })?;
        let policy = new_expiry.unwrap_or(if legacy == 0 { 0 } else { LEGACY_UNCONFIRMED });
        tx.execute_batch(MIGRATION_START)?;
        {
            let mut source = tx.prepare("SELECT rowid,message_bi,conversation_bi,ciphertext,encrypted_inserted_at FROM messages_v14 ORDER BY rowid")?;
            let mut rows = source.query([])?;
            let mut target = tx.prepare("INSERT INTO messages(rowid,message_bi,conversation_bi,ciphertext,encrypted_inserted_at,record_auth) VALUES (?1,?2,?3,?4,?5,?6)")?;
            while let Some(row) = rows.next()? {
                let rowid: i64 = row.get(0)?;
                let id = fixed::<32>(&row.get::<_, Vec<u8>>(1)?, "message blind index")?;
                let conversation =
                    fixed::<32>(&row.get::<_, Vec<u8>>(2)?, "conversation blind index")?;
                let ciphertext: Vec<u8> = row.get(3)?;
                let time: Vec<u8> = row.get(4)?;
                // Authenticate the old timestamp before binding it to the ciphertext.
                super::metadata::open_time(
                    &key,
                    &profile,
                    super::metadata::MESSAGE_TIME,
                    &id,
                    Some(&conversation),
                    &time,
                )?;
                let auth = seal_record(&key, &profile, &id, &conversation, &ciphertext, &time)?;
                target.execute(params![
                    rowid,
                    id.to_vec(),
                    conversation.to_vec(),
                    ciphertext,
                    time,
                    auth
                ])?;
            }
        }
        tx.execute(
            "INSERT INTO authenticated_expiry(id,policy) VALUES (1,?1)",
            params![seal_expiry(&key, &profile, policy)?],
        )?;
        let integrity: String =
            tx.query_row("PRAGMA integrity_check(messages)", [], |r| r.get(0))?;
        if integrity != "ok" {
            return Err(StorageError::InvalidProfile(
                "record integrity migration failed".to_owned(),
            ));
        }
        tx.execute_batch(MIGRATION_FINISH)?;
        tx.commit()?;
        let _ = self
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
    fn authenticated_expiry_value(&self) -> Result<i64, StorageError> {
        let policy: Vec<u8> = self.conn.query_row(
            "SELECT policy FROM authenticated_expiry WHERE id=1",
            [],
            |r| r.get(0),
        )?;
        let plain = decrypt_bytes(
            &self.subkeys.derive(Purpose::Db),
            &policy,
            &tagged_aad(EXPIRY_AAD, &self.profile_id),
        )?;
        let value = i64::from_le_bytes(fixed::<8>(&plain, "expiry policy")?);
        if value < LEGACY_UNCONFIRMED {
            return Err(StorageError::AuthenticationFailed);
        }
        Ok(value)
    }
    pub fn expiry_requires_confirmation(&self) -> Result<bool, StorageError> {
        Ok(self.authenticated_expiry_value()? == LEGACY_UNCONFIRMED)
    }
    pub(super) fn verified_expiry(&self) -> Result<i64, StorageError> {
        Ok(self.authenticated_expiry_value()?.max(0))
    }
    pub(super) fn write_verified_expiry(&self, value: i64) -> Result<(), StorageError> {
        // Do not overwrite a missing or corrupted policy silently.
        self.authenticated_expiry_value()?;
        let n = self.conn.execute(
            "UPDATE authenticated_expiry SET policy=?1 WHERE id=1",
            params![seal_expiry(
                &self.subkeys.derive(Purpose::Db),
                &self.profile_id,
                value
            )?],
        )?;
        if n != 1 {
            return Err(StorageError::AuthenticationFailed);
        }
        Ok(())
    }
}
