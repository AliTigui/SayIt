//! Integration tests for V13 -> V14 migration and encrypted insertion times.
use p2p_identity::Identity;
use p2p_storage::{StorageError, Vault};
use rusqlite::Connection;
use sha2::{Digest, Sha256};

const PASSWORD: &str = "metadata-test-password";
const CONVERSATION: [u8; 16] = [3; 16];
const ATTACHMENT_TIME: i64 = 1_600_000_123;

// Test-only reconstruction of the old schema using valid encrypted payloads
// produced by the current vault. The old timestamps are synthetic fixtures.
fn legacy_fixture(conn: &Connection) {
    conn.execute_batch(include_str!("fixtures/v17_to_v16.sql"))
        .unwrap();
    conn.execute_batch(
        "BEGIN IMMEDIATE;
         DROP INDEX messages_by_conversation;
         ALTER TABLE messages RENAME TO messages_v14;
         ALTER TABLE attachments RENAME TO attachments_v14;
         CREATE TABLE messages (message_bi BLOB PRIMARY KEY, conversation_bi BLOB NOT NULL,
           ciphertext BLOB NOT NULL, inserted_at INTEGER NOT NULL);
         CREATE INDEX messages_by_conversation ON messages(conversation_bi, inserted_at);
         CREATE TABLE attachments (attachment_bi BLOB PRIMARY KEY, wrapped_key BLOB NOT NULL,
           encrypted_metadata BLOB NOT NULL, inserted_at INTEGER NOT NULL);
         INSERT INTO messages SELECT message_bi, conversation_bi, ciphertext,
           CASE rowid WHEN 1 THEN 200 ELSE 100 END FROM messages_v14 ORDER BY rowid;
         INSERT INTO attachments SELECT attachment_bi, wrapped_key, encrypted_metadata,
           1600000123 FROM attachments_v14 ORDER BY rowid;
         DROP TABLE messages_v14;
         DROP TABLE attachments_v14;
         DROP TABLE authenticated_expiry;
         DROP TABLE pairwise_enrollment;
         DELETE FROM migrations WHERE version >= 14;
         COMMIT;",
    )
    .unwrap();
}

fn version(conn: &Connection) -> i64 {
    conn.query_row("SELECT MAX(version) FROM migrations", [], |r| r.get(0))
        .unwrap()
}

#[test]
fn private_metadata_migration_preserves_payloads_order_and_exact_attachment_time() {
    let dir = tempfile::tempdir().unwrap();
    let vault = Vault::open(dir.path()).unwrap();
    let identity = Identity::generate().unwrap();
    let session = vault.create("metadata", PASSWORD, &identity).unwrap();
    for (id, data) in [
        (1u8, b"first".as_slice()),
        (2, b"second".as_slice()),
        (3, b"third".as_slice()),
    ] {
        session
            .store_message(&CONVERSATION, &[id; 16], data)
            .unwrap();
    }
    let payload = b"attachment data";
    let hash: [u8; 32] = Sha256::digest(payload).into();
    let attachment = session
        .store_attachment("example.txt", payload, hash, Some("TXT"))
        .unwrap();
    drop(session);
    let conn = Connection::open(vault.database_path()).unwrap();
    assert_eq!(version(&conn), 17);
    legacy_fixture(&conn);
    assert_eq!(version(&conn), 13);
    drop(conn);
    assert!(matches!(
        vault.unlock("incorrect"),
        Err(StorageError::AuthenticationFailed)
    ));
    let conn = Connection::open(vault.database_path()).unwrap();
    assert_eq!(version(&conn), 13);
    drop(conn);

    let session = vault.unlock(PASSWORD).unwrap();
    assert_eq!(
        session.messages_for_conversation(&CONVERSATION).unwrap(),
        vec![b"second".to_vec(), b"third".to_vec(), b"first".to_vec()]
    );
    let infos = session.attachment_infos().unwrap();
    assert_eq!(infos[0].inserted_at, ATTACHMENT_TIME);
    assert_eq!(infos[0].id, attachment);
    assert_eq!(
        session.read_attachment(&attachment).unwrap().as_slice(),
        payload
    );
    session
        .store_message(&CONVERSATION, &[2; 16], b"replacement")
        .unwrap();
    assert_eq!(
        session.messages_for_conversation(&CONVERSATION).unwrap()[0],
        b"second".to_vec()
    );
    drop(session);

    // Locked SQL extraction exposes only ciphertext and row structure.
    let conn = Connection::open(vault.database_path()).unwrap();
    assert_eq!(version(&conn), 17);
    for table in ["messages", "attachments"] {
        let sql = format!(
            "SELECT COUNT(*) FROM {table} WHERE typeof(encrypted_inserted_at) != 'blob' OR length(encrypted_inserted_at) != 48"
        );
        assert_eq!(conn.query_row(&sql, [], |r| r.get::<_, i64>(0)).unwrap(), 0);
        assert!(
            conn.execute(
                &format!("UPDATE {table} SET encrypted_inserted_at = 123"),
                []
            )
            .is_err()
        );
        assert!(
            conn.prepare(&format!("SELECT inserted_at FROM {table}"))
                .is_err()
        );
    }
    assert_eq!(
        conn.query_row("PRAGMA integrity_check", [], |r| r.get::<_, String>(0))
            .unwrap(),
        "ok"
    );
    // Copy a valid encrypted time into a different row: same length, invalid AAD.
    conn.execute("UPDATE messages SET encrypted_inserted_at = (SELECT encrypted_inserted_at FROM messages WHERE rowid = 1) WHERE rowid = 2", []).unwrap();
    drop(conn);
    let session = vault.unlock(PASSWORD).unwrap();
    assert!(session.messages_for_conversation(&CONVERSATION).is_err());
}

#[test]
fn private_metadata_migration_rolls_back_on_invalid_legacy_timestamp() {
    let dir = tempfile::tempdir().unwrap();
    let vault = Vault::open(dir.path()).unwrap();
    let identity = Identity::generate().unwrap();
    let session = vault.create("metadata", PASSWORD, &identity).unwrap();
    session
        .store_message(&CONVERSATION, &[1; 16], b"first")
        .unwrap();
    session
        .store_message(&CONVERSATION, &[2; 16], b"second")
        .unwrap();
    drop(session);
    let conn = Connection::open(vault.database_path()).unwrap();
    legacy_fixture(&conn);
    conn.execute(
        "UPDATE messages SET inserted_at = 'invalid' WHERE rowid = 2",
        [],
    )
    .unwrap();
    drop(conn);
    assert!(vault.unlock(PASSWORD).is_err());
    let conn = Connection::open(vault.database_path()).unwrap();
    assert_eq!(version(&conn), 13);
    assert_eq!(
        conn.query_row("SELECT COUNT(*) FROM messages", [], |r| r.get::<_, i64>(0))
            .unwrap(),
        2
    );
    assert_eq!(
        conn.query_row(
            "SELECT inserted_at FROM messages WHERE rowid = 2",
            [],
            |r| r.get::<_, String>(0)
        )
        .unwrap(),
        "invalid"
    );
    assert_eq!(
        conn.query_row(
            "SELECT COUNT(*) FROM sqlite_master WHERE name IN ('messages_v13', 'attachments_v13')",
            [],
            |r| r.get::<_, i64>(0)
        )
        .unwrap(),
        0
    );
    conn.execute("UPDATE messages SET inserted_at = 100 WHERE rowid = 2", [])
        .unwrap();
    drop(conn);
    let session = vault.unlock(PASSWORD).unwrap();
    assert_eq!(
        session.messages_for_conversation(&CONVERSATION).unwrap(),
        vec![b"second".to_vec(), b"first".to_vec()]
    );
}

#[test]
fn v15_rejects_same_conversation_ciphertext_substitution() {
    let dir = tempfile::tempdir().unwrap();
    let vault = Vault::open(dir.path()).unwrap();
    let identity = Identity::generate().unwrap();
    let session = vault.create("metadata", PASSWORD, &identity).unwrap();
    session
        .store_message(&CONVERSATION, &[1; 16], b"first")
        .unwrap();
    session
        .store_message(&CONVERSATION, &[2; 16], b"second")
        .unwrap();
    assert_eq!(
        session
            .messages_for_conversation(&CONVERSATION)
            .unwrap()
            .len(),
        2
    );
    drop(session);
    let conn = Connection::open(vault.database_path()).unwrap();
    conn.execute("UPDATE messages SET ciphertext=(SELECT ciphertext FROM messages WHERE rowid=1) WHERE rowid=2", []).unwrap();
    drop(conn);
    let session = vault.unlock(PASSWORD).unwrap();
    assert!(session.messages_for_conversation(&CONVERSATION).is_err());
}

#[test]
fn v15_plaintext_expiry_tampering_does_not_delete() {
    let dir = tempfile::tempdir().unwrap();
    let vault = Vault::open(dir.path()).unwrap();
    let identity = Identity::generate().unwrap();
    drop(vault.create("metadata", PASSWORD, &identity).unwrap());
    let conn = Connection::open(vault.database_path()).unwrap();
    conn.execute("UPDATE profile SET expires_at=1", []).unwrap();
    drop(conn);
    assert!(matches!(
        vault.unlock("incorrect"),
        Err(StorageError::AuthenticationFailed)
    ));
    let session = vault.unlock(PASSWORD).unwrap();
    assert_eq!(session.expires_at_unix().unwrap(), 0);
    drop(session);
    let conn = Connection::open(vault.database_path()).unwrap();
    conn.execute("UPDATE authenticated_expiry SET policy=zeroblob(48)", [])
        .unwrap();
    drop(conn);
    assert!(vault.unlock(PASSWORD).is_err());
    assert!(vault.exists());
}

#[test]
fn v15_expiry_requires_correct_password_before_wipe() {
    let dir = tempfile::tempdir().unwrap();
    let vault = Vault::open(dir.path()).unwrap();
    let identity = Identity::generate().unwrap();
    drop(
        vault
            .create_with_options("metadata", PASSWORD, &identity, None, 1)
            .unwrap(),
    );
    assert!(matches!(
        vault.unlock("incorrect"),
        Err(StorageError::AuthenticationFailed)
    ));
    assert!(vault.exists());
    assert!(matches!(
        vault.unlock(PASSWORD),
        Err(StorageError::VaultExpired)
    ));
    assert!(!vault.exists());
}

#[test]
fn v15_legacy_nonzero_expiry_needs_explicit_confirmation() {
    let dir = tempfile::tempdir().unwrap();
    let vault = Vault::open(dir.path()).unwrap();
    let identity = Identity::generate().unwrap();
    drop(vault.create("metadata", PASSWORD, &identity).unwrap());
    let conn = Connection::open(vault.database_path()).unwrap();
    legacy_fixture(&conn);
    conn.execute("UPDATE profile SET expires_at=1", []).unwrap();
    drop(conn);
    let session = vault.unlock(PASSWORD).unwrap();
    assert!(session.expiry_requires_confirmation().unwrap());
    assert_eq!(session.expires_at_unix().unwrap(), 0);
    session.set_expires_at_unix(0).unwrap();
    assert!(!session.expiry_requires_confirmation().unwrap());
    drop(session);
    assert!(
        !vault
            .unlock(PASSWORD)
            .unwrap()
            .expiry_requires_confirmation()
            .unwrap()
    );
}

#[test]
fn v17_contact_migration_preserves_records_and_exact_legacy_order() {
    let dir = tempfile::tempdir().unwrap();
    let vault = Vault::open(dir.path()).unwrap();
    let local = Identity::generate().unwrap();
    let first = Identity::generate().unwrap();
    let second = Identity::generate().unwrap();
    let session = vault.create("metadata", PASSWORD, &local).unwrap();
    for contact in [&first, &second] {
        let record = p2p_identity::TrustedContactRecord::new_unverified(
            contact.peer_id(),
            contact.public_key_bytes(),
            None,
        )
        .unwrap();
        session.store_trusted_contact(&record).unwrap();
    }
    drop(session);
    let conn = Connection::open(vault.database_path()).unwrap();
    conn.execute_batch(include_str!("fixtures/v17_to_v16.sql"))
        .unwrap();
    assert_eq!(version(&conn), 16);
    drop(conn);
    assert!(vault.unlock("incorrect").is_err());
    let conn = Connection::open(vault.database_path()).unwrap();
    assert_eq!(version(&conn), 16);
    drop(conn);
    let session = vault.unlock(PASSWORD).unwrap();
    let contacts = session.trusted_contacts().unwrap();
    assert_eq!(
        contacts.iter().map(|r| r.peer()).collect::<Vec<_>>(),
        vec![second.peer_id(), first.peer_id()]
    );
    assert!(session.trusted_contact(&first.peer_id()).unwrap().is_some());
    drop(session);
    let conn = Connection::open(vault.database_path()).unwrap();
    assert_eq!(version(&conn), 17);
    assert!(
        conn.prepare("SELECT state,updated_at FROM trusted_contacts")
            .is_err()
    );
    assert!(conn.prepare("SELECT created_at FROM profile").is_err());
    assert!(
        conn.prepare("SELECT updated_at FROM local_onion_rotation")
            .is_err()
    );
    assert_eq!(
        conn.query_row(
            "SELECT COUNT(*) FROM migrations WHERE applied_at != 0",
            [],
            |r| r.get::<_, i64>(0)
        )
        .unwrap(),
        0
    );
    conn.execute("UPDATE trusted_contacts SET encrypted_updated_at=(SELECT encrypted_updated_at FROM trusted_contacts WHERE rowid=1) WHERE rowid=2", []).unwrap();
    drop(conn);
    let session = vault.unlock(PASSWORD).unwrap();
    assert!(session.trusted_contacts().is_err());
}

#[test]
fn v17_contact_migration_rejects_inconsistent_legacy_trust_state() {
    let dir = tempfile::tempdir().unwrap();
    let vault = Vault::open(dir.path()).unwrap();
    let local = Identity::generate().unwrap();
    let contact = Identity::generate().unwrap();
    let session = vault.create("metadata", PASSWORD, &local).unwrap();
    session
        .store_trusted_contact(
            &p2p_identity::TrustedContactRecord::new_unverified(
                contact.peer_id(),
                contact.public_key_bytes(),
                None,
            )
            .unwrap(),
        )
        .unwrap();
    drop(session);
    let conn = Connection::open(vault.database_path()).unwrap();
    conn.execute_batch(include_str!("fixtures/v17_to_v16.sql"))
        .unwrap();
    conn.execute("UPDATE trusted_contacts SET state=1", [])
        .unwrap();
    drop(conn);
    assert!(vault.unlock(PASSWORD).is_err());
    let conn = Connection::open(vault.database_path()).unwrap();
    assert_eq!(version(&conn), 16);
    assert_eq!(
        conn.query_row("SELECT state FROM trusted_contacts", [], |r| r
            .get::<_, i64>(0))
            .unwrap(),
        1
    );
}
