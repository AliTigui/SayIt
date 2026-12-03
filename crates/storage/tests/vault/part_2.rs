#[test]
fn mls_state_round_trips_as_ciphertext_and_explicit_delete_removes_it() {
    let directory = tempfile::tempdir().expect("temp dir");
    let vault = Vault::open(directory.path()).expect("open vault");
    let identity = Identity::generate().expect("identity");
    let private_key = identity.export_keypair_bytes();
    let group = [7u8; 16];

    {
        let mut session = vault.create(USERNAME, PASSWORD, &identity).expect("create");
        session
            .store_mls_state(
                &group,
                "tree",
                b"group-node",
                3,
                MLS_STATE_SENTINEL.as_bytes(),
            )
            .expect("store tree");
        session
            .store_mls_state(&group, "secrets", b"epoch-3", 3, b"MLS_SECRET_42")
            .expect("store secrets");
        assert_eq!(
            session
                .load_mls_state(&group, "tree", b"group-node")
                .expect("load tree")
                .as_deref()
                .map(|value| value.as_slice()),
            Some(MLS_STATE_SENTINEL.as_bytes())
        );
        assert_eq!(session.mls_group_ids().expect("group ids"), vec![group]);
        assert_eq!(
            session
                .load_mls_state_group(&group)
                .expect("load group")
                .len(),
            2
        );

        let replaced = [8u8; 16];
        session
            .store_mls_state(&replaced, "tree", b"node", 5, b"MLS_EPOCH_5")
            .expect("store newer epoch");
        session
            .store_mls_state(&replaced, "tree", b"node", 2, b"MLS_EPOCH_2")
            .expect("replace with older epoch");
    }

    assert_no_plaintext(directory.path(), &private_key);

    {
        let session = vault.unlock(PASSWORD).expect("unlock");
        session.verify_mls_state().expect("verified on unlock");
        assert_eq!(
            session
                .load_mls_state(&group, "secrets", b"epoch-3")
                .expect("load secrets")
                .as_deref()
                .map(|value| value.as_slice()),
            Some(b"MLS_SECRET_42".as_slice())
        );
        assert!(
            session
                .load_mls_state(&group, "missing", b"none")
                .expect("missing entry")
                .is_none()
        );
        assert_eq!(
            session
                .load_mls_state(&[8u8; 16], "tree", b"node")
                .expect("load replaced state")
                .as_deref()
                .map(|value| value.as_slice()),
            Some(b"MLS_EPOCH_2".as_slice())
        );
    }

    {
        let mut session = vault.unlock(PASSWORD).expect("unlock again");
        session
            .delete_mls_state_group(&group)
            .expect("delete group");
        session
            .delete_mls_state_group(&[8u8; 16])
            .expect("delete replaced group");
        session.verify_mls_state().expect("empty state verifies");
        assert!(session.mls_group_ids().expect("no groups").is_empty());
    }

    let reopened = vault.unlock(PASSWORD).expect("unlock after delete");
    assert!(reopened.mls_group_ids().expect("no groups").is_empty());
}

#[test]
fn tampered_mls_state_is_rejected_on_unlock() {
    let directory = tempfile::tempdir().expect("temp dir");
    let identity = Identity::generate().expect("identity");
    let vault = Vault::open(directory.path()).expect("open vault");

    let mut session = vault.create(USERNAME, PASSWORD, &identity).expect("create");
    session
        .store_mls_state(
            &[11u8; 16],
            "tree",
            b"node",
            1,
            MLS_STATE_SENTINEL.as_bytes(),
        )
        .expect("store");
    drop(session);

    let conn = rusqlite::Connection::open(vault.database_path()).expect("open database");
    conn.execute(
        "UPDATE mls_state SET ciphertext = ?1",
        rusqlite::params![vec![0u8; 40]],
    )
    .expect("tamper ciphertext");
    drop(conn);

    assert!(vault.unlock(PASSWORD).is_err());
}

#[test]
fn mls_state_from_another_profile_cannot_be_restored() {
    let directory_a = tempfile::tempdir().expect("temp dir a");
    let directory_b = tempfile::tempdir().expect("temp dir b");
    let identity_a = Identity::generate().expect("identity a");
    let identity_b = Identity::generate().expect("identity b");
    let vault_a = Vault::open(directory_a.path()).expect("vault a");
    let vault_b = Vault::open(directory_b.path()).expect("vault b");
    let mut session_a = vault_a
        .create(USERNAME, PASSWORD, &identity_a)
        .expect("create a");
    let mut session_b = vault_b
        .create(USERNAME, PASSWORD, &identity_b)
        .expect("create b");
    let group_id = [13u8; 16];
    session_a
        .store_mls_state(&group_id, "tree", b"node", 1, MLS_STATE_SENTINEL.as_bytes())
        .expect("store in profile a");
    session_b
        .store_mls_state(&group_id, "tree", b"node", 1, b"other-profile-state")
        .expect("store in profile b");
    drop(session_a);
    drop(session_b);

    let source = rusqlite::Connection::open(vault_a.database_path()).expect("open source database");
    let ciphertext: Vec<u8> = source
        .query_row("SELECT ciphertext FROM mls_state LIMIT 1", [], |row| {
            row.get(0)
        })
        .expect("read source ciphertext");
    drop(source);
    let target = rusqlite::Connection::open(vault_b.database_path()).expect("open target database");
    target
        .execute(
            "UPDATE mls_state SET ciphertext = ?1",
            rusqlite::params![ciphertext],
        )
        .expect("copy ciphertext from another profile");
    drop(target);

    assert!(
        vault_b.unlock(PASSWORD).is_err(),
        "another profile's MLS state must fail closed"
    );
}

#[test]
fn password_change_keeps_encrypted_mls_state_readable() {
    let directory = tempfile::tempdir().expect("temp dir");
    let identity = Identity::generate().expect("identity");
    let vault = Vault::open(directory.path()).expect("open vault");
    let group = [13u8; 16];

    {
        let mut session = vault.create(USERNAME, PASSWORD, &identity).expect("create");
        session
            .store_mls_state(&group, "policy", b"channel", 2, b"MLS_POLICY_77")
            .expect("store");
        session
            .change_password(PASSWORD, "NEW_SENTINEL_PASSWORD_12")
            .expect("change password");
    }

    let reopened = vault
        .unlock("NEW_SENTINEL_PASSWORD_12")
        .expect("unlock with new password");
    assert_eq!(
        reopened
            .load_mls_state(&group, "policy", b"channel")
            .expect("load")
            .as_deref()
            .map(|value| value.as_slice()),
        Some(b"MLS_POLICY_77".as_slice())
    );
}

#[test]
fn mls_state_rejects_oversized_and_empty_values() {
    let directory = tempfile::tempdir().expect("temp dir");
    let identity = Identity::generate().expect("identity");
    let vault = Vault::open(directory.path()).expect("open vault");
    let mut session = vault.create(USERNAME, PASSWORD, &identity).expect("create");

    assert!(
        session
            .store_mls_state(&[15u8; 16], "tree", b"node", 1, &[])
            .is_err()
    );
    assert!(
        session
            .store_mls_state(
                &[15u8; 16],
                "tree",
                b"node",
                1,
                &vec![7u8; p2p_storage::MAX_MLS_STATE_BYTES + 1],
            )
            .is_err()
    );
    assert!(
        session
            .store_mls_state(&[15u8; 16], &"x".repeat(65), b"node", 1, b"value",)
            .is_err()
    );
}

#[test]
fn restoring_database_before_mls_write_is_detected_by_anchor() {
    let directory = tempfile::tempdir().expect("temp dir");
    let identity = Identity::generate().expect("identity");
    let vault = Vault::open(directory.path()).expect("open vault");

    {
        let session = vault.create(USERNAME, PASSWORD, &identity).expect("create");
        drop(session);
    }
    let empty_snapshot = database_snapshot(directory.path());

    {
        let mut session = vault.unlock(PASSWORD).expect("unlock");
        session
            .store_mls_state(&[21u8; 16], "tree", b"node", 1, b"MLS_ANCHOR_WRITE_21")
            .expect("store MLS state");
    }

    restore_database_snapshot(&empty_snapshot);
    assert!(matches!(
        vault.unlock(PASSWORD),
        Err(StorageError::RollbackDetected)
    ));
}

#[test]
fn restoring_database_before_mls_deletion_is_detected_by_anchor() {
    let directory = tempfile::tempdir().expect("temp dir");
    let identity = Identity::generate().expect("identity");
    let vault = Vault::open(directory.path()).expect("open vault");
    let group = [22u8; 16];

    {
        let mut session = vault.create(USERNAME, PASSWORD, &identity).expect("create");
        session
            .store_mls_state(&group, "tree", b"node", 1, b"MLS_ANCHOR_DELETE_22")
            .expect("store MLS state");
    }
    let populated_snapshot = database_snapshot(directory.path());

    {
        let mut session = vault.unlock(PASSWORD).expect("unlock");
        session
            .delete_mls_state_group(&group)
            .expect("delete MLS group");
    }

    restore_database_snapshot(&populated_snapshot);
    assert!(matches!(
        vault.unlock(PASSWORD),
        Err(StorageError::RollbackDetected)
    ));
}

#[test]
fn control_log_and_mls_state_share_one_anchor() {
    let directory = tempfile::tempdir().expect("temp dir");
    let identity = Identity::generate().expect("identity");
    let vault = Vault::open(directory.path()).expect("open vault");
    let group = [24u8; 16];

    {
        let mut session = vault.create(USERNAME, PASSWORD, &identity).expect("create");
        assert_eq!(
            session
                .record_control_frame(b"12D3KooWMLSANCHOR", &[4u8; 32], false)
                .expect("record control frame"),
            ControlRecordOutcome::Appended(1)
        );
        session
            .store_mls_state(&group, "tree", b"node", 3, b"MLS_ANCHOR_SHARED_24")
            .expect("store MLS state");
    }

    let reopened = vault.unlock(PASSWORD).expect("unlock");
    assert_eq!(
        reopened
            .control_log_state()
            .expect("control state")
            .sequence,
        1
    );
    assert_eq!(
        reopened
            .load_mls_state(&group, "tree", b"node")
            .expect("load MLS state")
            .as_deref()
            .map(|value| value.as_slice()),
        Some(b"MLS_ANCHOR_SHARED_24".as_slice())
    );
    reopened.verify_control_log().expect("verify control log");
    reopened.verify_mls_state().expect("verify MLS state");
    assert_no_plaintext(directory.path(), &identity.export_keypair_bytes());
}

#[test]
fn restoring_whole_vault_including_anchor_is_not_detected() {
    let directory = tempfile::tempdir().expect("temp dir");
    let backup = tempfile::tempdir().expect("backup dir");
    let identity = Identity::generate().expect("identity");
    let vault = Vault::open(directory.path()).expect("open vault");
    let group = [25u8; 16];

    {
        let mut session = vault.create(USERNAME, PASSWORD, &identity).expect("create");
        session
            .store_mls_state(&group, "tree", b"node", 1, b"MLS_ANCHOR_WHOLE_VAULT_25")
            .expect("store MLS state");
    }

    for entry in fs::read_dir(directory.path())
        .expect("read vault dir")
        .flatten()
    {
        let path = entry.path();
        if path.is_file() {
            fs::copy(&path, backup.path().join(entry.file_name())).expect("back up file");
        }
    }

    {
        let mut session = vault.unlock(PASSWORD).expect("unlock");
        session
            .delete_mls_state_group(&group)
            .expect("delete MLS group");
    }

    for entry in fs::read_dir(directory.path())
        .expect("read vault dir")
        .flatten()
    {
        let path = entry.path();
        if path.is_file() {
            fs::remove_file(path).expect("remove current file");
        }
    }
    for entry in fs::read_dir(backup.path())
        .expect("read backup dir")
        .flatten()
    {
        let path = entry.path();
        if path.is_file() {
            fs::copy(&path, directory.path().join(entry.file_name())).expect("restore file");
        }
    }

    let reopened = vault
        .unlock(PASSWORD)
        .expect("whole-vault-plus-anchor restore is not locally detectable");
    assert_eq!(
        reopened
            .load_mls_state(&group, "tree", b"node")
            .expect("load restored MLS state")
            .as_deref()
            .map(|value| value.as_slice()),
        Some(b"MLS_ANCHOR_WHOLE_VAULT_25".as_slice())
    );
}

/// Every label implemented by the vault-backed OpenMLS `StorageProvider`.
const MLS_PROVIDER_LABELS: &[&str] = &[
    "MlsGroupJoinConfig",
    "OwnLeafNodes",
    "GroupState",
    "QueuedProposal",
    "ProposalQueueRefs",
    "OwnLeafNodeIndex",
    "EpochSecrets",
    "ResumptionPsk",
    "MessageSecrets",
    "Tree",
    "GroupContext",
    "InterimTranscriptHash",
    "ConfirmationTag",
    "SignatureKeyPair",
    "EncryptionKeyPair",
    "EpochKeyPairs",
    "KeyPackage",
    "Psk",
];

type MlsStateRow = (Vec<u8>, Vec<u8>, i64, Vec<u8>, Vec<u8>);

type MlsGroupRow = (Vec<u8>, Vec<u8>, i64, Vec<u8>);

fn mls_state_rows(conn: &rusqlite::Connection) -> Vec<MlsStateRow> {
    let mut statement = conn
        .prepare(
            "SELECT group_bi, entity_bi, epoch, ciphertext, chain_hash
             FROM mls_state ORDER BY group_bi, entity_bi",
        )
        .expect("prepare MLS state snapshot");
    statement
        .query_map([], |row| {
            Ok((
                row.get(0)?,
                row.get(1)?,
                row.get(2)?,
                row.get(3)?,
                row.get(4)?,
            ))
        })
        .expect("query MLS state snapshot")
        .collect::<Result<Vec<_>, _>>()
        .expect("read MLS state snapshot")
}

fn restore_mls_state_rows(conn: &rusqlite::Connection, rows: &[MlsStateRow]) {
    for (group_bi, entity_bi, epoch, ciphertext, chain_hash) in rows {
        conn.execute(
            "UPDATE mls_state SET group_bi = ?1, epoch = ?2, ciphertext = ?3, chain_hash = ?4
             WHERE entity_bi = ?5",
            rusqlite::params![group_bi, epoch, ciphertext, chain_hash, entity_bi],
        )
        .expect("restore MLS state row");
    }
}

fn mls_group_rows(conn: &rusqlite::Connection) -> Vec<MlsGroupRow> {
    let mut statement = conn
        .prepare("SELECT group_bi, ciphertext, epoch, chain FROM mls_groups ORDER BY group_bi")
        .expect("prepare MLS group snapshot");
    statement
        .query_map([], |row| {
            Ok((row.get(0)?, row.get(1)?, row.get(2)?, row.get(3)?))
        })
        .expect("query MLS group snapshot")
        .collect::<Result<Vec<_>, _>>()
        .expect("read MLS group snapshot")
}

fn restore_mls_group_rows(conn: &rusqlite::Connection, rows: &[MlsGroupRow]) {
    for (group_bi, ciphertext, epoch, chain) in rows {
        conn.execute(
            "UPDATE mls_groups SET ciphertext = ?1, epoch = ?2, chain = ?3 WHERE group_bi = ?4",
            rusqlite::params![ciphertext, epoch, chain, group_bi],
        )
        .expect("restore MLS group row");
    }
}

#[test]
fn every_mls_provider_entity_class_ciphertext_is_authenticated() {
    let directory = tempfile::tempdir().expect("temp dir");
    let identity = Identity::generate().expect("identity");
    let vault = Vault::open(directory.path()).expect("vault");
    let group = [71u8; 16];
    let mut session = vault
        .create(USERNAME, PASSWORD, &identity)
        .expect("create vault");
    for (index, label) in MLS_PROVIDER_LABELS.iter().enumerate() {
        session
            .store_mls_state(
                &group,
                label,
                label.as_bytes(),
                1,
                format!("{label}-sentinel-{index}").as_bytes(),
            )
            .expect("store provider class");
    }

    let conn = rusqlite::Connection::open(vault.database_path()).expect("open database");
    let rows = mls_state_rows(&conn);
    assert_eq!(
        rows.len(),
        MLS_PROVIDER_LABELS.len(),
        "each provider class must produce one authenticated row"
    );
    for (index, (_, _, _, ciphertext, _)) in rows.iter().enumerate() {
        let mut tampered = ciphertext.clone();
        tampered[0] ^= 1;
        conn.execute(
            "UPDATE mls_state SET ciphertext = ?1 WHERE entity_bi = ?2",
            rusqlite::params![tampered, &rows[index].1],
        )
        .expect("tamper provider class ciphertext");
        assert!(
            session.verify_mls_state().is_err(),
            "provider class {} must fail closed when its ciphertext is tampered",
            MLS_PROVIDER_LABELS[index]
        );
        conn.execute(
            "UPDATE mls_state SET ciphertext = ?1 WHERE entity_bi = ?2",
            rusqlite::params![ciphertext, &rows[index].1],
        )
        .expect("restore provider class ciphertext");
        session.verify_mls_state().expect("restored provider class");
    }
}

#[test]
fn mls_state_aad_blind_indexes_and_chain_links_are_authenticated() {
    let directory = tempfile::tempdir().expect("temp dir");
    let identity = Identity::generate().expect("identity");
    let vault = Vault::open(directory.path()).expect("vault");
    let group_a = [72u8; 16];
    let group_b = [73u8; 16];
    let mut session = vault
        .create(USERNAME, PASSWORD, &identity)
        .expect("create vault");
    for group in [group_a, group_b] {
        session
            .store_mls_state(&group, "tree", b"node", 4, b"AAD_SENTINEL")
            .expect("store state");
    }
    let conn = conn_for(&vault);
    let state = mls_state_rows(&conn);
    let groups = mls_group_rows(&conn);

    // Authenticated epoch column: changing it changes the AEAD AAD.
    let mut epoch_state = state.clone();
    epoch_state[0].2 += 1;
    restore_mls_state_rows(&conn, &epoch_state);
    assert!(
        session.verify_mls_state().is_err(),
        "epoch AAD must be bound"
    );
    restore_mls_state_rows(&conn, &state);
    session.verify_mls_state().expect("epoch restored");

    // Entity blind index: swapping two indexes breaks both record AAD and the
    // authenticated label/key binding inside each record.
    let temporary_index = [0xffu8; 32].to_vec();
    conn.execute(
        "UPDATE mls_state SET entity_bi = ?1 WHERE entity_bi = ?2",
        rusqlite::params![temporary_index, &state[0].1],
    )
    .expect("move first entity index aside");
    conn.execute(
        "UPDATE mls_state SET entity_bi = ?1 WHERE entity_bi = ?2",
        rusqlite::params![&state[0].1, &state[1].1],
    )
    .expect("move second entity index");
    conn.execute(
        "UPDATE mls_state SET entity_bi = ?1 WHERE entity_bi = ?2",
        rusqlite::params![&state[1].1, temporary_index],
    )
    .expect("restore first entity index to the other slot");
    assert!(
        session.verify_mls_state().is_err(),
        "entity blind indexes must be bound"
    );
    restore_mls_state_rows(&conn, &state);
    session.verify_mls_state().expect("indexes restored");

    // Ciphertext cannot move between authenticated entity slots.
    let mut swapped = state.clone();
    swapped[0].3 = state[1].3.clone();
    restore_mls_state_rows(&conn, &swapped);
    assert!(
        session.verify_mls_state().is_err(),
        "entity AAD must bind ciphertext to its index"
    );
    restore_mls_state_rows(&conn, &state);
    session.verify_mls_state().expect("ciphertext restored");

    // Per-row chain link.
    let mut broken_row_chain = state.clone();
    broken_row_chain[0].4[0] ^= 1;
    restore_mls_state_rows(&conn, &broken_row_chain);
    assert!(
        session.verify_mls_state().is_err(),
        "row chain link must be authenticated"
    );
    restore_mls_state_rows(&conn, &state);
    session.verify_mls_state().expect("row chain restored");

    // Per-group chain high-water mark.
    let mut broken_group_chain = groups.clone();
    broken_group_chain[0].3[0] ^= 1;
    restore_mls_group_rows(&conn, &broken_group_chain);
    assert!(
        session.verify_mls_state().is_err(),
        "group chain link must be authenticated"
    );
    restore_mls_group_rows(&conn, &groups);
    session.verify_mls_state().expect("group chain restored");

    // Group ciphertext cannot move between blind indexes.
    let mut swapped_groups = groups.clone();
    swapped_groups[0].1 = groups[1].1.clone();
    restore_mls_group_rows(&conn, &swapped_groups);
    assert!(
        session.verify_mls_state().is_err(),
        "group AAD must bind ciphertext to its blind index"
    );
    restore_mls_group_rows(&conn, &groups);
    session
        .verify_mls_state()
        .expect("group ciphertext restored");
}

fn conn_for(vault: &Vault) -> rusqlite::Connection {
    rusqlite::Connection::open(vault.database_path()).expect("open database")
}

#[test]
fn every_mls_provider_entity_class_rejects_bounds_violations() {
    let directory = tempfile::tempdir().expect("temp dir");
    let identity = Identity::generate().expect("identity");
    let vault = Vault::open(directory.path()).expect("vault");
    let mut session = vault
        .create(USERNAME, PASSWORD, &identity)
        .expect("create vault");
    let group = [74u8; 16];
    let oversized_key = vec![9u8; 257];
    let oversized_value = vec![9u8; p2p_storage::MAX_MLS_STATE_BYTES + 1];

    for label in MLS_PROVIDER_LABELS {
        assert!(
            session
                .store_mls_state(&group, label, &oversized_key, 1, b"value")
                .is_err(),
            "{label} must reject an oversized entity key"
        );
        assert!(
            session
                .store_mls_state(&group, label, label.as_bytes(), 1, &oversized_value)
                .is_err(),
            "{label} must reject an oversized value"
        );
    }
    assert!(session.mls_group_ids().expect("no rows").is_empty());
}

#[test]
fn every_byte_of_mls_state_ciphertext_and_chain_is_bound() {
    let directory = tempfile::tempdir().expect("temp dir");
    let identity = Identity::generate().expect("identity");
    let vault = Vault::open(directory.path()).expect("vault");
    let group = [75u8; 16];
    let mut session = vault
        .create(USERNAME, PASSWORD, &identity)
        .expect("create vault");
    session
        .store_mls_state(&group, "tree", b"node", 6, b"BYTEWISE_SENTINEL")
        .expect("store state");
    let conn = conn_for(&vault);
    let state = mls_state_rows(&conn);
    assert_eq!(state.len(), 1);

    let original = state[0].clone();
    for offset in 0..original.3.len() {
        let mut mutated = state.clone();
        mutated[0].3[offset] ^= 1;
        restore_mls_state_rows(&conn, &mutated);
        assert!(
            session.verify_mls_state().is_err(),
            "ciphertext byte {offset} must be authenticated"
        );
        restore_mls_state_rows(&conn, &state);
        session.verify_mls_state().expect("ciphertext restored");
    }
    for offset in 0..original.4.len() {
        let mut mutated = state.clone();
        mutated[0].4[offset] ^= 1;
        restore_mls_state_rows(&conn, &mutated);
        assert!(
            session.verify_mls_state().is_err(),
            "chain byte {offset} must be authenticated"
        );
        restore_mls_state_rows(&conn, &state);
        session.verify_mls_state().expect("chain restored");
    }
}

const TRUST_CONTACT_SENTINEL: &str = "SENTINEL_TRUSTED_CONTACT_42";

#[test]
fn trusted_contact_records_are_encrypted_bound_and_survive_restart() {
    let directory = tempfile::tempdir().expect("temp dir");
    let vault = Vault::open(directory.path()).expect("open vault");
    let local = Identity::generate().expect("local identity");
    let session = vault
        .create("trust_user", "trust_password", &local)
        .expect("create vault");
    let peer = Identity::generate().expect("contact identity");
    let mut record = p2p_identity::TrustedContactRecord::new_unverified(
        peer.peer_id(),
        peer.public_key_bytes(),
        Some(TRUST_CONTACT_SENTINEL.to_owned()),
    )
    .expect("contact record");

    session
        .store_trusted_contact(&record)
        .expect("store contact");
    let loaded = session
        .trusted_contact(&peer.peer_id())
        .expect("read contact")
        .expect("contact exists");
    assert_eq!(loaded, record);
    assert_eq!(session.trusted_contacts().expect("list").len(), 1);

    record.mark_compromised();
    session
        .store_trusted_contact(&record)
        .expect("update contact");
    let reopened = Vault::open(directory.path())
        .expect("reopen")
        .unlock("trust_password")
        .expect("unlock");
    let persisted = reopened
        .trusted_contact(&peer.peer_id())
        .expect("read persisted")
        .expect("persisted contact");
    assert_eq!(
        persisted.state(),
        p2p_identity::ContactTrustState::Compromised
    );

    let database = fs::read(directory.path().join("profile.db")).expect("read database bytes");
    assert!(
        !contains(&database, TRUST_CONTACT_SENTINEL.as_bytes()),
        "contact display name must not appear in plaintext"
    );
    drop(session);
    drop(reopened);
}

#[test]
fn onion_route_state_round_trips_through_the_encrypted_vault() {
    let directory = tempfile::tempdir().expect("temp dir");
    let local = Identity::generate().expect("local identity");
    let contact = Identity::generate().expect("contact identity");
    let now = p2p_identity::unix_time_seconds();
    let vault = Vault::open(directory.path()).expect("open vault");
    let binding = contact
        .sign_onion_binding([7u8; 32], now)
        .expect("onion binding");
    let mut route = p2p_identity::ContactOnionRoute::from_binding(
        &binding,
        &contact.pq_proof_bytes(),
        &contact.peer_id(),
        now,
    )
    .expect("contact route");
    let rotation = contact
        .plan_onion_rotation([7u8; 32], [9u8; 32], 2, now)
        .expect("rotation proof");
    route
        .propose_rotation(&rotation, &contact.pq_proof_bytes(), now)
        .expect("propose");
    route
        .activate_proposed(&contact.pq_proof_bytes(), now)
        .expect("activate");

    let mut local_rotation =
        p2p_identity::LocalOnionRotation::new([7u8; 32], now).expect("local rotation");
    local_rotation
        .propose(&local, [9u8; 32], now)
        .expect("local proposal");
    local_rotation
        .activate(&local.peer_id(), &local.pq_proof_bytes(), now)
        .expect("local activation");
    local_rotation.retire(now).expect("local retirement");

    {
        let session = vault
            .create("route_user", "route_password", &local)
            .expect("create vault");
        session
            .store_contact_onion_route(&route)
            .expect("store route");
        session
            .store_local_onion_rotation(&local_rotation)
            .expect("store local rotation");
    }
    let session = vault.unlock("route_password").expect("unlock");
    let restored_route = session
        .contact_onion_route(&contact.peer_id())
        .expect("read route")
        .expect("route exists");
    assert_eq!(restored_route, route);
    assert_eq!(restored_route.dial_hsid(), Some([9u8; 32]));
    assert_eq!(restored_route.generation(), 2);
    let restored_local = session
        .local_onion_rotation()
        .expect("read local rotation")
        .expect("local rotation exists");
    assert_eq!(restored_local, local_rotation);
    assert_eq!(restored_local.dial_hsid(), None);
    assert_eq!(
        restored_local.state(),
        p2p_identity::LocalOnionRotationState::Retired
    );
    assert_eq!(
        session.contact_onion_routes().expect("read routes").len(),
        1
    );

    let database = fs::read(directory.path().join("profile.db")).expect("database bytes");
    assert!(!contains(&database, b"route_user"));
    assert!(!contains(&database, b"route_password"));
}

#[test]
fn trusted_contact_store_enforces_record_cap() {
    let directory = tempfile::tempdir().expect("temp dir");
    let local = Identity::generate().expect("local identity");
    let vault = Vault::open(directory.path()).expect("open vault");
    let session = vault
        .create("cap_user", "cap_password", &local)
        .expect("create vault");
    // Insert opaque rows directly: the cap is a structural SQLite constraint
    // check, independent of how each encrypted record was produced.
    let conn = conn_for(&vault);
    for index in 0..p2p_storage::MAX_TRUSTED_CONTACTS {
        let blind_index = format!("cap-row-{index}").into_bytes();
        conn.execute(
            "INSERT INTO trusted_contacts (blind_index, ciphertext, encrypted_updated_at)
             VALUES (?1, ?2, zeroblob(48))",
            rusqlite::params![blind_index, vec![0u8; 1]],
        )
        .expect("insert cap row");
    }
    let extra = Identity::generate().expect("extra peer");
    let record = p2p_identity::TrustedContactRecord::new_unverified(
        extra.peer_id(),
        extra.public_key_bytes(),
        None,
    )
    .expect("record");
    assert!(matches!(
        session.store_trusted_contact(&record),
        Err(StorageError::TrustedContactFull)
    ));
}
