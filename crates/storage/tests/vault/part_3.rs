#[test]
fn pairwise_identity_records_are_encrypted_bound_and_survive_restart() {
    let directory = tempfile::tempdir().expect("temp dir");
    let vault = Vault::open(directory.path()).expect("open vault");
    let local = Identity::generate().expect("local identity");
    let contact = Identity::generate().expect("contact identity");
    let now = p2p_identity::unix_time_seconds();
    let session = vault
        .create("pairwise_user", "pairwise_password", &local)
        .expect("create vault");
    let record = p2p_identity::PairwiseIdentityRecord::new_random(&local, contact.peer_id(), now)
        .expect("pairwise record");

    session
        .store_pairwise_identity(&record)
        .expect("store pairwise identity");
    let loaded = session
        .pairwise_identity(record.relationship_id())
        .expect("read pairwise identity")
        .expect("pairwise identity exists");
    assert_eq!(loaded.relationship_id(), record.relationship_id());
    assert_eq!(loaded.pairwise_peer(), record.pairwise_peer());
    assert_eq!(loaded.peer(), record.peer());
    assert_eq!(session.pairwise_identities().expect("list").len(), 1);

    let reopened = Vault::open(directory.path())
        .expect("reopen")
        .unlock("pairwise_password")
        .expect("unlock");
    let persisted = reopened
        .pairwise_identity(record.relationship_id())
        .expect("read persisted pairwise identity")
        .expect("persisted pairwise identity");
    assert_eq!(persisted.pairwise_peer(), record.pairwise_peer());

    let database = fs::read(directory.path().join("profile.db")).expect("database bytes");
    assert!(
        !contains(&database, &local.peer_id().to_bytes()),
        "global PeerId must not appear in plaintext database bytes"
    );
    assert!(
        !contains(&database, &local.proof().to_bytes()),
        "global identity proof must not appear in plaintext database bytes"
    );
    assert!(
        !contains(&database, &contact.peer_id().to_bytes()),
        "relationship peer binding must not appear in plaintext database bytes"
    );

    let conn = conn_for(&vault);
    let blind_index: Vec<u8> = conn
        .query_row(
            "SELECT blind_index FROM pairwise_identities LIMIT 1",
            [],
            |row| row.get(0),
        )
        .expect("pairwise blind index");
    conn.execute(
        "UPDATE pairwise_identities SET state = 2 WHERE blind_index = ?1",
        rusqlite::params![blind_index],
    )
    .expect("tamper state");
    assert!(session.pairwise_identity(record.relationship_id()).is_err());
    conn.execute(
        "UPDATE pairwise_identities SET state = 0, generation = ?2 WHERE blind_index = ?1",
        rusqlite::params![blind_index, (record.generation() + 1) as i64],
    )
    .expect("restore state and tamper generation");
    assert!(session.pairwise_identity(record.relationship_id()).is_err());

    assert!(session.delete_pairwise_identity(record.relationship_id()).is_err());
    conn.execute("UPDATE pairwise_identities SET generation=?1 WHERE blind_index=?2", rusqlite::params![record.generation() as i64, blind_index]).expect("restore generation");
    assert!(session.delete_pairwise_identity(record.relationship_id()).is_err());
    let revoked = record.clone().revoke().expect("revoke");
    session.store_pairwise_identity(&revoked).expect("persist revocation");
    session
        .delete_pairwise_identity(record.relationship_id())
        .expect("delete pairwise identity");
    assert!(
        session
            .pairwise_identity(record.relationship_id())
            .expect("read after delete")
            .is_none()
    );
    assert!(session.pairwise_enrolled(&contact.peer_id()).unwrap());
    assert!(session.store_pairwise_identity(&record).is_err());
    drop(conn);
    drop(reopened);
    drop(session);
    let reopened = vault.unlock("pairwise_password").unwrap();
    assert!(reopened.pairwise_enrolled(&contact.peer_id()).unwrap());
    let conn = conn_for(&vault);
    conn.execute("DELETE FROM pairwise_enrollment WHERE id=1", []).unwrap();
    assert!(reopened.pairwise_enrolled(&contact.peer_id()).is_err());
    drop(reopened);
    assert!(vault.unlock("pairwise_password").is_err());

}

#[test]
fn pairwise_identity_store_rejects_generation_and_state_downgrade() {
    let directory = tempfile::tempdir().expect("temp dir");
    let vault = Vault::open(directory.path()).expect("open vault");
    let local = Identity::generate().expect("local identity");
    let contact = Identity::generate().expect("contact identity");
    let now = p2p_identity::unix_time_seconds();
    let session = vault
        .create("downgrade_user", "downgrade_password", &local)
        .expect("create vault");
    let first = p2p_identity::PairwiseIdentityRecord::new_random(&local, contact.peer_id(), now)
        .expect("first pairwise identity");
    session
        .store_pairwise_identity(&first)
        .expect("store first generation");

    let second = first.rotate(&local, now).expect("rotate");
    session
        .store_pairwise_identity(&second)
        .expect("store second generation");
    assert!(matches!(
        session.store_pairwise_identity(&first),
        Err(StorageError::PairwiseIdentityDowngrade)
    ));

    let revoked = second.clone().revoke().expect("revoke second generation");
    session
        .store_pairwise_identity(&revoked)
        .expect("store revocation");
    assert!(matches!(
        session.store_pairwise_identity(&second),
        Err(StorageError::PairwiseIdentityDowngrade)
    ));
    assert!(
        session
            .active_pairwise_identity(&contact.peer_id())
            .expect("active lookup")
            .is_none()
    );
}

#[test]
fn pairwise_identity_store_enforces_record_cap() {
    let directory = tempfile::tempdir().expect("temp dir");
    let vault = Vault::open(directory.path()).expect("open vault");
    let local = Identity::generate().expect("local identity");
    let session = vault
        .create("pairwise_cap_user", "pairwise_cap_password", &local)
        .expect("create vault");
    let conn = conn_for(&vault);
    for index in 0..p2p_storage::MAX_PAIRWISE_IDENTITIES {
        let blind_index = format!("pairwise-cap-row-{index}").into_bytes();
        conn.execute(
            "INSERT INTO pairwise_identities (blind_index, ciphertext, state, generation, encrypted_updated_at)
             VALUES (?1, ?2, 0, 1, zeroblob(48))",
            rusqlite::params![blind_index, vec![0u8; 1]],
        )
        .expect("insert cap row");
    }
    let peer = Identity::generate().expect("extra peer");
    let record = p2p_identity::PairwiseIdentityRecord::new_random(
        &local,
        peer.peer_id(),
        p2p_identity::unix_time_seconds(),
    )
    .expect("record");
    assert!(matches!(
        session.store_pairwise_identity(&record),
        Err(StorageError::PairwiseIdentityFull)
    ));
}

fn route_onion_address(byte: u8) -> String {
    let alphabet = b"abcdefghijklmnopqrstuvwxyz234567";
    let mut address = String::with_capacity(62);
    for index in 0..56 {
        address.push(alphabet[(byte.wrapping_add(index) as usize) % alphabet.len()] as char);
    }
    address.push_str(".onion");
    address
}

#[test]
fn pairwise_route_records_are_encrypted_bound_and_survive_restart() {
    let directory = tempfile::tempdir().expect("temp dir");
    let vault = Vault::open(directory.path()).expect("open vault");
    let local = Identity::generate().expect("local identity");
    let contact = Identity::generate().expect("contact identity");
    let now = unix_time_seconds();
    let session = vault
        .create("pairwise_route_user", "pairwise_route_password", &local)
        .expect("create vault");
    let credential = PairwiseIdentityRecord::new_random(&local, contact.peer_id(), now)
        .expect("pairwise credential");
    session
        .store_pairwise_identity(&credential)
        .expect("store credential");
    let route = PairwiseRouteRecord::new(
        &credential,
        "pairwise-route-one",
        [11u8; 32],
        route_onion_address(1),
        Some([12u8; 32]),
        now,
    )
    .expect("pairwise route");
    session
        .store_pairwise_route(&route, &credential, now)
        .expect("store route");

    let loaded = session
        .pairwise_route(route.relationship_id(), now + 1)
        .expect("read route")
        .expect("route exists");
    assert_eq!(loaded, route);
    assert_eq!(
        session.pairwise_routes(now + 1).expect("list routes").len(),
        1
    );
    let translated = session
        .active_pairwise_route_for_transport(&route.pairwise_peer(), now + 1)
        .expect("translate transport")
        .expect("active route");
    assert_eq!(translated.peer(), contact.peer_id());
    assert_eq!(translated.relationship_id(), route.relationship_id());

    let reopened = Vault::open(directory.path())
        .expect("reopen")
        .unlock("pairwise_route_password")
        .expect("unlock");
    let persisted = reopened
        .pairwise_route(route.relationship_id(), now + 1)
        .expect("read persisted route")
        .expect("persisted route");
    assert_eq!(persisted.pairwise_peer(), route.pairwise_peer());

    for path in every_file(directory.path()) {
        let bytes = fs::read(&path).expect("file bytes");
        assert!(
            !contains(&bytes, route.onion_address().as_bytes()),
            "onion address must not appear in plaintext at {}",
            path.display()
        );
        assert!(
            !contains(&bytes, &contact.peer_id().to_bytes()),
            "logical contact PeerId must not appear in plaintext at {}",
            path.display()
        );
    }

    let conn = conn_for(&vault);
    let blind_index: Vec<u8> = conn
        .query_row(
            "SELECT blind_index FROM pairwise_routes LIMIT 1",
            [],
            |row| row.get(0),
        )
        .expect("route blind index");
    conn.execute(
        "UPDATE pairwise_routes SET state = 2 WHERE blind_index = ?1",
        rusqlite::params![blind_index],
    )
    .expect("tamper route state");
    assert!(
        session
            .pairwise_route(route.relationship_id(), now + 1)
            .is_err()
    );
    conn.execute(
        "UPDATE pairwise_routes SET state = 0, generation = ?2 WHERE blind_index = ?1",
        rusqlite::params![blind_index, (route.generation() + 1) as i64],
    )
    .expect("tamper route generation");
    assert!(
        session
            .pairwise_route(route.relationship_id(), now + 1)
            .is_err()
    );

    session
        .delete_pairwise_route(route.relationship_id())
        .expect("delete route");
    assert!(
        session
            .pairwise_route(route.relationship_id(), now + 1)
            .expect("read after delete")
            .is_none()
    );
}

#[test]
fn pairwise_route_store_rejects_generation_and_state_downgrade() {
    let directory = tempfile::tempdir().expect("temp dir");
    let vault = Vault::open(directory.path()).expect("open vault");
    let local = Identity::generate().expect("local identity");
    let contact = Identity::generate().expect("contact identity");
    let now = unix_time_seconds();
    let session = vault
        .create(
            "pairwise_route_downgrade_user",
            "pairwise_route_downgrade_password",
            &local,
        )
        .expect("create vault");
    let first = PairwiseIdentityRecord::new_random(&local, contact.peer_id(), now)
        .expect("first credential");
    let first_route = PairwiseRouteRecord::new(
        &first,
        "pairwise-route-first",
        [21u8; 32],
        route_onion_address(2),
        None,
        now,
    )
    .expect("first route");
    session
        .store_pairwise_route(&first_route, &first, now)
        .expect("store first route");

    let second = first.rotate(&local, now + 1).expect("rotated credential");
    session
        .store_pairwise_identity(&second)
        .expect("store rotated credential");
    let second_route = PairwiseRouteRecord::new(
        &second,
        "pairwise-route-second",
        [22u8; 32],
        route_onion_address(3),
        None,
        now + 1,
    )
    .expect("second route");
    session
        .store_pairwise_route(&second_route, &second, now + 1)
        .expect("store second route");

    assert!(matches!(
        session.store_pairwise_route(&first_route, &first, now + 1),
        Err(StorageError::PairwiseRouteDowngrade)
    ));
    let revoked = second_route
        .clone()
        .revoke(&second, now + 2)
        .expect("revoke route");
    session
        .store_pairwise_route(&revoked, &second, now + 2)
        .expect("store revoked route");
    assert!(
        session
            .active_pairwise_route_for_transport(&second_route.pairwise_peer(), now + 3)
            .expect("translate revoked route")
            .is_none()
    );
    assert!(matches!(
        session.store_pairwise_route(&second_route, &second, now + 3),
        Err(StorageError::PairwiseRouteDowngrade)
    ));
}

#[test]
fn strict_pairwise_selection_rejects_ambiguous_and_future_records() {
    let directory = tempfile::tempdir().expect("temp dir");
    let vault = Vault::open(directory.path()).expect("open vault");
    let local = Identity::generate().expect("local identity");
    let contact = Identity::generate().expect("contact identity");
    let now = unix_time_seconds();
    let session = vault
        .create("pairwise_strict_user", "pairwise_strict_password", &local)
        .expect("create vault");
    let first =
        PairwiseIdentityRecord::new_random(&local, contact.peer_id(), now).expect("first record");
    let second =
        PairwiseIdentityRecord::new_random(&local, contact.peer_id(), now).expect("second record");
    session
        .store_pairwise_identity(&first)
        .expect("store first record");
    session
        .store_pairwise_identity(&second)
        .expect("store second record");

    assert!(
        session
            .active_pairwise_identity(&contact.peer_id())
            .expect("lenient lookup")
            .is_some()
    );
    assert!(matches!(
        session.select_active_pairwise_identity(&contact.peer_id(), now + 1),
        Err(StorageError::PairwiseAmbiguous)
    ));
    assert_eq!(
        session
            .select_active_pairwise_identity_by_transport(&first.pairwise_peer(), now + 1)
            .expect("strict first")
            .expect("first exists")
            .relationship_id(),
        first.relationship_id()
    );
    assert!(
        session
            .select_active_pairwise_identity(&contact.peer_id(), now.saturating_sub(1))
            .is_err()
    );

    let revoked = first.clone().revoke().expect("revoke first relationship");
    session
        .store_pairwise_identity(&revoked)
        .expect("store revoked first");
    let selected = session
        .select_active_pairwise_identity(&contact.peer_id(), now + 1)
        .expect("strict lookup")
        .expect("one active record remains");
    assert_eq!(selected.relationship_id(), second.relationship_id());
    assert!(
        session
            .select_active_pairwise_identity_by_transport(&first.pairwise_peer(), now + 1)
            .expect("strict transport lookup")
            .is_none()
    );
}

#[test]
fn remote_pairwise_endpoint_store_rejects_generation_rollback_and_equivocation() {
    let directory = tempfile::tempdir().expect("temp dir");
    let vault = Vault::open(directory.path()).expect("open vault");
    let local = Identity::generate().expect("local identity");
    let contact = Identity::generate().expect("contact identity");
    let remote_pairwise = Identity::generate().expect("remote pairwise identity");
    let other_pairwise = Identity::generate().expect("other pairwise identity");
    let now = unix_time_seconds();
    let session = vault
        .create("remote_endpoint_user", "remote_endpoint_password", &local)
        .expect("create vault");
    let credential = PairwiseIdentityRecord::new_random(&local, contact.peer_id(), now)
        .expect("pairwise credential");
    session
        .store_pairwise_identity(&credential)
        .expect("store local pairwise credential");

    let current = PairwiseRemotePeerRecord::new(
        &credential,
        4,
        remote_pairwise.peer_id(),
        Some([7u8; PQ_PUBLIC_KEY_BYTES]),
        None,
        now,
    )
    .expect("current remote binding");
    session
        .store_pairwise_remote_peer(&current, &credential, now)
        .expect("store current remote binding");
    assert_eq!(
        session
            .pairwise_remote_peer(credential.relationship_id(), now + 1)
            .expect("read encrypted remote binding"),
        Some(current.clone())
    );

    let older = PairwiseRemotePeerRecord::new(
        &credential,
        3,
        remote_pairwise.peer_id(),
        Some([7u8; PQ_PUBLIC_KEY_BYTES]),
        None,
        now,
    )
    .expect("older remote generation");
    assert!(matches!(
        session.store_pairwise_remote_peer(&older, &credential, now),
        Err(StorageError::PairwiseRouteDowngrade)
    ));

    let equivocation = PairwiseRemotePeerRecord::new(
        &credential,
        4,
        other_pairwise.peer_id(),
        Some([8u8; PQ_PUBLIC_KEY_BYTES]),
        None,
        now,
    )
    .expect("same-generation alternate identity");
    assert!(matches!(
        session.store_pairwise_remote_peer(&equivocation, &credential, now),
        Err(StorageError::PairwiseRouteDowngrade)
    ));
}

#[test]
fn pairwise_route_store_enforces_record_cap() {
    let directory = tempfile::tempdir().expect("temp dir");
    let vault = Vault::open(directory.path()).expect("open vault");
    let local = Identity::generate().expect("local identity");
    let contact = Identity::generate().expect("contact identity");
    let now = unix_time_seconds();
    let session = vault
        .create(
            "pairwise_route_cap_user",
            "pairwise_route_cap_password",
            &local,
        )
        .expect("create vault");
    let conn = conn_for(&vault);
    for index in 0..p2p_storage::MAX_PAIRWISE_ROUTES {
        let blind_index = format!("pairwise-route-cap-{index}").into_bytes();
        conn.execute(
            "INSERT INTO pairwise_routes (blind_index, ciphertext, state, generation, encrypted_updated_at)
             VALUES (?1, ?2, 0, 1, zeroblob(48))",
            rusqlite::params![blind_index, vec![0u8; 1]],
        )
        .expect("insert cap row");
    }
    let credential = PairwiseIdentityRecord::new_random(&local, contact.peer_id(), now)
        .expect("pairwise credential");
    let route = PairwiseRouteRecord::new(
        &credential,
        "pairwise-route-extra",
        [31u8; 32],
        route_onion_address(4),
        None,
        now,
    )
    .expect("route");
    assert!(matches!(
        session.store_pairwise_route(&route, &credential, now),
        Err(StorageError::PairwiseRouteFull)
    ));
}

#[test]
fn duress_password_unlock_wipes_vault() {
    let directory = tempfile::tempdir().expect("temp dir");
    let vault = Vault::open(directory.path()).expect("open vault");
    let identity = Identity::generate().expect("identity");
    let _session = vault
        .create_with_options(
            USERNAME,
            PASSWORD,
            &identity,
            Some("DURESS_PASSWORD_99"),
            0i64,
        )
        .expect("create vault");
    drop(_session);
    assert!(vault.exists());

    let err = vault.unlock("DURESS_PASSWORD_99").unwrap_err();
    assert!(matches!(err, StorageError::DuressTriggered));
    assert!(!vault.exists(), "vault should be wiped after duress");
    assert!(
        !directory.path().join("profile.db").exists(),
        "database should be removed"
    );
}

#[test]
fn expired_vault_unlock_wipes_vault() {
    let directory = tempfile::tempdir().expect("temp dir");
    let vault = Vault::open(directory.path()).expect("open vault");
    let identity = Identity::generate().expect("identity");
    let past = unix_time_seconds().saturating_sub(10) as i64;
    let session = vault
        .create_with_options(USERNAME, PASSWORD, &identity, None, past)
        .expect("create vault");
    drop(session);
    assert!(vault.exists());

    let err = vault.unlock(PASSWORD).unwrap_err();
    assert!(matches!(err, StorageError::VaultExpired));
    assert!(!vault.exists(), "expired vault should be wiped");
}

#[test]
fn session_destroy_wipes_vault_best_effort() {
    let directory = tempfile::tempdir().expect("temp dir");
    let vault = Vault::open(directory.path()).expect("open vault");
    let identity = Identity::generate().expect("identity");
    let session = vault
        .create(USERNAME, PASSWORD, &identity)
        .expect("create vault");
    assert!(vault.exists());
    session.destroy().expect("destroy");
    assert!(!vault.exists());
    assert!(!directory.path().join("profile.db").exists());
}

#[test]
fn vault_wipe_removes_local_data_best_effort() {
    let directory = tempfile::tempdir().expect("temp dir");
    let vault = Vault::open(directory.path()).expect("open vault");
    let identity = Identity::generate().expect("identity");
    let session = vault
        .create(USERNAME, PASSWORD, &identity)
        .expect("create vault");
    drop(session);
    assert!(vault.exists());
    vault.wipe().expect("wipe");
    assert!(!vault.exists());
}

#[test]
fn duress_password_can_be_set_and_cleared() {
    let directory = tempfile::tempdir().expect("temp dir");
    let vault = Vault::open(directory.path()).expect("open vault");
    let identity = Identity::generate().expect("identity");
    let session = vault
        .create(USERNAME, PASSWORD, &identity)
        .expect("create vault");
    assert!(!session.has_duress_password().expect("has duress"));
    session
        .set_duress_password(PASSWORD, "DURESS_SET_99")
        .expect("set duress");
    assert!(session.has_duress_password().expect("has duress"));
    session
        .clear_duress_password(PASSWORD)
        .expect("clear duress");
    assert!(!session.has_duress_password().expect("has duress"));
}

#[test]
fn auto_delete_expiry_can_be_updated() {
    let directory = tempfile::tempdir().expect("temp dir");
    let vault = Vault::open(directory.path()).expect("open vault");
    let identity = Identity::generate().expect("identity");
    let session = vault
        .create(USERNAME, PASSWORD, &identity)
        .expect("create vault");
    assert_eq!(session.expires_at_unix().expect("expires"), 0);
    let ts = (unix_time_seconds() + 3600) as i64;
    session.set_expires_at_unix(ts).expect("set expires");
    assert_eq!(session.expires_at_unix().expect("expires"), ts);
    session.set_expires_at_unix(0).expect("clear expires");
    assert_eq!(session.expires_at_unix().expect("expires"), 0);
}

#[test]
fn pairwise_enrollment_v15_migration_retains_revoked_contact() {
    let directory = tempfile::tempdir().unwrap();
    let vault = Vault::open(directory.path()).unwrap();
    let local = Identity::generate().unwrap();
    let contact = Identity::generate().unwrap();
    let session = vault.create("enrollment", "pairwise_password", &local).unwrap();
    let record = p2p_identity::PairwiseIdentityRecord::new_random(&local, contact.peer_id(), p2p_identity::unix_time_seconds()).unwrap().revoke().unwrap();
    session.store_pairwise_identity(&record).unwrap();
    drop(session);
    let conn = conn_for(&vault);
    conn.execute_batch(include_str!("../fixtures/v17_to_v16.sql")).unwrap();
    conn.execute_batch("BEGIN IMMEDIATE; DROP TABLE pairwise_enrollment; DELETE FROM migrations WHERE version=16; COMMIT;").unwrap();
    drop(conn);
    assert!(vault.unlock("incorrect").is_err());
    let conn = conn_for(&vault);
    assert_eq!(conn.query_row("SELECT MAX(version) FROM migrations", [], |r| r.get::<_, i64>(0)).unwrap(), 15);
    drop(conn);
    let session = vault.unlock("pairwise_password").unwrap();
    assert!(session.pairwise_enrolled(&contact.peer_id()).unwrap());
    session.delete_pairwise_identity(record.relationship_id()).unwrap();
    assert!(session.pairwise_enrolled(&contact.peer_id()).unwrap());
    assert!(session.store_pairwise_identity(&record).is_err());
}
