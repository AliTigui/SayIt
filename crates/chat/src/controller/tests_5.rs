#[test]
fn tampered_channel_epoch_membership_or_pending_state_fails_startup() {
    assert_channel_restore_fails(|record| {
        record.epoch = record.epoch.saturating_add(1);
    });
    assert_channel_restore_fails(|record| {
        record.next_sequence = 1;
    });
    assert_channel_restore_fails(|record| {
        record.members.pop();
    });
    assert_channel_restore_fails(|record| {
        record.allowed_members.pop();
    });
    assert_channel_restore_fails(|record| {
        record.ready = false;
    });
    assert_channel_restore_fails(|record| {
        record.awaited.push(record.allowed_members[0].clone());
    });
    assert_channel_restore_fails(|record| {
        record.queued[0].conversation_id = [0x96u8; 16];
    });
    assert_channel_restore_fails(|record| {
        record.receipts[0].peers.clear();
    });
}

#[test]
fn changed_channel_members_delete_persisted_channel_group() {
    let directory = tempfile::tempdir().expect("temp dir");
    let fixture = ready_channel_vault(directory.path(), "policy change deletes group");
    let mut controller = reopen_vault(&fixture.vault, &fixture.identity).expect("restart");
    assert!(controller.channel_groups.contains_key(&fixture.group_id));

    controller
        .set_channel_members(
            fixture.parent,
            fixture.channel,
            vec![fixture.peer.peer_id()],
        )
        .expect("channel policy update");

    assert!(!controller.channel_groups.contains_key(&fixture.group_id));
    assert!(
        !controller
            .storage
            .as_ref()
            .expect("storage is attached")
            .mls_group_ids()
            .expect("encrypted group ids")
            .contains(&fixture.group_id)
    );
    drop(controller);

    let restored = reopen_vault(&fixture.vault, &fixture.identity)
        .expect("restart after channel policy change");
    assert!(restored.channel_groups.is_empty());
    assert!(restored.conversations.contains_key(&fixture.parent));
}

#[test]
fn removed_parent_member_deletes_all_channel_groups() {
    let directory = tempfile::tempdir().expect("temp dir");
    let fixture = ready_channel_vault(directory.path(), "parent removal deletes group");
    let mut controller = reopen_vault(&fixture.vault, &fixture.identity).expect("restart");
    assert!(controller.channel_groups.contains_key(&fixture.group_id));

    controller
        .remove_member(fixture.parent, fixture.peer.peer_id())
        .expect("remove parent member");

    assert!(!controller.channel_groups.contains_key(&fixture.group_id));
    assert!(
        !controller
            .storage
            .as_ref()
            .expect("storage is attached")
            .mls_group_ids()
            .expect("encrypted group ids")
            .contains(&fixture.group_id)
    );
}

#[test]
fn remove_local_conversation_deletes_parent_and_derived_groups() {
    let directory = tempfile::tempdir().expect("temp dir");
    let fixture = ready_channel_vault(directory.path(), "local removal deletes groups");
    let mut controller = reopen_vault(&fixture.vault, &fixture.identity).expect("restart");

    controller.remove_local_conversation(fixture.parent);

    assert!(controller.conversations.is_empty());
    assert!(controller.channel_groups.is_empty());
    let group_ids = controller
        .storage
        .as_ref()
        .expect("storage is attached")
        .mls_group_ids()
        .expect("encrypted group ids");
    assert!(!group_ids.contains(&fixture.parent));
    assert!(!group_ids.contains(&fixture.group_id));
    drop(controller);

    let restored = reopen_vault(&fixture.vault, &fixture.identity)
        .expect("restart after local conversation removal");
    assert!(restored.conversations.is_empty());
    assert!(restored.channel_groups.is_empty());
}

#[test]
fn pending_channel_setup_without_application_record_fails_startup() {
    let directory = tempfile::tempdir().expect("temp dir");
    let (vault, identity) = pending_channel_vault(directory.path());
    let storage = vault.unlock("phase4-password").expect("unlock vault");

    let error =
        MessengerController::start_with_control_log(&identity, NetworkConfig::direct(), storage)
            .expect_err("an incomplete channel group must not be revived");
    assert!(
        matches!(error, ChatError::MlsRestore(_)),
        "unexpected error: {error}"
    );
}

#[test]
fn parent_and_channel_labels_on_one_group_fail_startup() {
    let directory = tempfile::tempdir().expect("temp dir");
    let fixture = ready_channel_vault(directory.path(), "conflicting labels fail startup");
    {
        let mut storage = fixture
            .vault
            .unlock("phase4-password")
            .expect("unlock vault");
        let parent_bytes = storage
            .load_mls_state(
                &fixture.parent,
                PERSISTED_CONVERSATION_LABEL,
                PERSISTED_CONVERSATION_LABEL.as_bytes(),
            )
            .expect("load parent record")
            .expect("parent record exists");
        let channel_bytes = storage
            .load_mls_state(
                &fixture.group_id,
                PERSISTED_CHANNEL_GROUP_LABEL,
                PERSISTED_CHANNEL_GROUP_LABEL.as_bytes(),
            )
            .expect("load channel record")
            .expect("channel record exists");
        let channel = PersistedChannelGroup::decode(&channel_bytes).expect("decode channel");
        storage
            .store_mls_state(
                &fixture.group_id,
                PERSISTED_CONVERSATION_LABEL,
                PERSISTED_CONVERSATION_LABEL.as_bytes(),
                channel.epoch,
                &parent_bytes,
            )
            .expect("store conflicting parent label");
    }

    let error = reopen_vault(&fixture.vault, &fixture.identity)
        .expect_err("conflicting labels must fail startup");
    assert!(
        matches!(error, ChatError::MlsRestore(_)),
        "unexpected error: {error}"
    );
}

#[test]
fn contact_onion_rotation_updates_only_routing_state() {
    let directory = tempfile::tempdir().expect("temp dir");
    let local = Identity::generate().expect("local identity");
    let vault = Vault::open(directory.path()).expect("vault");
    let session = vault
        .create("rotation", "rotation-password", &local)
        .expect("vault session");
    seed_dummy_pq_pin(&session, &local);
    let mut controller =
        MessengerController::start_with_control_log(&local, NetworkConfig::direct(), session)
            .expect("controller");
    let contact = Identity::generate().expect("contact identity");
    let uri =
        p2p_identity::ContactPayload::new(contact.peer_id(), contact.public_key().clone(), None)
            .expect("contact payload")
            .encode();
    controller.import_contact_uri(&uri).expect("import contact");

    let now = unix_time_seconds();
    let offer = controller
        .begin_contact_verification(contact.peer_id())
        .expect("verification offer");
    let parsed_offer = p2p_identity::decode_verification_offer(&offer).expect("decode offer");
    let response = p2p_identity::accept_verification_offer(&contact, &parsed_offer, now)
        .expect("contact response");
    let response_text =
        p2p_identity::encode_verification_response(&response).expect("encode response");
    let sas = controller
        .contact_verification_sas(&offer, &response_text)
        .expect("SAS");
    controller
        .complete_contact_verification(&response_text, &sas)
        .expect("complete verification");
    let trusted_before = controller
        .trusted_contact(contact.peer_id())
        .expect("trusted contact")
        .expect("record exists");

    let binding = contact
        .sign_onion_binding([7u8; 32], now)
        .expect("binding proof");
    let binding_text = p2p_identity::encode_onion_binding_proof(&binding).expect("encode binding");
    let route = controller
        .record_contact_onion_binding(contact.peer_id(), &binding_text)
        .expect("record route");
    assert_eq!(route.dial_hsid(), Some([7u8; 32]));

    let proof = contact
        .plan_onion_rotation([7u8; 32], [9u8; 32], 2, now)
        .expect("rotation proof");
    let proof_text = p2p_identity::encode_onion_rotation_proof(&proof).expect("encode rotation");
    let proposed = controller
        .propose_contact_onion_rotation(contact.peer_id(), &proof_text)
        .expect("propose rotation");
    assert_eq!(proposed.state(), p2p_identity::OnionRouteState::Proposed);
    assert_eq!(proposed.dial_hsid(), None);

    let activated = controller
        .activate_contact_onion_rotation(contact.peer_id())
        .expect("activate rotation");
    assert_eq!(activated.dial_hsid(), Some([9u8; 32]));
    assert_eq!(activated.generation(), 2);
    let retired = controller
        .retire_contact_onion_route(contact.peer_id())
        .expect("retire route");
    assert_eq!(retired.dial_hsid(), None);

    let trusted_after = controller
        .trusted_contact(contact.peer_id())
        .expect("trusted contact after route changes")
        .expect("record still exists");
    assert_eq!(trusted_after, trusted_before);
    assert_eq!(
        trusted_after.state(),
        p2p_identity::ContactTrustState::Verified
    );
}
