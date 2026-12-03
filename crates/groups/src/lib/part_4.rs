#[cfg(test)]
mod v3_wire_tests {
    use super::*;

    fn pair(conversation_id: [u8; 16]) -> (Identity, MlsConversation, MlsConversation) {
        let alice = Identity::generate().expect("alice");
        let bob = Identity::generate().expect("bob");
        let mut creator = MlsConversation::create(&alice, conversation_id).expect("creator");
        let key_package = MlsConversation::key_package(&bob).expect("key package");
        let bob_key = bob
            .pq_role_public_bytes(IdentityRole::Mls)
            .expect("bob PQ MLS key");
        let welcome = creator
            .add_member(key_package.bytes(), bob.peer_id(), &bob_key)
            .expect("welcome");
        let joiner =
            MlsConversation::join(&bob, conversation_id, key_package, &welcome).expect("join");
        (alice, creator, joiner)
    }

    #[test]
    fn v3_round_trip_hides_stable_metadata_from_third_parties() {
        let (alice, mut sender, mut receiver) = pair([61u8; 16]);
        let secret = b"SECRET_V3_APPLICATION_BODY";
        let (envelope, message_id) = sender
            .compose_v3(&alice, MessageKind::Text, secret)
            .expect("compose v3");
        let wire = envelope.to_bytes().expect("encoded v3");

        assert_eq!(
            envelope.route_tag,
            v3_route_tag(sender.id(), sender.epoch())
        );
        assert!(!wire.windows(16).any(|w| w == sender.id()));
        assert!(!wire.windows(16).any(|w| w == message_id));
        assert!(
            !wire
                .windows(alice.peer_id().to_bytes().len())
                .any(|w| w == alice.peer_id().to_bytes())
        );
        assert!(!wire.windows(secret.len()).any(|w| w == secret));
        assert_eq!(&wire[..4], p2p_messaging::V3_MAGIC);

        let decoded = EnvelopeV3::from_bytes(&wire).expect("decode v3");
        let received = receiver.receive_v3(decoded).expect("receive v3");
        assert_eq!(received.plaintext.as_slice(), secret);
        assert_eq!(received.metadata.message_id, message_id);
        assert_eq!(received.metadata.sender, alice.peer_id());
        assert_eq!(received.metadata.kind, MessageKind::Text);
        assert_eq!(received.metadata.sender_sequence, 1);
        assert!(!format!("{received:?}").contains("SECRET_V3"));
    }

    #[test]
    fn v3_rejects_tampering_wrong_route_legacy_wire_and_foreign_groups() {
        let (alice, mut sender, mut receiver) = pair([62u8; 16]);
        let (envelope, _) = sender
            .compose_v3(&alice, MessageKind::Text, b"authenticated body")
            .expect("compose v3");
        let wire = envelope.to_bytes().expect("encoded v3");

        sender.verify_queued_v3(&wire).expect("local queue check");

        let mut body_tampered = envelope.clone();
        body_tampered.body[0] ^= 0x01;
        assert!(matches!(
            receiver.receive_v3(body_tampered),
            Err(GroupError::Message(MessageError::BadMac))
        ));

        let mut wrong_route = envelope.clone();
        wrong_route.route_tag[0] ^= 0x01;
        assert!(matches!(
            receiver.receive_v3(wrong_route),
            Err(GroupError::Message(MessageError::BadRouteTag))
        ));

        let legacy = sender
            .compose(&alice, MessageKind::Text, b"legacy v2")
            .expect("legacy compose");
        let legacy_bytes = legacy.to_bytes().expect("legacy bytes");
        assert!(EnvelopeV3::from_bytes(&legacy_bytes).is_err());
        assert!(sender.verify_queued_v3(&legacy_bytes).is_err());

        let (_other_alice, mut foreign, _foreign_peer) = pair([63u8; 16]);
        assert!(matches!(
            foreign.receive_v3(envelope),
            Err(GroupError::Message(MessageError::BadRouteTag))
        ));
    }

    #[test]
    fn v3_replay_and_sequence_regression_fail_after_decryption() {
        let (alice, mut sender, mut receiver) = pair([64u8; 16]);
        let (first, _) = sender
            .compose_v3(&alice, MessageKind::Text, b"first")
            .expect("first");
        let (second, _) = sender
            .compose_v3(&alice, MessageKind::Text, b"second")
            .expect("second");
        let first_bytes = first.to_bytes().expect("first bytes");
        let second_bytes = second.to_bytes().expect("second bytes");

        receiver
            .receive_v3(EnvelopeV3::from_bytes(&second_bytes).expect("decode second"))
            .expect("receive second");
        // MLS ratchet state rejects an already-processed ciphertext; the
        // conversation layer independently rejects replay and regression for
        // freshly encrypted frames (covered in p2p-messaging tests).
        let replay = receiver
            .receive_v3(EnvelopeV3::from_bytes(&second_bytes).expect("decode replay"))
            .expect_err("an exact v3 replay must fail closed");
        assert!(
            matches!(replay, GroupError::Mls(_) | GroupError::Message(_)),
            "unexpected replay error: {replay:?}"
        );
        let regression = receiver
            .receive_v3(EnvelopeV3::from_bytes(&first_bytes).expect("decode first"))
            .expect_err("an older v3 frame must fail closed");
        assert!(
            matches!(regression, GroupError::Mls(_) | GroupError::Message(_)),
            "unexpected regression error: {regression:?}"
        );
    }

    #[test]
    fn v3_route_tag_and_exporter_keys_are_epoch_bound() {
        let (_alice, sender, _receiver) = pair([65u8; 16]);
        let epoch = sender.epoch();
        let tag = v3_route_tag(sender.id(), epoch);
        assert_ne!(tag, v3_route_tag(sender.id(), epoch + 1));
        assert_ne!(tag, v3_route_tag([0xff; 16], epoch));

        let mac = sender.session.export_v3_key(V3_MAC_LABEL).expect("mac key");
        let body = sender
            .session
            .export_v3_key(V3_BODY_LABEL)
            .expect("body key");
        assert_ne!(mac.as_slice(), body.as_slice());
    }
}

#[cfg(test)]
mod v4_wire_tests {
    use super::*;

    fn pair(conversation_id: [u8; 16]) -> (Identity, MlsConversation, MlsConversation) {
        let alice = Identity::generate().expect("alice");
        let bob = Identity::generate().expect("bob");
        let mut creator = MlsConversation::create(&alice, conversation_id).expect("creator");
        let key_package = MlsConversation::key_package(&bob).expect("key package");
        let bob_key = bob
            .pq_role_public_bytes(IdentityRole::Mls)
            .expect("bob PQ MLS key");
        let welcome = creator
            .add_member(key_package.bytes(), bob.peer_id(), &bob_key)
            .expect("welcome");
        let joiner =
            MlsConversation::join(&bob, conversation_id, key_package, &welcome).expect("join");
        (alice, creator, joiner)
    }

    #[test]
    fn v4_route_tags_are_fresh_and_round_trip_hides_stable_metadata() {
        let (alice, mut sender, mut receiver) = pair([66u8; 16]);
        let secret = b"SECRET_V4_APPLICATION_BODY";
        let (first, first_id) = sender
            .compose_v4(&alice, MessageKind::Text, secret)
            .expect("first v4");
        let (second, second_id) = sender
            .compose_v4(&alice, MessageKind::Text, secret)
            .expect("second v4");
        assert_ne!(first.route_tag, second.route_tag);
        assert_ne!(first.nonce, second.nonce);
        assert_ne!(first_id, second_id);

        let wire = first.to_bytes().expect("encoded v4");
        assert_eq!(&wire[..4], p2p_messaging::V4_MAGIC);
        assert!(!wire.windows(16).any(|w| w == sender.id()));
        assert!(!wire.windows(16).any(|w| w == first_id));
        assert!(
            !wire
                .windows(alice.peer_id().to_bytes().len())
                .any(|w| w == alice.peer_id().to_bytes())
        );
        assert!(!wire.windows(secret.len()).any(|w| w == secret));

        let received = receiver
            .receive_v4(EnvelopeV4::from_bytes(&wire).expect("decode first"))
            .expect("receive first");
        assert_eq!(received.plaintext.as_slice(), secret);
        assert_eq!(received.metadata.message_id, first_id);
        assert_eq!(received.metadata.sender, alice.peer_id());
        assert_eq!(received.metadata.kind, MessageKind::Text);
        assert_eq!(received.metadata.sender_sequence, 1);

        let second_wire = second.to_bytes().expect("encoded second");
        let received_second = receiver
            .receive_v4(EnvelopeV4::from_bytes(&second_wire).expect("decode second"))
            .expect("receive second");
        assert_eq!(received_second.metadata.message_id, second_id);
        assert_eq!(received_second.metadata.sender_sequence, 2);
        assert!(!format!("{received_second:?}").contains("SECRET_V4"));
    }

    #[test]
    fn v4_rejects_tampering_legacy_wire_and_foreign_groups_by_mac() {
        let (alice, mut sender, mut receiver) = pair([67u8; 16]);
        let (envelope, _) = sender
            .compose_v4(&alice, MessageKind::Text, b"authenticated body")
            .expect("compose v4");
        let wire = envelope.to_bytes().expect("encoded v4");
        sender.verify_queued_v4(&wire).expect("local queue check");
        receiver
            .verify_v4_route(&envelope)
            .expect("receiver selects group by MAC");

        let mut body_tampered = envelope.clone();
        body_tampered.body[0] ^= 0x01;
        assert!(matches!(
            receiver.receive_v4(body_tampered),
            Err(GroupError::Message(MessageError::BadMac))
        ));

        let mut tag_tampered = envelope.clone();
        tag_tampered.route_tag[0] ^= 0x01;
        assert!(matches!(
            receiver.receive_v4(tag_tampered),
            Err(GroupError::Message(MessageError::BadMac))
        ));
        assert!(
            sender
                .verify_queued_v4(&envelope.to_bytes().expect("valid bytes"))
                .is_ok()
        );

        let legacy = sender
            .compose_v3(&alice, MessageKind::Text, b"legacy v3")
            .expect("legacy compose");
        let legacy_bytes = legacy.0.to_bytes().expect("legacy bytes");
        assert!(EnvelopeV4::from_bytes(&legacy_bytes).is_err());
        assert!(sender.verify_queued_v4(&legacy_bytes).is_err());

        let (_other_alice, mut foreign, _foreign_peer) = pair([68u8; 16]);
        assert!(matches!(
            foreign.receive_v4(envelope),
            Err(GroupError::Message(MessageError::BadMac))
        ));
    }

    #[test]
    fn v4_replay_and_sequence_regression_fail_after_decryption() {
        let (alice, mut sender, mut receiver) = pair([69u8; 16]);
        let (first, _) = sender
            .compose_v4(&alice, MessageKind::Text, b"first")
            .expect("first");
        let (second, _) = sender
            .compose_v4(&alice, MessageKind::Text, b"second")
            .expect("second");
        let first_bytes = first.to_bytes().expect("first bytes");
        let second_bytes = second.to_bytes().expect("second bytes");

        receiver
            .receive_v4(EnvelopeV4::from_bytes(&second_bytes).expect("decode second"))
            .expect("receive second");
        let replay = receiver
            .receive_v4(EnvelopeV4::from_bytes(&second_bytes).expect("decode replay"))
            .expect_err("an exact v4 replay must fail closed");
        assert!(
            matches!(replay, GroupError::Mls(_) | GroupError::Message(_)),
            "unexpected replay error: {replay:?}"
        );
        let regression = receiver
            .receive_v4(EnvelopeV4::from_bytes(&first_bytes).expect("decode first"))
            .expect_err("an older v4 frame must fail closed");
        assert!(
            matches!(regression, GroupError::Mls(_) | GroupError::Message(_)),
            "unexpected regression error: {regression:?}"
        );
    }
}

#[cfg(test)]
mod padding_tests {
    use super::*;

    #[test]
    fn application_plaintext_is_padded_to_a_fixed_bucket() {
        let padded =
            pad_application_plaintext(b"short").expect("short plaintext fits the smallest bucket");
        assert_eq!(padded.len(), PADDING_BUCKETS[0]);
        assert_eq!(padded[0], PADDING_TAG);
        assert!(
            padded[PADDING_HEADER_LEN + 5..]
                .iter()
                .all(|byte| *byte == 0)
        );
        assert_eq!(
            strip_application_padding(&padded)
                .expect("valid padding")
                .as_slice(),
            b"short"
        );

        let exact = vec![7u8; PADDING_BUCKETS[0] - PADDING_HEADER_LEN];
        assert_eq!(
            pad_application_plaintext(&exact).expect("exact fit").len(),
            PADDING_BUCKETS[0]
        );
        let one_over = vec![7u8; PADDING_BUCKETS[0] - PADDING_HEADER_LEN + 1];
        assert_eq!(
            pad_application_plaintext(&one_over)
                .expect("next bucket")
                .len(),
            PADDING_BUCKETS[1]
        );
    }

    #[test]
    fn hostile_padding_is_rejected_before_returning_plaintext() {
        let valid = pad_application_plaintext(b"payload").expect("valid padding");
        assert!(strip_application_padding(&[]).is_err());
        assert!(strip_application_padding(&vec![0u8; PADDING_BUCKETS[0]]).is_err());
        assert!(strip_application_padding(&vec![PADDING_TAG; PADDING_BUCKETS[0]]).is_err());

        let mut wrong_length = valid.clone();
        wrong_length[1..PADDING_HEADER_LEN].copy_from_slice(&0u32.to_le_bytes());
        assert!(matches!(
            strip_application_padding(&wrong_length),
            Err(GroupError::InvalidPadding)
        ));

        let mut extended_length = valid.clone();
        let claimed = (valid.len() - PADDING_HEADER_LEN + 1) as u32;
        extended_length[1..PADDING_HEADER_LEN].copy_from_slice(&claimed.to_le_bytes());
        assert!(matches!(
            strip_application_padding(&extended_length),
            Err(GroupError::InvalidPadding)
        ));

        let mut dirty_tail = valid.clone();
        *dirty_tail.last_mut().expect("non-empty bucket") = 1;
        assert!(matches!(
            strip_application_padding(&dirty_tail),
            Err(GroupError::InvalidPadding)
        ));
    }

    #[test]
    fn oversized_plaintext_fails_closed_before_mls_encryption() {
        let oversized = vec![1u8; MAX_PADDED_PLAINTEXT + 1];
        assert!(matches!(
            pad_application_plaintext(&oversized),
            Err(GroupError::PlaintextTooLarge { .. })
        ));
        assert!(matches!(
            pad_application_plaintext(&[]),
            Err(GroupError::EmptyPlaintext)
        ));
    }
}
