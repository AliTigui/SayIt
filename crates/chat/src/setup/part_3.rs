#[cfg(test)]
mod tests {
    use super::*;
    use p2p_messaging::random_id;

    fn txid() -> TransactionId {
        random_id().expect("random transaction id")
    }

    fn message() -> SetupMessage {
        SetupMessage::KeyPackageResponse {
            conversation_id: [7u8; 16],
            transaction_id: txid(),
            key_package: b"opaque key package bytes".to_vec(),
        }
    }

    #[test]
    fn signed_setup_frame_round_trips_and_binds_the_sender() {
        let identity = Identity::generate().expect("identity");
        let envelope = SetupEnvelope::new(&identity, message()).expect("signed frame");
        let bytes = envelope.to_bytes().expect("encoded frame");
        let decoded = SetupEnvelope::from_bytes(&bytes).expect("decoded frame");
        assert_eq!(decoded, envelope);
        decoded
            .verify(&identity.peer_id())
            .expect("valid signature");
    }

    fn tampered_pq_proof(identity: &Identity) -> Vec<u8> {
        let mut bytes = identity.pq_proof_bytes();
        let last = bytes.len() - 1;
        bytes[last] ^= 0x01;
        bytes
    }

    fn legacy_v4_frame(identity: &Identity, message: SetupMessage) -> SetupEnvelope {
        SetupEnvelope::legacy_v4_frame_for_tests(identity, message).expect("legacy frame")
    }

    #[test]
    fn wrong_role_and_classical_signatures_are_rejected() {
        let identity = Identity::generate().expect("identity");
        let mut frame = SetupEnvelope::new(&identity, message()).expect("signed frame");
        let signed_bytes = frame.signing_bytes().expect("signed bytes");

        let file_signature = identity
            .pq_sign_with_role(IdentityRole::File, &signed_bytes)
            .expect("file PQ role signature");
        frame.signature = file_signature;
        assert!(matches!(
            frame.verify(&identity.peer_id()),
            Err(ChatError::InvalidSetup("signature is invalid"))
        ));

        // A classical 64-byte transport signature cannot even occupy a v5
        // frame's ML-DSA-65 signature field.
        let transport_signature = identity.sign(&signed_bytes).expect("transport signature");
        frame.signature = transport_signature;
        assert!(frame.verify(&identity.peer_id()).is_err());
    }

    #[test]
    fn substituted_and_tampered_pq_proofs_are_rejected() {
        let identity = Identity::generate().expect("identity");
        let other = Identity::generate().expect("other identity");
        let frame = SetupEnvelope::new(&identity, message()).expect("signed frame");

        let mut substituted = frame.clone();
        substituted.identity_proof = other.pq_proof_bytes();
        assert!(substituted.verify(&identity.peer_id()).is_err());

        let mut tampered = frame.clone();
        tampered.identity_proof = tampered_pq_proof(&identity);
        assert!(tampered.verify(&identity.peer_id()).is_err());
        assert!(tampered.sender_mls_public_key().is_err());

        let certified = frame.sender_mls_public_key().expect("certified MLS key");
        assert_eq!(
            certified,
            identity
                .pq_role_public_bytes(IdentityRole::Mls)
                .expect("local PQ MLS key")
        );
        assert_ne!(
            certified.as_slice(),
            identity.ed25519_public_bytes().expect("transport key")
        );
    }

    #[test]
    fn legacy_v4_frames_decode_and_verify_but_fail_the_production_gate() {
        let identity = Identity::generate().expect("identity");
        let frame = legacy_v4_frame(&identity, message());
        let encoded = frame.to_bytes().expect("legacy encoded frame");
        let decoded = SetupEnvelope::from_bytes(&encoded).expect("legacy decode");
        assert_eq!(decoded.version(), LEGACY_SETUP_VERSION);
        decoded
            .verify(&identity.peer_id())
            .expect("legacy signature");
        assert!(decoded.require_pq().is_err());
    }

    #[test]
    fn welcome_acknowledgement_round_trips_both_statuses() {
        let identity = Identity::generate().expect("identity");
        for accepted in [true, false] {
            let envelope = SetupEnvelope::new(
                &identity,
                SetupMessage::WelcomeAck {
                    conversation_id: [9u8; 16],
                    transaction_id: txid(),
                    accepted,
                },
            )
            .expect("signed ack");
            let bytes = envelope.to_bytes().expect("encoded ack");
            let decoded = SetupEnvelope::from_bytes(&bytes).expect("decoded ack");
            decoded.verify(&identity.peer_id()).expect("valid ack");
            assert_eq!(decoded, envelope);
        }
    }

    #[test]
    fn tampered_and_wrong_peer_frames_are_rejected() {
        let identity = Identity::generate().expect("identity");
        let other = Identity::generate().expect("other identity");
        let mut bytes = SetupEnvelope::new(&identity, message())
            .expect("signed frame")
            .to_bytes()
            .expect("encoded frame");
        *bytes.last_mut().expect("signature byte") ^= 1;

        let tampered = SetupEnvelope::from_bytes(&bytes).expect("parsed tampered frame");
        assert!(tampered.verify(&identity.peer_id()).is_err());

        let valid = SetupEnvelope::new(&identity, message()).expect("signed frame");
        assert!(matches!(
            valid.verify(&other.peer_id()),
            Err(ChatError::UnexpectedSender)
        ));
    }

    #[test]
    fn malformed_and_oversized_frames_are_rejected() {
        assert!(SetupEnvelope::from_bytes(&[]).is_err());
        assert!(SetupEnvelope::from_bytes(b"not a setup frame").is_err());

        let identity = Identity::generate().expect("identity");
        let oversized = SetupMessage::KeyPackageResponse {
            conversation_id: [1u8; 16],
            transaction_id: txid(),
            key_package: vec![0u8; MAX_SETUP_PAYLOAD_BYTES + 1],
        };
        assert!(SetupEnvelope::new(&identity, oversized).is_err());
    }

    #[test]
    fn debug_output_omits_key_package_and_welcome_bytes() {
        let identity = Identity::generate().expect("identity");
        let secret = b"SECRET_WELCOME_BYTES".to_vec();
        let envelope = SetupEnvelope::new(
            &identity,
            SetupMessage::Welcome {
                conversation_id: [3u8; 16],
                transaction_id: txid(),
                welcome: secret,
            },
        )
        .expect("signed frame");
        let debug = format!("{envelope:?}");
        assert!(!debug.contains("SECRET_WELCOME_BYTES"));
        assert!(debug.contains("payload_len"));
        assert!(debug.contains("<redacted>"));
    }

    #[test]
    fn group_control_frames_round_trip_and_bind_the_sender() {
        let identity = Identity::generate().expect("identity");
        let target = Identity::generate().expect("target").peer_id();
        let conversation_id = [11u8; 16];
        let cases = [
            SetupMessage::GroupJoinRequest {
                conversation_id,
                transaction_id: txid(),
            },
            SetupMessage::GroupKeyPackageResponse {
                conversation_id,
                transaction_id: txid(),
                key_package: b"group key package".to_vec(),
            },
            SetupMessage::GroupWelcome {
                conversation_id,
                transaction_id: txid(),
                welcome: b"group welcome".to_vec(),
            },
            SetupMessage::GroupCommit {
                conversation_id,
                transaction_id: txid(),
                operation: GroupOperation::Add,
                target: Some(target),
                commit: b"group commit".to_vec(),
            },
            SetupMessage::GroupCommit {
                conversation_id,
                transaction_id: txid(),
                operation: GroupOperation::Update,
                target: None,
                commit: b"update commit".to_vec(),
            },
            SetupMessage::GroupCommitAck {
                conversation_id,
                transaction_id: txid(),
                operation: GroupOperation::Remove,
                accepted: true,
            },
            SetupMessage::GroupCommitAck {
                conversation_id,
                transaction_id: txid(),
                operation: GroupOperation::Update,
                accepted: false,
            },
            SetupMessage::GroupWelcomeAck {
                conversation_id,
                transaction_id: txid(),
                accepted: true,
            },
            SetupMessage::GroupWelcomeAck {
                conversation_id,
                transaction_id: txid(),
                accepted: false,
            },
        ];

        for case in cases {
            let envelope = SetupEnvelope::new(&identity, case.clone()).expect("signed frame");
            let bytes = envelope.to_bytes().expect("encoded frame");
            let decoded = SetupEnvelope::from_bytes(&bytes).expect("decoded frame");
            decoded
                .verify(&identity.peer_id())
                .expect("valid signed control frame");
            assert_eq!(decoded, envelope);
        }
    }

    #[test]
    fn group_commit_payloads_are_strictly_decoded() {
        let conversation_id = [12u8; 16];

        let mut unknown_operation = vec![GroupOperation::Add.code() + 9, 0];
        unknown_operation.extend_from_slice(b"commit");
        assert!(
            SetupMessage::from_parts(GROUP_COMMIT, conversation_id, txid(), unknown_operation)
                .is_err()
        );

        let mut bad_target_flag = vec![GroupOperation::Remove.code(), 2];
        bad_target_flag.extend_from_slice(b"commit");
        assert!(
            SetupMessage::from_parts(GROUP_COMMIT, conversation_id, txid(), bad_target_flag)
                .is_err()
        );

        let mut truncated_target = vec![GroupOperation::Remove.code(), 1, 8, 0, 0, 0];
        truncated_target.extend_from_slice(&[7u8; 4]);
        assert!(
            SetupMessage::from_parts(GROUP_COMMIT, conversation_id, txid(), truncated_target)
                .is_err()
        );

        let missing_commit = vec![GroupOperation::Update.code(), 0];
        assert!(
            SetupMessage::from_parts(GROUP_COMMIT, conversation_id, txid(), missing_commit)
                .is_err()
        );

        assert!(
            SetupMessage::from_parts(GROUP_COMMIT_ACK, conversation_id, txid(), vec![1]).is_err()
        );
        assert!(
            SetupMessage::from_parts(GROUP_COMMIT_ACK, conversation_id, txid(), vec![1, 2])
                .is_err()
        );
        assert!(
            SetupMessage::from_parts(GROUP_COMMIT_ACK, conversation_id, txid(), vec![99, 1])
                .is_err()
        );
        assert!(
            SetupMessage::from_parts(GROUP_WELCOME_ACK, conversation_id, txid(), vec![1, 1])
                .is_err()
        );
        assert!(
            SetupMessage::from_parts(GROUP_JOIN_REQUEST, conversation_id, txid(), vec![0]).is_err()
        );
    }

    #[test]
    fn oversized_and_tampered_group_frames_are_rejected() {
        let identity = Identity::generate().expect("identity");
        let oversized = SetupMessage::GroupCommit {
            conversation_id: [13u8; 16],
            transaction_id: txid(),
            operation: GroupOperation::Add,
            target: None,
            commit: vec![0u8; MAX_SETUP_PAYLOAD_BYTES + 1],
        };
        assert!(SetupEnvelope::new(&identity, oversized).is_err());

        let mut bytes = SetupEnvelope::new(
            &identity,
            SetupMessage::GroupWelcome {
                conversation_id: [13u8; 16],
                transaction_id: txid(),
                welcome: b"signed welcome".to_vec(),
            },
        )
        .expect("signed frame")
        .to_bytes()
        .expect("encoded frame");
        *bytes.last_mut().expect("signature byte") ^= 1;
        let tampered = SetupEnvelope::from_bytes(&bytes).expect("parsed frame");
        assert!(tampered.verify(&identity.peer_id()).is_err());
    }

    #[test]
    fn group_control_debug_redacts_welcome_and_commit_bytes() {
        let identity = Identity::generate().expect("identity");
        let secret = b"SECRET_GROUP_WELCOME_BYTES";
        let commit_secret = b"SECRET_MLS_COMMIT_BYTES";
        let welcome = SetupEnvelope::new(
            &identity,
            SetupMessage::GroupWelcome {
                conversation_id: [14u8; 16],
                transaction_id: txid(),
                welcome: secret.to_vec(),
            },
        )
        .expect("signed welcome");
        let commit = SetupEnvelope::new(
            &identity,
            SetupMessage::GroupCommit {
                conversation_id: [14u8; 16],
                transaction_id: txid(),
                operation: GroupOperation::Add,
                target: None,
                commit: commit_secret.to_vec(),
            },
        )
        .expect("signed commit");

        let debug = format!("{welcome:?}\n{commit:?}");
        assert!(!debug.contains("SECRET_GROUP_WELCOME_BYTES"));
        assert!(!debug.contains("SECRET_MLS_COMMIT_BYTES"));
        assert!(debug.contains("group-welcome"));
        assert!(debug.contains("group-commit"));
        assert!(debug.contains("<redacted>"));
    }

    #[test]
    fn every_role_and_transaction_carries_a_distinct_signed_id() {
        let inviter = Identity::generate().expect("inviter identity");
        let responder = Identity::generate().expect("responder identity");
        let target = Identity::generate().expect("target identity").peer_id();
        let conversation_id = [21u8; 16];
        let ids: Vec<TransactionId> = (0..10).map(|n| [n + 1; TRANSACTION_ID_LEN]).collect();
        let cases = [
            (
                &inviter,
                SetupMessage::KeyPackageRequest {
                    conversation_id,
                    transaction_id: ids[0],
                },
            ),
            (
                &responder,
                SetupMessage::KeyPackageResponse {
                    conversation_id,
                    transaction_id: ids[1],
                    key_package: b"key package".to_vec(),
                },
            ),
            (
                &inviter,
                SetupMessage::Welcome {
                    conversation_id,
                    transaction_id: ids[2],
                    welcome: b"welcome".to_vec(),
                },
            ),
            (
                &responder,
                SetupMessage::WelcomeAck {
                    conversation_id,
                    transaction_id: ids[3],
                    accepted: true,
                },
            ),
            (
                &inviter,
                SetupMessage::GroupJoinRequest {
                    conversation_id,
                    transaction_id: ids[4],
                },
            ),
            (
                &responder,
                SetupMessage::GroupKeyPackageResponse {
                    conversation_id,
                    transaction_id: ids[5],
                    key_package: b"group key package".to_vec(),
                },
            ),
            (
                &inviter,
                SetupMessage::GroupWelcome {
                    conversation_id,
                    transaction_id: ids[6],
                    welcome: b"group welcome".to_vec(),
                },
            ),
            (
                &inviter,
                SetupMessage::GroupCommit {
                    conversation_id,
                    transaction_id: ids[7],
                    operation: GroupOperation::Add,
                    target: Some(target),
                    commit: b"commit".to_vec(),
                },
            ),
            (
                &responder,
                SetupMessage::GroupCommitAck {
                    conversation_id,
                    transaction_id: ids[8],
                    operation: GroupOperation::Add,
                    accepted: true,
                },
            ),
            (
                &responder,
                SetupMessage::GroupWelcomeAck {
                    conversation_id,
                    transaction_id: ids[9],
                    accepted: true,
                },
            ),
        ];

        let mut seen = std::collections::BTreeSet::new();
        for (signer, message) in cases {
            assert!(seen.insert(*message.transaction_id()));
            let envelope = SetupEnvelope::new(signer, message.clone()).expect("signed frame");
            let bytes = envelope.to_bytes().expect("encoded frame");
            let decoded = SetupEnvelope::from_bytes(&bytes).expect("decoded frame");
            assert_eq!(decoded.message.transaction_id(), message.transaction_id());
            decoded.verify(&signer.peer_id()).expect("valid signature");
        }
        assert_eq!(seen.len(), ids.len());
    }

    #[test]
    fn transaction_id_round_trips_and_is_covered_by_the_signature() {
        let identity = Identity::generate().expect("identity");
        let transaction_id = [0xa5u8; TRANSACTION_ID_LEN];
        let envelope = SetupEnvelope::new(
            &identity,
            SetupMessage::WelcomeAck {
                conversation_id: [22u8; 16],
                transaction_id,
                accepted: true,
            },
        )
        .expect("signed ack");
        let mut bytes = envelope.to_bytes().expect("encoded ack");

        // magic || version || ciphersuite || transaction id: the suite and ID
        // are in the signed header.
        assert_eq!(&bytes[..4], &SETUP_MAGIC);
        assert_eq!(&bytes[4..6], &SETUP_VERSION.to_le_bytes());
        assert_eq!(&bytes[6..8], &CIPHERSUITE_ID.to_le_bytes());
        assert_eq!(&bytes[8..8 + TRANSACTION_ID_LEN], &transaction_id);

        let decoded = SetupEnvelope::from_bytes(&bytes).expect("decoded ack");
        assert_eq!(decoded.ciphersuite_id, CIPHERSUITE_ID);
        assert_eq!(decoded.message.transaction_id(), &transaction_id);
        decoded.verify(&identity.peer_id()).expect("valid ack");

        bytes[8] ^= 1;
        let tampered = SetupEnvelope::from_bytes(&bytes).expect("decoded tampered ack");
        assert_ne!(tampered.message.transaction_id(), &transaction_id);
        assert!(matches!(
            tampered.verify(&identity.peer_id()),
            Err(ChatError::InvalidSetup("signature is invalid"))
        ));
    }

    #[test]
    fn version_one_and_unknown_version_frames_are_rejected() {
        let identity = Identity::generate().expect("identity");
        let bytes = SetupEnvelope::new(
            &identity,
            SetupMessage::KeyPackageRequest {
                conversation_id: [23u8; 16],
                transaction_id: txid(),
            },
        )
        .expect("signed frame")
        .to_bytes()
        .expect("encoded frame");

        let mut v1 = bytes.clone();
        v1[4..6].copy_from_slice(&1u16.to_le_bytes());
        let v1_error = SetupEnvelope::from_bytes(&v1).expect_err("v1 is rejected");
        assert!(v1_error.to_string().contains("unsupported"));
        assert!(v1_error.to_string().contains("version 1"));

        for legacy in [1u16, 2, 3] {
            let mut old = bytes.clone();
            old[4..6].copy_from_slice(&legacy.to_le_bytes());
            let error = SetupEnvelope::from_bytes(&old).expect_err("legacy frame is rejected");
            assert!(error.to_string().contains("version"));
        }

        // A version-5 frame cannot be relabelled as v4: the PQ signature is
        // longer than the legacy signature codec.
        let mut downgraded = bytes.clone();
        downgraded[4..6].copy_from_slice(&LEGACY_SETUP_VERSION.to_le_bytes());
        assert!(SetupEnvelope::from_bytes(&downgraded).is_err());

        let mut future = bytes.clone();
        future[4..6].copy_from_slice(&(SETUP_VERSION + 1).to_le_bytes());
        assert!(SetupEnvelope::from_bytes(&future).is_err());

        // Unknown suites fail before any KeyPackage or Welcome reaches OpenMLS.
        let mut wrong_suite = bytes;
        wrong_suite[6..8].copy_from_slice(&0x0013u16.to_le_bytes());
        assert!(SetupEnvelope::from_bytes(&wrong_suite).is_err());
        assert!(SetupEnvelope::new_with_ciphersuite(&identity, message(), 0x0013).is_err());
    }

    #[test]
    fn truncated_and_trailing_transaction_header_bytes_are_rejected() {
        let identity = Identity::generate().expect("identity");
        let bytes = SetupEnvelope::new(
            &identity,
            SetupMessage::KeyPackageRequest {
                conversation_id: [24u8; 16],
                transaction_id: txid(),
            },
        )
        .expect("signed frame")
        .to_bytes()
        .expect("encoded frame");

        for len in 6..6 + TRANSACTION_ID_LEN {
            assert!(SetupEnvelope::from_bytes(&bytes[..len]).is_err());
        }
        let mut trailing = bytes;
        trailing.push(0);
        assert!(SetupEnvelope::from_bytes(&trailing).is_err());
    }

    fn channel_messages(
        parent: [u8; 16],
        channel: [u8; 16],
        transaction_id: TransactionId,
    ) -> Vec<SetupMessage> {
        vec![
            SetupMessage::ChannelKeyPackageRequest {
                conversation_id: parent,
                channel_id: channel,
                transaction_id,
            },
            SetupMessage::ChannelKeyPackageResponse {
                conversation_id: parent,
                channel_id: channel,
                transaction_id,
                key_package: vec![1, 2, 3],
            },
            SetupMessage::ChannelWelcome {
                conversation_id: parent,
                channel_id: channel,
                transaction_id,
                welcome: vec![4, 5, 6],
            },
            SetupMessage::ChannelWelcomeAck {
                conversation_id: parent,
                channel_id: channel,
                transaction_id,
                accepted: true,
            },
            SetupMessage::ChannelCommit {
                conversation_id: parent,
                channel_id: channel,
                transaction_id,
                operation: GroupOperation::Update,
                target: None,
                commit: vec![7, 8, 9],
            },
            SetupMessage::ChannelCommitAck {
                conversation_id: parent,
                channel_id: channel,
                transaction_id,
                operation: GroupOperation::Update,
                accepted: false,
            },
        ]
    }

    #[test]
    fn channel_scope_round_trips_and_is_covered_by_the_signature() {
        let identity = Identity::generate().expect("identity");
        let parent = [31u8; 16];
        let channel = [32u8; 16];
        let transaction_id = [33u8; 16];
        let scope = ChannelScope {
            parent_conversation_id: parent,
            channel_id: channel,
            transaction_id,
        };

        for message in channel_messages(parent, channel, transaction_id) {
            let envelope = SetupEnvelope::new(&identity, message.clone()).expect("signed frame");
            let bytes = envelope.to_bytes().expect("encoded frame");
            let decoded = SetupEnvelope::from_bytes(&bytes).expect("decoded frame");
            assert_eq!(decoded.message, message);
            assert_eq!(decoded.message.channel_scope(), Some(scope));
            decoded
                .verify_channel_scope(&identity.peer_id(), &scope)
                .expect("valid channel scope");
        }

        let mut tampered = SetupEnvelope::new(
            &identity,
            SetupMessage::ChannelKeyPackageRequest {
                conversation_id: parent,
                channel_id: channel,
                transaction_id,
            },
        )
        .expect("signed request");
        if let SetupMessage::ChannelKeyPackageRequest { channel_id, .. } = &mut tampered.message {
            *channel_id = [34u8; 16];
        }
        assert!(matches!(
            tampered.verify_channel_scope(&identity.peer_id(), &scope),
            Err(ChatError::InvalidSetup("signature is invalid"))
        ));
    }

    #[test]
    fn channel_scope_frames_reject_missing_truncated_unknown_and_substituted_values() {
        let identity = Identity::generate().expect("identity");
        let other = Identity::generate().expect("other identity");
        let parent = [35u8; 16];
        let channel = [36u8; 16];
        let transaction_id = [37u8; 16];
        let scope = ChannelScope {
            parent_conversation_id: parent,
            channel_id: channel,
            transaction_id,
        };

        assert!(
            SetupMessage::from_parts(
                CHANNEL_KEY_PACKAGE_REQUEST,
                parent,
                transaction_id,
                Vec::new()
            )
            .is_err()
        );
        assert!(
            SetupMessage::from_parts(
                CHANNEL_KEY_PACKAGE_REQUEST,
                parent,
                transaction_id,
                channel[..8].to_vec()
            )
            .is_err()
        );
        assert!(SetupMessage::from_parts(200, parent, transaction_id, Vec::new()).is_err());

        let envelope = SetupEnvelope::new(
            &identity,
            SetupMessage::ChannelKeyPackageRequest {
                conversation_id: parent,
                channel_id: channel,
                transaction_id,
            },
        )
        .expect("signed channel request");
        envelope
            .verify_channel_scope(&identity.peer_id(), &scope)
            .expect("matching scope");
        assert!(matches!(
            envelope.verify_channel_scope(&other.peer_id(), &scope),
            Err(ChatError::UnexpectedSender)
        ));
        for wrong in [
            ChannelScope {
                parent_conversation_id: [38u8; 16],
                ..scope
            },
            ChannelScope {
                channel_id: [39u8; 16],
                ..scope
            },
            ChannelScope {
                transaction_id: [40u8; 16],
                ..scope
            },
        ] {
            assert!(matches!(
                envelope.verify_channel_scope(&identity.peer_id(), &wrong),
                Err(ChatError::InvalidSetup(
                    "setup frame channel scope does not match the operation"
                ))
            ));
        }
    }
}
