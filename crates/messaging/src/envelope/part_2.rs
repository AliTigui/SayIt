#[cfg(test)]
mod tests {
    use super::*;
    use p2p_identity::{CERTIFICATE_BYTES, IDENTITY_PROOF_HEADER_BYTES};

    fn params() -> EnvelopeParams {
        EnvelopeParams {
            conversation_id: [7u8; 16],
            epoch: 0,
            message_id: [9u8; 16],
            sender_sequence: 1,
            created_at: 1_700_000_000,
            kind: MessageKind::Text,
        }
    }

    #[test]
    fn envelope_round_trip_preserves_fields_and_verifies() {
        let identity = Identity::generate().expect("identity");
        let envelope = Envelope::new(&identity, params(), b"opaque ciphertext".to_vec())
            .expect("signed envelope");
        let bytes = envelope.to_bytes().expect("encoded envelope");
        let decoded = Envelope::from_bytes(&bytes).expect("decoded envelope");
        assert_eq!(decoded, envelope);
        decoded.verify().expect("valid signature");
    }

    #[test]
    fn signed_envelope_exposes_transferable_authorship_and_clear_metadata() {
        let identity = Identity::generate().expect("identity");
        let expected = params();
        let envelope = Envelope::new(&identity, expected, b"opaque ciphertext".to_vec())
            .expect("signed envelope");
        let bytes = envelope.to_bytes().expect("encoded envelope");
        let decoded = Envelope::from_bytes(&bytes).expect("decoded envelope");

        // Any party holding only the wire bytes can verify the signature. This
        // is positive evidence of authorship; no deniability is claimed.
        decoded.verify().expect("third-party verification");

        // Conversation ID, epoch, time, sender, kind, and sequence are parsed
        // before any decryption, so they are not confidential on the wire.
        assert_eq!(decoded.conversation_id, expected.conversation_id);
        assert_eq!(decoded.epoch, expected.epoch);
        assert_eq!(decoded.sender_sequence, expected.sender_sequence);
        assert_eq!(decoded.created_at, expected.created_at);
        assert_eq!(decoded.kind, expected.kind);
        assert_eq!(decoded.sender, identity.peer_id());
        assert!(
            bytes
                .windows(expected.conversation_id.len())
                .any(|window| window == expected.conversation_id),
            "conversation ID is present in the clear"
        );
    }

    #[test]
    fn tampering_with_payload_or_key_is_rejected() {
        let identity = Identity::generate().expect("identity");
        let envelope = Envelope::new(&identity, params(), b"opaque ciphertext".to_vec())
            .expect("signed envelope");
        let mut changed = envelope.clone();
        changed.payload.push(0);
        assert!(changed.verify().is_err());

        let other = Identity::generate().expect("other identity");
        let mut mismatched = envelope;
        mismatched.sender_public_key = other
            .role_public_bytes(IdentityRole::Application)
            .expect("application role key")
            .to_vec();
        assert!(mismatched.verify().is_err());
    }

    fn tampered_proof(identity: &Identity) -> Vec<u8> {
        let mut bytes = identity.proof().to_bytes();
        // The application certificate is fourth in canonical role order. This
        // byte is inside its signed public key, so parsing still succeeds but
        // certificate and frame verification must fail.
        let index = IDENTITY_PROOF_HEADER_BYTES + CERTIFICATE_BYTES * 4 + 34;
        bytes[index] ^= 0x01;
        bytes
    }

    #[test]
    fn wrong_role_and_transport_signatures_are_rejected() {
        let identity = Identity::generate().expect("identity");
        let mut envelope = Envelope::new(&identity, params(), b"opaque ciphertext".to_vec())
            .expect("signed envelope");
        let signed_bytes = envelope.signing_bytes().expect("signed bytes");

        let file_signature = identity
            .sign_with_role(IdentityRole::File, &signed_bytes)
            .expect("file role signature");
        envelope.signature = file_signature.as_slice().try_into().expect("signature");
        assert!(matches!(envelope.verify(), Err(MessageError::BadSignature)));

        let transport_signature = identity.sign(&signed_bytes).expect("transport signature");
        envelope.signature = transport_signature
            .as_slice()
            .try_into()
            .expect("signature");
        assert!(matches!(envelope.verify(), Err(MessageError::BadSignature)));
    }

    #[test]
    fn substituted_and_tampered_proofs_are_rejected() {
        let identity = Identity::generate().expect("identity");
        let other = Identity::generate().expect("other identity");
        let envelope = Envelope::new(&identity, params(), b"opaque ciphertext".to_vec())
            .expect("signed envelope");

        let mut substituted = envelope.clone();
        substituted.identity_proof = other.proof().to_bytes();
        assert!(matches!(substituted.verify(), Err(MessageError::BadPeerId)));

        let mut tampered = envelope.clone();
        tampered.identity_proof = tampered_proof(&identity);
        assert!(tampered.verify().is_err());
        assert!(
            tampered
                .sender_role_public_key(IdentityRole::Application)
                .is_err()
        );

        let certified = envelope
            .sender_role_public_key(IdentityRole::Application)
            .expect("certified application key");
        assert_eq!(
            certified,
            identity
                .role_public_bytes(IdentityRole::Application)
                .expect("local application key")
        );
        assert_ne!(
            certified,
            identity.ed25519_public_bytes().expect("transport key")
        );
    }

    #[test]
    fn malformed_encodings_are_rejected_without_panics() {
        assert!(matches!(
            Envelope::from_bytes(&[]),
            Err(MessageError::BadProtocol)
        ));
        let identity = Identity::generate().expect("identity");
        let envelope = Envelope::new(&identity, params(), vec![]).expect("envelope");
        let mut bytes = envelope.to_bytes().expect("bytes");
        bytes.push(0);
        assert!(matches!(
            Envelope::from_bytes(&bytes),
            Err(MessageError::TrailingBytes)
        ));
        bytes.truncate(bytes.len() - 1);
        let next_version = ENVELOPE_VERSION + 1;
        bytes[4..6].copy_from_slice(&next_version.to_le_bytes());
        assert!(matches!(
            Envelope::from_bytes(&bytes),
            Err(MessageError::UnsupportedVersion(version)) if version == next_version
        ));
    }

    #[test]
    fn oversized_payload_is_rejected() {
        let identity = Identity::generate().expect("identity");
        let result = Envelope::new(&identity, params(), vec![0u8; MAX_PAYLOAD_BYTES + 1]);
        assert!(matches!(result, Err(MessageError::TooLarge { .. })));
    }

    #[test]
    fn debug_output_omits_payload_and_signature() {
        let identity = Identity::generate().expect("identity");
        let envelope =
            Envelope::new(&identity, params(), b"SECRET_PAYLOAD".to_vec()).expect("envelope");
        let debug = format!("{envelope:?}");
        assert!(!debug.contains("SECRET_PAYLOAD"));
        assert!(debug.contains("payload_len"));
    }

    #[test]
    fn channel_kind_has_a_fixed_wire_code_and_round_trips() {
        assert_eq!(MessageKind::Channel.code(), 8);
        assert_eq!(MessageKind::from_code(8), Some(MessageKind::Channel));

        let mut channel_params = params();
        channel_params.kind = MessageKind::Channel;
        let identity = Identity::generate().expect("identity");
        let envelope = Envelope::new(&identity, channel_params, b"opaque CHN1 body".to_vec())
            .expect("signed channel envelope");
        let bytes = envelope.to_bytes().expect("encoded envelope");
        let decoded = Envelope::from_bytes(&bytes).expect("decoded envelope");
        assert_eq!(decoded.kind, MessageKind::Channel);
        assert_eq!(decoded, envelope);
        decoded.verify().expect("valid channel signature");
    }

    #[test]
    fn deterministic_bit_flips_never_produce_a_verified_envelope() {
        let identity = Identity::generate().expect("identity");
        let envelope = Envelope::new(&identity, params(), b"opaque ciphertext".to_vec())
            .expect("signed envelope");
        let bytes = envelope.to_bytes().expect("encoded envelope");

        for index in 0..bytes.len() {
            let mut mutated = bytes.clone();
            mutated[index] ^= 0x01;
            if let Ok(decoded) = Envelope::from_bytes(&mutated) {
                assert!(
                    decoded.verify().is_err(),
                    "bit {index} produced a verified envelope"
                );
            }
        }
    }

    #[test]
    fn every_truncated_encoding_is_rejected_without_panics() {
        let identity = Identity::generate().expect("identity");
        let envelope = Envelope::new(&identity, params(), b"opaque ciphertext".to_vec())
            .expect("signed envelope");
        let bytes = envelope.to_bytes().expect("encoded envelope");

        for len in 0..bytes.len() {
            assert!(
                Envelope::from_bytes(&bytes[..len]).is_err(),
                "prefix of length {len} was accepted"
            );
        }
    }

    fn v3_inner() -> V3InnerFrame {
        V3InnerFrame {
            conversation_id: [0x11; 16],
            message_id: [0x22; 16],
            sender: Identity::generate().expect("sender").peer_id(),
            sender_sequence: 7,
            created_at: 1_700_000_001,
            kind: MessageKind::Text,
            body: b"MLS-protected application frame".to_vec(),
        }
    }

    #[test]
    fn v3_wire_has_no_stable_sender_or_message_metadata() {
        let identity = Identity::generate().expect("identity");
        let route = [0x77; V3_ROUTE_TAG_LEN];
        let key = [0x33; V3_MAC_LEN];
        let envelope = EnvelopeV3::new(route, vec![0xaa; 128], &key).expect("v3 envelope");
        let bytes = envelope.to_bytes().expect("encoded v3");

        assert_eq!(&bytes[..4], V3_MAGIC);
        assert_eq!(&bytes[4..6], &ENVELOPE_V3_VERSION.to_le_bytes());
        assert!(
            !bytes
                .windows(16)
                .any(|w| w == identity.peer_id().to_bytes())
        );
        assert!(!bytes.windows(16).any(|w| w == [0x22; 16]));
        assert!(!bytes.windows(16).any(|w| w == [0x11; 16]));
        assert!(format!("{envelope:?}").contains("<mls ciphertext>"));
        assert!(!format!("{envelope:?}").contains("aa"));

        let decoded = EnvelopeV3::from_bytes(&bytes).expect("decoded v3");
        decoded.verify_mac(&key).expect("valid group MAC");
        assert_eq!(decoded.route_tag, route);
        assert_eq!(decoded.body, vec![0xaa; 128]);
    }

    #[test]
    fn v3_mac_rejects_body_nonce_route_tag_and_version_tampering() {
        let key = [0x44; V3_MAC_LEN];
        let envelope = EnvelopeV3::new([0x55; 32], vec![0x66; 96], &key).expect("v3 envelope");
        let bytes = envelope.to_bytes().expect("encoded v3");

        assert!(matches!(
            EnvelopeV3::from_bytes(&[0u8; 8]),
            Err(MessageError::BadProtocol)
        ));

        for index in [4, 6, 22, 38, 42, bytes.len() - 1] {
            let mut changed = bytes.clone();
            changed[index] ^= 0x01;
            if let Ok(decoded) = EnvelopeV3::from_bytes(&changed) {
                assert!(
                    decoded.verify_mac(&key).is_err(),
                    "byte {index} produced an authenticated frame"
                );
            }
        }

        let mut trailing = bytes.clone();
        trailing.push(0);
        assert!(matches!(
            EnvelopeV3::from_bytes(&trailing),
            Err(MessageError::TrailingBytes)
        ));

        let mut future = bytes.clone();
        future[4..6].copy_from_slice(&(ENVELOPE_V3_VERSION + 1).to_le_bytes());
        assert!(matches!(
            EnvelopeV3::from_bytes(&future),
            Err(MessageError::UnsupportedVersion(_))
        ));
    }

    #[test]
    fn v3_inner_frame_round_trips_and_rejects_tampering() {
        let frame = v3_inner();
        let bytes = frame.to_bytes().expect("encoded inner frame");
        assert_eq!(V3InnerFrame::from_bytes(&bytes).expect("decoded"), frame);
        assert!(format!("{frame:?}").contains("<redacted>"));
        assert!(!format!("{frame:?}").contains("MLS-protected"));

        for index in 0..bytes.len() {
            let mut changed = bytes.clone();
            changed[index] ^= 0x01;
            assert!(
                V3InnerFrame::from_bytes(&changed).is_err()
                    || V3InnerFrame::from_bytes(&changed).expect("decoded") != frame,
                "bit {index} left the inner frame unchanged"
            );
        }
        let mut empty_body = frame.clone();
        empty_body.body.clear();
        assert!(empty_body.to_bytes().is_err());
    }

    #[test]
    fn every_v3_prefix_is_rejected_without_panics() {
        let envelope = EnvelopeV3::new([0x88; 32], vec![0x99; 64], &[0x01; 32]).expect("v3");
        let bytes = envelope.to_bytes().expect("encoded v3");
        for len in 0..bytes.len() {
            assert!(
                EnvelopeV3::from_bytes(&bytes[..len]).is_err(),
                "v3 prefix of length {len} was accepted"
            );
        }
    }

    #[test]
    fn v4_route_tag_is_random_and_outer_frame_hides_stable_metadata() {
        let identity = Identity::generate().expect("identity");
        let key = [0x55; V4_MAC_LEN];
        let first = EnvelopeV4::new(vec![0xaa; 128], &key).expect("first v4");
        let second = EnvelopeV4::new(vec![0xaa; 128], &key).expect("second v4");
        assert_ne!(first.route_tag, second.route_tag);
        assert_ne!(first.nonce, second.nonce);

        let bytes = first.to_bytes().expect("encoded v4");
        assert_eq!(&bytes[..4], V4_MAGIC);
        assert_eq!(&bytes[4..6], &ENVELOPE_V4_VERSION.to_le_bytes());
        assert!(
            !bytes
                .windows(16)
                .any(|w| w == identity.peer_id().to_bytes())
        );
        assert!(!bytes.windows(16).any(|w| w == [0x11; 16]));
        assert!(!bytes.windows(16).any(|w| w == [0x22; 16]));
        assert!(format!("{first:?}").contains("<random selector>"));
        assert!(!format!("{first:?}").contains("aa"));

        let decoded = EnvelopeV4::from_bytes(&bytes).expect("decoded v4");
        decoded.verify_mac(&key).expect("valid group MAC");
        assert_eq!(decoded.route_tag, first.route_tag);
        assert_eq!(decoded.body, vec![0xaa; 128]);

        // The two-step API exists so the random tag can be bound into AEAD AAD
        // before the protected body is installed; it still rejects a caller-
        // supplied tag because no setter is exposed.
        let mut prepared = EnvelopeV4::with_random_header().expect("fresh header");
        prepared
            .set_body_and_sign(vec![0xaa; 128], &key)
            .expect("signed body");
        prepared.verify_mac(&key).expect("valid prepared MAC");
        assert_ne!(prepared.route_tag, first.route_tag);
    }

    #[test]
    fn v4_mac_rejects_tampering_and_legacy_wire_is_rejected() {
        let key = [0x66; V4_MAC_LEN];
        let envelope = EnvelopeV4::new(vec![0x77; 96], &key).expect("v4 envelope");
        let bytes = envelope.to_bytes().expect("encoded v4");

        for index in [4, 6, 22, 38, 42, bytes.len() - 1] {
            let mut changed = bytes.clone();
            changed[index] ^= 0x01;
            if let Ok(decoded) = EnvelopeV4::from_bytes(&changed) {
                assert!(
                    decoded.verify_mac(&key).is_err(),
                    "byte {index} produced an authenticated frame"
                );
            }
        }

        let mut trailing = bytes.clone();
        trailing.push(0);
        assert!(matches!(
            EnvelopeV4::from_bytes(&trailing),
            Err(MessageError::TrailingBytes)
        ));

        let legacy = EnvelopeV3::new([0x11; 32], vec![0x22; 64], &[0x33; 32]).expect("v3");
        assert!(EnvelopeV4::from_bytes(&legacy.to_bytes().expect("v3 bytes")).is_err());

        for len in 0..bytes.len() {
            assert!(
                EnvelopeV4::from_bytes(&bytes[..len]).is_err(),
                "v4 prefix of length {len} was accepted"
            );
        }
    }

    #[test]
    fn v4_malformed_headers_are_rejected_before_body_allocation() {
        let key = [0x88; V4_MAC_LEN];
        let bytes = EnvelopeV4::new(vec![0x99; 64], &key)
            .expect("v4 envelope")
            .to_bytes()
            .expect("encoded v4");
        let body_len_offset = 4 + 2 + V4_ROUTE_TAG_LEN + V4_NONCE_LEN;

        let mut bad_magic = bytes.clone();
        bad_magic[0] ^= 0x01;
        assert!(matches!(
            EnvelopeV4::from_bytes(&bad_magic),
            Err(MessageError::BadProtocol)
        ));

        let mut bad_version = bytes.clone();
        bad_version[4..6].copy_from_slice(&3u16.to_le_bytes());
        assert!(matches!(
            EnvelopeV4::from_bytes(&bad_version),
            Err(MessageError::UnsupportedVersion(3))
        ));

        let mut zero_length = bytes.clone();
        zero_length[body_len_offset..body_len_offset + 4].copy_from_slice(&0u32.to_le_bytes());
        assert!(EnvelopeV4::from_bytes(&zero_length).is_err());

        let mut huge_length = bytes.clone();
        huge_length[body_len_offset..body_len_offset + 4].copy_from_slice(&u32::MAX.to_le_bytes());
        assert!(
            EnvelopeV4::from_bytes(&huge_length).is_err(),
            "an attacker-declared body length must not drive allocation"
        );

        let oversized = vec![0u8; MAX_ENVELOPE_BYTES + 1];
        assert!(matches!(
            EnvelopeV4::from_bytes(&oversized),
            Err(MessageError::TooLarge { .. })
        ));
    }
}
