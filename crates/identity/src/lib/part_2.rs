#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn generated_identities_are_unique_and_internally_consistent() {
        let first = Identity::generate().expect("identity generation");
        let second = Identity::generate().expect("identity generation");

        assert_ne!(first.peer_id(), second.peer_id());
        assert_eq!(first.peer_id(), first.public_key().to_peer_id());
        assert_ne!(first.fingerprint(), second.fingerprint());
        assert_eq!(
            PublicKey::try_decode_protobuf(&first.public_key_bytes()).expect("public key decode"),
            *first.public_key()
        );
    }

    #[test]
    fn role_keys_are_independent_and_wrong_role_signatures_fail() {
        let identity = Identity::generate().expect("identity");
        let roles = [
            IdentityRole::Root,
            IdentityRole::Device,
            IdentityRole::Transport,
            IdentityRole::Mls,
            IdentityRole::Application,
            IdentityRole::File,
        ];
        let mut keys = Vec::new();
        for role in roles {
            let key = identity.role_public_bytes(role).expect("role key");
            assert!(!keys.contains(&key), "role {role} reused a key");
            keys.push(key);
        }

        let message = b"role separation";
        let mls = identity
            .sign_with_role(IdentityRole::Mls, message)
            .expect("mls signature");
        assert!(
            identity
                .verify_with_role(IdentityRole::Mls, message, &mls)
                .expect("verify mls")
        );
        assert!(
            !identity
                .verify_with_role(IdentityRole::Application, message, &mls)
                .expect("verify app")
        );
        assert!(
            !identity
                .verify_with_role(IdentityRole::File, message, &mls)
                .expect("verify file")
        );

        let transport = identity.sign(message).expect("transport signature");
        assert!(
            !identity
                .verify_with_role(IdentityRole::Mls, message, &transport)
                .expect("verify mls")
        );
    }

    #[test]
    fn raw_public_key_helper_matches_the_transport_key_and_rejects_invalid_input() {
        let identity = Identity::generate().expect("identity");
        let raw = identity.ed25519_public_bytes().expect("raw public key");
        assert_eq!(raw.len(), 32);
        assert_eq!(
            raw_ed25519_public_bytes_from_protobuf(&identity.public_key_bytes()).expect("decoded"),
            raw
        );
        assert!(raw_ed25519_public_bytes_from_protobuf(&[0xff]).is_err());
        assert_ne!(
            raw,
            Identity::generate()
                .expect("other")
                .ed25519_public_bytes()
                .unwrap()
        );
    }

    #[test]
    fn signatures_verify_and_reject_modified_messages() {
        let identity = Identity::generate().expect("identity generation");
        let signature = identity.sign(b"contact request").expect("sign");

        assert!(identity.verify(b"contact request", &signature));
        assert!(!identity.verify(b"contact request!", &signature));
        assert!(!identity.verify(b"contact request", b"bad signature"));

        let other = Identity::generate().expect("identity generation");
        assert!(!other.verify(b"contact request", &signature));
    }

    #[test]
    fn valid_root_rotation_preserves_transport_and_role_keys() {
        let mut identity = Identity::generate().expect("identity");
        let trusted_root = identity.initial_root();
        let old_peer = identity.peer_id();
        let old_mls = identity
            .role_public_bytes(IdentityRole::Mls)
            .expect("mls key");
        let next = RootKey::generate();
        let record = identity
            .rotate_root(next, unix_time_seconds())
            .expect("root rotation");

        assert_eq!(identity.peer_id(), old_peer);
        assert_eq!(
            identity
                .role_public_bytes(IdentityRole::Mls)
                .expect("mls key"),
            old_mls
        );
        identity
            .verify_rotation(trusted_root, &record, unix_time_seconds())
            .expect("rotation continuity");
        identity
            .validate_certificates()
            .expect("certificates after rotation");
    }

    #[test]
    fn forged_and_stale_root_rotations_are_rejected() {
        let mut identity = Identity::generate().expect("identity");
        let trusted_root = identity.initial_root();
        let next = RootKey::generate();
        let record = identity
            .rotate_root(next, unix_time_seconds())
            .expect("root rotation");

        let mut forged_bytes = record.to_bytes();
        forged_bytes[137] ^= 0x01;
        let forged = RotationRecord::from_bytes(&forged_bytes).expect("tampered record");
        assert!(
            identity
                .verify_rotation(trusted_root, &forged, unix_time_seconds())
                .is_err()
        );
        assert!(
            identity
                .verify_rotation([9u8; 32], &record, unix_time_seconds())
                .is_err()
        );

        let mut rewound_bytes = record.to_bytes();
        let future = unix_time_seconds() + 10_000;
        rewound_bytes[65..73].copy_from_slice(&future.to_le_bytes());
        let rewound = RotationRecord::from_bytes(&rewound_bytes).expect("rewound record");
        assert!(
            identity
                .verify_rotation(trusted_root, &rewound, unix_time_seconds())
                .is_err()
        );
    }

    #[test]
    fn bundle_round_trip_preserves_separated_roles() {
        let identity = Identity::generate().expect("identity");
        let encoded = identity.export_bundle_bytes().expect("bundle");
        let restored = Identity::import_bundle_bytes(&encoded).expect("restore");

        assert_eq!(restored.peer_id(), identity.peer_id());
        assert_eq!(restored.fingerprint(), identity.fingerprint());
        for role in IdentityRole::ALL {
            assert_eq!(
                restored.role_public_bytes(role).expect("role key"),
                identity.role_public_bytes(role).expect("role key")
            );
        }
    }

    #[test]
    fn debug_output_never_contains_private_keys() {
        let identity = Identity::generate().expect("identity generation");
        let debug = format!("{identity:?}");

        assert!(debug.contains("<redacted>"));
        assert!(debug.contains(identity.peer_id().to_string().as_str()));
        assert!(debug.contains(identity.fingerprint().as_str()));

        for role in IdentityRole::ALL {
            let bytes = match role {
                IdentityRole::Transport => identity
                    .bundle
                    .transport()
                    .to_protobuf_encoding()
                    .expect("private key encoding"),
                _ => {
                    let key = identity.bundle.role_key(role).expect("role key").to_bytes();
                    key.to_vec()
                }
            };
            let hex: String = bytes
                .iter()
                .map(|byte| format!("{byte:02x}"))
                .collect::<Vec<_>>()
                .join("");
            assert!(!debug.contains(&hex), "debug exposed {role} key bytes");
        }
    }

    #[test]
    fn certified_role_keys_come_from_the_matching_certificate() {
        let identity = Identity::generate().expect("identity");
        let proof = identity.proof().to_bytes();
        let now = unix_time_seconds();

        for role in IdentityRole::WIRE_ROLES {
            let certified = certified_role_public_key(&proof, role, &identity.peer_id(), now)
                .expect("role key");
            assert_eq!(
                certified,
                identity.role_public_bytes(role).expect("local key")
            );
        }
        assert_ne!(
            certified_role_public_key(&proof, IdentityRole::Mls, &identity.peer_id(), now)
                .expect("mls key"),
            identity.ed25519_public_bytes().expect("transport key")
        );
    }

    #[test]
    fn expired_and_revoked_proofs_are_rejected_by_role_verification() {
        let mut identity = Identity::generate().expect("identity");
        let message = b"certified wire payload";
        let signature = identity
            .sign_with_role(IdentityRole::Application, message)
            .expect("application signature");
        let expired_at = identity
            .certificate(IdentityRole::Application)
            .expect("application certificate")
            .expires_at();

        assert!(matches!(
            certified_role_public_key(
                &identity.proof().to_bytes(),
                IdentityRole::Application,
                &identity.peer_id(),
                expired_at,
            ),
            Err(IdentityError::ExpiredCertificate)
        ));
        assert!(
            verify_application_signature(
                &identity.proof().to_bytes(),
                IdentityRole::Application,
                &identity.peer_id(),
                message,
                &signature,
                expired_at,
            )
            .is_err()
        );

        identity
            .revoke_role(IdentityRole::Application)
            .expect("revoke application role");
        assert!(identity.is_role_revoked(IdentityRole::Application));
        assert!(matches!(
            certified_role_public_key(
                &identity.proof().to_bytes(),
                IdentityRole::Application,
                &identity.peer_id(),
                unix_time_seconds(),
            ),
            Err(IdentityError::RevokedIdentity)
        ));
        assert!(identity.revoke_role(IdentityRole::Root).is_err());
    }

    #[test]
    fn substituted_proofs_and_transport_signatures_fail_role_verification() {
        let identity = Identity::generate().expect("identity");
        let other = Identity::generate().expect("other identity");
        let message = b"certified wire payload";
        let signature = identity
            .sign_with_role(IdentityRole::Application, message)
            .expect("application signature");
        let now = unix_time_seconds();

        assert!(
            verify_application_signature(
                &other.proof().to_bytes(),
                IdentityRole::Application,
                &identity.peer_id(),
                message,
                &signature,
                now,
            )
            .is_err()
        );

        let transport_signature = identity.sign(message).expect("transport signature");
        assert!(
            verify_application_signature(
                &identity.proof().to_bytes(),
                IdentityRole::Application,
                &identity.peer_id(),
                message,
                &transport_signature,
                now,
            )
            .is_err()
        );
    }
}
