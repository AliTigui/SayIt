#[cfg(test)]
mod tests {
    use super::*;
    use crate::MAX_CHUNK_PLAINTEXT_BYTES;

    fn config(dir: &Path) -> FileConfig {
        FileConfig {
            quarantine_dir: dir.to_path_buf(),
            quarantine_deletion: QuarantineDeletionPolicy::Retain,
        }
    }

    fn explicit_config(dir: &Path) -> FileConfig {
        FileConfig {
            quarantine_dir: dir.to_path_buf(),
            quarantine_deletion: QuarantineDeletionPolicy::Explicit,
        }
    }

    #[test]
    fn file_config_debug_redacts_the_local_quarantine_path() {
        let dir = tempfile::tempdir().expect("temp dir");
        let secret_path = dir.path().join("SENTINEL_QUARANTINE_DIRECTORY");
        let debug = format!("{:?}", config(&secret_path));

        assert!(debug.contains("quarantine_deletion"));
        assert!(!debug.contains("SENTINEL_QUARANTINE_DIRECTORY"));
        assert!(!debug.contains(secret_path.to_string_lossy().as_ref()));
    }

    fn read_all(dir: &Path) -> Vec<u8> {
        let mut all = Vec::new();
        for entry in fs::read_dir(dir).expect("quarantine entries") {
            let path = entry.expect("entry").path();
            if path.is_file() {
                all.extend(fs::read(path).expect("quarantine file"));
            }
        }
        all
    }

    #[test]
    fn pairwise_incoming_transfer_binds_offer_chunks_and_manifest() {
        let root = p2p_identity::Identity::generate().expect("root identity");
        let contact = p2p_identity::Identity::generate().expect("contact identity");
        let pairwise = p2p_identity::PairwiseIdentityRecord::new_random(
            &root,
            contact.peer_id(),
            p2p_identity::unix_time_seconds(),
        )
        .expect("pairwise identity");
        let application_key = pairwise
            .identity()
            .pq_role_public_bytes(p2p_identity::IdentityRole::Application)
            .expect("pairwise application key");
        let directory = tempfile::tempdir().expect("directory");
        let source = directory.path().join("pairwise-transfer.txt");
        fs::write(&source, b"pairwise identity on every file frame").expect("source file");

        let mut outgoing = OutgoingFile::new(&source).expect("outgoing transfer");
        let offer = outgoing
            .offer_frame(pairwise.identity())
            .expect("pairwise offer");
        let mut incoming = IncomingFile::new_pairwise(
            &offer,
            contact.peer_id(),
            pairwise.pairwise_peer(),
            &application_key,
            &config(&directory.path().join("quarantine")),
        )
        .expect("pairwise incoming transfer");
        assert_eq!(incoming.peer(), contact.peer_id());

        outgoing.mark_accepted();
        let chunk = outgoing
            .next_chunk_frame(pairwise.identity())
            .expect("create pairwise chunk")
            .expect("one chunk");
        incoming
            .accept_chunk(&chunk)
            .expect("verify pairwise chunk");
        outgoing
            .mark_acked(0, true)
            .expect("record chunk acknowledgement");
        let manifest = outgoing
            .manifest_frame(pairwise.identity())
            .expect("pairwise manifest");
        incoming
            .verify_manifest(&manifest)
            .expect("verify pairwise manifest");
        assert!(matches!(
            incoming.status(),
            TransferStatus::IntegrityVerified
        ));
    }

    #[cfg(unix)]
    #[test]
    fn restricted_quarantine_directory_rejects_symlink() {
        use std::os::unix::fs::symlink;

        let directory = tempfile::tempdir().expect("temp dir");
        let target = directory.path().join("target");
        fs::create_dir(&target).expect("target directory");
        let link = directory.path().join("quarantine-link");
        symlink(&target, &link).expect("quarantine symlink");

        assert_eq!(create_restricted_dir(&link), Err(FileError::Quarantine));
        assert_eq!(fs::read_dir(&target).expect("target entries").count(), 0);
    }

    #[cfg(unix)]
    #[test]
    fn restricted_quarantine_directory_rejects_symlinked_parent() {
        use std::os::unix::fs::symlink;

        let directory = tempfile::tempdir().expect("temp dir");
        let target = directory.path().join("target");
        fs::create_dir(&target).expect("target directory");
        let link = directory.path().join("quarantine-parent-link");
        symlink(&target, &link).expect("parent symlink");

        let path = link.join("child");
        assert_eq!(create_restricted_dir(&path), Err(FileError::Quarantine));
        assert_eq!(fs::read_dir(&target).expect("target entries").count(), 0);
    }

    #[test]
    fn restricted_quarantine_directory_rejects_parent_traversal() {
        let directory = tempfile::tempdir().expect("temp dir");
        let path = directory
            .path()
            .join("quarantine")
            .join("..")
            .join("escaped");
        assert_eq!(create_restricted_dir(&path), Err(FileError::Quarantine));
        assert!(!directory.path().join("escaped").exists());
    }

    #[test]
    fn multichunk_transfer_verifies_integrity_without_writing_plaintext() {
        let sender = p2p_identity::Identity::generate().expect("sender");
        let dir = tempfile::tempdir().expect("temp dir");
        let source = dir.path().join("transfer.bin");
        let sentinel = b"quarantine-plaintext-sentinel";
        let mut payload = vec![7u8; MAX_CHUNK_PLAINTEXT_BYTES + 97];
        payload.extend_from_slice(sentinel);
        fs::write(&source, &payload).expect("source file");

        let mut outgoing = OutgoingFile::new(&source).expect("outgoing");
        assert_eq!(outgoing.chunk_count(), 2);
        let offer = outgoing.offer_frame(&sender).expect("offer");
        let quarantine = dir.path().join("quarantine");
        let mut incoming =
            IncomingFile::new(&offer, sender.peer_id(), &config(&quarantine)).expect("incoming");

        let mut chunks = 0;
        while let Some(chunk) = outgoing.next_chunk_frame(&sender).expect("chunk") {
            incoming.accept_chunk(&chunk).expect("accept chunk");
            outgoing.mark_acked(chunks, true).expect("ack chunk");
            chunks += 1;
        }
        assert_eq!(chunks, 2);
        assert!(outgoing.all_chunks_acked());

        let manifest = outgoing.manifest_frame(&sender).expect("manifest");
        let result = incoming
            .verify_manifest(&manifest)
            .expect("verify manifest");
        assert_eq!(result.chunks_verified, 2);
        assert_eq!(result.plaintext_len, payload.len());
        assert_eq!(incoming.status(), crate::TransferStatus::IntegrityVerified);
        assert_eq!(incoming.scan_status(), ScanStatus::Unavailable);
        let raw = read_all(&quarantine.join(hex(incoming.transfer_id())));
        assert!(
            !raw.windows(sentinel.len()).any(|window| window == sentinel),
            "quarantine must not contain plaintext"
        );
    }

    #[test]
    fn tampered_chunk_is_rejected_before_quarantine_write() {
        let sender = p2p_identity::Identity::generate().expect("sender");
        let dir = tempfile::tempdir().expect("temp dir");
        let source = dir.path().join("file.bin");
        fs::write(&source, vec![11u8; 100]).expect("source");
        let mut outgoing = OutgoingFile::new(&source).expect("outgoing");
        let offer = outgoing.offer_frame(&sender).expect("offer");
        let quarantine = dir.path().join("quarantine");
        let mut incoming =
            IncomingFile::new(&offer, sender.peer_id(), &config(&quarantine)).expect("incoming");
        let chunk = outgoing.next_chunk_frame(&sender).expect("chunk").unwrap();
        let mut tampered_message = chunk.message.clone();
        if let FileMessage::Chunk { ciphertext, .. } = &mut tampered_message {
            let last = ciphertext.len() - 1;
            ciphertext[last] ^= 0x01;
        }
        let tampered = FileEnvelope::new(&sender, tampered_message).expect("re-signed tampering");
        assert!(matches!(
            incoming.accept_chunk(&tampered),
            Err(FileError::Crypto)
        ));
    }

    #[test]
    fn abort_clears_partial_transfer_state_and_quarantine() {
        let sender = p2p_identity::Identity::generate().expect("sender");
        let dir = tempfile::tempdir().expect("temp dir");
        let source = dir.path().join("file.bin");
        fs::write(&source, vec![13u8; 100]).expect("source");
        let mut outgoing = OutgoingFile::new(&source).expect("outgoing");
        let offer = outgoing.offer_frame(&sender).expect("offer");
        let quarantine_root = dir.path().join("quarantine");
        let mut incoming = IncomingFile::new(&offer, sender.peer_id(), &config(&quarantine_root))
            .expect("incoming");
        let chunk = outgoing
            .next_chunk_frame(&sender)
            .expect("chunk")
            .expect("one chunk");
        incoming.accept_chunk(&chunk).expect("partial chunk");

        let transfer_dir = quarantine_root.join(hex(incoming.transfer_id()));
        assert!(transfer_dir.exists());
        outgoing
            .abort("Transfer aborted by user")
            .expect("abort outgoing");
        incoming
            .abort("Transfer aborted by user")
            .expect("abort incoming");

        assert_eq!(
            incoming.status(),
            crate::TransferStatus::Failed("Transfer aborted by user")
        );
        assert_eq!(incoming.approval(), ReleaseApproval::Cancelled);
        assert!(incoming.quarantine_deleted());
        assert!(!transfer_dir.exists());
        assert!(incoming.accept_chunk(&chunk).is_err());
        assert!(outgoing.next_chunk_frame(&sender).is_err());
        assert!(incoming.abort("Again").is_err());
    }

    #[test]
    fn duplicate_chunk_and_manifest_hash_mismatch_are_rejected() {
        let sender = p2p_identity::Identity::generate().expect("sender");
        let dir = tempfile::tempdir().expect("temp dir");
        let source = dir.path().join("file.bin");
        fs::write(&source, vec![12u8; 100]).expect("source");
        let mut outgoing = OutgoingFile::new(&source).expect("outgoing");
        let offer = outgoing.offer_frame(&sender).expect("offer");
        let quarantine = dir.path().join("quarantine");
        let mut incoming =
            IncomingFile::new(&offer, sender.peer_id(), &config(&quarantine)).expect("incoming");
        let chunk = outgoing.next_chunk_frame(&sender).expect("chunk").unwrap();
        incoming.accept_chunk(&chunk).expect("first chunk");
        assert!(matches!(
            incoming.accept_chunk(&chunk),
            Err(FileError::DuplicateChunk)
        ));

        let manifest = outgoing.manifest_frame(&sender).expect("manifest");
        let mut tampered_message = manifest.message.clone();
        if let FileMessage::Manifest { plaintext_hash, .. } = &mut tampered_message {
            plaintext_hash[0] ^= 0x01;
        }
        let tampered = FileEnvelope::new(&sender, tampered_message).expect("re-signed tampering");
        assert!(matches!(
            incoming.verify_manifest(&tampered),
            Err(FileError::HashMismatch)
        ));
    }

    struct FixedScanner(p2p_security::ScanResult);

    impl p2p_security::FileScanner for FixedScanner {
        fn scan(&self, _request: &p2p_security::ScanRequest<'_>) -> p2p_security::ScanResult {
            self.0
        }
    }

    #[test]
    fn release_requires_clean_scan_format_policy_and_explicit_approval() {
        use p2p_security::{
            ReleasePolicy, ReleaseRejection, ScanRequest, ScanResult, SecurityConfig,
        };

        let sender = p2p_identity::Identity::generate().expect("sender");
        let dir = tempfile::tempdir().expect("temp dir");
        let sentinel = b"release policy payload";
        let payload = sentinel.to_vec();
        let source = dir.path().join("file.txt");
        fs::write(&source, &payload).expect("source");

        let mut outgoing = OutgoingFile::new(&source).expect("outgoing");
        let offer = outgoing.offer_frame(&sender).expect("offer");
        let quarantine = dir.path().join("quarantine");
        let mut incoming =
            IncomingFile::new(&offer, sender.peer_id(), &config(&quarantine)).expect("incoming");

        let early = SecurityConfig::default()
            .with_scanner(FixedScanner(ScanResult::CleanNoThreatDetected))
            .scan(&ScanRequest {
                name: incoming.name(),
                bytes: &payload,
            });
        assert_eq!(
            incoming.apply_scan(early),
            Err(FileError::IntegrityNotVerified)
        );

        while let Some(chunk) = outgoing.next_chunk_frame(&sender).expect("chunk") {
            incoming.accept_chunk(&chunk).expect("accept chunk");
        }
        let manifest = outgoing.manifest_frame(&sender).expect("manifest");
        incoming
            .verify_manifest(&manifest)
            .expect("verify manifest");
        assert_eq!(incoming.scan_status(), ScanStatus::Unavailable);
        assert_eq!(incoming.approval(), ReleaseApproval::NotReady);
        assert_eq!(
            incoming.release(&ReleasePolicy::default()),
            Err(FileError::ScanNotClean)
        );

        let bytes = incoming.plaintext_for_scan().expect("plaintext for scan");
        assert_eq!(bytes.as_slice(), payload.as_slice());

        let threat = SecurityConfig::default()
            .with_scanner(FixedScanner(ScanResult::ThreatDetected))
            .scan(&ScanRequest {
                name: incoming.name(),
                bytes: &bytes,
            });
        incoming.apply_scan(threat).expect("apply threat");
        incoming.refresh_approval(&ReleasePolicy::new(u64::MAX, vec!["txt".to_owned()]));
        assert_eq!(incoming.scan_status(), ScanStatus::ThreatDetected);
        assert_eq!(incoming.approval(), ReleaseApproval::NotReady);
        assert_eq!(
            incoming.release(&ReleasePolicy::new(u64::MAX, vec!["txt".to_owned()])),
            Err(FileError::ScanNotClean)
        );

        let clean = SecurityConfig::default()
            .with_scanner(FixedScanner(ScanResult::CleanNoThreatDetected))
            .scan(&ScanRequest {
                name: incoming.name(),
                bytes: &bytes,
            });
        incoming.apply_scan(clean).expect("apply clean");
        assert_eq!(incoming.scan_status(), ScanStatus::CleanNoThreatDetected);
        assert_eq!(incoming.format(), Some(FileFormat::Text));

        let default_policy = ReleasePolicy::default();
        incoming.refresh_approval(&default_policy);
        assert_eq!(incoming.approval(), ReleaseApproval::NotReady);
        assert_eq!(
            incoming.approve(&default_policy),
            Err(FileError::ReleaseDenied(
                ReleaseRejection::ExtensionNotAllowed.description()
            ))
        );

        let policy = ReleasePolicy::new(u64::MAX, vec!["TXT".to_owned()]);
        incoming.refresh_approval(&policy);
        assert_eq!(incoming.approval(), ReleaseApproval::Pending);
        assert_eq!(incoming.release(&policy), Err(FileError::ApprovalRequired));

        incoming.approve(&policy).expect("explicit approval");
        assert_eq!(incoming.approval(), ReleaseApproval::Approved);
        let released = incoming.release(&policy).expect("release");
        assert_eq!(released.name(), "file.txt");
        assert_eq!(released.bytes(), payload.as_slice());
        assert!(!format!("{released:?}").contains("release policy payload"));
        assert!(incoming.released());
        assert_eq!(incoming.release(&policy), Err(FileError::AlreadyReleased));

        let raw = read_all(&quarantine.join(hex(incoming.transfer_id())));
        assert!(
            !raw.windows(sentinel.len()).any(|window| window == sentinel),
            "quarantine must remain ciphertext-only after release"
        );
    }

    #[test]
    fn quarantine_deletion_is_explicit_and_retains_by_default() {
        let sender = p2p_identity::Identity::generate().expect("sender");
        let dir = tempfile::tempdir().expect("temp dir");
        let source = dir.path().join("retain.txt");
        fs::write(&source, b"retained ciphertext").expect("source");

        let mut outgoing = OutgoingFile::new(&source).expect("outgoing");
        let offer = outgoing.offer_frame(&sender).expect("offer");
        let quarantine = dir.path().join("quarantine");
        let mut incoming =
            IncomingFile::new(&offer, sender.peer_id(), &config(&quarantine)).expect("incoming");
        while let Some(chunk) = outgoing.next_chunk_frame(&sender).expect("chunk") {
            incoming.accept_chunk(&chunk).expect("accept chunk");
        }
        let manifest = outgoing.manifest_frame(&sender).expect("manifest");
        incoming
            .verify_manifest(&manifest)
            .expect("verify manifest");

        assert_eq!(
            incoming.delete_quarantine(),
            Err(FileError::QuarantineDeletionDenied)
        );
        assert!(incoming.quarantine_dir().is_dir());
        assert!(!incoming.quarantine_deleted());

        incoming.cancel().expect("cancel");
        assert_eq!(
            incoming.delete_quarantine(),
            Err(FileError::QuarantineDeletionDenied)
        );
        assert!(incoming.quarantine_dir().is_dir());
        assert!(!incoming.quarantine_deleted());
    }

    #[test]
    fn explicit_quarantine_deletion_requires_verified_released_or_cancelled_state() {
        use p2p_security::{ReleasePolicy, ScanRequest, ScanResult, SecurityConfig};

        let sender = p2p_identity::Identity::generate().expect("sender");
        let dir = tempfile::tempdir().expect("temp dir");
        let sentinel = b"explicit deletion payload";
        let source = dir.path().join("delete.txt");
        fs::write(&source, sentinel).expect("source");

        let mut outgoing = OutgoingFile::new(&source).expect("outgoing");
        let offer = outgoing.offer_frame(&sender).expect("offer");
        let quarantine = dir.path().join("quarantine");
        let mut incoming =
            IncomingFile::new(&offer, sender.peer_id(), &explicit_config(&quarantine))
                .expect("incoming");
        let transfer_dir = incoming.quarantine_dir().to_path_buf();
        assert_eq!(
            incoming.delete_quarantine(),
            Err(FileError::IntegrityNotVerified)
        );

        while let Some(chunk) = outgoing.next_chunk_frame(&sender).expect("chunk") {
            incoming.accept_chunk(&chunk).expect("accept chunk");
        }
        let manifest = outgoing.manifest_frame(&sender).expect("manifest");
        incoming
            .verify_manifest(&manifest)
            .expect("verify manifest");
        assert_eq!(
            incoming.delete_quarantine(),
            Err(FileError::QuarantineDeletionDenied)
        );

        let policy = ReleasePolicy::new(u64::MAX, vec!["txt".to_owned()]);
        let clean = SecurityConfig::default()
            .with_scanner(FixedScanner(ScanResult::CleanNoThreatDetected))
            .scan(&ScanRequest {
                name: incoming.name(),
                bytes: incoming.plaintext_for_scan().expect("plaintext").as_slice(),
            });
        incoming.apply_scan(clean).expect("apply clean");
        incoming.approve(&policy).expect("approve");
        let released = incoming.release(&policy).expect("release");
        assert_eq!(released.bytes(), sentinel);
        assert_eq!(released.format_label(), Some("TXT"));
        assert_eq!(released.plaintext_hash(), digest(sentinel));

        let raw = read_all(&transfer_dir);
        assert!(!raw.windows(sentinel.len()).any(|window| window == sentinel));
        incoming.delete_quarantine().expect("delete quarantine");
        assert!(incoming.quarantine_deleted());
        assert!(!transfer_dir.exists());
        assert!(quarantine.is_dir());
        assert_eq!(
            incoming.delete_quarantine(),
            Err(FileError::QuarantineAlreadyDeleted)
        );
    }

    #[test]
    fn explicit_quarantine_deletion_after_cancellation_removes_transfer_directory() {
        let sender = p2p_identity::Identity::generate().expect("sender");
        let dir = tempfile::tempdir().expect("temp dir");
        let source = dir.path().join("cancel.txt");
        fs::write(&source, b"cancelled deletion payload").expect("source");

        let mut outgoing = OutgoingFile::new(&source).expect("outgoing");
        let offer = outgoing.offer_frame(&sender).expect("offer");
        let quarantine = dir.path().join("quarantine");
        let mut incoming =
            IncomingFile::new(&offer, sender.peer_id(), &explicit_config(&quarantine))
                .expect("incoming");
        let transfer_dir = incoming.quarantine_dir().to_path_buf();
        while let Some(chunk) = outgoing.next_chunk_frame(&sender).expect("chunk") {
            incoming.accept_chunk(&chunk).expect("accept chunk");
        }
        let manifest = outgoing.manifest_frame(&sender).expect("manifest");
        incoming
            .verify_manifest(&manifest)
            .expect("verify manifest");
        incoming.cancel().expect("cancel release");
        incoming.delete_quarantine().expect("delete quarantine");
        assert!(incoming.quarantine_deleted());
        assert!(!transfer_dir.exists());
        assert!(quarantine.is_dir());
    }

    #[test]
    fn cancellation_blocks_pending_release_and_further_scanning() {
        use p2p_security::{ReleasePolicy, ScanRequest, ScanResult, SecurityConfig};

        let sender = p2p_identity::Identity::generate().expect("sender");
        let dir = tempfile::tempdir().expect("temp dir");
        let sentinel = b"cancelled payload";
        let source = dir.path().join("cancelled.txt");
        fs::write(&source, sentinel).expect("source");

        let mut outgoing = OutgoingFile::new(&source).expect("outgoing");
        let offer = outgoing.offer_frame(&sender).expect("offer");
        let quarantine = dir.path().join("quarantine");
        let mut incoming =
            IncomingFile::new(&offer, sender.peer_id(), &config(&quarantine)).expect("incoming");
        while let Some(chunk) = outgoing.next_chunk_frame(&sender).expect("chunk") {
            incoming.accept_chunk(&chunk).expect("accept chunk");
        }
        let manifest = outgoing.manifest_frame(&sender).expect("manifest");
        incoming
            .verify_manifest(&manifest)
            .expect("verify manifest");

        let clean = SecurityConfig::default()
            .with_scanner(FixedScanner(ScanResult::CleanNoThreatDetected))
            .scan(&ScanRequest {
                name: incoming.name(),
                bytes: incoming.plaintext_for_scan().expect("plaintext").as_slice(),
            });
        incoming.apply_scan(clean).expect("apply clean");
        let policy = ReleasePolicy::new(u64::MAX, vec!["txt".to_owned()]);
        incoming.refresh_approval(&policy);
        assert_eq!(incoming.approval(), ReleaseApproval::Pending);

        incoming.cancel().expect("cancel release");
        assert_eq!(incoming.approval(), ReleaseApproval::Cancelled);
        assert_eq!(incoming.approve(&policy), Err(FileError::ReleaseCancelled));
        assert_eq!(incoming.release(&policy), Err(FileError::ReleaseCancelled));
        assert_eq!(
            incoming.plaintext_for_scan(),
            Err(FileError::ReleaseCancelled)
        );
        assert!(!incoming.released());

        let raw = read_all(&quarantine.join(hex(incoming.transfer_id())));
        assert!(
            !raw.windows(sentinel.len()).any(|window| window == sentinel),
            "cancelled transfer must remain ciphertext-only"
        );
    }
}
