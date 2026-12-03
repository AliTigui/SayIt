impl IncomingFile {
    /// Create quarantine state from a signature-verified offer. The caller's
    /// authenticated PeerId must match the signed sender.
    pub fn new(
        frame: &FileEnvelope,
        expected_peer: PeerId,
        config: &FileConfig,
    ) -> Result<Self, FileError> {
        frame.verify(&expected_peer)?;
        Self::from_verified_offer(frame, expected_peer, expected_peer, None, config)
    }

    /// Create quarantine state for a pairwise-authenticated sender while
    /// retaining the logical contact identity for local transfer state.
    pub fn new_pairwise(
        frame: &FileEnvelope,
        logical_peer: PeerId,
        transport_peer: PeerId,
        remote_application_key: &[u8],
        config: &FileConfig,
    ) -> Result<Self, FileError> {
        frame.verify_pairwise(&transport_peer, remote_application_key)?;
        Self::from_verified_offer(
            frame,
            logical_peer,
            transport_peer,
            Some(remote_application_key.to_vec()),
            config,
        )
    }

    fn from_verified_offer(
        frame: &FileEnvelope,
        logical_peer: PeerId,
        transport_peer: PeerId,
        remote_application_key: Option<Vec<u8>>,
        config: &FileConfig,
    ) -> Result<Self, FileError> {
        let FileMessage::Offer {
            transfer_id,
            name,
            size,
            chunk_count,
            chunk_size,
            manifest_hash,
            content_key,
        } = &frame.message
        else {
            return Err(FileError::UnexpectedFrame);
        };
        let quarantine_dir = config.quarantine_dir.join(hex(transfer_id));
        create_restricted_dir(&quarantine_dir)?;
        Ok(Self {
            peer: logical_peer,
            transport_peer,
            remote_application_key,
            transfer_id: *transfer_id,
            name: name.clone(),
            size: *size,
            chunk_count: *chunk_count,
            chunk_size: *chunk_size,
            manifest_hash: *manifest_hash,
            content_key: content_key.clone(),
            quarantine_dir,
            deletion_policy: config.quarantine_deletion,
            received: BTreeSet::new(),
            verified_hashes: None,
            status: TransferStatus::Receiving { received: 0 },
            scan: ScanStatus::NotApplicable,
            approval: ReleaseApproval::NotReady,
            format: None,
            released: false,
            quarantine_deleted: false,
            verified: false,
        })
    }

    fn verify_frame(&self, frame: &FileEnvelope) -> Result<(), FileError> {
        match self.remote_application_key.as_deref() {
            Some(application_key) => frame.verify_pairwise(&self.transport_peer, application_key),
            None => frame.verify(&self.peer),
        }
    }

    /// Verify one signed chunk, decrypt it only to check the AEAD tag and
    /// length, then persist the ciphertext in quarantine.
    pub fn accept_chunk(&mut self, frame: &FileEnvelope) -> Result<(), FileError> {
        if self.verified || matches!(self.status, TransferStatus::Failed(_)) {
            return Err(FileError::UnexpectedFrame);
        }
        self.verify_frame(frame)?;
        let FileMessage::Chunk {
            transfer_id,
            index,
            ciphertext,
        } = &frame.message
        else {
            return Err(FileError::UnexpectedFrame);
        };
        if *transfer_id != self.transfer_id {
            return Err(FileError::UnexpectedFrame);
        }
        if *index >= self.chunk_count {
            return Err(FileError::UnexpectedChunk);
        }
        if self.received.contains(index) {
            return Err(FileError::DuplicateChunk);
        }
        let expected = self.plain_len(*index)?;
        let aad = chunk_aad(&self.transfer_id, *index, self.chunk_count, expected);
        let plaintext = Zeroizing::new(
            decrypt_bytes(key_bytes(&self.content_key), ciphertext, &aad)
                .map_err(|_| FileError::Crypto)?,
        );
        if plaintext.len() != expected {
            return Err(FileError::ChunkLengthMismatch);
        }
        write_restricted(&self.chunk_path(*index), ciphertext)?;
        self.received.insert(*index);
        self.status = TransferStatus::Receiving {
            received: self.received.len() as u32,
        };
        Ok(())
    }

    /// Verify the final signed manifest, every per-chunk hash, and the full
    /// SHA-256 digest. Plaintext is assembled only in a zeroizing buffer and
    /// is never written to quarantine. Integrity verification leaves the scan
    /// status `Unavailable`; it never invents a scanner result.
    pub fn verify_manifest(
        &mut self,
        frame: &FileEnvelope,
    ) -> Result<VerificationResult, FileError> {
        if self.verified || matches!(self.status, TransferStatus::Failed(_)) {
            return Err(FileError::UnexpectedFrame);
        }
        self.verify_frame(frame)?;
        let FileMessage::Manifest {
            transfer_id,
            chunk_hashes,
            plaintext_hash,
        } = &frame.message
        else {
            return Err(FileError::UnexpectedFrame);
        };
        if *transfer_id != self.transfer_id {
            return Err(FileError::UnexpectedFrame);
        }
        if chunk_hashes.len() as u32 != self.chunk_count {
            self.status = TransferStatus::Failed("Chunk count mismatch");
            return Err(FileError::ChunkCountMismatch);
        }
        let manifest_hash = digest(&manifest_commitment_bytes(
            &self.transfer_id,
            chunk_hashes,
            plaintext_hash,
        ));
        if manifest_hash != self.manifest_hash {
            self.status = TransferStatus::Failed("Manifest hash mismatch");
            return Err(FileError::HashMismatch);
        }

        let assembled = match self.assemble_plaintext(chunk_hashes, plaintext_hash) {
            Ok(bytes) => bytes,
            Err(error) => {
                self.status = TransferStatus::Failed(match error {
                    FileError::MissingChunk => "Missing chunks",
                    FileError::Crypto => "Chunk decryption failed",
                    FileError::ChunkLengthMismatch => "Chunk length mismatch",
                    FileError::HashMismatch => "Chunk hash mismatch",
                    FileError::InvalidSize => "Transfer size mismatch",
                    FileError::Quarantine | FileError::Io => "Quarantine read failed",
                    _ => "File verification failed",
                });
                return Err(error);
            }
        };

        let manifest_record =
            manifest_commitment_bytes(&self.transfer_id, chunk_hashes, plaintext_hash);
        write_restricted(&self.quarantine_dir.join("manifest.bin"), &manifest_record)?;
        self.verified_hashes = Some((chunk_hashes.clone(), *plaintext_hash));
        self.verified = true;
        self.status = TransferStatus::IntegrityVerified;
        self.scan = ScanStatus::Unavailable;
        self.approval = ReleaseApproval::NotReady;
        self.format = None;
        Ok(VerificationResult {
            chunks_verified: self.chunk_count,
            plaintext_len: assembled.len(),
        })
    }

    pub fn mark_failed(&mut self, reason: &'static str) {
        self.status = TransferStatus::Failed(reason);
    }

    /// Abort an incomplete incoming transfer. Terminating a transfer is
    /// distinct from cancelling a release decision: this clears the in-memory
    /// key, marks the transfer terminal, and removes the partial ciphertext
    /// quarantine directory because no integrity-verified file exists yet.
    /// A verified transfer cannot be aborted here; use release cancellation.
    pub fn abort(&mut self, reason: &'static str) -> Result<(), FileError> {
        if self.released || self.verified || !self.status.active() {
            return Err(FileError::TransferCompleted);
        }
        self.content_key = Zeroizing::new([0u8; KEY_LEN]);
        self.approval = ReleaseApproval::Cancelled;
        self.status = TransferStatus::Failed(reason);
        remove_quarantine_dir(&self.quarantine_dir)?;
        self.quarantine_deleted = true;
        Ok(())
    }

    /// Reassemble plaintext only in a zeroizing memory buffer for an
    /// independent scanner. No bytes are persisted here, and the bytes are
    /// dropped (and zeroized) as soon as the scanner call returns.
    pub fn plaintext_for_scan(&self) -> Result<Zeroizing<Vec<u8>>, FileError> {
        if self.approval == ReleaseApproval::Cancelled {
            return Err(FileError::ReleaseCancelled);
        }
        if !self.verified || self.released {
            return Err(FileError::IntegrityNotVerified);
        }
        let Some((chunk_hashes, plaintext_hash)) = &self.verified_hashes else {
            return Err(FileError::IntegrityNotVerified);
        };
        self.assemble_plaintext(chunk_hashes, plaintext_hash)
    }

    /// Apply a scanner result from [`p2p_security::SecurityConfig::scan`].
    /// This accepts only a `ScanOutcome`, so a clean status cannot be
    /// fabricated by an application caller.
    pub fn apply_scan(&mut self, outcome: ScanOutcome) -> Result<(), FileError> {
        if !self.verified || self.released {
            return Err(FileError::IntegrityNotVerified);
        }
        if self.approval == ReleaseApproval::Cancelled {
            return Err(FileError::ReleaseCancelled);
        }
        self.scan = ScanStatus::from(outcome);
        self.format = outcome.format();
        if !self.scan.permits_release() {
            self.approval = ReleaseApproval::NotReady;
        }
        Ok(())
    }

    /// Record an explicit per-file approval after a clean independent scan,
    /// validated format, and policy check. Approval alone does not write
    /// plaintext or save a file; [`Self::release`] still requires it.
    pub fn approve(&mut self, policy: &ReleasePolicy) -> Result<(), FileError> {
        self.ensure_release_eligible()?;
        if self.approval == ReleaseApproval::Approved {
            return Ok(());
        }
        self.evaluate_policy(policy)?;
        self.approval = ReleaseApproval::Approved;
        Ok(())
    }

    /// Cancel any pending release decision. Cancellation is terminal for this
    /// transfer; ciphertext stays in quarantine until a separate explicit
    /// deletion request is allowed by policy. It does not abort an active
    /// transfer; use [`Self::abort`] for that.
    pub fn cancel(&mut self) -> Result<(), FileError> {
        if self.released {
            return Err(FileError::AlreadyReleased);
        }
        self.approval = ReleaseApproval::Cancelled;
        Ok(())
    }

    /// Move a not-yet-approved transfer into `Pending` when every release
    /// requirement except the explicit user decision is satisfied. A user
    /// cancellation or approval is never silently overwritten.
    pub fn refresh_approval(&mut self, policy: &ReleasePolicy) {
        if self.released || self.approval == ReleaseApproval::Cancelled {
            return;
        }
        if self.evaluate_policy(policy).is_ok() {
            if self.approval != ReleaseApproval::Approved {
                self.approval = ReleaseApproval::Pending;
            }
        } else {
            self.approval = ReleaseApproval::NotReady;
        }
    }

    /// Release verified plaintext into memory after a clean independent scan,
    /// validated format, policy check, and explicit user approval. This never
    /// writes plaintext to disk or presents the file as safe. Quarantine
    /// ciphertext is retained until a separate explicit deletion request is
    /// allowed by policy.
    pub fn release(&mut self, policy: &ReleasePolicy) -> Result<ReleasedFile, FileError> {
        self.ensure_release_eligible()?;
        self.evaluate_policy(policy)?;
        match self.approval {
            ReleaseApproval::Approved => {}
            ReleaseApproval::Cancelled => return Err(FileError::ReleaseCancelled),
            _ => return Err(FileError::ApprovalRequired),
        }
        let Some((chunk_hashes, plaintext_hash)) = &self.verified_hashes else {
            return Err(FileError::IntegrityNotVerified);
        };
        let bytes = self.assemble_plaintext(chunk_hashes, plaintext_hash)?;
        self.released = true;
        Ok(ReleasedFile {
            name: self.name.clone(),
            bytes,
            format: self.format,
            plaintext_hash: *plaintext_hash,
        })
    }

    /// Delete this transfer's own quarantine directory after an explicit
    /// request. The default policy retains ciphertext; integrity verification,
    /// validation, scanning, approval, cancellation, and release never delete
    /// it implicitly. Deletion is not secure erasure on SSD/CoW storage.
    pub fn delete_quarantine(&mut self) -> Result<(), FileError> {
        if self.deletion_policy != QuarantineDeletionPolicy::Explicit {
            return Err(FileError::QuarantineDeletionDenied);
        }
        if self.quarantine_deleted {
            return Err(FileError::QuarantineAlreadyDeleted);
        }
        if !self.verified || !self.status.completed() {
            return Err(FileError::IntegrityNotVerified);
        }
        if !self.released && self.approval != ReleaseApproval::Cancelled {
            return Err(FileError::QuarantineDeletionDenied);
        }
        remove_quarantine_dir(&self.quarantine_dir)?;
        self.quarantine_deleted = true;
        Ok(())
    }

    pub fn released(&self) -> bool {
        self.released
    }

    pub fn quarantine_deleted(&self) -> bool {
        self.quarantine_deleted
    }

    pub fn approval(&self) -> ReleaseApproval {
        self.approval
    }

    pub fn format(&self) -> Option<FileFormat> {
        self.format
    }

    fn ensure_release_eligible(&self) -> Result<(), FileError> {
        if !self.verified || self.status != TransferStatus::IntegrityVerified {
            return Err(FileError::IntegrityNotVerified);
        }
        if self.released {
            return Err(FileError::AlreadyReleased);
        }
        if self.approval == ReleaseApproval::Cancelled {
            return Err(FileError::ReleaseCancelled);
        }
        Ok(())
    }

    fn evaluate_policy(&self, policy: &ReleasePolicy) -> Result<(), FileError> {
        policy
            .evaluate(
                self.name(),
                self.size,
                self.chunk_count,
                self.scan,
                self.format,
            )
            .map_err(|rejection| match rejection {
                ReleaseRejection::ScanNotClean => FileError::ScanNotClean,
                other => FileError::ReleaseDenied(other.description()),
            })
    }

    pub fn transfer_id(&self) -> &[u8; 16] {
        &self.transfer_id
    }

    pub fn peer(&self) -> PeerId {
        self.peer
    }

    pub fn name(&self) -> &str {
        &self.name
    }

    pub fn size(&self) -> u64 {
        self.size
    }

    pub fn chunk_count(&self) -> u32 {
        self.chunk_count
    }

    pub fn status(&self) -> TransferStatus {
        self.status
    }

    pub fn scan_status(&self) -> ScanStatus {
        self.scan
    }

    pub fn quarantine_dir(&self) -> &Path {
        &self.quarantine_dir
    }

    fn plain_len(&self, index: u32) -> Result<usize, FileError> {
        if index >= self.chunk_count {
            return Err(FileError::UnexpectedChunk);
        }
        let offset = u64::from(index) * u64::from(self.chunk_size);
        Ok(self
            .size
            .saturating_sub(offset)
            .min(u64::from(self.chunk_size)) as usize)
    }

    fn chunk_path(&self, index: u32) -> PathBuf {
        self.quarantine_dir.join(format!("{index:06}.ct"))
    }

    /// Rebuild the plaintext from ciphertext quarantine and re-check every
    /// committed hash. The buffer is zeroized on every success and error path.
    fn assemble_plaintext(
        &self,
        chunk_hashes: &[[u8; 32]],
        plaintext_hash: &[u8; 32],
    ) -> Result<Zeroizing<Vec<u8>>, FileError> {
        if chunk_hashes.len() as u32 != self.chunk_count {
            return Err(FileError::ChunkCountMismatch);
        }
        if self.received.len() as u32 != self.chunk_count {
            return Err(FileError::MissingChunk);
        }
        let mut assembled = Zeroizing::new(Vec::with_capacity(self.size as usize));
        let mut full_hash = Sha256::new();
        for index in 0..self.chunk_count {
            let ciphertext = fs::read(self.chunk_path(index)).map_err(|_| FileError::Io)?;
            let expected = self.plain_len(index)?;
            let aad = chunk_aad(&self.transfer_id, index, self.chunk_count, expected);
            let plaintext = Zeroizing::new(
                decrypt_bytes(key_bytes(&self.content_key), &ciphertext, &aad)
                    .map_err(|_| FileError::Crypto)?,
            );
            if plaintext.len() != expected {
                return Err(FileError::ChunkLengthMismatch);
            }
            if digest(&plaintext) != chunk_hashes[index as usize] {
                return Err(FileError::HashMismatch);
            }
            full_hash.update(plaintext.as_slice());
            assembled.extend_from_slice(&plaintext);
        }
        if assembled.len() as u64 != self.size {
            return Err(FileError::InvalidSize);
        }
        let mut actual_hash = [0u8; 32];
        actual_hash.copy_from_slice(&full_hash.finalize());
        if actual_hash != *plaintext_hash {
            return Err(FileError::HashMismatch);
        }
        Ok(assembled)
    }
}

impl std::fmt::Debug for IncomingFile {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("IncomingFile")
            .field("transfer_id", &hex(&self.transfer_id))
            .field("peer", &self.peer.to_string())
            .field("name", &self.name)
            .field("size", &self.size)
            .field("chunk_count", &self.chunk_count)
            .field("received", &self.received.len())
            .field("scan", &self.scan)
            .field("approval", &self.approval)
            .field("format", &self.format)
            .field("released", &self.released)
            .field("quarantine_deleted", &self.quarantine_deleted)
            .field("content_key", &"<redacted>")
            .field("quarantine_dir", &"<redacted>")
            .finish_non_exhaustive()
    }
}

/// Refuse an existing symlink at any already-present path component. This is
/// deliberately applied on every platform: `symlink_metadata` does not follow
/// the final component, and on Windows it also rejects ordinary symlinks.
/// Windows junctions/reparse points still require platform-specific handling.
fn reject_symlink(path: &Path) -> Result<(), FileError> {
    match fs::symlink_metadata(path) {
        Ok(metadata) if metadata.file_type().is_symlink() => Err(FileError::Quarantine),
        Ok(_) => Ok(()),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(_) => Err(FileError::Quarantine),
    }
}

/// Walk a path from its root and reject symlinks or parent traversal in every
/// existing component, not just the final quarantine directory.
fn reject_unsafe_path_components(path: &Path) -> Result<(), FileError> {
    let mut current = PathBuf::new();
    for component in path.components() {
        match component {
            Component::Prefix(_) | Component::RootDir => current.push(component.as_os_str()),
            Component::CurDir => {}
            Component::Normal(part) => {
                current.push(part);
                reject_symlink(&current)?;
            }
            Component::ParentDir => return Err(FileError::Quarantine),
        }
    }
    Ok(())
}

/// Remove only a transfer's own quarantine directory after rejecting unsafe
/// path components and a symlink at the final component. This is filesystem
/// deletion, not secure erasure on SSD/CoW storage.
fn remove_quarantine_dir(path: &Path) -> Result<(), FileError> {
    reject_unsafe_path_components(path)?;
    let metadata = fs::symlink_metadata(path).map_err(|_| FileError::QuarantineDeletionFailed)?;
    if !metadata.is_dir() || metadata.file_type().is_symlink() {
        return Err(FileError::QuarantineDeletionFailed);
    }
    fs::remove_dir_all(path).map_err(|_| FileError::QuarantineDeletionFailed)
}

#[cfg(unix)]
fn create_restricted_dir(path: &Path) -> Result<(), FileError> {
    use std::os::unix::fs::{DirBuilderExt, PermissionsExt};
    reject_unsafe_path_components(path)?;
    let mut builder = fs::DirBuilder::new();
    builder.recursive(true);
    builder.mode(0o700);
    builder.create(path).map_err(|_| FileError::Quarantine)?;
    reject_unsafe_path_components(path)?;
    fs::set_permissions(path, fs::Permissions::from_mode(0o700)).map_err(|_| FileError::Quarantine)
}

#[cfg(not(unix))]
fn create_restricted_dir(path: &Path) -> Result<(), FileError> {
    reject_unsafe_path_components(path)?;
    fs::create_dir_all(path).map_err(|_| FileError::Quarantine)?;
    reject_unsafe_path_components(path)
}

#[cfg(unix)]
fn write_restricted(path: &Path, bytes: &[u8]) -> Result<(), FileError> {
    use std::os::unix::fs::OpenOptionsExt;
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)
        .map_err(|_| FileError::Quarantine)?;
    file.write_all(bytes).map_err(|_| FileError::Quarantine)?;
    file.sync_all().map_err(|_| FileError::Quarantine)
}

#[cfg(not(unix))]
fn write_restricted(path: &Path, bytes: &[u8]) -> Result<(), FileError> {
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(path)
        .map_err(|_| FileError::Quarantine)?;
    file.write_all(bytes).map_err(|_| FileError::Quarantine)?;
    file.sync_all().map_err(|_| FileError::Quarantine)
}
