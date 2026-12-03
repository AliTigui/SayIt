// Outgoing/incoming transfer state and ciphertext-only quarantine.
//
// Incoming ciphertext is written to a restricted directory and decrypted only
// in memory for hash verification. The content key is never persisted, so
// quarantine files cannot be turned into plaintext by a later process that
// only has filesystem access.

use std::collections::BTreeSet;

use std::fs::{self, File, OpenOptions};

use std::io::{Read, Seek, SeekFrom, Write};

use std::path::{Component, Path, PathBuf};

use libp2p_identity::PeerId;

use p2p_crypto::{KEY_LEN, decrypt_bytes, encrypt_bytes};

use p2p_security::{FileFormat, ReleasePolicy, ReleaseRejection, ScanOutcome};

use sha2::{Digest, Sha256};

use zeroize::Zeroizing;

use crate::frame::{
    MAX_CHUNK_PLAINTEXT_BYTES, MAX_CHUNKS, MAX_TRANSFER_BYTES, manifest_commitment_bytes,
    validate_name,
};

use crate::{
    FileConfig, FileEnvelope, FileError, FileMessage, QuarantineDeletionPolicy, ReleaseApproval,
    ScanStatus, TransferStatus,
};

/// Result of a successful in-memory integrity check. It carries only lengths;
/// no plaintext bytes are returned.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct VerificationResult {
    pub chunks_verified: u32,
    pub plaintext_len: usize,
}

/// Plaintext accepted by the release policy.
///
/// Release is an in-memory handoff to an encrypted attachment store or an OS
/// save dialog. It deliberately does not write plaintext to disk itself. The
/// buffer is zeroized on drop and redacted from `Debug`.
#[derive(Clone, PartialEq, Eq)]
pub struct ReleasedFile {
    name: String,
    bytes: Zeroizing<Vec<u8>>,
    format: Option<FileFormat>,
    plaintext_hash: [u8; 32],
}

impl ReleasedFile {
    pub fn name(&self) -> &str {
        &self.name
    }

    pub fn bytes(&self) -> &[u8] {
        self.bytes.as_slice()
    }

    pub fn len(&self) -> usize {
        self.bytes.len()
    }

    pub fn is_empty(&self) -> bool {
        self.bytes.is_empty()
    }

    /// Structurally validated format, if any. This is not a safety claim.
    pub fn format(&self) -> Option<FileFormat> {
        self.format
    }

    /// Short uppercase format label for encrypted attachment metadata.
    pub fn format_label(&self) -> Option<&'static str> {
        self.format.map(FileFormat::label)
    }

    /// SHA-256 digest of the released plaintext, recomputed during release.
    pub fn plaintext_hash(&self) -> [u8; 32] {
        self.plaintext_hash
    }
}

impl std::fmt::Debug for ReleasedFile {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ReleasedFile")
            .field("name", &self.name)
            .field("bytes_len", &self.bytes.len())
            .field("format", &self.format)
            .field("plaintext_hash", &"<redacted>")
            .field("bytes", &"<redacted>")
            .finish_non_exhaustive()
    }
}

fn fresh_transfer_id() -> Result<[u8; 16], FileError> {
    let mut id = [0u8; 16];
    getrandom::fill(&mut id).map_err(|_| FileError::Randomness)?;
    Ok(id)
}

fn fresh_content_key() -> Result<Zeroizing<[u8; KEY_LEN]>, FileError> {
    let mut key = Zeroizing::new([0u8; KEY_LEN]);
    getrandom::fill(key.as_mut()).map_err(|_| FileError::Randomness)?;
    Ok(key)
}

fn key_bytes(key: &Zeroizing<[u8; KEY_LEN]>) -> &[u8; KEY_LEN] {
    key
}

fn digest(bytes: &[u8]) -> [u8; 32] {
    let output = Sha256::digest(bytes);
    let mut value = [0u8; 32];
    value.copy_from_slice(&output);
    value
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

fn chunk_aad(
    transfer_id: &[u8; 16],
    index: u32,
    chunk_count: u32,
    plaintext_len: usize,
) -> Vec<u8> {
    let mut bytes = b"p2pmsgr-file-chunk-v1".to_vec();
    bytes.extend_from_slice(transfer_id);
    bytes.extend_from_slice(&index.to_le_bytes());
    bytes.extend_from_slice(&chunk_count.to_le_bytes());
    let length = u32::try_from(plaintext_len).expect("chunk length is bounded");
    bytes.extend_from_slice(&length.to_le_bytes());
    bytes
}

/// Sender-side transfer state. The file is read chunk by chunk; no complete
/// plaintext copy is held in memory.
pub struct OutgoingFile {
    path: PathBuf,
    transfer_id: [u8; 16],
    name: String,
    size: u64,
    chunk_count: u32,
    chunk_size: u32,
    content_key: Zeroizing<[u8; KEY_LEN]>,
    chunk_hashes: Vec<[u8; 32]>,
    plaintext_hash: [u8; 32],
    manifest_hash: [u8; 32],
    next_index: u32,
    acked: BTreeSet<u32>,
    manifest_sent: bool,
    status: TransferStatus,
}

impl OutgoingFile {
    /// Prepare a bounded regular file. Only its base name is sent; paths and
    /// directory components are rejected.
    pub fn new(path: &Path) -> Result<Self, FileError> {
        let name = path
            .file_name()
            .and_then(|value| value.to_str())
            .ok_or(FileError::InvalidName)?;
        validate_name(name)?;
        let metadata = fs::metadata(path).map_err(|_| FileError::Io)?;
        if !metadata.is_file() || metadata.len() == 0 || metadata.len() > MAX_TRANSFER_BYTES {
            return Err(FileError::InvalidSize);
        }
        let chunk_size = MAX_CHUNK_PLAINTEXT_BYTES as u32;
        let chunk_count = metadata.len().div_ceil(u64::from(chunk_size));
        if chunk_count == 0 || chunk_count > u64::from(MAX_CHUNKS) {
            return Err(FileError::TooManyChunks);
        }

        let transfer_id = fresh_transfer_id()?;
        let content_key = fresh_content_key()?;
        let mut file = File::open(path).map_err(|_| FileError::Io)?;
        let mut buffer = vec![0u8; chunk_size as usize];
        let mut full_hash = Sha256::new();
        let mut chunk_hashes = Vec::with_capacity(chunk_count as usize);
        loop {
            let read = file.read(&mut buffer).map_err(|_| FileError::Io)?;
            if read == 0 {
                break;
            }
            let chunk = &buffer[..read];
            full_hash.update(chunk);
            chunk_hashes.push(digest(chunk));
        }
        if chunk_hashes.len() != chunk_count as usize {
            return Err(FileError::Io);
        }
        let mut plaintext_hash = [0u8; 32];
        plaintext_hash.copy_from_slice(&full_hash.finalize());
        let manifest_hash = digest(&manifest_commitment_bytes(
            &transfer_id,
            &chunk_hashes,
            &plaintext_hash,
        ));

        Ok(Self {
            path: path.to_path_buf(),
            transfer_id,
            name: name.to_owned(),
            size: metadata.len(),
            chunk_count: chunk_count as u32,
            chunk_size,
            content_key,
            chunk_hashes,
            plaintext_hash,
            manifest_hash,
            next_index: 0,
            acked: BTreeSet::new(),
            manifest_sent: false,
            status: TransferStatus::AwaitingAccept,
        })
    }

    /// Build the signed offer carrying the fresh content key and manifest
    /// commitment. The key is protected by Noise on the wire and is never
    /// persisted by this crate.
    pub fn offer_frame(
        &self,
        identity: &p2p_identity::Identity,
    ) -> Result<FileEnvelope, FileError> {
        if !self.status.active() {
            return Err(FileError::UnexpectedFrame);
        }
        FileEnvelope::new(
            identity,
            FileMessage::Offer {
                transfer_id: self.transfer_id,
                name: self.name.clone(),
                size: self.size,
                chunk_count: self.chunk_count,
                chunk_size: self.chunk_size,
                manifest_hash: self.manifest_hash,
                content_key: self.content_key.clone(),
            },
        )
    }

    /// Encrypt and sign the next sequential chunk, or `None` when all chunks
    /// have been composed. The plaintext slice is zeroized before returning.
    pub fn next_chunk_frame(
        &mut self,
        identity: &p2p_identity::Identity,
    ) -> Result<Option<FileEnvelope>, FileError> {
        if !self.status.active() {
            return Err(FileError::UnexpectedFrame);
        }
        if self.next_index >= self.chunk_count {
            return Ok(None);
        }
        let index = self.next_index;
        let offset = u64::from(index) * u64::from(self.chunk_size);
        let expected = self.plain_len(index)?;
        let mut plaintext = Zeroizing::new(vec![0u8; expected]);
        let mut file = File::open(&self.path).map_err(|_| FileError::Io)?;
        file.seek(SeekFrom::Start(offset))
            .map_err(|_| FileError::Io)?;
        file.read_exact(&mut plaintext).map_err(|_| FileError::Io)?;
        let aad = chunk_aad(&self.transfer_id, index, self.chunk_count, expected);
        let ciphertext = encrypt_bytes(key_bytes(&self.content_key), &plaintext, &aad)
            .map_err(|_| FileError::Crypto)?;
        self.next_index = self.next_index.saturating_add(1);
        let frame = FileEnvelope::new(
            identity,
            FileMessage::Chunk {
                transfer_id: self.transfer_id,
                index,
                ciphertext,
            },
        )?;
        Ok(Some(frame))
    }

    /// Build the final signed manifest after every chunk was acknowledged.
    pub fn manifest_frame(
        &self,
        identity: &p2p_identity::Identity,
    ) -> Result<FileEnvelope, FileError> {
        if !self.status.active() {
            return Err(FileError::UnexpectedFrame);
        }
        FileEnvelope::new(
            identity,
            FileMessage::Manifest {
                transfer_id: self.transfer_id,
                chunk_hashes: self.chunk_hashes.clone(),
                plaintext_hash: self.plaintext_hash,
            },
        )
    }

    /// Apply the peer's offer acceptance. Progress stays unconfirmed until
    /// individual chunks are acknowledged.
    pub fn mark_accepted(&mut self) {
        if !matches!(self.status, TransferStatus::Failed(_)) {
            self.status = TransferStatus::Sending { acked: 0 };
        }
    }

    /// Record one authenticated chunk acknowledgement. This is transport
    /// progress, not proof of integrity or scanning.
    pub fn mark_acked(&mut self, index: u32, accepted: bool) -> Result<(), FileError> {
        if !self.status.active() {
            return Err(FileError::UnexpectedFrame);
        }
        if index >= self.chunk_count {
            return Err(FileError::UnexpectedChunk);
        }
        if !accepted {
            self.status = TransferStatus::Failed("Chunk rejected by peer");
            return Ok(());
        }
        self.acked.insert(index);
        let acked = self.acked.len() as u32;
        self.status = TransferStatus::Sending { acked };
        Ok(())
    }

    /// Apply the receiver's final manifest acknowledgement.
    pub fn mark_manifest_ack(&mut self, accepted: bool) {
        if !self.status.active() {
            return;
        }
        self.status = if accepted {
            TransferStatus::IntegrityVerified
        } else {
            TransferStatus::Failed("Manifest rejected by peer")
        };
    }

    pub fn mark_failed(&mut self, reason: &'static str) {
        self.status = TransferStatus::Failed(reason);
    }

    /// Abort this transfer locally. The content key is zeroized and no further
    /// chunk or manifest frame will be composed. This does not withdraw a
    /// request already queued in the transport worker; a late response is
    /// ignored by the application controller.
    pub fn abort(&mut self, reason: &'static str) -> Result<(), FileError> {
        if self.status.completed() || matches!(self.status, TransferStatus::Failed(_)) {
            return Err(FileError::TransferCompleted);
        }
        self.content_key = Zeroizing::new([0u8; KEY_LEN]);
        self.status = TransferStatus::Failed(reason);
        Ok(())
    }

    pub fn all_chunks_acked(&self) -> bool {
        self.acked.len() as u32 == self.chunk_count
    }

    /// True while at least one encrypted chunk has not been composed yet.
    pub fn has_more_chunks(&self) -> bool {
        self.next_index < self.chunk_count
    }

    pub fn manifest_sent(&self) -> bool {
        self.manifest_sent
    }

    pub fn mark_manifest_sent(&mut self) {
        self.manifest_sent = true;
    }

    pub fn transfer_id(&self) -> &[u8; 16] {
        &self.transfer_id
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
        match self.status {
            TransferStatus::IntegrityVerified => ScanStatus::Unavailable,
            _ => ScanStatus::NotApplicable,
        }
    }

    fn plain_len(&self, index: u32) -> Result<usize, FileError> {
        if index >= self.chunk_count {
            return Err(FileError::UnexpectedChunk);
        }
        let offset = u64::from(index) * u64::from(self.chunk_size);
        let remaining = self.size.saturating_sub(offset);
        Ok(remaining.min(u64::from(self.chunk_size)) as usize)
    }
}

impl std::fmt::Debug for OutgoingFile {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("OutgoingFile")
            .field("transfer_id", &hex(&self.transfer_id))
            .field("name", &self.name)
            .field("size", &self.size)
            .field("chunk_count", &self.chunk_count)
            .field("acked", &self.acked.len())
            .field("content_key", &"<redacted>")
            .field("path", &"<redacted>")
            .finish_non_exhaustive()
    }
}

/// Receiver-side transfer state. Ciphertext chunks are stored in a restricted
/// quarantine directory; plaintext exists only inside bounded memory buffers
/// during integrity verification.
pub struct IncomingFile {
    /// Logical contact identity used by the controller and UI.
    peer: PeerId,
    /// Identity authenticated on the live transport and signed file frames.
    transport_peer: PeerId,
    /// Root-attested pairwise ML-DSA Application pin; `None` is legacy/global
    /// mode for library callers, while the chat controller requires `Some`.
    remote_application_key: Option<Vec<u8>>,
    transfer_id: [u8; 16],
    name: String,
    size: u64,
    chunk_count: u32,
    chunk_size: u32,
    manifest_hash: [u8; 32],
    content_key: Zeroizing<[u8; KEY_LEN]>,
    quarantine_dir: PathBuf,
    deletion_policy: QuarantineDeletionPolicy,
    received: BTreeSet<u32>,
    verified_hashes: Option<(Vec<[u8; 32]>, [u8; 32])>,
    status: TransferStatus,
    scan: ScanStatus,
    approval: ReleaseApproval,
    format: Option<FileFormat>,
    released: bool,
    quarantine_deleted: bool,
    verified: bool,
}
