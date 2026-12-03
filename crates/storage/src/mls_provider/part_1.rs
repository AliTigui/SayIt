// Vault-backed OpenMLS `StorageProvider` adapter (ADR-0014 Phase 3).
//
// This adapter never writes to SQLite directly from a provider method. Every
// getter and setter works against an in-memory staging set: writes are
// visible to later reads in the same MLS operation, and a caller that drops
// or discards the operation leaves the vault untouched. `flush` applies the
// whole staged set as one SQLite transaction, recomputes the affected group
// chains, advances the v2 anchor, and commits atomically.
//
// This phase does **not** implement `MlsGroup::load` wiring, controller
// restore, or any GUI change. Runtime MLS state stays memory-only until the
// application explicitly uses this adapter and flushes it.

use std::cell::RefCell;

use std::collections::BTreeMap;

use openmls_traits::storage::{CURRENT_VERSION, StorageProvider, traits};

use serde::Serialize;

use thiserror::Error;

use zeroize::Zeroizing;

use super::mls_state::{GLOBAL_PROVIDER_GROUP, StagedMlsWrite};

use super::{Session, StorageError};

const JOIN_CONFIG_LABEL: &str = "MlsGroupJoinConfig";

const OWN_LEAF_NODES_LABEL: &str = "OwnLeafNodes";

const GROUP_STATE_LABEL: &str = "GroupState";

const QUEUED_PROPOSAL_LABEL: &str = "QueuedProposal";

const PROPOSAL_QUEUE_REFS_LABEL: &str = "ProposalQueueRefs";

const OWN_LEAF_NODE_INDEX_LABEL: &str = "OwnLeafNodeIndex";

const EPOCH_SECRETS_LABEL: &str = "EpochSecrets";

const RESUMPTION_PSK_STORE_LABEL: &str = "ResumptionPsk";

const MESSAGE_SECRETS_LABEL: &str = "MessageSecrets";

const TREE_LABEL: &str = "Tree";

const GROUP_CONTEXT_LABEL: &str = "GroupContext";

const INTERIM_TRANSCRIPT_HASH_LABEL: &str = "InterimTranscriptHash";

const CONFIRMATION_TAG_LABEL: &str = "ConfirmationTag";

const SIGNATURE_KEY_PAIR_LABEL: &str = "SignatureKeyPair";

const ENCRYPTION_KEY_PAIR_LABEL: &str = "EncryptionKeyPair";

const EPOCH_KEY_PAIRS_LABEL: &str = "EpochKeyPairs";

const KEY_PACKAGE_LABEL: &str = "KeyPackage";

const PSK_LABEL: &str = "Psk";

/// Errors from the vault-backed provider. Serialization failures are folded
/// into a generic category so serialized OpenMLS bytes never reach logs.
#[derive(Debug, Error)]
pub enum MlsProviderError {
    #[error("MLS provider storage error: {0}")]
    Vault(#[from] StorageError),
    #[error("MLS provider could not serialize or deserialize a value")]
    Serialization,
    #[error("OpenMLS group id is not a supported 16-byte conversation id")]
    UnsupportedGroupId,
    #[error("MLS provider value is outside the configured bounds")]
    OutOfBounds,
}

impl From<serde_json::Error> for MlsProviderError {
    fn from(_: serde_json::Error) -> Self {
        Self::Serialization
    }
}

/// Extract raw bytes from a serialized OpenMLS key. Tolerates the nested
/// `{"value":{"vec":[...]}}` form used by `VLBytes` as well as a plain array.
/// Returns an empty vector for any element outside the byte range.
fn extract_bytes(value: &serde_json::Value) -> Vec<u8> {
    match value {
        serde_json::Value::Array(items) => {
            let mut bytes = Vec::with_capacity(items.len());
            for item in items {
                match item.as_u64() {
                    Some(number) if number <= u8::MAX as u64 => bytes.push(number as u8),
                    _ => return Vec::new(),
                }
            }
            bytes
        }
        serde_json::Value::Object(map) => {
            for key in ["vec", "value", "bytes"] {
                if let Some(inner) = map.get(key) {
                    let bytes = extract_bytes(inner);
                    if !bytes.is_empty() {
                        return bytes;
                    }
                }
            }
            Vec::new()
        }
        serde_json::Value::String(text) => text.as_bytes().to_vec(),
        _ => Vec::new(),
    }
}

type StageKey = ([u8; 16], String, Vec<u8>);

enum StagedValue {
    Put(Zeroizing<Vec<u8>>),
    Delete,
}

/// A single-operation, transactionally flushed OpenMLS storage provider.
pub struct StagedMlsProvider {
    session: RefCell<Session>,
    staged: RefCell<BTreeMap<StageKey, StagedValue>>,
    epochs: RefCell<BTreeMap<[u8; 16], u64>>,
}

impl StagedMlsProvider {
    /// Create a provider over an unlocked vault session.
    pub fn new(session: Session) -> Self {
        Self {
            session: RefCell::new(session),
            staged: RefCell::new(BTreeMap::new()),
            epochs: RefCell::new(BTreeMap::new()),
        }
    }

    /// Set the MLS epoch used for subsequent writes to one group. The
    /// application advances this when OpenMLS successfully commits an epoch;
    /// until then the group starts at epoch 0.
    pub fn set_group_epoch(&self, group_id: &[u8; 16], epoch: u64) -> Result<(), MlsProviderError> {
        if *group_id == GLOBAL_PROVIDER_GROUP {
            return Err(MlsProviderError::UnsupportedGroupId);
        }
        self.epochs.borrow_mut().insert(*group_id, epoch);
        Ok(())
    }

    /// Number of staged writes and tombstones in the current operation.
    pub fn staged_len(&self) -> usize {
        self.staged.borrow().len()
    }

    /// Discard every staged change and epoch override. Call this when an MLS
    /// operation fails or validation rejects the result; no vault write has
    /// happened at that point.
    pub fn discard(&self) {
        self.staged.borrow_mut().clear();
        self.epochs.borrow_mut().clear();
    }

    /// Flush the whole staged set as one SQLite transaction and advance the
    /// anchor. On any error the transaction is rolled back and the staged set
    /// is retained so the caller may retry or discard it explicitly.
    pub fn flush(&self) -> Result<(), MlsProviderError> {
        let staged = self.staged.borrow();
        let epochs = self.epochs.borrow();
        let mut writes = Vec::with_capacity(staged.len());
        for ((group_id, label, key), value) in staged.iter() {
            let epoch = if *group_id == GLOBAL_PROVIDER_GROUP {
                0
            } else {
                epochs.get(group_id).copied().unwrap_or(0)
            };
            writes.push(StagedMlsWrite {
                group_id: *group_id,
                label: label.clone(),
                key: key.clone(),
                epoch,
                value: match value {
                    StagedValue::Put(value) => Some(value.clone()),
                    StagedValue::Delete => None,
                },
            });
        }
        self.session.borrow_mut().apply_staged_writes(&writes)?;
        drop(staged);
        self.staged.borrow_mut().clear();
        Ok(())
    }

    fn group_bytes(
        group_id: &impl traits::GroupId<CURRENT_VERSION>,
    ) -> Result<[u8; 16], MlsProviderError> {
        // OpenMLS serializes `GroupId` as `{"value":{"vec":[...]}}`. Walk the
        // tagged structure so this works for both the pinned `VLBytes` form and
        // the newer compact byte-vector form.
        let raw = extract_bytes(&serde_json::to_value(group_id)?);
        if raw.len() != 16 || raw.as_slice() == GLOBAL_PROVIDER_GROUP {
            return Err(MlsProviderError::UnsupportedGroupId);
        }
        let mut bytes = [0u8; 16];
        bytes.copy_from_slice(&raw);
        Ok(bytes)
    }

    fn key_bytes<K: Serialize>(key: &K) -> Result<Vec<u8>, MlsProviderError> {
        Ok(serde_json::to_vec(key)?)
    }

    fn value_bytes<E: Serialize + ?Sized>(
        value: &E,
    ) -> Result<Zeroizing<Vec<u8>>, MlsProviderError> {
        let bytes = serde_json::to_vec(value)?;
        if bytes.is_empty() || bytes.len() > super::mls_state::MAX_MLS_STATE_BYTES {
            return Err(MlsProviderError::OutOfBounds);
        }
        Ok(Zeroizing::new(bytes))
    }

    fn stage_put(
        &self,
        group_id: [u8; 16],
        label: &str,
        key: Vec<u8>,
        value: Zeroizing<Vec<u8>>,
    ) -> Result<(), MlsProviderError> {
        if label.is_empty() || label.len() > 64 || key.len() > 256 {
            return Err(MlsProviderError::OutOfBounds);
        }
        self.staged
            .borrow_mut()
            .insert((group_id, label.to_owned(), key), StagedValue::Put(value));
        Ok(())
    }

    fn stage_delete(
        &self,
        group_id: [u8; 16],
        label: &str,
        key: Vec<u8>,
    ) -> Result<(), MlsProviderError> {
        if label.is_empty() || label.len() > 64 || key.len() > 256 {
            return Err(MlsProviderError::OutOfBounds);
        }
        self.staged
            .borrow_mut()
            .insert((group_id, label.to_owned(), key), StagedValue::Delete);
        Ok(())
    }

    /// Read a staged or persisted value as raw serialized bytes.
    fn read_raw(
        &self,
        group_id: [u8; 16],
        label: &str,
        key: &[u8],
    ) -> Result<Option<Vec<u8>>, MlsProviderError> {
        if let Some(value) = self
            .staged
            .borrow()
            .get(&(group_id, label.to_owned(), key.to_vec()))
        {
            return Ok(match value {
                StagedValue::Put(value) => Some(value.to_vec()),
                StagedValue::Delete => None,
            });
        }
        let loaded = self
            .session
            .borrow()
            .load_mls_state(&group_id, label, key)?;
        Ok(loaded.map(|value| value.to_vec()))
    }

    /// Read a staged or persisted list of serialized values.
    fn read_list_raw(
        &self,
        group_id: [u8; 16],
        label: &str,
        key: &[u8],
    ) -> Result<Vec<Vec<u8>>, MlsProviderError> {
        match self.read_raw(group_id, label, key)? {
            Some(bytes) => {
                let list: Vec<Vec<u8>> = serde_json::from_slice(&bytes)?;
                Ok(list)
            }
            None => Ok(Vec::new()),
        }
    }

    fn append_raw(
        &self,
        group_id: [u8; 16],
        label: &str,
        key: Vec<u8>,
        item: Vec<u8>,
    ) -> Result<(), MlsProviderError> {
        let mut list = self.read_list_raw(group_id, label, &key)?;
        list.push(item);
        let bytes = Zeroizing::new(serde_json::to_vec(&list)?);
        self.stage_put(group_id, label, key, bytes)
    }

    fn remove_item_raw(
        &self,
        group_id: [u8; 16],
        label: &str,
        key: Vec<u8>,
        item: &[u8],
    ) -> Result<(), MlsProviderError> {
        let mut list = self.read_list_raw(group_id, label, &key)?;
        if let Some(position) = list.iter().position(|value| value.as_slice() == item) {
            list.remove(position);
        }
        let bytes = Zeroizing::new(serde_json::to_vec(&list)?);
        self.stage_put(group_id, label, key, bytes)
    }

    fn read_entity<E: openmls_traits::storage::Entity<CURRENT_VERSION>>(
        &self,
        group_id: [u8; 16],
        label: &str,
        key: &[u8],
    ) -> Result<Option<E>, MlsProviderError> {
        match self.read_raw(group_id, label, key)? {
            Some(bytes) => Ok(Some(serde_json::from_slice(&bytes)?)),
            None => Ok(None),
        }
    }
}
