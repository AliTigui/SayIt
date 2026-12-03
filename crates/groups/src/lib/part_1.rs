// OpenMLS-backed group encryption for P2P conversations.
//
// Every conversation is an MLS group, including a two-member 1:1 group. This
// crate owns the MLS lifecycle and produces signed envelopes whose payloads
// are MLS ciphertext. The default constructors keep group state memory-only;
// the vault-backed constructors flush OpenMLS provider state to encrypted
// storage and can restore a group through `MlsGroup::load` (ADR-0014 Phase 4).

use std::fmt;

use libp2p_identity::PeerId;

use openmls::prelude::tls_codec::{Deserialize as _, Serialize as _};

use openmls::prelude::*;

use openmls_rust_crypto::{OpenMlsRustCrypto, RustCrypto};

use openmls_traits::OpenMlsProvider;

use openmls_traits::signatures::{Signer, SignerError};

use openmls_traits::types::SignatureScheme;

use p2p_crypto::{CryptoError, NONCE_LEN, TAG_LEN, decrypt_bytes, encrypt_bytes};

use p2p_identity::{Identity, IdentityRole, PQ_PUBLIC_KEY_BYTES};

use p2p_messaging::{
    Conversation, DeliveryState, Envelope, EnvelopeV3, EnvelopeV4, MessageError, MessageKind,
    Receipt, ReceiptStatus, ReceivedMessage, V3_MAC_LEN, V3InnerFrame,
};

use p2p_storage::{MlsProviderError, Session, StagedMlsProvider};

use sha2::{Digest, Sha256};

use thiserror::Error;

use zeroize::Zeroizing;

/// Pure ML-KEM768 + ML-DSA-65 suite from the pinned draft OpenMLS feature.
/// MLS content encryption and all group authentication signatures use PQ
/// primitives. The libp2p transport still authenticates its PeerId classically;
/// the application layer binds setup authors with ML-DSA-65 separately.
pub const CIPHERSUITE: Ciphersuite = Ciphersuite::MLS_192_MLKEM768_AES256GCM_SHA384_MLDSA65;

pub const CIPHERSUITE_ID: u16 = 0x0051;

/// Fail closed when a setup frame advertises any suite other than the fixed
/// ML-KEM/ML-DSA suite compiled into this build.
pub fn is_supported_ciphersuite_id(id: u16) -> bool {
    id == CIPHERSUITE_ID && Ciphersuite::try_from(id).ok() == Some(CIPHERSUITE)
}

const MAX_GROUP_MESSAGE_BYTES: usize = 1024 * 1024;

const CHANNEL_GROUP_ID_DOMAIN: &[u8] = b"p2p.mls-channel-group/v1";

const V3_ROUTE_TAG_DOMAIN: &[u8] = b"p2p-messenger/v3-route-tag";

const V3_MAC_LABEL: &str = "p2p-messenger/envelope-v3/mac";

const V3_BODY_LABEL: &str = "p2p-messenger/envelope-v3/body";

const V3_BODY_AAD_DOMAIN: &[u8] = b"p2p-messenger/v3-wrapped-mls-body";

const V4_MAC_LABEL: &str = "p2p-messenger/envelope-v4/mac";

const V4_BODY_LABEL: &str = "p2p-messenger/envelope-v4/body";

const V4_BODY_AAD_DOMAIN: &[u8] = b"p2p-messenger/v4-wrapped-mls-body";

fn v3_body_aad(route_tag: &[u8; 32], wrapped_len: usize) -> Vec<u8> {
    let mut aad = Vec::with_capacity(V3_BODY_AAD_DOMAIN.len() + 40);
    aad.extend_from_slice(V3_BODY_AAD_DOMAIN);
    aad.extend_from_slice(route_tag);
    aad.extend_from_slice(&(wrapped_len as u64).to_le_bytes());
    aad
}

fn v4_body_aad(route_tag: &[u8; 32], wrapped_len: usize) -> Vec<u8> {
    let mut aad = Vec::with_capacity(V4_BODY_AAD_DOMAIN.len() + 40);
    aad.extend_from_slice(V4_BODY_AAD_DOMAIN);
    aad.extend_from_slice(route_tag);
    aad.extend_from_slice(&(wrapped_len as u64).to_le_bytes());
    aad
}

/// Derive the outer v3 routing tag for one MLS group epoch. This is a
/// local/transport selection hint, not a secret, not a proof, and not a
/// privacy-preserving unlinkability mechanism.
#[must_use = "a route tag must be checked against the local group epoch"]
pub fn v3_route_tag(group_id: [u8; 16], epoch: u64) -> [u8; 32] {
    let mut digest = Sha256::new();
    digest.update(V3_ROUTE_TAG_DOMAIN);
    digest.update(group_id);
    digest.update(epoch.to_le_bytes());
    let bytes = digest.finalize();
    let mut tag = [0u8; 32];
    tag.copy_from_slice(&bytes);
    tag
}

/// Derive the independent MLS group ID for one logical channel.
///
/// This is an identifier derivation, not key derivation: the resulting bytes
/// select a separate OpenMLS group whose key schedule, epoch, ratchet state,
/// membership, and replay state are independent of the parent conversation.
/// The domain separator prevents a channel group from colliding with a
/// conversation group or with a future derivation format.
#[must_use = "a channel group id must be used to create a distinct MLS group"]
pub fn channel_group_id(conversation_id: [u8; 16], channel_id: [u8; 16]) -> [u8; 16] {
    let mut digest = Sha256::new();
    digest.update(CHANNEL_GROUP_ID_DOMAIN);
    digest.update(conversation_id);
    digest.update(channel_id);
    let bytes = digest.finalize();
    let mut group_id = [0u8; 16];
    group_id.copy_from_slice(&bytes[..16]);
    group_id
}

/// Explicit parent/channel identity for an independent MLS channel group.
///
/// The derived group ID is the only MLS group ID this binding authorizes. The
/// binding does not encode an inverse mapping back to the parent or channel;
/// callers must supply those values themselves, and P1c must sign them before
/// the application can claim cryptographic channel ACLs.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct ChannelGroupBinding {
    parent_conversation_id: [u8; 16],
    channel_id: [u8; 16],
    group_id: [u8; 16],
}

impl ChannelGroupBinding {
    /// Bind a logical channel to its parent conversation and derived MLS group.
    pub fn new(parent_conversation_id: [u8; 16], channel_id: [u8; 16]) -> Self {
        Self {
            parent_conversation_id,
            channel_id,
            group_id: channel_group_id(parent_conversation_id, channel_id),
        }
    }

    pub fn parent_conversation_id(self) -> [u8; 16] {
        self.parent_conversation_id
    }

    pub fn channel_id(self) -> [u8; 16] {
        self.channel_id
    }

    pub fn group_id(self) -> [u8; 16] {
        self.group_id
    }
}

/// Authorized MLS epoch-changing operations used by group management frames.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GroupOperation {
    Add,
    Remove,
    Update,
}

impl GroupOperation {
    pub fn code(self) -> u8 {
        match self {
            Self::Add => 1,
            Self::Remove => 2,
            Self::Update => 3,
        }
    }

    pub fn from_code(code: u8) -> Option<Self> {
        match code {
            1 => Some(Self::Add),
            2 => Some(Self::Remove),
            3 => Some(Self::Update),
            _ => None,
        }
    }

    pub fn description(self) -> &'static str {
        match self {
            Self::Add => "member added",
            Self::Remove => "member removed",
            Self::Update => "member key updated",
        }
    }
}

/// Result of applying a verified MLS commit from another group member.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CommitOutcome {
    pub epoch: u64,
    pub self_removed: bool,
}

/// Errors from MLS setup, encryption, and decryption. Messages are static
/// categories; no key material, plaintext, or OpenMLS debug output is retained.
#[derive(Debug, Error)]
pub enum GroupError {
    #[error("MLS operation failed: {0}")]
    Mls(&'static str),
    #[error("MLS group message is {len} bytes (maximum {max})")]
    TooLarge { len: usize, max: usize },
    #[error("MLS application plaintext cannot be empty")]
    EmptyPlaintext,
    #[error("MLS application plaintext is {len} bytes (maximum {max})")]
    PlaintextTooLarge { len: usize, max: usize },
    #[error("MLS application padding is malformed")]
    InvalidPadding,
    #[error("MLS ciphersuite does not match the mandatory application suite")]
    UnsupportedCiphersuite,
    #[error("MLS group id does not match the conversation id")]
    WrongConversation,
    #[error("MLS channel group does not match its parent conversation and channel binding")]
    WrongChannelBinding,
    #[error("MLS group epoch does not match the envelope epoch")]
    EpochMismatch { expected: u64, actual: u64 },
    #[error("MLS sender credential does not match the envelope sender")]
    SenderMismatch,
    #[error("local identity does not own this MLS group")]
    WrongLocalIdentity,
    #[error("encrypted MLS group state is missing from the vault")]
    MlsStateMissing,
    #[error(transparent)]
    Storage(#[from] MlsProviderError),
    #[error("peer is not an active member of this MLS group")]
    NotMember,
    #[error("self-removal is not allowed by local policy")]
    SelfRemovalDenied,
    #[error("MLS commit did not contain the expected authorized operation")]
    UnexpectedCommit,
    #[error(transparent)]
    Identity(#[from] p2p_identity::IdentityError),
    #[error(transparent)]
    Message(#[from] p2p_messaging::MessageError),
    #[error(transparent)]
    Crypto(#[from] CryptoError),
}

/// A signer that uses the certified ML-DSA-65 MLS role key. MLS signatures
/// cover the exact MLS payload bytes; role separation comes from the independent
/// seed in the encrypted identity bundle.
#[derive(Clone)]
struct IdentitySigner(Identity);

impl Signer for IdentitySigner {
    fn sign(&self, payload: &[u8]) -> Result<Vec<u8>, SignerError> {
        let seed = self
            .0
            .pq_role_seed(IdentityRole::Mls)
            .map_err(|_| SignerError::SigningError)?;
        p2p_identity::pq_sign_for_mls(&seed, payload).map_err(|_| SignerError::SigningError)
    }

    fn signature_scheme(&self) -> SignatureScheme {
        SignatureScheme::MLDSA65
    }
}

impl fmt::Debug for IdentitySigner {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_tuple("IdentitySigner")
            .field(&"<redacted>")
            .finish()
    }
}

fn credential(identity: &Identity) -> Result<CredentialWithKey, GroupError> {
    Ok(CredentialWithKey {
        credential: BasicCredential::new(identity.peer_id().to_bytes()).into(),
        signature_key: identity.pq_role_public_bytes(IdentityRole::Mls)?.into(),
    })
}

/// MLS leaf signature keys are encoded ML-DSA-65 public keys. The expected key
/// is supplied by the certified PQ identity proof in the signed setup frame.
fn expected_mls_key(expected_public_key: &[u8]) -> Result<Vec<u8>, GroupError> {
    if expected_public_key.len() != PQ_PUBLIC_KEY_BYTES {
        return Err(GroupError::SenderMismatch);
    }
    Ok(expected_public_key.to_vec())
}

/// Application plaintexts are padded inside the MLS ciphertext so observers
/// see fixed-size buckets instead of exact frame lengths. This is a coarse
/// length-hiding measure only: it does not hide timing, direction, or volume.
const PADDING_TAG: u8 = 1;

const PADDING_HEADER_LEN: usize = 5;

const PADDING_BUCKETS: [usize; 15] = [
    64, 128, 256, 512, 1_024, 2_048, 4_096, 8_192, 16_384, 32_768, 65_536, 131_072, 262_144,
    524_288, 786_432,
];

const MAX_PADDED_PLAINTEXT: usize = PADDING_BUCKETS[PADDING_BUCKETS.len() - 1] - PADDING_HEADER_LEN;

fn pad_application_plaintext(plaintext: &[u8]) -> Result<Vec<u8>, GroupError> {
    if plaintext.is_empty() {
        return Err(GroupError::EmptyPlaintext);
    }
    let needed = plaintext.len().saturating_add(PADDING_HEADER_LEN);
    let bucket = PADDING_BUCKETS
        .iter()
        .copied()
        .find(|bucket| *bucket >= needed)
        .ok_or(GroupError::PlaintextTooLarge {
            len: plaintext.len(),
            max: MAX_PADDED_PLAINTEXT,
        })?;
    let original_len =
        u32::try_from(plaintext.len()).map_err(|_| GroupError::PlaintextTooLarge {
            len: plaintext.len(),
            max: MAX_PADDED_PLAINTEXT,
        })?;
    let mut padded = vec![0u8; bucket];
    padded[0] = PADDING_TAG;
    padded[1..PADDING_HEADER_LEN].copy_from_slice(&original_len.to_le_bytes());
    padded[PADDING_HEADER_LEN..PADDING_HEADER_LEN + plaintext.len()].copy_from_slice(plaintext);
    Ok(padded)
}

fn strip_application_padding(padded: &[u8]) -> Result<Zeroizing<Vec<u8>>, GroupError> {
    if !PADDING_BUCKETS.contains(&padded.len())
        || padded.first().copied() != Some(PADDING_TAG)
        || padded.len() <= PADDING_HEADER_LEN
    {
        return Err(GroupError::InvalidPadding);
    }
    let original_len = u32::from_le_bytes(
        padded[1..PADDING_HEADER_LEN]
            .try_into()
            .map_err(|_| GroupError::InvalidPadding)?,
    ) as usize;
    if original_len == 0
        || PADDING_HEADER_LEN
            .checked_add(original_len)
            .is_none_or(|end| end > padded.len())
        || padded[PADDING_HEADER_LEN + original_len..]
            .iter()
            .any(|byte| *byte != 0)
    {
        return Err(GroupError::InvalidPadding);
    }
    Ok(Zeroizing::new(
        padded[PADDING_HEADER_LEN..PADDING_HEADER_LEN + original_len].to_vec(),
    ))
}

fn check_group_message_size(bytes: &[u8]) -> Result<(), GroupError> {
    if bytes.len() > MAX_GROUP_MESSAGE_BYTES {
        Err(GroupError::TooLarge {
            len: bytes.len(),
            max: MAX_GROUP_MESSAGE_BYTES,
        })
    } else {
        Ok(())
    }
}

fn join_config() -> MlsGroupJoinConfig {
    MlsGroupJoinConfig::builder()
        .use_ratchet_tree_extension(true)
        .build()
}

/// OpenMLS provider combining the pinned RustCrypto implementation with the
/// vault-backed staged storage adapter (ADR-0014 Phase 4).
struct VaultProvider {
    crypto: RustCrypto,
    storage: StagedMlsProvider,
}

impl VaultProvider {
    fn new(session: Session) -> Self {
        Self {
            crypto: RustCrypto::default(),
            storage: StagedMlsProvider::new(session),
        }
    }

    fn storage(&self) -> &StagedMlsProvider {
        &self.storage
    }
}

impl OpenMlsProvider for VaultProvider {
    type CryptoProvider = RustCrypto;
    type RandProvider = RustCrypto;
    type StorageProvider = StagedMlsProvider;

    fn storage(&self) -> &Self::StorageProvider {
        &self.storage
    }

    fn crypto(&self) -> &Self::CryptoProvider {
        &self.crypto
    }

    fn rand(&self) -> &Self::RandProvider {
        &self.crypto
    }
}

impl fmt::Debug for VaultProvider {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("VaultProvider")
            .field("storage", &"<redacted>")
            .finish_non_exhaustive()
    }
}

/// The application either keeps MLS state in memory (the original no-vault
/// path) or stages every OpenMLS write in the encrypted vault. Both variants
/// implement `OpenMlsProvider`, so group operations dispatch through the same
/// OpenMLS calls without duplicating the MLS logic.
enum MlsProvider {
    Memory(Box<OpenMlsRustCrypto>),
    Vault(Box<VaultProvider>),
}

impl MlsProvider {
    fn persist_group(&self, group_id: &[u8; 16], epoch: u64) -> Result<(), GroupError> {
        match self {
            Self::Memory(_) => Ok(()),
            Self::Vault(provider) => {
                provider.storage().set_group_epoch(group_id, epoch)?;
                provider.storage().flush()?;
                Ok(())
            }
        }
    }

    fn persist_global(&self) -> Result<(), GroupError> {
        match self {
            Self::Memory(_) => Ok(()),
            Self::Vault(provider) => {
                provider.storage().flush()?;
                Ok(())
            }
        }
    }

    fn discard(&self) {
        if let Self::Vault(provider) = self {
            provider.storage().discard();
        }
    }
}

/// Dispatch one OpenMLS operation to the active provider variant. The group and
/// provider are borrowed from disjoint fields, so operations that mutate group
/// state can still use the provider immutably.
macro_rules! with_provider {
    ($self:expr, |$provider:ident, $group:ident| $body:block) => {{
        let this: &mut Self = &mut *$self;
        match &this.provider {
            MlsProvider::Memory(provider) => {
                let $provider = provider.as_ref();
                let $group = &mut this.group;
                $body
            }
            MlsProvider::Vault(provider) => {
                let $provider = provider.as_ref();
                let $group = &mut this.group;
                $body
            }
        }
    }};
}

/// A generated KeyPackage plus the provider holding its private material.
/// Welcome messages can only be decrypted by passing this value to
/// [`MlsConversation::join`]; the encoded bytes alone are not sufficient. With
/// a vault session the private material is staged and flushed to encrypted
/// storage before this value is returned.
#[must_use = "the returned KeyPackage owns secrets required for join"]
pub struct MlsKeyPackage {
    provider: MlsProvider,
    bytes: Vec<u8>,
}

impl MlsKeyPackage {
    /// Serialized KeyPackage to send to the group creator.
    pub fn bytes(&self) -> &[u8] {
        &self.bytes
    }
}

impl fmt::Debug for MlsKeyPackage {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("MlsKeyPackage")
            .field("bytes_len", &self.bytes.len())
            .field("provider", &"<redacted>")
            .finish_non_exhaustive()
    }
}

/// A KeyPackage with an explicit channel binding. The binding is checked when
/// the package is added to a [`MlsChannelGroup`] and when its Welcome is used
/// to join; P1c must sign the binding before it is authenticated as setup data.
#[must_use = "the returned KeyPackage owns secrets required for join"]
pub struct ChannelKeyPackage {
    binding: ChannelGroupBinding,
    inner: MlsKeyPackage,
}

impl ChannelKeyPackage {
    pub fn binding(&self) -> ChannelGroupBinding {
        self.binding
    }

    pub fn bytes(&self) -> &[u8] {
        self.inner.bytes()
    }

    /// Wrap a received public KeyPackage with the binding proven by its signed
    /// setup frame. This value can be added to a group, but it owns no private
    /// join material and must never be used to join.
    pub fn from_public_bytes(binding: ChannelGroupBinding, bytes: Vec<u8>) -> Self {
        Self {
            binding,
            inner: MlsKeyPackage {
                provider: MlsProvider::Memory(Box::default()),
                bytes,
            },
        }
    }
}

impl fmt::Debug for ChannelKeyPackage {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ChannelKeyPackage")
            .field("binding", &self.binding)
            .field("bytes_len", &self.inner.bytes.len())
            .field("provider", &"<redacted>")
            .finish_non_exhaustive()
    }
}

/// A Welcome with the channel binding of the group that issued it.
#[must_use = "a Welcome is required to join the bound channel group"]
pub struct ChannelWelcome {
    binding: ChannelGroupBinding,
    bytes: Vec<u8>,
}

impl ChannelWelcome {
    pub fn binding(&self) -> ChannelGroupBinding {
        self.binding
    }

    pub fn bytes(&self) -> &[u8] {
        &self.bytes
    }

    /// Wrap a received Welcome whose signed setup frame proved this binding.
    pub fn from_bytes(binding: ChannelGroupBinding, bytes: Vec<u8>) -> Self {
        Self { binding, bytes }
    }
}

impl fmt::Debug for ChannelWelcome {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ChannelWelcome")
            .field("binding", &self.binding)
            .field("bytes_len", &self.bytes.len())
            .finish_non_exhaustive()
    }
}

/// An OpenMLS group session. The provider variants keep the same group logic
/// while choosing memory-only or encrypted-vault persistence.
struct MlsSession {
    provider: MlsProvider,
    group: MlsGroup,
    identity: Identity,
    conversation_id: [u8; 16],
}
