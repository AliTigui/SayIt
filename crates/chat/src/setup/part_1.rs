// Signed, versioned frames for the MLS setup protocol.
//
// KeyPackage and Welcome frames travel over the libp2p transport and are
// signed by the vault ML-DSA-65 `Application` key. The signature binds the
// sender PeerId, public key, transaction ID, conversation ID, ciphersuite ID,
// and frame body so an application cannot accept a setup message from a
// different authenticated peer or a different operation. Version 4 is a
// decodable legacy classical signature codec for adversarial tests; the
// controller accepts only version 5 post-quantum frames. Setup frames are not
// chat messages and never carry delivery status.

use std::fmt;

use libp2p_identity::PeerId;

use p2p_groups::{CIPHERSUITE_ID, GroupOperation, is_supported_ciphersuite_id};

use p2p_identity::{
    Identity, IdentityError, IdentityRole, MAX_IDENTITY_PROOF_BYTES, MAX_PQ_IDENTITY_PROOF_BYTES,
    PQ_PUBLIC_KEY_BYTES, PQ_SIGNATURE_BYTES, certified_pq_role_public_key,
    certified_role_public_key, unix_time_seconds, verify_application_signature,
    verify_pq_application_signature,
};

use crate::ChatError;

/// Fixed frame magic. Unknown magic is rejected, never negotiated.
pub const SETUP_MAGIC: [u8; 4] = *b"MLS1";

/// Post-quantum setup frame version implemented by this build. It carries a
/// self-contained ML-DSA-65 proof and a 3309-byte ML-DSA-65 signature.
pub const SETUP_VERSION: u16 = 5;

/// Last classical-signature setup codec. It decodes for compatibility tests
/// only and is rejected by every production receive path.
pub const LEGACY_SETUP_VERSION: u16 = 4;

/// Length of the random, signed transaction ID carried by every setup frame.
pub const TRANSACTION_ID_LEN: usize = 16;

/// A fresh random identifier shared by every frame of one setup operation.
pub type TransactionId = [u8; TRANSACTION_ID_LEN];

/// Maximum bytes accepted in one setup frame. This matches the transport cap.
pub const MAX_SETUP_FRAME_BYTES: usize = p2p_network::MAX_MESSAGE_BYTES;

/// Maximum bytes in the signed setup body, leaving room for metadata.
pub const MAX_SETUP_PAYLOAD_BYTES: usize = MAX_SETUP_FRAME_BYTES - 4096;

const MAX_PUBLIC_KEY_BYTES: usize = PQ_PUBLIC_KEY_BYTES;

const MAX_PEER_ID_BYTES: usize = 128;

const LEGACY_SIGNATURE_LEN: usize = 64;

const KEY_PACKAGE_REQUEST: u8 = 1;

const KEY_PACKAGE_RESPONSE: u8 = 2;

const WELCOME: u8 = 3;

const WELCOME_ACK: u8 = 4;

const GROUP_JOIN_REQUEST: u8 = 5;

const GROUP_KEY_PACKAGE_RESPONSE: u8 = 6;

const GROUP_WELCOME: u8 = 7;

const GROUP_COMMIT: u8 = 8;

const GROUP_COMMIT_ACK: u8 = 9;

const GROUP_WELCOME_ACK: u8 = 10;

const CHANNEL_KEY_PACKAGE_REQUEST: u8 = 11;

const CHANNEL_KEY_PACKAGE_RESPONSE: u8 = 12;

const CHANNEL_WELCOME: u8 = 13;

const CHANNEL_WELCOME_ACK: u8 = 14;

const CHANNEL_COMMIT: u8 = 15;

const CHANNEL_COMMIT_ACK: u8 = 16;

/// The signed context that distinguishes one channel setup operation from
/// another. The peer is bound by [`SetupEnvelope::verify_channel_scope`], so
/// these four values identify one operation without trusting application state.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct ChannelScope {
    pub parent_conversation_id: [u8; 16],
    pub channel_id: [u8; 16],
    pub transaction_id: TransactionId,
}

/// One step of the signed MLS setup and group-management exchange. Payloads are
/// opaque here; `p2p-groups` validates KeyPackages, Welcomes, and commits before
/// any group state changes.
#[derive(Clone, PartialEq, Eq)]
pub enum SetupMessage {
    /// Ask the peer to generate a KeyPackage for a new conversation.
    KeyPackageRequest {
        conversation_id: [u8; 16],
        transaction_id: TransactionId,
    },
    /// Return the generated KeyPackage for that conversation.
    KeyPackageResponse {
        conversation_id: [u8; 16],
        transaction_id: TransactionId,
        key_package: Vec<u8>,
    },
    /// Add the peer from its KeyPackage and deliver the Welcome.
    Welcome {
        conversation_id: [u8; 16],
        transaction_id: TransactionId,
        welcome: Vec<u8>,
    },
    /// Acknowledge that the Welcome was accepted and the group was joined.
    WelcomeAck {
        conversation_id: [u8; 16],
        transaction_id: TransactionId,
        accepted: bool,
    },
    /// Ask an already connected peer to join an existing group.
    GroupJoinRequest {
        conversation_id: [u8; 16],
        transaction_id: TransactionId,
    },
    /// Return a fresh KeyPackage for a group join request.
    GroupKeyPackageResponse {
        conversation_id: [u8; 16],
        transaction_id: TransactionId,
        key_package: Vec<u8>,
    },
    /// Deliver a Welcome to a newly added group member.
    GroupWelcome {
        conversation_id: [u8; 16],
        transaction_id: TransactionId,
        welcome: Vec<u8>,
    },
    /// Apply one authorized epoch-changing MLS commit.
    GroupCommit {
        conversation_id: [u8; 16],
        transaction_id: TransactionId,
        operation: GroupOperation,
        target: Option<PeerId>,
        commit: Vec<u8>,
    },
    /// Acknowledge that a group commit was applied or report rejection.
    GroupCommitAck {
        conversation_id: [u8; 16],
        transaction_id: TransactionId,
        operation: GroupOperation,
        accepted: bool,
    },
    /// Acknowledge that a group Welcome was accepted and joined.
    GroupWelcomeAck {
        conversation_id: [u8; 16],
        transaction_id: TransactionId,
        accepted: bool,
    },
    /// Ask an allowed channel member to generate a KeyPackage for its
    /// independent channel MLS group. `conversation_id` remains the parent.
    ChannelKeyPackageRequest {
        conversation_id: [u8; 16],
        channel_id: [u8; 16],
        transaction_id: TransactionId,
    },
    /// Return the KeyPackage for one bound channel group.
    ChannelKeyPackageResponse {
        conversation_id: [u8; 16],
        channel_id: [u8; 16],
        transaction_id: TransactionId,
        key_package: Vec<u8>,
    },
    /// Deliver the Welcome for one bound channel group.
    ChannelWelcome {
        conversation_id: [u8; 16],
        channel_id: [u8; 16],
        transaction_id: TransactionId,
        welcome: Vec<u8>,
    },
    /// Acknowledge that one channel Welcome was accepted and joined.
    ChannelWelcomeAck {
        conversation_id: [u8; 16],
        channel_id: [u8; 16],
        transaction_id: TransactionId,
        accepted: bool,
    },
    /// Apply one authorized epoch-changing commit in a channel MLS group.
    ChannelCommit {
        conversation_id: [u8; 16],
        channel_id: [u8; 16],
        transaction_id: TransactionId,
        operation: GroupOperation,
        target: Option<PeerId>,
        commit: Vec<u8>,
    },
    /// Acknowledge one channel commit.
    ChannelCommitAck {
        conversation_id: [u8; 16],
        channel_id: [u8; 16],
        transaction_id: TransactionId,
        operation: GroupOperation,
        accepted: bool,
    },
}

impl SetupMessage {
    fn code(&self) -> u8 {
        match self {
            Self::KeyPackageRequest { .. } => KEY_PACKAGE_REQUEST,
            Self::KeyPackageResponse { .. } => KEY_PACKAGE_RESPONSE,
            Self::Welcome { .. } => WELCOME,
            Self::WelcomeAck { .. } => WELCOME_ACK,
            Self::GroupJoinRequest { .. } => GROUP_JOIN_REQUEST,
            Self::GroupKeyPackageResponse { .. } => GROUP_KEY_PACKAGE_RESPONSE,
            Self::GroupWelcome { .. } => GROUP_WELCOME,
            Self::GroupCommit { .. } => GROUP_COMMIT,
            Self::GroupCommitAck { .. } => GROUP_COMMIT_ACK,
            Self::GroupWelcomeAck { .. } => GROUP_WELCOME_ACK,
            Self::ChannelKeyPackageRequest { .. } => CHANNEL_KEY_PACKAGE_REQUEST,
            Self::ChannelKeyPackageResponse { .. } => CHANNEL_KEY_PACKAGE_RESPONSE,
            Self::ChannelWelcome { .. } => CHANNEL_WELCOME,
            Self::ChannelWelcomeAck { .. } => CHANNEL_WELCOME_ACK,
            Self::ChannelCommit { .. } => CHANNEL_COMMIT,
            Self::ChannelCommitAck { .. } => CHANNEL_COMMIT_ACK,
        }
    }

    /// The conversation this setup frame belongs to.
    pub fn conversation_id(&self) -> &[u8; 16] {
        match self {
            Self::KeyPackageRequest {
                conversation_id, ..
            }
            | Self::KeyPackageResponse {
                conversation_id, ..
            }
            | Self::Welcome {
                conversation_id, ..
            }
            | Self::WelcomeAck {
                conversation_id, ..
            }
            | Self::GroupJoinRequest {
                conversation_id, ..
            }
            | Self::GroupKeyPackageResponse {
                conversation_id, ..
            }
            | Self::GroupWelcome {
                conversation_id, ..
            }
            | Self::GroupCommit {
                conversation_id, ..
            }
            | Self::GroupCommitAck {
                conversation_id, ..
            }
            | Self::GroupWelcomeAck {
                conversation_id, ..
            }
            | Self::ChannelKeyPackageRequest {
                conversation_id, ..
            }
            | Self::ChannelKeyPackageResponse {
                conversation_id, ..
            }
            | Self::ChannelWelcome {
                conversation_id, ..
            }
            | Self::ChannelWelcomeAck {
                conversation_id, ..
            }
            | Self::ChannelCommit {
                conversation_id, ..
            }
            | Self::ChannelCommitAck {
                conversation_id, ..
            } => conversation_id,
        }
    }

    /// The signed transaction ID shared by every frame of one setup operation.
    pub fn transaction_id(&self) -> &TransactionId {
        match self {
            Self::KeyPackageRequest { transaction_id, .. }
            | Self::KeyPackageResponse { transaction_id, .. }
            | Self::Welcome { transaction_id, .. }
            | Self::WelcomeAck { transaction_id, .. }
            | Self::GroupJoinRequest { transaction_id, .. }
            | Self::GroupKeyPackageResponse { transaction_id, .. }
            | Self::GroupWelcome { transaction_id, .. }
            | Self::GroupCommit { transaction_id, .. }
            | Self::GroupCommitAck { transaction_id, .. }
            | Self::GroupWelcomeAck { transaction_id, .. }
            | Self::ChannelKeyPackageRequest { transaction_id, .. }
            | Self::ChannelKeyPackageResponse { transaction_id, .. }
            | Self::ChannelWelcome { transaction_id, .. }
            | Self::ChannelWelcomeAck { transaction_id, .. }
            | Self::ChannelCommit { transaction_id, .. }
            | Self::ChannelCommitAck { transaction_id, .. } => transaction_id,
        }
    }

    /// The signed parent/channel/transaction context for channel setup frames.
    /// Parent conversation setup frames have no channel scope.
    pub fn channel_scope(&self) -> Option<ChannelScope> {
        let scope = match self {
            Self::ChannelKeyPackageRequest {
                conversation_id,
                channel_id,
                transaction_id,
            }
            | Self::ChannelKeyPackageResponse {
                conversation_id,
                channel_id,
                transaction_id,
                ..
            }
            | Self::ChannelWelcome {
                conversation_id,
                channel_id,
                transaction_id,
                ..
            }
            | Self::ChannelWelcomeAck {
                conversation_id,
                channel_id,
                transaction_id,
                ..
            }
            | Self::ChannelCommit {
                conversation_id,
                channel_id,
                transaction_id,
                ..
            }
            | Self::ChannelCommitAck {
                conversation_id,
                channel_id,
                transaction_id,
                ..
            } => ChannelScope {
                parent_conversation_id: *conversation_id,
                channel_id: *channel_id,
                transaction_id: *transaction_id,
            },
            _ => return None,
        };
        Some(scope)
    }

    fn payload(&self) -> Result<Vec<u8>, ChatError> {
        match self {
            Self::KeyPackageRequest { .. } | Self::GroupJoinRequest { .. } => Ok(Vec::new()),
            Self::KeyPackageResponse { key_package, .. }
            | Self::GroupKeyPackageResponse { key_package, .. } => Ok(key_package.clone()),
            Self::Welcome { welcome, .. } | Self::GroupWelcome { welcome, .. } => {
                Ok(welcome.clone())
            }
            Self::WelcomeAck { accepted, .. } | Self::GroupWelcomeAck { accepted, .. } => {
                Ok(vec![u8::from(*accepted)])
            }
            Self::GroupCommit {
                operation,
                target,
                commit,
                ..
            } => group_commit_payload(*operation, target.as_ref(), commit),
            Self::GroupCommitAck {
                operation,
                accepted,
                ..
            } => Ok(vec![operation.code(), u8::from(*accepted)]),
            Self::ChannelKeyPackageRequest { channel_id, .. } => {
                Ok(channel_payload(channel_id, Vec::new()))
            }
            Self::ChannelKeyPackageResponse {
                channel_id,
                key_package,
                ..
            } => Ok(channel_payload(channel_id, key_package.clone())),
            Self::ChannelWelcome {
                channel_id,
                welcome,
                ..
            } => Ok(channel_payload(channel_id, welcome.clone())),
            Self::ChannelWelcomeAck {
                channel_id,
                accepted,
                ..
            } => Ok(channel_payload(channel_id, vec![u8::from(*accepted)])),
            Self::ChannelCommit {
                channel_id,
                operation,
                target,
                commit,
                ..
            } => Ok(channel_payload(
                channel_id,
                group_commit_payload(*operation, target.as_ref(), commit)?,
            )),
            Self::ChannelCommitAck {
                channel_id,
                operation,
                accepted,
                ..
            } => Ok(channel_payload(
                channel_id,
                vec![operation.code(), u8::from(*accepted)],
            )),
        }
    }

    fn from_parts(
        code: u8,
        conversation_id: [u8; 16],
        transaction_id: TransactionId,
        payload: Vec<u8>,
    ) -> Result<Self, ChatError> {
        match code {
            KEY_PACKAGE_REQUEST => {
                expect_empty(&payload)?;
                Ok(Self::KeyPackageRequest {
                    conversation_id,
                    transaction_id,
                })
            }
            KEY_PACKAGE_RESPONSE => {
                expect_payload(&payload)?;
                Ok(Self::KeyPackageResponse {
                    conversation_id,
                    transaction_id,
                    key_package: payload,
                })
            }
            WELCOME => {
                expect_payload(&payload)?;
                Ok(Self::Welcome {
                    conversation_id,
                    transaction_id,
                    welcome: payload,
                })
            }
            WELCOME_ACK => {
                let accepted = parse_ack(&payload, "invalid welcome acknowledgement")?;
                Ok(Self::WelcomeAck {
                    conversation_id,
                    transaction_id,
                    accepted,
                })
            }
            GROUP_JOIN_REQUEST => {
                expect_empty(&payload)?;
                Ok(Self::GroupJoinRequest {
                    conversation_id,
                    transaction_id,
                })
            }
            GROUP_KEY_PACKAGE_RESPONSE => {
                expect_payload(&payload)?;
                Ok(Self::GroupKeyPackageResponse {
                    conversation_id,
                    transaction_id,
                    key_package: payload,
                })
            }
            GROUP_WELCOME => {
                expect_payload(&payload)?;
                Ok(Self::GroupWelcome {
                    conversation_id,
                    transaction_id,
                    welcome: payload,
                })
            }
            GROUP_COMMIT => {
                let (operation, target, commit) = parse_group_commit_payload(&payload)?;
                Ok(Self::GroupCommit {
                    conversation_id,
                    transaction_id,
                    operation,
                    target,
                    commit,
                })
            }
            GROUP_COMMIT_ACK => {
                if payload.len() != 2 || payload[1] > 1 {
                    return Err(ChatError::InvalidSetup(
                        "invalid group commit acknowledgement",
                    ));
                }
                let operation = GroupOperation::from_code(payload[0])
                    .ok_or(ChatError::InvalidSetup("unknown group operation"))?;
                Ok(Self::GroupCommitAck {
                    conversation_id,
                    transaction_id,
                    operation,
                    accepted: payload[1] == 1,
                })
            }
            GROUP_WELCOME_ACK => {
                let accepted = parse_ack(&payload, "invalid group welcome acknowledgement")?;
                Ok(Self::GroupWelcomeAck {
                    conversation_id,
                    transaction_id,
                    accepted,
                })
            }
            CHANNEL_KEY_PACKAGE_REQUEST => {
                let (channel_id, rest) = split_channel_payload(&payload)?;
                expect_empty(rest)?;
                Ok(Self::ChannelKeyPackageRequest {
                    conversation_id,
                    channel_id,
                    transaction_id,
                })
            }
            CHANNEL_KEY_PACKAGE_RESPONSE => {
                let (channel_id, rest) = split_channel_payload(&payload)?;
                expect_payload(rest)?;
                Ok(Self::ChannelKeyPackageResponse {
                    conversation_id,
                    channel_id,
                    transaction_id,
                    key_package: rest.to_vec(),
                })
            }
            CHANNEL_WELCOME => {
                let (channel_id, rest) = split_channel_payload(&payload)?;
                expect_payload(rest)?;
                Ok(Self::ChannelWelcome {
                    conversation_id,
                    channel_id,
                    transaction_id,
                    welcome: rest.to_vec(),
                })
            }
            CHANNEL_WELCOME_ACK => {
                let (channel_id, rest) = split_channel_payload(&payload)?;
                let accepted = parse_ack(rest, "invalid channel welcome acknowledgement")?;
                Ok(Self::ChannelWelcomeAck {
                    conversation_id,
                    channel_id,
                    transaction_id,
                    accepted,
                })
            }
            CHANNEL_COMMIT => {
                let (channel_id, rest) = split_channel_payload(&payload)?;
                let (operation, target, commit) = parse_group_commit_payload(rest)?;
                Ok(Self::ChannelCommit {
                    conversation_id,
                    channel_id,
                    transaction_id,
                    operation,
                    target,
                    commit,
                })
            }
            CHANNEL_COMMIT_ACK => {
                let (channel_id, rest) = split_channel_payload(&payload)?;
                if rest.len() != 2 || rest[1] > 1 {
                    return Err(ChatError::InvalidSetup(
                        "invalid channel commit acknowledgement",
                    ));
                }
                let operation = GroupOperation::from_code(rest[0])
                    .ok_or(ChatError::InvalidSetup("unknown group operation"))?;
                Ok(Self::ChannelCommitAck {
                    conversation_id,
                    channel_id,
                    transaction_id,
                    operation,
                    accepted: rest[1] == 1,
                })
            }
            _ => Err(ChatError::InvalidSetup("unknown setup message type")),
        }
    }
}

impl fmt::Debug for SetupMessage {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let kind = match self {
            Self::KeyPackageRequest { .. } => "key-package-request",
            Self::KeyPackageResponse { .. } => "key-package-response",
            Self::Welcome { .. } => "welcome",
            Self::WelcomeAck { .. } => "welcome-ack",
            Self::GroupJoinRequest { .. } => "group-join-request",
            Self::GroupKeyPackageResponse { .. } => "group-key-package-response",
            Self::GroupWelcome { .. } => "group-welcome",
            Self::GroupCommit { .. } => "group-commit",
            Self::GroupCommitAck { .. } => "group-commit-ack",
            Self::GroupWelcomeAck { .. } => "group-welcome-ack",
            Self::ChannelKeyPackageRequest { .. } => "channel-key-package-request",
            Self::ChannelKeyPackageResponse { .. } => "channel-key-package-response",
            Self::ChannelWelcome { .. } => "channel-welcome",
            Self::ChannelWelcomeAck { .. } => "channel-welcome-ack",
            Self::ChannelCommit { .. } => "channel-commit",
            Self::ChannelCommitAck { .. } => "channel-commit-ack",
        };
        f.debug_struct("SetupMessage")
            .field("kind", &kind)
            .field("conversation_id", &hex(self.conversation_id()))
            .field("transaction_id", &hex(self.transaction_id()))
            .field(
                "channel_id",
                &self.channel_scope().map(|scope| hex(&scope.channel_id)),
            )
            .field(
                "payload_len",
                &self.payload().map(|payload| payload.len()).unwrap_or(0),
            )
            .field("payload", &"<redacted>")
            .finish_non_exhaustive()
    }
}

/// A signed setup frame. Parsing does not verify the signature; callers must
/// call [`Self::verify`] with the authenticated PeerId before using any field
/// for group state. Production receive paths additionally require
/// [`Self::require_pq`], rejecting the decodable legacy version 4 codec.
#[derive(Clone, PartialEq, Eq)]
pub struct SetupEnvelope {
    pub sender: PeerId,
    pub sender_public_key: Vec<u8>,
    pub identity_proof: Vec<u8>,
    /// Signed MLS ciphersuite code point. This build accepts only the pure
    /// ML-KEM768/ML-DSA-65 suite; legacy and unknown suites fail closed.
    pub ciphersuite_id: u16,
    pub message: SetupMessage,
    version: u16,
    signature: Vec<u8>,
}

impl SetupEnvelope {
    /// Sign a new post-quantum setup frame with the local vault identity.
    pub fn new(identity: &Identity, message: SetupMessage) -> Result<Self, ChatError> {
        Self::new_with_ciphersuite(identity, message, CIPHERSUITE_ID)
    }

    fn new_with_ciphersuite(
        identity: &Identity,
        message: SetupMessage,
        ciphersuite_id: u16,
    ) -> Result<Self, ChatError> {
        let mut envelope = Self {
            sender: identity.peer_id(),
            sender_public_key: identity.pq_role_public_bytes(IdentityRole::Application)?,
            identity_proof: identity.pq_proof_bytes(),
            ciphersuite_id,
            message,
            version: SETUP_VERSION,
            signature: vec![0u8; PQ_SIGNATURE_BYTES],
        };
        envelope.check_sizes()?;
        envelope.signature =
            identity.pq_sign_with_role(IdentityRole::Application, &envelope.signing_bytes()?)?;
        Ok(envelope)
    }

    /// Build a valid classical-signature v4 frame for adversarial controller
    /// tests. This is never used by a production send path.
    #[cfg(test)]
    pub(crate) fn legacy_v4_frame_for_tests(
        identity: &Identity,
        message: SetupMessage,
    ) -> Result<Self, ChatError> {
        let mut frame = Self {
            sender: identity.peer_id(),
            sender_public_key: identity
                .role_public_bytes(IdentityRole::Application)?
                .to_vec(),
            identity_proof: identity.proof().to_bytes(),
            ciphersuite_id: CIPHERSUITE_ID,
            message,
            version: LEGACY_SETUP_VERSION,
            signature: vec![0u8; LEGACY_SIGNATURE_LEN],
        };
        frame.check_sizes()?;
        frame.signature =
            identity.sign_with_role(IdentityRole::Application, &frame.signing_bytes()?)?;
        Ok(frame)
    }

    /// Wire version of this frame. Callers must not treat a legacy version as
    /// an acceptable substitute for the post-quantum frame.
    pub fn version(&self) -> u16 {
        self.version
    }

    /// Fail closed unless this frame is the post-quantum codec. Kept as an
    /// explicit gate so legacy decoding remains available to adversarial tests
    /// without ever becoming an accepted production setup frame.
    pub fn require_pq(&self) -> Result<(), ChatError> {
        if self.version != SETUP_VERSION {
            return Err(ChatError::InvalidSetup(
                "post-quantum setup frame version required",
            ));
        }
        Ok(())
    }

    /// Decode a setup frame. This does not verify the signature.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, ChatError> {
        if bytes.len() > MAX_SETUP_FRAME_BYTES {
            return Err(ChatError::InvalidSetup("frame is too large"));
        }
        let mut reader = Reader::new(bytes);
        if reader.fixed::<4>()? != SETUP_MAGIC {
            return Err(ChatError::InvalidSetup("wrong frame magic"));
        }
        let version = reader.u16()?;
        if version < LEGACY_SETUP_VERSION {
            return Err(ChatError::InvalidSetup(
                "unsupported legacy setup frame version 1-3; signed suite binding is required",
            ));
        }
        if version > SETUP_VERSION {
            return Err(ChatError::InvalidSetup("unsupported setup frame version"));
        }
        let ciphersuite_id = reader.u16()?;
        let transaction_id = reader.fixed::<TRANSACTION_ID_LEN>()?;
        let code = reader.u8()?;
        let conversation_id = reader.fixed::<16>()?;
        let sender_public_key = reader.var(MAX_PUBLIC_KEY_BYTES)?;
        let sender_bytes = reader.var(MAX_PEER_ID_BYTES)?;
        let identity_proof = reader.var(MAX_PQ_IDENTITY_PROOF_BYTES)?;
        let payload = reader.var(MAX_SETUP_PAYLOAD_BYTES)?;
        let signature = reader.take(signature_len_for_version(version))?.to_vec();
        reader.finish()?;

        let sender = PeerId::from_bytes(&sender_bytes)
            .map_err(|_| ChatError::InvalidSetup("invalid sender PeerId"))?;
        let message = SetupMessage::from_parts(code, conversation_id, transaction_id, payload)?;
        let envelope = Self {
            sender,
            sender_public_key,
            identity_proof,
            ciphersuite_id,
            message,
            version,
            signature,
        };
        envelope.check_sizes()?;
        Ok(envelope)
    }

    /// Encode the full signed setup frame.
    pub fn to_bytes(&self) -> Result<Vec<u8>, ChatError> {
        self.check_sizes()?;
        let mut bytes = self.signing_bytes()?;
        bytes.extend_from_slice(&self.signature);
        if bytes.len() > MAX_SETUP_FRAME_BYTES {
            return Err(ChatError::InvalidSetup("frame is too large"));
        }
        Ok(bytes)
    }

    /// Verify protocol fields, signature, and binding to the authenticated
    /// transport peer. This must happen before any KeyPackage or Welcome bytes
    /// are passed to OpenMLS.
    pub fn verify(&self, expected_peer: &PeerId) -> Result<(), ChatError> {
        if &self.sender != expected_peer {
            return Err(ChatError::UnexpectedSender);
        }
        self.check_sizes()?;
        let signing_bytes = self.signing_bytes()?;
        let now = unix_time_seconds();
        let verified = if self.version == SETUP_VERSION {
            verify_pq_application_signature(
                &self.identity_proof,
                IdentityRole::Application,
                &self.sender,
                &signing_bytes,
                &self.signature,
                now,
            )
        } else {
            verify_application_signature(
                &self.identity_proof,
                IdentityRole::Application,
                &self.sender,
                &signing_bytes,
                &self.signature,
                now,
            )
            .map(|key| key.to_vec())
        };
        let certified_key = match verified {
            Ok(key) => key,
            Err(IdentityError::InvalidSignature) => {
                return Err(ChatError::InvalidSetup("signature is invalid"));
            }
            Err(error) => return Err(error.into()),
        };
        if self.sender_public_key != certified_key {
            return Err(ChatError::InvalidSetup(
                "sender role key does not match proof",
            ));
        }
        Ok(())
    }

    /// Certified ML-DSA-65 MLS signing key for a post-quantum sender. Legacy
    /// frames still return the classical key for compatibility tests only.
    pub fn sender_mls_public_key(&self) -> Result<Vec<u8>, ChatError> {
        if self.version == SETUP_VERSION {
            Ok(certified_pq_role_public_key(
                &self.identity_proof,
                IdentityRole::Mls,
                &self.sender,
                unix_time_seconds(),
            )?)
        } else {
            Ok(certified_role_public_key(
                &self.identity_proof,
                IdentityRole::Mls,
                &self.sender,
                unix_time_seconds(),
            )?
            .to_vec())
        }
    }

    /// Verify the signed peer identity and exact channel scope. Callers pass the
    /// parent/channel/transaction they expect from their pending operation; a
    /// frame scoped to another channel or transaction is rejected before any
    /// KeyPackage, Welcome, or commit bytes are used.
    pub fn verify_channel_scope(
        &self,
        expected_peer: &PeerId,
        expected: &ChannelScope,
    ) -> Result<(), ChatError> {
        self.require_pq()?;
        self.verify(expected_peer)?;
        let actual = self
            .message
            .channel_scope()
            .ok_or(ChatError::InvalidSetup("setup frame has no channel scope"))?;
        if actual != *expected {
            return Err(ChatError::InvalidSetup(
                "setup frame channel scope does not match the operation",
            ));
        }
        Ok(())
    }

    fn signing_bytes(&self) -> Result<Vec<u8>, ChatError> {
        let mut bytes = Vec::with_capacity(self.message.payload()?.len() + 128);
        bytes.extend_from_slice(&SETUP_MAGIC);
        bytes.extend_from_slice(&self.version.to_le_bytes());
        bytes.extend_from_slice(&self.ciphersuite_id.to_le_bytes());
        bytes.extend_from_slice(self.message.transaction_id());
        bytes.push(self.message.code());
        bytes.extend_from_slice(self.message.conversation_id());
        put_bytes(&mut bytes, &self.sender_public_key)?;
        put_bytes(&mut bytes, &self.sender.to_bytes())?;
        put_bytes(&mut bytes, &self.identity_proof)?;
        put_bytes(&mut bytes, &self.message.payload()?)?;
        Ok(bytes)
    }

    fn check_sizes(&self) -> Result<(), ChatError> {
        if SETUP_MAGIC != *b"MLS1" {
            return Err(ChatError::InvalidSetup("wrong frame magic"));
        }
        if self.version != SETUP_VERSION && self.version != LEGACY_SETUP_VERSION {
            return Err(ChatError::InvalidSetup("unsupported setup frame version"));
        }
        if !is_supported_ciphersuite_id(self.ciphersuite_id) {
            return Err(ChatError::InvalidSetup("unsupported MLS ciphersuite"));
        }
        let expected_key_len = if self.version == SETUP_VERSION {
            PQ_PUBLIC_KEY_BYTES
        } else {
            32
        };
        if self.sender_public_key.len() != expected_key_len {
            return Err(ChatError::InvalidSetup("invalid sender public key length"));
        }
        let proof_max = if self.version == SETUP_VERSION {
            MAX_PQ_IDENTITY_PROOF_BYTES
        } else {
            MAX_IDENTITY_PROOF_BYTES
        };
        if self.identity_proof.is_empty() || self.identity_proof.len() > proof_max {
            return Err(ChatError::InvalidSetup("invalid identity proof length"));
        }
        if self.signature.len() != signature_len_for_version(self.version) {
            return Err(ChatError::InvalidSetup("invalid signature length"));
        }
        let peer_bytes = self.sender.to_bytes();
        if peer_bytes.is_empty() || peer_bytes.len() > MAX_PEER_ID_BYTES {
            return Err(ChatError::InvalidSetup("invalid sender PeerId length"));
        }
        if self.message.payload()?.len() > MAX_SETUP_PAYLOAD_BYTES {
            return Err(ChatError::InvalidSetup("setup payload is too large"));
        }
        Ok(())
    }
}

impl fmt::Debug for SetupEnvelope {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SetupEnvelope")
            .field("version", &self.version)
            .field("ciphersuite_id", &self.ciphersuite_id)
            .field("sender", &self.sender.to_string())
            .field("public_key_len", &self.sender_public_key.len())
            .field("identity_proof_len", &self.identity_proof.len())
            .field("message", &self.message)
            .field("signature", &"<redacted>")
            .finish_non_exhaustive()
    }
}
