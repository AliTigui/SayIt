impl MlsConversation {
    /// Create a new conversation and its MLS group with a random ID. Group
    /// state remains memory-only; use [`Self::new_with_storage`] for encrypted
    /// persistence.
    pub fn new(identity: &Identity) -> Result<Self, GroupError> {
        let conversation = Conversation::new(identity)?;
        Self::from_parts(identity, conversation, None)
    }

    /// Create a new conversation whose MLS provider state is flushed to the
    /// encrypted vault.
    pub fn new_with_storage(identity: &Identity, storage: Session) -> Result<Self, GroupError> {
        let conversation = Conversation::new(identity)?;
        Self::from_parts(identity, conversation, Some(storage))
    }

    /// Create a conversation with a known ID, used by both peers in a 1:1 setup.
    pub fn create(identity: &Identity, conversation_id: [u8; 16]) -> Result<Self, GroupError> {
        let conversation = Conversation::with_id(identity.peer_id(), conversation_id);
        Self::from_parts(identity, conversation, None)
    }

    /// Vault-backed variant of [`Self::create`].
    pub fn create_with_storage(
        identity: &Identity,
        conversation_id: [u8; 16],
        storage: Session,
    ) -> Result<Self, GroupError> {
        let conversation = Conversation::with_id(identity.peer_id(), conversation_id);
        Self::from_parts(identity, conversation, Some(storage))
    }

    /// Restore a group through `MlsGroup::load` using encrypted provider state.
    /// Missing or inconsistent state is an error, never an empty conversation.
    pub fn load_with_storage(
        identity: &Identity,
        conversation_id: [u8; 16],
        storage: Session,
    ) -> Result<Self, GroupError> {
        let conversation = Conversation::with_id(identity.peer_id(), conversation_id);
        let session = MlsSession::load(identity, conversation_id, storage)?;
        Ok(Self {
            conversation,
            session,
        })
    }

    fn from_parts(
        identity: &Identity,
        conversation: Conversation,
        storage: Option<Session>,
    ) -> Result<Self, GroupError> {
        let session = MlsSession::create(identity, conversation.id(), storage)?;
        Ok(Self {
            conversation,
            session,
        })
    }

    /// Generate a fresh KeyPackage for a peer that wants to join this group.
    /// The returned value must be kept until the Welcome is processed. With a
    /// vault session its private material is written to encrypted storage.
    pub fn key_package(identity: &Identity) -> Result<MlsKeyPackage, GroupError> {
        MlsSession::key_package(identity, None)
    }

    /// Vault-backed variant of [`Self::key_package`].
    pub fn key_package_with_storage(
        identity: &Identity,
        storage: Session,
    ) -> Result<MlsKeyPackage, GroupError> {
        MlsSession::key_package(identity, Some(storage))
    }

    /// Add a peer from its KeyPackage and return the Welcome for that peer.
    /// Both the claimed PeerId and its protobuf public key are bound to the
    /// KeyPackage credential and MLS leaf signature key.
    pub fn add_member(
        &mut self,
        key_package_bytes: &[u8],
        expected_peer: PeerId,
        expected_public_key: &[u8],
    ) -> Result<Vec<u8>, GroupError> {
        self.session
            .add_member(key_package_bytes, expected_peer, expected_public_key)
    }

    /// Add a peer and return both the new member's Welcome and the signed MLS
    /// commit that advances every existing member to the new epoch.
    pub fn add_member_parts(
        &mut self,
        key_package_bytes: &[u8],
        expected_peer: PeerId,
        expected_public_key: &[u8],
    ) -> Result<(Vec<u8>, Vec<u8>), GroupError> {
        self.session
            .add_member_parts(key_package_bytes, expected_peer, expected_public_key)
    }

    /// Active members of this MLS group, sorted by PeerId.
    pub fn members(&self) -> Result<Vec<PeerId>, GroupError> {
        self.session.members()
    }

    /// Create a signed Remove commit for one active member. The local member
    /// cannot remove itself through this path.
    pub fn remove_member(&mut self, peer: &PeerId) -> Result<Vec<u8>, GroupError> {
        self.session.remove_member(peer)
    }

    /// Refresh the local leaf with a signed Update commit.
    pub fn self_update_commit(&mut self) -> Result<Vec<u8>, GroupError> {
        self.session.self_update_commit()
    }

    /// Apply an authenticated epoch-changing commit from another member. The
    /// expected operation and target are supplied by the signed control frame,
    /// so a commit containing a different change is rejected before merge.
    pub fn process_commit(
        &mut self,
        commit_bytes: &[u8],
        expected_sender: &PeerId,
        expected_public_key: &[u8],
        operation: GroupOperation,
        expected_target: Option<PeerId>,
    ) -> Result<CommitOutcome, GroupError> {
        self.session.process_commit(
            commit_bytes,
            expected_sender,
            expected_public_key,
            operation,
            expected_target,
        )
    }

    /// Join a group from a Welcome issued by an existing member. The original
    /// [`MlsKeyPackage`] is consumed because its provider holds the private
    /// material needed to decrypt that Welcome.
    pub fn join(
        identity: &Identity,
        conversation_id: [u8; 16],
        key_package: MlsKeyPackage,
        welcome_bytes: &[u8],
    ) -> Result<Self, GroupError> {
        let conversation = Conversation::with_id(identity.peer_id(), conversation_id);
        let session = MlsSession::join(identity, conversation_id, key_package, welcome_bytes)?;
        Ok(Self {
            conversation,
            session,
        })
    }

    pub fn id(&self) -> [u8; 16] {
        self.conversation.id()
    }

    pub fn epoch(&self) -> u64 {
        self.session.epoch()
    }

    pub fn local_peer_id(&self) -> PeerId {
        self.conversation.local_peer_id()
    }

    pub fn conversation(&self) -> &Conversation {
        &self.conversation
    }

    pub fn delivery_state(&self, message_id: &[u8; 16]) -> Option<DeliveryState> {
        self.conversation.delivery_state(message_id)
    }

    /// Next local message sequence, restored from the encrypted snapshot.
    pub fn next_sequence(&self) -> u64 {
        self.conversation.next_sequence()
    }

    /// Set the local epoch from an authenticated restore record. The inner
    /// conversation starts at epoch zero after `MlsGroup::load`; without this a
    /// valid receipt at the loaded MLS epoch would be rejected.
    pub fn restore_epoch(&mut self, epoch: u64) -> Result<(), GroupError> {
        self.conversation.advance_epoch(epoch)?;
        Ok(())
    }

    /// Restore the local sequence counter from an authenticated restore record.
    pub fn restore_sequence(&mut self, sequence: u64) -> Result<(), GroupError> {
        self.conversation.restore_sequence(sequence)?;
        Ok(())
    }

    /// Rebuild one outbound state from an authenticated restore record. Only
    /// `Queued` and `SentToPeer` are accepted; a verified receipt is still
    /// required before delivery can advance.
    pub fn restore_outgoing(
        &mut self,
        message_id: &[u8; 16],
        state: DeliveryState,
    ) -> Result<(), GroupError> {
        self.conversation.restore_outgoing(message_id, state)?;
        Ok(())
    }

    /// Local offline queue accepted the message; no network send has occurred.
    pub fn mark_queued(&mut self, message_id: &[u8; 16]) -> Result<(), GroupError> {
        self.conversation.mark_queued(message_id)?;
        Ok(())
    }

    pub fn mark_sent_to_peer(&mut self, message_id: &[u8; 16]) -> Result<(), GroupError> {
        self.conversation.mark_sent_to_peer(message_id)?;
        Ok(())
    }

    pub fn mark_failed(&mut self, message_id: &[u8; 16]) -> Result<(), GroupError> {
        self.conversation.mark_failed(message_id)?;
        Ok(())
    }

    /// Encrypt an application body into `Envelope.payload` and sign the envelope.
    pub fn compose(
        &mut self,
        identity: &Identity,
        kind: MessageKind,
        plaintext: &[u8],
    ) -> Result<Envelope, GroupError> {
        self.check_identity(identity)?;
        let ciphertext = self.session.encrypt(plaintext)?;
        self.conversation.advance_epoch(self.session.epoch())?;
        Ok(self.conversation.compose(identity, kind, ciphertext)?)
    }

    /// Compose an MLS-encrypted receipt. Delivery state still changes only when
    /// the peer's receipt envelope is received and verified.
    pub fn receipt(
        &mut self,
        identity: &Identity,
        status: ReceiptStatus,
        message_id: [u8; 16],
    ) -> Result<Envelope, GroupError> {
        let body = Receipt::new(status, message_id).to_bytes();
        self.compose(identity, MessageKind::Receipt, &body)
    }

    /// Verify, decrypt, and record an incoming envelope. No plaintext is stored.
    pub fn receive(&mut self, envelope: Envelope) -> Result<DecryptedMessage, GroupError> {
        self.conversation.advance_epoch(self.session.epoch())?;
        self.conversation.verify_envelope(&envelope)?;
        let mls_key = self.session.member_signature_key(&envelope.sender)?;
        let decrypted = self
            .session
            .decrypt(&envelope.payload, &envelope.sender, &mls_key)?;
        if decrypted.epoch != envelope.epoch {
            return Err(GroupError::EpochMismatch {
                expected: envelope.epoch,
                actual: decrypted.epoch,
            });
        }
        let metadata = self
            .conversation
            .receive_with_plaintext(envelope, decrypted.plaintext.as_slice())?;
        Ok(DecryptedMessage {
            metadata,
            plaintext: decrypted.plaintext,
        })
    }

    /// Compose a v3 envelope whose stable metadata is inside the MLS body.
    /// The returned message ID is local state for receipts and delivery; it is
    /// not present in the exported wire bytes.
    pub fn compose_v3(
        &mut self,
        identity: &Identity,
        kind: MessageKind,
        plaintext: &[u8],
    ) -> Result<(EnvelopeV3, [u8; 16]), GroupError> {
        self.check_identity(identity)?;
        let inner = self
            .conversation
            .prepare_v3_inner(identity, kind, plaintext)?;
        let inner_bytes = inner.to_bytes()?;
        let ciphertext = self.session.encrypt(&inner_bytes)?;
        let mac_key = self.session.export_v3_key(V3_MAC_LABEL)?;
        let body_key = self.session.export_v3_key(V3_BODY_LABEL)?;
        let route_tag = v3_route_tag(self.id(), self.session.epoch());
        let wrapped_len = ciphertext.len().saturating_add(NONCE_LEN + TAG_LEN);
        let wrapped = encrypt_bytes(
            &body_key,
            &ciphertext,
            &v3_body_aad(&route_tag, wrapped_len),
        )?;
        let envelope = EnvelopeV3::new(route_tag, wrapped, &mac_key)?;
        self.conversation.record_outgoing_v3(&inner)?;
        self.conversation.advance_epoch(self.session.epoch())?;
        Ok((envelope, inner.message_id))
    }

    /// Compose an MLS-encrypted v3 receipt. Delivery state still changes only
    /// when the peer's receipt is received, MAC-verified, and MLS-decrypted.
    pub fn receipt_v3(
        &mut self,
        identity: &Identity,
        status: ReceiptStatus,
        message_id: [u8; 16],
    ) -> Result<(EnvelopeV3, [u8; 16]), GroupError> {
        let body = Receipt::new(status, message_id).to_bytes();
        self.compose_v3(identity, MessageKind::Receipt, &body)
    }

    /// Verify the group route and exporter MAC, MLS-decrypt the body, bind the
    /// inner sender to the MLS leaf, then apply replay/receipt policy.
    pub fn receive_v3(&mut self, envelope: EnvelopeV3) -> Result<DecryptedMessage, GroupError> {
        self.conversation.advance_epoch(self.session.epoch())?;
        let expected_route = v3_route_tag(self.id(), self.epoch());
        if envelope.route_tag != expected_route {
            return Err(MessageError::BadRouteTag.into());
        }
        let mac_key = self.session.export_v3_key(V3_MAC_LABEL)?;
        envelope.verify_mac(&mac_key)?;
        let body_key = self.session.export_v3_key(V3_BODY_LABEL)?;
        let mls_ciphertext = decrypt_bytes(
            &body_key,
            &envelope.body,
            &v3_body_aad(&envelope.route_tag, envelope.body.len()),
        )?;
        let (mls_sender, plaintext) = self.session.decrypt_v3(&mls_ciphertext)?;
        let inner = V3InnerFrame::from_bytes(&plaintext)?;
        if inner.sender != mls_sender {
            return Err(GroupError::SenderMismatch);
        }
        if inner.conversation_id != self.id() {
            return Err(GroupError::WrongConversation);
        }
        let application_body = Zeroizing::new(inner.body.clone());
        let metadata = self.conversation.receive_v3(inner)?;
        Ok(DecryptedMessage {
            metadata,
            plaintext: application_body,
        })
    }

    /// Validate a locally persisted queued v3 frame against this group's
    /// current route and exporter key. The queue record itself is authenticated
    /// vault ciphertext; this check prevents a stale or foreign frame from
    /// being replayed after restart. Legacy v2 queue bytes are rejected.
    pub fn verify_queued_v3(&self, bytes: &[u8]) -> Result<(), GroupError> {
        let envelope = EnvelopeV3::from_bytes(bytes)?;
        let expected_route = v3_route_tag(self.id(), self.epoch());
        if envelope.route_tag != expected_route {
            return Err(MessageError::BadRouteTag.into());
        }
        let mac_key = self.session.export_v3_key(V3_MAC_LABEL)?;
        envelope.verify_mac(&mac_key)?;
        Ok(())
    }

    /// Authenticate a v4 frame as belonging to this group at its current MLS
    /// epoch. The random route tag is not compared; group selection is by
    /// keyed MAC verification only. This is not anonymity: an observer still
    /// sees timing, size, and transport metadata.
    pub fn verify_v4_route(&self, envelope: &EnvelopeV4) -> Result<(), GroupError> {
        let mac_key = self.session.export_v3_key(V4_MAC_LABEL)?;
        envelope.verify_mac(&mac_key)?;
        Ok(())
    }

    /// Compose a v4 envelope with a fresh unlinkable route tag on every frame.
    /// The body is still MLS-encrypted and then wrapped under a purpose-
    /// separated exporter key; the random tag is bound into both the wrapped
    /// body AAD and the group-keyed outer MAC.
    pub fn compose_v4(
        &mut self,
        identity: &Identity,
        kind: MessageKind,
        plaintext: &[u8],
    ) -> Result<(EnvelopeV4, [u8; 16]), GroupError> {
        self.check_identity(identity)?;
        let inner = self
            .conversation
            .prepare_v3_inner(identity, kind, plaintext)?;
        let inner_bytes = inner.to_bytes()?;
        let ciphertext = self.session.encrypt(&inner_bytes)?;
        let mac_key = self.session.export_v3_key(V4_MAC_LABEL)?;
        let body_key = self.session.export_v3_key(V4_BODY_LABEL)?;
        let mut envelope = EnvelopeV4::with_random_header()?;
        let wrapped_len = ciphertext.len().saturating_add(NONCE_LEN + TAG_LEN);
        let wrapped = encrypt_bytes(
            &body_key,
            &ciphertext,
            &v4_body_aad(&envelope.route_tag, wrapped_len),
        )?;
        envelope.set_body_and_sign(wrapped, &mac_key)?;
        self.conversation.record_outgoing_v3(&inner)?;
        self.conversation.advance_epoch(self.session.epoch())?;
        Ok((envelope, inner.message_id))
    }

    /// Compose an MLS-encrypted v4 receipt. Delivery state changes only when
    /// the peer's receipt is MAC-verified, MLS-decrypted, and policy-checked.
    pub fn receipt_v4(
        &mut self,
        identity: &Identity,
        status: ReceiptStatus,
        message_id: [u8; 16],
    ) -> Result<(EnvelopeV4, [u8; 16]), GroupError> {
        let body = Receipt::new(status, message_id).to_bytes();
        self.compose_v4(identity, MessageKind::Receipt, &body)
    }

    /// Verify, decrypt, and apply one inbound v4 frame. A candidate group is
    /// selected only by verifying the group-keyed MAC; there is no stable tag
    /// to match or derive.
    pub fn receive_v4(&mut self, envelope: EnvelopeV4) -> Result<DecryptedMessage, GroupError> {
        self.conversation.advance_epoch(self.session.epoch())?;
        self.verify_v4_route(&envelope)?;
        let body_key = self.session.export_v3_key(V4_BODY_LABEL)?;
        let mls_ciphertext = decrypt_bytes(
            &body_key,
            &envelope.body,
            &v4_body_aad(&envelope.route_tag, envelope.body.len()),
        )?;
        let (mls_sender, plaintext) = self.session.decrypt_v3(&mls_ciphertext)?;
        let inner = V3InnerFrame::from_bytes(&plaintext)?;
        if inner.sender != mls_sender {
            return Err(GroupError::SenderMismatch);
        }
        if inner.conversation_id != self.id() {
            return Err(GroupError::WrongConversation);
        }
        let application_body = Zeroizing::new(inner.body.clone());
        let metadata = self.conversation.receive_v3(inner)?;
        Ok(DecryptedMessage {
            metadata,
            plaintext: application_body,
        })
    }

    /// Validate a locally persisted queued v4 frame against this group's
    /// current exporter key. The random tag is authenticated, not matched.
    /// Legacy v2/v3 queue bytes are rejected by the v4 decoder.
    pub fn verify_queued_v4(&self, bytes: &[u8]) -> Result<(), GroupError> {
        let envelope = EnvelopeV4::from_bytes(bytes)?;
        self.verify_v4_route(&envelope)
    }

    fn check_identity(&self, identity: &Identity) -> Result<(), GroupError> {
        if identity.peer_id() != self.session.identity.peer_id()
            || self.session.conversation_id != self.conversation.id()
        {
            return Err(GroupError::WrongLocalIdentity);
        }
        Ok(())
    }
}

impl fmt::Debug for MlsConversation {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("MlsConversation")
            .field("conversation", &self.conversation)
            .field("session", &self.session)
            .finish_non_exhaustive()
    }
}

/// An MLS group whose every lifecycle operation carries an explicit
/// parent/channel binding. The wrapped [`MlsConversation`] is private and is
/// never exposed mutably, so callers cannot substitute a parent group or a
/// different channel group through this API.
///
/// This is a group-layer API boundary, not application-level channel ACLs:
/// setup frames, envelope routing, persistence labels, and GUI claims remain
/// legacy until P1c–P1f are implemented.
pub struct MlsChannelGroup {
    binding: ChannelGroupBinding,
    conversation: MlsConversation,
}

impl MlsChannelGroup {
    /// Create the independent MLS group for one bound logical channel.
    pub fn create(identity: &Identity, binding: ChannelGroupBinding) -> Result<Self, GroupError> {
        let conversation = MlsConversation::create(identity, binding.group_id())?;
        Self::from_conversation(binding, conversation)
    }

    /// Vault-backed variant of [`Self::create`].
    pub fn create_with_storage(
        identity: &Identity,
        binding: ChannelGroupBinding,
        storage: Session,
    ) -> Result<Self, GroupError> {
        let conversation =
            MlsConversation::create_with_storage(identity, binding.group_id(), storage)?;
        Self::from_conversation(binding, conversation)
    }

    /// Restore a channel group through encrypted provider state. The caller's
    /// parent/channel binding selects the group ID; a wrong binding selects a
    /// different group and fails closed when that state is absent.
    pub fn load_with_storage(
        identity: &Identity,
        binding: ChannelGroupBinding,
        storage: Session,
    ) -> Result<Self, GroupError> {
        let conversation =
            MlsConversation::load_with_storage(identity, binding.group_id(), storage)?;
        Self::from_conversation(binding, conversation)
    }

    /// Generate a KeyPackage declared for this parent/channel binding.
    pub fn key_package(
        identity: &Identity,
        binding: ChannelGroupBinding,
    ) -> Result<ChannelKeyPackage, GroupError> {
        Ok(ChannelKeyPackage {
            binding,
            inner: MlsConversation::key_package(identity)?,
        })
    }

    /// Vault-backed variant of [`Self::key_package`].
    pub fn key_package_with_storage(
        identity: &Identity,
        binding: ChannelGroupBinding,
        storage: Session,
    ) -> Result<ChannelKeyPackage, GroupError> {
        Ok(ChannelKeyPackage {
            binding,
            inner: MlsConversation::key_package_with_storage(identity, storage)?,
        })
    }

    /// Add a peer whose KeyPackage declares the same binding as this group.
    pub fn add_member(
        &mut self,
        key_package: &ChannelKeyPackage,
        expected_peer: PeerId,
        expected_public_key: &[u8],
    ) -> Result<ChannelWelcome, GroupError> {
        let (welcome, _commit) =
            self.add_member_parts(key_package, expected_peer, expected_public_key)?;
        Ok(welcome)
    }

    /// Add a peer and return its bound Welcome plus the signed MLS commit.
    pub fn add_member_parts(
        &mut self,
        key_package: &ChannelKeyPackage,
        expected_peer: PeerId,
        expected_public_key: &[u8],
    ) -> Result<(ChannelWelcome, Vec<u8>), GroupError> {
        self.check_key_package_binding(key_package)?;
        let (welcome, commit) = self.conversation.add_member_parts(
            key_package.bytes(),
            expected_peer,
            expected_public_key,
        )?;
        Ok((
            ChannelWelcome {
                binding: self.binding,
                bytes: welcome,
            },
            commit,
        ))
    }

    /// Join using a KeyPackage and Welcome that both declare the same binding.
    pub fn join(
        identity: &Identity,
        binding: ChannelGroupBinding,
        key_package: ChannelKeyPackage,
        welcome: &ChannelWelcome,
    ) -> Result<Self, GroupError> {
        if key_package.binding() != binding || welcome.binding() != binding {
            return Err(GroupError::WrongChannelBinding);
        }
        let conversation = MlsConversation::join(
            identity,
            binding.group_id(),
            key_package.inner,
            welcome.bytes(),
        )?;
        Self::from_conversation(binding, conversation)
    }

    pub fn binding(&self) -> ChannelGroupBinding {
        self.binding
    }

    pub fn parent_conversation_id(&self) -> [u8; 16] {
        self.binding.parent_conversation_id()
    }

    pub fn channel_id(&self) -> [u8; 16] {
        self.binding.channel_id()
    }

    /// MLS group ID for this channel, not the parent conversation ID.
    pub fn id(&self) -> [u8; 16] {
        self.conversation.id()
    }

    pub fn epoch(&self) -> u64 {
        self.conversation.epoch()
    }

    pub fn local_peer_id(&self) -> PeerId {
        self.conversation.local_peer_id()
    }

    pub fn conversation(&self) -> &Conversation {
        self.conversation.conversation()
    }

    pub fn members(&self) -> Result<Vec<PeerId>, GroupError> {
        self.conversation.members()
    }

    pub fn remove_member(&mut self, peer: &PeerId) -> Result<Vec<u8>, GroupError> {
        self.conversation.remove_member(peer)
    }

    pub fn self_update_commit(&mut self) -> Result<Vec<u8>, GroupError> {
        self.conversation.self_update_commit()
    }

    pub fn process_commit(
        &mut self,
        commit_bytes: &[u8],
        expected_sender: &PeerId,
        expected_public_key: &[u8],
        operation: GroupOperation,
        expected_target: Option<PeerId>,
    ) -> Result<CommitOutcome, GroupError> {
        self.conversation.process_commit(
            commit_bytes,
            expected_sender,
            expected_public_key,
            operation,
            expected_target,
        )
    }

    pub fn delivery_state(&self, message_id: &[u8; 16]) -> Option<DeliveryState> {
        self.conversation.delivery_state(message_id)
    }

    pub fn next_sequence(&self) -> u64 {
        self.conversation.next_sequence()
    }

    pub fn restore_epoch(&mut self, epoch: u64) -> Result<(), GroupError> {
        self.conversation.restore_epoch(epoch)
    }

    pub fn restore_sequence(&mut self, sequence: u64) -> Result<(), GroupError> {
        self.conversation.restore_sequence(sequence)
    }

    pub fn restore_outgoing(
        &mut self,
        message_id: &[u8; 16],
        state: DeliveryState,
    ) -> Result<(), GroupError> {
        self.conversation.restore_outgoing(message_id, state)
    }

    pub fn mark_queued(&mut self, message_id: &[u8; 16]) -> Result<(), GroupError> {
        self.conversation.mark_queued(message_id)
    }

    pub fn mark_sent_to_peer(&mut self, message_id: &[u8; 16]) -> Result<(), GroupError> {
        self.conversation.mark_sent_to_peer(message_id)
    }

    pub fn mark_failed(&mut self, message_id: &[u8; 16]) -> Result<(), GroupError> {
        self.conversation.mark_failed(message_id)
    }

    pub fn compose(
        &mut self,
        identity: &Identity,
        kind: MessageKind,
        plaintext: &[u8],
    ) -> Result<Envelope, GroupError> {
        self.conversation.compose(identity, kind, plaintext)
    }

    pub fn receipt(
        &mut self,
        identity: &Identity,
        status: ReceiptStatus,
        message_id: [u8; 16],
    ) -> Result<Envelope, GroupError> {
        self.conversation.receipt(identity, status, message_id)
    }

    pub fn receive(&mut self, envelope: Envelope) -> Result<DecryptedMessage, GroupError> {
        self.conversation.receive(envelope)
    }

    pub fn compose_v3(
        &mut self,
        identity: &Identity,
        kind: MessageKind,
        plaintext: &[u8],
    ) -> Result<(EnvelopeV3, [u8; 16]), GroupError> {
        self.conversation.compose_v3(identity, kind, plaintext)
    }

    pub fn receipt_v3(
        &mut self,
        identity: &Identity,
        status: ReceiptStatus,
        message_id: [u8; 16],
    ) -> Result<(EnvelopeV3, [u8; 16]), GroupError> {
        self.conversation.receipt_v3(identity, status, message_id)
    }

    pub fn receive_v3(&mut self, envelope: EnvelopeV3) -> Result<DecryptedMessage, GroupError> {
        self.conversation.receive_v3(envelope)
    }

    pub fn verify_queued_v3(&self, bytes: &[u8]) -> Result<(), GroupError> {
        self.conversation.verify_queued_v3(bytes)
    }

    pub fn verify_v4_route(&self, envelope: &EnvelopeV4) -> Result<(), GroupError> {
        self.conversation.verify_v4_route(envelope)
    }

    pub fn compose_v4(
        &mut self,
        identity: &Identity,
        kind: MessageKind,
        plaintext: &[u8],
    ) -> Result<(EnvelopeV4, [u8; 16]), GroupError> {
        self.conversation.compose_v4(identity, kind, plaintext)
    }

    pub fn receipt_v4(
        &mut self,
        identity: &Identity,
        status: ReceiptStatus,
        message_id: [u8; 16],
    ) -> Result<(EnvelopeV4, [u8; 16]), GroupError> {
        self.conversation.receipt_v4(identity, status, message_id)
    }

    pub fn receive_v4(&mut self, envelope: EnvelopeV4) -> Result<DecryptedMessage, GroupError> {
        self.conversation.receive_v4(envelope)
    }

    pub fn verify_queued_v4(&self, bytes: &[u8]) -> Result<(), GroupError> {
        self.conversation.verify_queued_v4(bytes)
    }

    fn from_conversation(
        binding: ChannelGroupBinding,
        conversation: MlsConversation,
    ) -> Result<Self, GroupError> {
        if conversation.id() != binding.group_id() {
            return Err(GroupError::WrongChannelBinding);
        }
        Ok(Self {
            binding,
            conversation,
        })
    }

    fn check_key_package_binding(&self, key_package: &ChannelKeyPackage) -> Result<(), GroupError> {
        if key_package.binding() != self.binding {
            return Err(GroupError::WrongChannelBinding);
        }
        Ok(())
    }
}

impl fmt::Debug for MlsChannelGroup {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("MlsChannelGroup")
            .field("binding", &self.binding)
            .field("group", &self.conversation)
            .finish_non_exhaustive()
    }
}

#[cfg(test)]
mod post_quantum_evaluation {
    use super::*;
    use openmls_traits::{OpenMlsProvider, crypto::OpenMlsCrypto};

    const PINNED_OPENMLS_VERSION: &str = "0.10.0-rc.1";
    const LOCKFILE: &str = include_str!("../../../../Cargo.lock");

    /// Capability check only: the pinned provider must support the enabled
    /// pure PQ KEM suite. This is not a quantum-resistance or migration claim.
    #[test]
    fn pinned_openmls_advertises_the_enabled_pq_ciphersuite() {
        let package = LOCKFILE
            .split("[[package]]")
            .find(|block| block.contains("name = \"openmls\""))
            .expect("openmls lockfile entry");
        assert!(package.contains(&format!("version = \"{PINNED_OPENMLS_VERSION}\"")));

        let provider = OpenMlsRustCrypto::default();
        let supported = provider.crypto().supported_ciphersuites();
        assert!(
            supported.contains(&CIPHERSUITE),
            "pinned RustCrypto provider does not support the mandatory PQ suite"
        );
        assert_eq!(u16::from(CIPHERSUITE), CIPHERSUITE_ID);
        assert_eq!(
            Ciphersuite::try_from(CIPHERSUITE_ID).expect("known mandatory PQ suite"),
            CIPHERSUITE
        );
    }

    #[test]
    fn pq_key_packages_and_welcomes_round_trip() {
        let alice = Identity::generate().expect("alice");
        let bob = Identity::generate().expect("bob");
        let conversation_id = [52u8; 16];
        let mut creator = MlsConversation::create(&alice, conversation_id).expect("creator group");
        let key_package = MlsConversation::key_package(&bob).expect("PQ key package");

        assert!(
            key_package.bytes().len() > 256,
            "PQ KEM key package should be larger than the classical form"
        );
        let welcome = creator
            .add_member(
                key_package.bytes(),
                bob.peer_id(),
                &bob.pq_role_public_bytes(IdentityRole::Mls)
                    .expect("bob PQ mls key"),
            )
            .expect("PQ welcome");
        assert!(
            welcome.len() > 512,
            "PQ KEM welcome should be larger than the classical form"
        );

        let mut joined = MlsConversation::join(&bob, conversation_id, key_package, &welcome)
            .expect("join PQ group");
        assert_eq!(joined.epoch(), creator.epoch());
        assert_eq!(
            creator.members().expect("members"),
            joined.members().expect("members")
        );

        let ciphertext = creator
            .compose(&alice, MessageKind::Text, b"PQ payload")
            .expect("compose PQ");
        let decoded =
            Envelope::from_bytes(&ciphertext.to_bytes().expect("encoded")).expect("decode");
        let plaintext = joined.receive(decoded).expect("receive PQ");
        assert_eq!(plaintext.plaintext.as_slice(), b"PQ payload");
    }
}

#[cfg(test)]
mod compromise_snapshot_tests {
    use super::*;

    // Test-only copy of synthetic MLS provider state. No production export API,
    // real user credentials, or persisted test secrets are involved.
    fn snapshot(session: &MlsSession) -> MlsSession {
        let MlsProvider::Memory(source) = &session.provider else {
            panic!("test requires in-memory state");
        };
        let provider = Box::new(OpenMlsRustCrypto::default());
        *provider.storage().values.write().expect("snapshot destination") =
            source.storage().values.read().expect("snapshot source").clone();
        let group = MlsGroup::load(provider.storage(), &GroupId::from_slice(&session.conversation_id))
            .expect("load synthetic snapshot")
            .expect("group in snapshot");
        MlsSession {
            provider: MlsProvider::Memory(provider),
            group,
            identity: session.identity.clone(),
            conversation_id: session.conversation_id,
        }
    }

    #[test]
    fn captured_provider_state_before_and_after_own_leaf_refresh() {
        let alice_identity = Identity::generate().expect("alice");
        let bob_identity = Identity::generate().expect("bob");
        let mut alice = MlsConversation::new(&alice_identity).expect("group");
        let package = MlsConversation::key_package(&bob_identity).expect("key package");
        let bob_key = bob_identity.pq_role_public_bytes(IdentityRole::Mls).expect("bob key");
        let alice_key = alice_identity.pq_role_public_bytes(IdentityRole::Mls).expect("alice key");
        let welcome = alice.add_member(package.bytes(), bob_identity.peer_id(), &bob_key)
            .expect("welcome");
        let mut bob = MlsConversation::join(&bob_identity, alice.id(), package, &welcome)
            .expect("bob joins");
        let mut captured = snapshot(&alice.session);
        let before = bob.session.encrypt(b"before recovery").expect("old ciphertext");
        // Positive control: the copied provider state really can decrypt an
        // application ciphertext in the compromised epoch.
        assert!(captured.decrypt(&before, &bob_identity.peer_id(), &bob_key).is_ok());
        let commit = alice.self_update_commit().expect("fresh own leaf");
        bob.process_commit(&commit, &alice_identity.peer_id(), &alice_key, GroupOperation::Update, None)
            .expect("bob applies refresh");
        let after = bob.session.encrypt(b"after recovery").expect("new ciphertext");
        assert!(alice.session.decrypt(&after, &bob_identity.peer_id(), &bob_key).is_ok());
        // Exercise MLS ciphertext processing directly, not just outer envelope
        // epoch rejection. A stale snapshot cannot decrypt the new ciphertext.
        assert!(captured.decrypt(&after, &bob_identity.peer_id(), &bob_key).is_err());
        let mut recovered_snapshot = snapshot(&alice.session);
        assert!(recovered_snapshot.decrypt(&before, &bob_identity.peer_id(), &bob_key).is_err());
        // This is a bounded stale-state regression, not a proof against an
        // active adversary with a stolen signing key or arbitrary MLS code.
    }
}
