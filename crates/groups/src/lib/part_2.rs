impl MlsSession {
    fn create(
        identity: &Identity,
        conversation_id: [u8; 16],
        storage: Option<Session>,
    ) -> Result<Self, GroupError> {
        let provider = match storage {
            Some(session) => MlsProvider::Vault(Box::new(VaultProvider::new(session))),
            None => MlsProvider::Memory(Box::default()),
        };
        let signer = IdentitySigner(identity.clone());
        let config = MlsGroupCreateConfig::builder()
            .ciphersuite(CIPHERSUITE)
            .use_ratchet_tree_extension(true)
            .build();
        let group = match &provider {
            MlsProvider::Memory(provider) => MlsGroup::new_with_group_id(
                provider.as_ref(),
                &signer,
                &config,
                GroupId::from_slice(&conversation_id),
                credential(identity)?,
            )
            .map_err(|_| GroupError::Mls("group creation failed")),
            MlsProvider::Vault(provider) => MlsGroup::new_with_group_id(
                provider.as_ref(),
                &signer,
                &config,
                GroupId::from_slice(&conversation_id),
                credential(identity)?,
            )
            .map_err(|_| GroupError::Mls("group creation failed")),
        }?;
        provider
            .persist_group(&conversation_id, group.epoch().as_u64())
            .inspect_err(|_| provider.discard())?;
        Ok(Self {
            provider,
            group,
            identity: identity.clone(),
            conversation_id,
        })
    }

    fn ensure_local_identity(group: &MlsGroup, identity: &Identity) -> Result<(), GroupError> {
        let local_member = group
            .members()
            .find(|member| {
                PeerId::from_bytes(member.credential.serialized_content()).ok()
                    == Some(identity.peer_id())
            })
            .ok_or(GroupError::WrongLocalIdentity)?;
        if local_member.signature_key.as_slice()
            != identity.pq_role_public_bytes(IdentityRole::Mls)?
        {
            return Err(GroupError::WrongLocalIdentity);
        }
        Ok(())
    }

    /// Reconstruct a group from encrypted provider state. `None` from OpenMLS
    /// is a restore failure, never an empty conversation.
    fn load(
        identity: &Identity,
        conversation_id: [u8; 16],
        storage: Session,
    ) -> Result<Self, GroupError> {
        let provider = MlsProvider::Vault(Box::new(VaultProvider::new(storage)));
        let group_id = GroupId::from_slice(&conversation_id);
        let loaded = match &provider {
            MlsProvider::Memory(_) => unreachable!("load always uses the vault provider"),
            MlsProvider::Vault(provider) => MlsGroup::load(provider.storage(), &group_id)
                .map_err(|_| GroupError::MlsStateMissing)?,
        };
        let group = loaded.ok_or(GroupError::MlsStateMissing)?;
        if group.ciphersuite() != CIPHERSUITE {
            return Err(GroupError::UnsupportedCiphersuite);
        }
        if group.group_id().as_slice() != conversation_id {
            return Err(GroupError::WrongConversation);
        }
        Self::ensure_local_identity(&group, identity)?;
        Ok(Self {
            provider,
            group,
            identity: identity.clone(),
            conversation_id,
        })
    }

    fn key_package(
        identity: &Identity,
        storage: Option<Session>,
    ) -> Result<MlsKeyPackage, GroupError> {
        let provider = match storage {
            Some(session) => MlsProvider::Vault(Box::new(VaultProvider::new(session))),
            None => MlsProvider::Memory(Box::default()),
        };
        let signer = IdentitySigner(identity.clone());
        let bundle = match &provider {
            MlsProvider::Memory(provider) => KeyPackage::builder()
                .build(
                    CIPHERSUITE,
                    provider.as_ref(),
                    &signer,
                    credential(identity)?,
                )
                .map_err(|_| GroupError::Mls("key package generation failed"))?,
            MlsProvider::Vault(provider) => KeyPackage::builder()
                .build(
                    CIPHERSUITE,
                    provider.as_ref(),
                    &signer,
                    credential(identity)?,
                )
                .map_err(|_| GroupError::Mls("key package generation failed"))?,
        };
        provider
            .persist_global()
            .inspect_err(|_| provider.discard())?;
        let bytes = bundle
            .key_package()
            .tls_serialize_detached()
            .map_err(|_| GroupError::Mls("key package encoding failed"))?;
        check_group_message_size(&bytes)?;
        Ok(MlsKeyPackage { provider, bytes })
    }

    fn members(&self) -> Result<Vec<PeerId>, GroupError> {
        let mut members = Vec::new();
        for member in self.group.members() {
            let peer = PeerId::from_bytes(member.credential.serialized_content())
                .map_err(|_| GroupError::Mls("member credential is not a PeerId"))?;
            members.push(peer);
        }
        members.sort();
        Ok(members)
    }

    fn member_leaf(&self, peer: &PeerId) -> Option<LeafNodeIndex> {
        self.group
            .members()
            .find(|member| {
                PeerId::from_bytes(member.credential.serialized_content()).ok() == Some(*peer)
            })
            .map(|member| member.index)
    }

    /// Certified MLS leaf key already bound to a PeerId when that member joined
    /// the group. The legacy signed-v2 envelope carries only a classical
    /// application key, so it cannot supply an ML-DSA-65 MLS key; legacy `receive`
    /// uses the group's own authenticated leaf instead. Production uses v3.
    fn member_signature_key(&self, peer: &PeerId) -> Result<Vec<u8>, GroupError> {
        self.group
            .members()
            .find(|member| {
                PeerId::from_bytes(member.credential.serialized_content()).ok() == Some(*peer)
            })
            .map(|member| member.signature_key.to_vec())
            .ok_or(GroupError::SenderMismatch)
    }

    fn add_member_parts(
        &mut self,
        key_package_bytes: &[u8],
        expected_peer: PeerId,
        expected_public_key: &[u8],
    ) -> Result<(Vec<u8>, Vec<u8>), GroupError> {
        check_group_message_size(key_package_bytes)?;
        let key_package_in = KeyPackageIn::tls_deserialize_exact(key_package_bytes)
            .map_err(|_| GroupError::Mls("key package decoding failed"))?;
        let crypto = match &self.provider {
            MlsProvider::Memory(provider) => provider.crypto(),
            MlsProvider::Vault(provider) => provider.crypto(),
        };
        let key_package = key_package_in
            .validate(crypto, ProtocolVersion::Mls10)
            .map_err(|_| GroupError::Mls("key package validation failed"))?;

        if key_package.ciphersuite() != CIPHERSUITE {
            return Err(GroupError::UnsupportedCiphersuite);
        }
        let expected_raw_key = expected_mls_key(expected_public_key)?;
        let leaf = key_package.leaf_node();
        if leaf.credential().serialized_content() != expected_peer.to_bytes()
            || leaf.signature_key().as_slice() != expected_raw_key
        {
            return Err(GroupError::SenderMismatch);
        }
        if self.member_leaf(&expected_peer).is_some() {
            return Err(GroupError::NotMember);
        }

        let signer = IdentitySigner(self.identity.clone());
        let added = with_provider!(self, |provider, group| {
            group
                .add_members(provider, &signer, &[key_package])
                .map_err(|_| GroupError::Mls("member add failed"))
        });
        let (commit, welcome, _group_info) = match added {
            Ok(value) => value,
            Err(error) => {
                self.provider.discard();
                return Err(error);
            }
        };
        let welcome_bytes = match welcome.to_bytes() {
            Ok(bytes) => bytes,
            Err(_) => {
                self.provider.discard();
                return Err(GroupError::Mls("welcome encoding failed"));
            }
        };
        let commit_bytes = match commit.to_bytes() {
            Ok(bytes) => bytes,
            Err(_) => {
                self.provider.discard();
                return Err(GroupError::Mls("add commit encoding failed"));
            }
        };
        if let Err(error) = check_group_message_size(&welcome_bytes)
            .and_then(|_| check_group_message_size(&commit_bytes))
        {
            self.provider.discard();
            return Err(error);
        }
        if let Err(error) = with_provider!(self, |provider, group| {
            group
                .merge_pending_commit(provider)
                .map_err(|_| GroupError::Mls("commit merge failed"))
        }) {
            self.provider.discard();
            return Err(error);
        }
        if let Err(error) = self
            .provider
            .persist_group(&self.conversation_id, self.epoch())
        {
            self.provider.discard();
            return Err(error);
        }
        Ok((welcome_bytes, commit_bytes))
    }

    fn add_member(
        &mut self,
        key_package_bytes: &[u8],
        expected_peer: PeerId,
        expected_public_key: &[u8],
    ) -> Result<Vec<u8>, GroupError> {
        let (welcome, _commit) =
            self.add_member_parts(key_package_bytes, expected_peer, expected_public_key)?;
        Ok(welcome)
    }

    fn remove_member(&mut self, peer: &PeerId) -> Result<Vec<u8>, GroupError> {
        let leaf = self.member_leaf(peer).ok_or(GroupError::NotMember)?;
        if leaf == self.group.own_leaf_index() {
            return Err(GroupError::SelfRemovalDenied);
        }
        let signer = IdentitySigner(self.identity.clone());
        let removed = with_provider!(self, |provider, group| {
            group
                .remove_members(provider, &signer, &[leaf])
                .map_err(|_| GroupError::Mls("member remove failed"))
        });
        let (commit, welcome, _group_info) = match removed {
            Ok(value) => value,
            Err(error) => {
                self.provider.discard();
                return Err(error);
            }
        };
        if welcome.is_some() {
            self.provider.discard();
            return Err(GroupError::UnexpectedCommit);
        }
        let bytes = match commit.to_bytes() {
            Ok(bytes) => bytes,
            Err(_) => {
                self.provider.discard();
                return Err(GroupError::Mls("remove commit encoding failed"));
            }
        };
        if let Err(error) = check_group_message_size(&bytes) {
            self.provider.discard();
            return Err(error);
        }
        if let Err(error) = with_provider!(self, |provider, group| {
            group
                .merge_pending_commit(provider)
                .map_err(|_| GroupError::Mls("commit merge failed"))
        }) {
            self.provider.discard();
            return Err(error);
        }
        if let Err(error) = self
            .provider
            .persist_group(&self.conversation_id, self.epoch())
        {
            self.provider.discard();
            return Err(error);
        }
        Ok(bytes)
    }

    fn self_update_commit(&mut self) -> Result<Vec<u8>, GroupError> {
        let signer = IdentitySigner(self.identity.clone());
        let updated = with_provider!(self, |provider, group| {
            group
                .self_update(provider, &signer, LeafNodeParameters::default())
                .map_err(|_| GroupError::Mls("self update failed"))
        });
        let (commit, welcome, _group_info) = match updated {
            Ok(value) => value.into_contents(),
            Err(error) => {
                self.provider.discard();
                return Err(error);
            }
        };
        if welcome.is_some() {
            self.provider.discard();
            return Err(GroupError::UnexpectedCommit);
        }
        let bytes = match commit.to_bytes() {
            Ok(bytes) => bytes,
            Err(_) => {
                self.provider.discard();
                return Err(GroupError::Mls("update commit encoding failed"));
            }
        };
        if let Err(error) = check_group_message_size(&bytes) {
            self.provider.discard();
            return Err(error);
        }
        if let Err(error) = with_provider!(self, |provider, group| {
            group
                .merge_pending_commit(provider)
                .map_err(|_| GroupError::Mls("commit merge failed"))
        }) {
            self.provider.discard();
            return Err(error);
        }
        if let Err(error) = self
            .provider
            .persist_group(&self.conversation_id, self.epoch())
        {
            self.provider.discard();
            return Err(error);
        }
        Ok(bytes)
    }

    fn join(
        identity: &Identity,
        conversation_id: [u8; 16],
        key_package: MlsKeyPackage,
        welcome_bytes: &[u8],
    ) -> Result<Self, GroupError> {
        check_group_message_size(welcome_bytes)?;
        let MlsKeyPackage { provider, bytes: _ } = key_package;
        let message = MlsMessageIn::tls_deserialize_exact(welcome_bytes)
            .map_err(|_| GroupError::Mls("welcome decoding failed"))?;
        let welcome = match message.extract() {
            MlsMessageBodyIn::Welcome(welcome) => welcome,
            _ => return Err(GroupError::Mls("message was not a welcome")),
        };
        let staged = match &provider {
            MlsProvider::Memory(p) => {
                StagedWelcome::new_from_welcome(p.as_ref(), &join_config(), welcome, None)
                    .map_err(|_| GroupError::Mls("welcome validation failed"))
            }
            MlsProvider::Vault(p) => {
                StagedWelcome::new_from_welcome(p.as_ref(), &join_config(), welcome, None)
                    .map_err(|_| GroupError::Mls("welcome validation failed"))
            }
        };
        let staged = match staged {
            Ok(staged) => staged,
            Err(error) => {
                provider.discard();
                return Err(error);
            }
        };
        let group = match &provider {
            MlsProvider::Memory(p) => staged
                .into_group(p.as_ref())
                .map_err(|_| GroupError::Mls("group join failed")),
            MlsProvider::Vault(p) => staged
                .into_group(p.as_ref())
                .map_err(|_| GroupError::Mls("group join failed")),
        };
        let group = match group {
            Ok(group) => group,
            Err(error) => {
                provider.discard();
                return Err(error);
            }
        };
        if group.ciphersuite() != CIPHERSUITE {
            provider.discard();
            return Err(GroupError::UnsupportedCiphersuite);
        }
        if group.group_id().as_slice() != conversation_id {
            provider.discard();
            return Err(GroupError::WrongConversation);
        }
        if let Err(error) = Self::ensure_local_identity(&group, identity) {
            provider.discard();
            return Err(error);
        }
        if let Err(error) = provider.persist_group(&conversation_id, group.epoch().as_u64()) {
            provider.discard();
            return Err(error);
        }
        Ok(Self {
            provider,
            group,
            identity: identity.clone(),
            conversation_id,
        })
    }

    fn epoch(&self) -> u64 {
        self.group.epoch().as_u64()
    }

    fn encrypt(&mut self, plaintext: &[u8]) -> Result<Vec<u8>, GroupError> {
        if plaintext.is_empty() {
            return Err(GroupError::EmptyPlaintext);
        }
        let padded = pad_application_plaintext(plaintext)?;
        let signer = IdentitySigner(self.identity.clone());
        let created = with_provider!(self, |provider, group| {
            group
                .create_message(provider, &signer, &padded)
                .map_err(|_| GroupError::Mls("application encryption failed"))
        });
        let message = match created {
            Ok(message) => message,
            Err(error) => {
                self.provider.discard();
                return Err(error);
            }
        };
        let bytes = match message.to_bytes() {
            Ok(bytes) => bytes,
            Err(_) => {
                self.provider.discard();
                return Err(GroupError::Mls("application message encoding failed"));
            }
        };
        if let Err(error) = check_group_message_size(&bytes) {
            self.provider.discard();
            return Err(error);
        }
        if let Err(error) = self
            .provider
            .persist_group(&self.conversation_id, self.epoch())
        {
            self.provider.discard();
            return Err(error);
        }
        Ok(bytes)
    }

    fn decrypt(
        &mut self,
        ciphertext: &[u8],
        expected_sender: &PeerId,
        expected_public_key: &[u8],
    ) -> Result<DecryptedApplication, GroupError> {
        check_group_message_size(ciphertext)?;
        let local_epoch = self.epoch();
        let message = MlsMessageIn::tls_deserialize_exact(ciphertext)
            .map_err(|_| GroupError::Mls("application message decoding failed"))?;
        let protocol_message = message
            .try_into_protocol_message()
            .map_err(|_| GroupError::Mls("message was not a protocol message"))?;
        let processed = match with_provider!(self, |provider, group| {
            group
                .process_message(provider, protocol_message)
                .map_err(|_| GroupError::Mls("application decryption failed"))
        }) {
            Ok(processed) => processed,
            Err(error) => {
                self.provider.discard();
                return Err(error);
            }
        };

        let validated = (|| {
            if processed.group_id().as_slice() != self.conversation_id {
                return Err(GroupError::WrongConversation);
            }
            let epoch = processed.epoch().as_u64();
            if epoch != local_epoch {
                return Err(GroupError::EpochMismatch {
                    expected: local_epoch,
                    actual: epoch,
                });
            }
            let credential = processed.credential();
            if credential.credential_type() != CredentialType::Basic
                || credential.serialized_content() != expected_sender.to_bytes()
            {
                return Err(GroupError::SenderMismatch);
            }
            let leaf = match processed.sender() {
                Sender::Member(leaf) => leaf,
                _ => return Err(GroupError::SenderMismatch),
            };
            let member = self
                .group
                .members()
                .find(|member| member.index == *leaf)
                .ok_or(GroupError::SenderMismatch)?;
            let expected_raw_key = expected_mls_key(expected_public_key)?;
            if member.signature_key.as_slice() != expected_raw_key.as_slice() {
                return Err(GroupError::SenderMismatch);
            }
            match processed.into_content() {
                ProcessedMessageContent::ApplicationMessage(application) => {
                    let padded = Zeroizing::new(application.into_bytes());
                    Ok(DecryptedApplication {
                        epoch,
                        plaintext: strip_application_padding(&padded)?,
                    })
                }
                _ => Err(GroupError::Mls("expected an MLS application message")),
            }
        })();
        match validated {
            Ok(decrypted) => {
                if let Err(error) = self
                    .provider
                    .persist_group(&self.conversation_id, self.epoch())
                {
                    self.provider.discard();
                    return Err(error);
                }
                Ok(decrypted)
            }
            Err(error) => {
                self.provider.discard();
                Err(error)
            }
        }
    }

    /// Derive a purpose-separated key from the current MLS epoch. The exporter
    /// context binds the key to this group ID and epoch; no application-defined
    /// primitive is used.
    fn export_v3_key(&self, label: &str) -> Result<Zeroizing<[u8; V3_MAC_LEN]>, GroupError> {
        let mut context = Vec::with_capacity(24);
        context.extend_from_slice(&self.conversation_id);
        context.extend_from_slice(&self.epoch().to_le_bytes());
        let exported = match &self.provider {
            MlsProvider::Memory(provider) => {
                self.group
                    .export_secret(provider.as_ref().crypto(), label, &context, V3_MAC_LEN)
            }
            MlsProvider::Vault(provider) => {
                self.group
                    .export_secret(provider.crypto(), label, &context, V3_MAC_LEN)
            }
        }
        .map_err(|_| GroupError::Mls("MLS exporter failed"))?;
        let bytes: [u8; V3_MAC_LEN] = exported
            .as_ref()
            .try_into()
            .map_err(|_| GroupError::Mls("MLS exporter returned an invalid key length"))?;
        Ok(Zeroizing::new(bytes))
    }

    /// MLS-decrypt a v3 body without any outer identity proof. The sender is
    /// recovered from the MLS leaf credential after authenticated decryption;
    /// no third party holding only wire bytes can verify or learn it.
    fn decrypt_v3(
        &mut self,
        ciphertext: &[u8],
    ) -> Result<(PeerId, Zeroizing<Vec<u8>>), GroupError> {
        check_group_message_size(ciphertext)?;
        let local_epoch = self.epoch();
        let message = MlsMessageIn::tls_deserialize_exact(ciphertext)
            .map_err(|_| GroupError::Mls("application message decoding failed"))?;
        let protocol_message = message
            .try_into_protocol_message()
            .map_err(|_| GroupError::Mls("message was not a protocol message"))?;
        let processed = match with_provider!(self, |provider, group| {
            group
                .process_message(provider, protocol_message)
                .map_err(|_| GroupError::Mls("application decryption failed"))
        }) {
            Ok(processed) => processed,
            Err(error) => {
                self.provider.discard();
                return Err(error);
            }
        };

        let validated = (|| {
            if processed.group_id().as_slice() != self.conversation_id {
                return Err(GroupError::WrongConversation);
            }
            let epoch = processed.epoch().as_u64();
            if epoch != local_epoch {
                return Err(GroupError::EpochMismatch {
                    expected: local_epoch,
                    actual: epoch,
                });
            }
            let sender = PeerId::from_bytes(processed.credential().serialized_content())
                .map_err(|_| GroupError::SenderMismatch)?;
            if processed.credential().credential_type() != CredentialType::Basic {
                return Err(GroupError::SenderMismatch);
            }
            let leaf = match processed.sender() {
                Sender::Member(leaf) => leaf,
                _ => return Err(GroupError::SenderMismatch),
            };
            let member = self
                .group
                .members()
                .find(|member| member.index == *leaf)
                .ok_or(GroupError::SenderMismatch)?;
            if member.credential.serialized_content() != sender.to_bytes() {
                return Err(GroupError::SenderMismatch);
            }
            match processed.into_content() {
                ProcessedMessageContent::ApplicationMessage(application) => {
                    let padded = Zeroizing::new(application.into_bytes());
                    Ok((sender, strip_application_padding(&padded)?))
                }
                _ => Err(GroupError::Mls("expected an MLS application message")),
            }
        })();
        match validated {
            Ok(value) => {
                if let Err(error) = self
                    .provider
                    .persist_group(&self.conversation_id, self.epoch())
                {
                    self.provider.discard();
                    return Err(error);
                }
                Ok(value)
            }
            Err(error) => {
                self.provider.discard();
                Err(error)
            }
        }
    }

    fn process_commit(
        &mut self,
        commit_bytes: &[u8],
        expected_sender: &PeerId,
        expected_public_key: &[u8],
        operation: GroupOperation,
        expected_target: Option<PeerId>,
    ) -> Result<CommitOutcome, GroupError> {
        check_group_message_size(commit_bytes)?;
        let local_epoch = self.epoch();
        let message = MlsMessageIn::tls_deserialize_exact(commit_bytes)
            .map_err(|_| GroupError::Mls("commit message decoding failed"))?;
        let protocol_message = message
            .try_into_protocol_message()
            .map_err(|_| GroupError::Mls("message was not an MLS commit"))?;
        let processed = match with_provider!(self, |provider, group| {
            group
                .process_message(provider, protocol_message)
                .map_err(|_| GroupError::Mls("commit processing failed"))
        }) {
            Ok(processed) => processed,
            Err(error) => {
                self.provider.discard();
                return Err(error);
            }
        };

        let validated = (|| {
            if processed.group_id().as_slice() != self.conversation_id {
                return Err(GroupError::WrongConversation);
            }
            let message_epoch = processed.epoch().as_u64();
            if message_epoch != local_epoch {
                return Err(GroupError::EpochMismatch {
                    expected: local_epoch,
                    actual: message_epoch,
                });
            }
            self.verify_sender(&processed, expected_sender, expected_public_key)?;
            let staged = match processed.into_content() {
                ProcessedMessageContent::StagedCommitMessage(staged) => *staged,
                _ => return Err(GroupError::UnexpectedCommit),
            };
            let next_epoch = staged.epoch().as_u64();
            if next_epoch != local_epoch.saturating_add(1) {
                return Err(GroupError::EpochMismatch {
                    expected: local_epoch.saturating_add(1),
                    actual: next_epoch,
                });
            }
            self.verify_commit_operation(&staged, operation, expected_target)?;
            let self_removed = staged.self_removed();
            Ok((staged, self_removed))
        })();
        let (staged, self_removed) = match validated {
            Ok(value) => value,
            Err(error) => {
                self.provider.discard();
                return Err(error);
            }
        };
        if let Err(error) = with_provider!(self, |provider, group| {
            group
                .merge_staged_commit(provider, staged)
                .map_err(|_| GroupError::Mls("commit merge failed"))
        }) {
            self.provider.discard();
            return Err(error);
        }
        if let Err(error) = self
            .provider
            .persist_group(&self.conversation_id, self.epoch())
        {
            self.provider.discard();
            return Err(error);
        }
        Ok(CommitOutcome {
            epoch: self.epoch(),
            self_removed,
        })
    }

    fn verify_sender(
        &self,
        processed: &ProcessedMessage,
        expected_sender: &PeerId,
        expected_public_key: &[u8],
    ) -> Result<(), GroupError> {
        let credential = processed.credential();
        if credential.credential_type() != CredentialType::Basic
            || credential.serialized_content() != expected_sender.to_bytes()
        {
            return Err(GroupError::SenderMismatch);
        }
        let leaf = match processed.sender() {
            Sender::Member(leaf) => leaf,
            _ => return Err(GroupError::SenderMismatch),
        };
        let member = self
            .group
            .members()
            .find(|member| member.index == *leaf)
            .ok_or(GroupError::SenderMismatch)?;
        let expected_raw_key = expected_mls_key(expected_public_key)?;
        if member.signature_key != expected_raw_key {
            return Err(GroupError::SenderMismatch);
        }
        Ok(())
    }

    fn verify_commit_operation(
        &self,
        staged: &StagedCommit,
        operation: GroupOperation,
        expected_target: Option<PeerId>,
    ) -> Result<(), GroupError> {
        let added: Vec<PeerId> = staged
            .add_proposals()
            .filter_map(|proposal| {
                PeerId::from_bytes(
                    proposal
                        .add_proposal()
                        .key_package()
                        .leaf_node()
                        .credential()
                        .serialized_content(),
                )
                .ok()
            })
            .collect();
        let removed: Vec<PeerId> = staged
            .remove_proposals()
            .filter_map(|proposal| {
                let leaf = proposal.remove_proposal().removed();
                self.group
                    .members()
                    .find(|member| member.index == leaf)
                    .and_then(|member| {
                        PeerId::from_bytes(member.credential.serialized_content()).ok()
                    })
            })
            .collect();
        let updated = staged.update_proposals().count();

        let ok = match (operation, expected_target) {
            (GroupOperation::Add, Some(target)) => {
                added.len() == 1 && added[0] == target && removed.is_empty() && updated == 0
            }
            (GroupOperation::Remove, Some(target)) => {
                removed.len() == 1 && removed[0] == target && added.is_empty() && updated == 0
            }
            (GroupOperation::Update, None) => {
                added.is_empty()
                    && removed.is_empty()
                    && updated == 0
                    && staged.update_path_leaf_node().is_some()
            }
            _ => false,
        };
        if ok {
            Ok(())
        } else {
            Err(GroupError::UnexpectedCommit)
        }
    }
}

impl fmt::Debug for MlsSession {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("MlsSession")
            .field("conversation_id", &self.conversation_id)
            .field("epoch", &self.epoch())
            .field("peer", &self.identity.peer_id().to_string())
            .field("group", &"<redacted>")
            .finish_non_exhaustive()
    }
}

struct DecryptedApplication {
    epoch: u64,
    plaintext: Zeroizing<Vec<u8>>,
}

/// A decrypted application body paired with the already-verified envelope
/// metadata. Plaintext is zeroized on drop and never included in `Debug`.
pub struct DecryptedMessage {
    pub metadata: ReceivedMessage,
    pub plaintext: Zeroizing<Vec<u8>>,
}

impl fmt::Debug for DecryptedMessage {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DecryptedMessage")
            .field("metadata", &self.metadata)
            .field("plaintext_len", &self.plaintext.len())
            .field("plaintext", &"<redacted>")
            .finish_non_exhaustive()
    }
}

/// An MLS-encrypted conversation. The outer envelope authenticates the sender
/// identity; the MLS payload authenticates group membership and encrypts the
/// application body, including receipts.
pub struct MlsConversation {
    conversation: Conversation,
    session: MlsSession,
}
