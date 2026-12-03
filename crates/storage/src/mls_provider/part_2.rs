#[openmls_traits::maybe_async(AFIT)]
impl StorageProvider<CURRENT_VERSION> for StagedMlsProvider {
    type Error = MlsProviderError;

    // --- group state writers ---

    async fn write_mls_join_config<
        GroupId: traits::GroupId<CURRENT_VERSION>,
        MlsGroupJoinConfig: traits::MlsGroupJoinConfig<CURRENT_VERSION>,
    >(
        &self,
        group_id: &GroupId,
        config: &MlsGroupJoinConfig,
    ) -> Result<(), Self::Error> {
        let group = Self::group_bytes(group_id)?;
        let key = Self::key_bytes(group_id)?;
        self.stage_put(group, JOIN_CONFIG_LABEL, key, Self::value_bytes(config)?)
    }

    async fn append_own_leaf_node<
        GroupId: traits::GroupId<CURRENT_VERSION>,
        LeafNode: traits::LeafNode<CURRENT_VERSION>,
    >(
        &self,
        group_id: &GroupId,
        leaf_node: &LeafNode,
    ) -> Result<(), Self::Error> {
        let group = Self::group_bytes(group_id)?;
        let key = Self::key_bytes(group_id)?;
        self.append_raw(
            group,
            OWN_LEAF_NODES_LABEL,
            key,
            Self::value_bytes(leaf_node)?.to_vec(),
        )
    }

    async fn queue_proposal<
        GroupId: traits::GroupId<CURRENT_VERSION>,
        ProposalRef: traits::ProposalRef<CURRENT_VERSION>,
        QueuedProposal: traits::QueuedProposal<CURRENT_VERSION>,
    >(
        &self,
        group_id: &GroupId,
        proposal_ref: &ProposalRef,
        proposal: &QueuedProposal,
    ) -> Result<(), Self::Error> {
        let group = Self::group_bytes(group_id)?;
        let proposal_key = Self::key_bytes(&(group_id, proposal_ref))?;
        self.stage_put(
            group,
            QUEUED_PROPOSAL_LABEL,
            proposal_key,
            Self::value_bytes(proposal)?,
        )?;
        let refs_key = Self::key_bytes(group_id)?;
        self.append_raw(
            group,
            PROPOSAL_QUEUE_REFS_LABEL,
            refs_key,
            Self::value_bytes(proposal_ref)?.to_vec(),
        )
    }

    async fn write_tree<
        GroupId: traits::GroupId<CURRENT_VERSION>,
        TreeSync: traits::TreeSync<CURRENT_VERSION>,
    >(
        &self,
        group_id: &GroupId,
        tree: &TreeSync,
    ) -> Result<(), Self::Error> {
        let group = Self::group_bytes(group_id)?;
        let key = Self::key_bytes(group_id)?;
        self.stage_put(group, TREE_LABEL, key, Self::value_bytes(tree)?)
    }

    async fn write_interim_transcript_hash<
        GroupId: traits::GroupId<CURRENT_VERSION>,
        InterimTranscriptHash: traits::InterimTranscriptHash<CURRENT_VERSION>,
    >(
        &self,
        group_id: &GroupId,
        interim_transcript_hash: &InterimTranscriptHash,
    ) -> Result<(), Self::Error> {
        let group = Self::group_bytes(group_id)?;
        let key = Self::key_bytes(group_id)?;
        self.stage_put(
            group,
            INTERIM_TRANSCRIPT_HASH_LABEL,
            key,
            Self::value_bytes(interim_transcript_hash)?,
        )
    }

    async fn write_context<
        GroupId: traits::GroupId<CURRENT_VERSION>,
        GroupContext: traits::GroupContext<CURRENT_VERSION>,
    >(
        &self,
        group_id: &GroupId,
        group_context: &GroupContext,
    ) -> Result<(), Self::Error> {
        let group = Self::group_bytes(group_id)?;
        let key = Self::key_bytes(group_id)?;
        self.stage_put(
            group,
            GROUP_CONTEXT_LABEL,
            key,
            Self::value_bytes(group_context)?,
        )
    }

    async fn write_confirmation_tag<
        GroupId: traits::GroupId<CURRENT_VERSION>,
        ConfirmationTag: traits::ConfirmationTag<CURRENT_VERSION>,
    >(
        &self,
        group_id: &GroupId,
        confirmation_tag: &ConfirmationTag,
    ) -> Result<(), Self::Error> {
        let group = Self::group_bytes(group_id)?;
        let key = Self::key_bytes(group_id)?;
        self.stage_put(
            group,
            CONFIRMATION_TAG_LABEL,
            key,
            Self::value_bytes(confirmation_tag)?,
        )
    }

    async fn write_group_state<
        GroupState: traits::GroupState<CURRENT_VERSION>,
        GroupId: traits::GroupId<CURRENT_VERSION>,
    >(
        &self,
        group_id: &GroupId,
        group_state: &GroupState,
    ) -> Result<(), Self::Error> {
        let group = Self::group_bytes(group_id)?;
        let key = Self::key_bytes(group_id)?;
        self.stage_put(
            group,
            GROUP_STATE_LABEL,
            key,
            Self::value_bytes(group_state)?,
        )
    }

    async fn write_message_secrets<
        GroupId: traits::GroupId<CURRENT_VERSION>,
        MessageSecrets: traits::MessageSecrets<CURRENT_VERSION>,
    >(
        &self,
        group_id: &GroupId,
        message_secrets: &MessageSecrets,
    ) -> Result<(), Self::Error> {
        let group = Self::group_bytes(group_id)?;
        let key = Self::key_bytes(group_id)?;
        self.stage_put(
            group,
            MESSAGE_SECRETS_LABEL,
            key,
            Self::value_bytes(message_secrets)?,
        )
    }

    async fn write_resumption_psk_store<
        GroupId: traits::GroupId<CURRENT_VERSION>,
        ResumptionPskStore: traits::ResumptionPskStore<CURRENT_VERSION>,
    >(
        &self,
        group_id: &GroupId,
        resumption_psk_store: &ResumptionPskStore,
    ) -> Result<(), Self::Error> {
        let group = Self::group_bytes(group_id)?;
        let key = Self::key_bytes(group_id)?;
        self.stage_put(
            group,
            RESUMPTION_PSK_STORE_LABEL,
            key,
            Self::value_bytes(resumption_psk_store)?,
        )
    }

    async fn write_own_leaf_index<
        GroupId: traits::GroupId<CURRENT_VERSION>,
        LeafNodeIndex: traits::LeafNodeIndex<CURRENT_VERSION>,
    >(
        &self,
        group_id: &GroupId,
        own_leaf_index: &LeafNodeIndex,
    ) -> Result<(), Self::Error> {
        let group = Self::group_bytes(group_id)?;
        let key = Self::key_bytes(group_id)?;
        self.stage_put(
            group,
            OWN_LEAF_NODE_INDEX_LABEL,
            key,
            Self::value_bytes(own_leaf_index)?,
        )
    }

    async fn write_group_epoch_secrets<
        GroupId: traits::GroupId<CURRENT_VERSION>,
        GroupEpochSecrets: traits::GroupEpochSecrets<CURRENT_VERSION>,
    >(
        &self,
        group_id: &GroupId,
        group_epoch_secrets: &GroupEpochSecrets,
    ) -> Result<(), Self::Error> {
        let group = Self::group_bytes(group_id)?;
        let key = Self::key_bytes(group_id)?;
        self.stage_put(
            group,
            EPOCH_SECRETS_LABEL,
            key,
            Self::value_bytes(group_epoch_secrets)?,
        )
    }

    // --- crypto object writers (global scope) ---

    async fn write_signature_key_pair<
        SignaturePublicKey: traits::SignaturePublicKey<CURRENT_VERSION>,
        SignatureKeyPair: traits::SignatureKeyPair<CURRENT_VERSION>,
    >(
        &self,
        public_key: &SignaturePublicKey,
        signature_key_pair: &SignatureKeyPair,
    ) -> Result<(), Self::Error> {
        let key = Self::key_bytes(public_key)?;
        self.stage_put(
            GLOBAL_PROVIDER_GROUP,
            SIGNATURE_KEY_PAIR_LABEL,
            key,
            Self::value_bytes(signature_key_pair)?,
        )
    }

    async fn write_encryption_key_pair<
        EncryptionKey: traits::EncryptionKey<CURRENT_VERSION>,
        HpkeKeyPair: traits::HpkeKeyPair<CURRENT_VERSION>,
    >(
        &self,
        public_key: &EncryptionKey,
        key_pair: &HpkeKeyPair,
    ) -> Result<(), Self::Error> {
        let key = Self::key_bytes(public_key)?;
        self.stage_put(
            GLOBAL_PROVIDER_GROUP,
            ENCRYPTION_KEY_PAIR_LABEL,
            key,
            Self::value_bytes(key_pair)?,
        )
    }

    async fn write_encryption_epoch_key_pairs<
        GroupId: traits::GroupId<CURRENT_VERSION>,
        EpochKey: traits::EpochKey<CURRENT_VERSION>,
        HpkeKeyPair: traits::HpkeKeyPair<CURRENT_VERSION>,
    >(
        &self,
        group_id: &GroupId,
        epoch: &EpochKey,
        leaf_index: u32,
        key_pairs: &[HpkeKeyPair],
    ) -> Result<(), Self::Error> {
        let group = Self::group_bytes(group_id)?;
        let mut key = Self::key_bytes(group_id)?;
        key.extend_from_slice(&Self::key_bytes(epoch)?);
        key.extend_from_slice(&Self::key_bytes(&leaf_index)?);
        self.stage_put(
            group,
            EPOCH_KEY_PAIRS_LABEL,
            key,
            Self::value_bytes(key_pairs)?,
        )
    }

    async fn write_key_package<
        HashReference: traits::HashReference<CURRENT_VERSION>,
        KeyPackage: traits::KeyPackage<CURRENT_VERSION>,
    >(
        &self,
        hash_ref: &HashReference,
        key_package: &KeyPackage,
    ) -> Result<(), Self::Error> {
        let key = Self::key_bytes(hash_ref)?;
        self.stage_put(
            GLOBAL_PROVIDER_GROUP,
            KEY_PACKAGE_LABEL,
            key,
            Self::value_bytes(key_package)?,
        )
    }

    async fn write_psk<
        PskId: traits::PskId<CURRENT_VERSION>,
        PskBundle: traits::PskBundle<CURRENT_VERSION>,
    >(
        &self,
        psk_id: &PskId,
        psk: &PskBundle,
    ) -> Result<(), Self::Error> {
        let key = Self::key_bytes(psk_id)?;
        self.stage_put(
            GLOBAL_PROVIDER_GROUP,
            PSK_LABEL,
            key,
            Self::value_bytes(psk)?,
        )
    }

    // --- group state readers ---

    async fn mls_group_join_config<
        GroupId: traits::GroupId<CURRENT_VERSION>,
        MlsGroupJoinConfig: traits::MlsGroupJoinConfig<CURRENT_VERSION>,
    >(
        &self,
        group_id: &GroupId,
    ) -> Result<Option<MlsGroupJoinConfig>, Self::Error> {
        let group = Self::group_bytes(group_id)?;
        self.read_entity(group, JOIN_CONFIG_LABEL, &Self::key_bytes(group_id)?)
    }

    async fn own_leaf_nodes<
        GroupId: traits::GroupId<CURRENT_VERSION>,
        LeafNode: traits::LeafNode<CURRENT_VERSION>,
    >(
        &self,
        group_id: &GroupId,
    ) -> Result<Vec<LeafNode>, Self::Error> {
        let group = Self::group_bytes(group_id)?;
        let raw = self.read_list_raw(group, OWN_LEAF_NODES_LABEL, &Self::key_bytes(group_id)?)?;
        raw.iter()
            .map(|bytes| serde_json::from_slice(bytes).map_err(MlsProviderError::from))
            .collect()
    }

    async fn queued_proposal_refs<
        GroupId: traits::GroupId<CURRENT_VERSION>,
        ProposalRef: traits::ProposalRef<CURRENT_VERSION>,
    >(
        &self,
        group_id: &GroupId,
    ) -> Result<Vec<ProposalRef>, Self::Error> {
        let group = Self::group_bytes(group_id)?;
        let raw = self.read_list_raw(
            group,
            PROPOSAL_QUEUE_REFS_LABEL,
            &Self::key_bytes(group_id)?,
        )?;
        raw.iter()
            .map(|bytes| serde_json::from_slice(bytes).map_err(MlsProviderError::from))
            .collect()
    }

    async fn queued_proposals<
        GroupId: traits::GroupId<CURRENT_VERSION>,
        ProposalRef: traits::ProposalRef<CURRENT_VERSION>,
        QueuedProposal: traits::QueuedProposal<CURRENT_VERSION>,
    >(
        &self,
        group_id: &GroupId,
    ) -> Result<Vec<(ProposalRef, QueuedProposal)>, Self::Error> {
        let refs: Vec<ProposalRef> = self.queued_proposal_refs(group_id).await?;
        let group = Self::group_bytes(group_id)?;
        let mut out = Vec::with_capacity(refs.len());
        for proposal_ref in refs {
            let key = Self::key_bytes(&(group_id, &proposal_ref))?;
            let proposal: QueuedProposal = self
                .read_entity(group, QUEUED_PROPOSAL_LABEL, &key)?
                .ok_or(MlsProviderError::Serialization)?;
            out.push((proposal_ref, proposal));
        }
        Ok(out)
    }

    async fn tree<
        GroupId: traits::GroupId<CURRENT_VERSION>,
        TreeSync: traits::TreeSync<CURRENT_VERSION>,
    >(
        &self,
        group_id: &GroupId,
    ) -> Result<Option<TreeSync>, Self::Error> {
        let group = Self::group_bytes(group_id)?;
        self.read_entity(group, TREE_LABEL, &Self::key_bytes(group_id)?)
    }

    async fn group_context<
        GroupId: traits::GroupId<CURRENT_VERSION>,
        GroupContext: traits::GroupContext<CURRENT_VERSION>,
    >(
        &self,
        group_id: &GroupId,
    ) -> Result<Option<GroupContext>, Self::Error> {
        let group = Self::group_bytes(group_id)?;
        self.read_entity(group, GROUP_CONTEXT_LABEL, &Self::key_bytes(group_id)?)
    }

    async fn interim_transcript_hash<
        GroupId: traits::GroupId<CURRENT_VERSION>,
        InterimTranscriptHash: traits::InterimTranscriptHash<CURRENT_VERSION>,
    >(
        &self,
        group_id: &GroupId,
    ) -> Result<Option<InterimTranscriptHash>, Self::Error> {
        let group = Self::group_bytes(group_id)?;
        self.read_entity(
            group,
            INTERIM_TRANSCRIPT_HASH_LABEL,
            &Self::key_bytes(group_id)?,
        )
    }

    async fn confirmation_tag<
        GroupId: traits::GroupId<CURRENT_VERSION>,
        ConfirmationTag: traits::ConfirmationTag<CURRENT_VERSION>,
    >(
        &self,
        group_id: &GroupId,
    ) -> Result<Option<ConfirmationTag>, Self::Error> {
        let group = Self::group_bytes(group_id)?;
        self.read_entity(group, CONFIRMATION_TAG_LABEL, &Self::key_bytes(group_id)?)
    }

    async fn group_state<
        GroupState: traits::GroupState<CURRENT_VERSION>,
        GroupId: traits::GroupId<CURRENT_VERSION>,
    >(
        &self,
        group_id: &GroupId,
    ) -> Result<Option<GroupState>, Self::Error> {
        let group = Self::group_bytes(group_id)?;
        self.read_entity(group, GROUP_STATE_LABEL, &Self::key_bytes(group_id)?)
    }

    async fn message_secrets<
        GroupId: traits::GroupId<CURRENT_VERSION>,
        MessageSecrets: traits::MessageSecrets<CURRENT_VERSION>,
    >(
        &self,
        group_id: &GroupId,
    ) -> Result<Option<MessageSecrets>, Self::Error> {
        let group = Self::group_bytes(group_id)?;
        self.read_entity(group, MESSAGE_SECRETS_LABEL, &Self::key_bytes(group_id)?)
    }

    async fn resumption_psk_store<
        GroupId: traits::GroupId<CURRENT_VERSION>,
        ResumptionPskStore: traits::ResumptionPskStore<CURRENT_VERSION>,
    >(
        &self,
        group_id: &GroupId,
    ) -> Result<Option<ResumptionPskStore>, Self::Error> {
        let group = Self::group_bytes(group_id)?;
        self.read_entity(
            group,
            RESUMPTION_PSK_STORE_LABEL,
            &Self::key_bytes(group_id)?,
        )
    }

    async fn own_leaf_index<
        GroupId: traits::GroupId<CURRENT_VERSION>,
        LeafNodeIndex: traits::LeafNodeIndex<CURRENT_VERSION>,
    >(
        &self,
        group_id: &GroupId,
    ) -> Result<Option<LeafNodeIndex>, Self::Error> {
        let group = Self::group_bytes(group_id)?;
        self.read_entity(
            group,
            OWN_LEAF_NODE_INDEX_LABEL,
            &Self::key_bytes(group_id)?,
        )
    }

    async fn group_epoch_secrets<
        GroupId: traits::GroupId<CURRENT_VERSION>,
        GroupEpochSecrets: traits::GroupEpochSecrets<CURRENT_VERSION>,
    >(
        &self,
        group_id: &GroupId,
    ) -> Result<Option<GroupEpochSecrets>, Self::Error> {
        let group = Self::group_bytes(group_id)?;
        self.read_entity(group, EPOCH_SECRETS_LABEL, &Self::key_bytes(group_id)?)
    }

    async fn signature_key_pair<
        SignaturePublicKey: traits::SignaturePublicKey<CURRENT_VERSION>,
        SignatureKeyPair: traits::SignatureKeyPair<CURRENT_VERSION>,
    >(
        &self,
        public_key: &SignaturePublicKey,
    ) -> Result<Option<SignatureKeyPair>, Self::Error> {
        self.read_entity(
            GLOBAL_PROVIDER_GROUP,
            SIGNATURE_KEY_PAIR_LABEL,
            &Self::key_bytes(public_key)?,
        )
    }

    async fn encryption_key_pair<
        HpkeKeyPair: traits::HpkeKeyPair<CURRENT_VERSION>,
        EncryptionKey: traits::EncryptionKey<CURRENT_VERSION>,
    >(
        &self,
        public_key: &EncryptionKey,
    ) -> Result<Option<HpkeKeyPair>, Self::Error> {
        self.read_entity(
            GLOBAL_PROVIDER_GROUP,
            ENCRYPTION_KEY_PAIR_LABEL,
            &Self::key_bytes(public_key)?,
        )
    }

    async fn encryption_epoch_key_pairs<
        GroupId: traits::GroupId<CURRENT_VERSION>,
        EpochKey: traits::EpochKey<CURRENT_VERSION>,
        HpkeKeyPair: traits::HpkeKeyPair<CURRENT_VERSION>,
    >(
        &self,
        group_id: &GroupId,
        epoch: &EpochKey,
        leaf_index: u32,
    ) -> Result<Vec<HpkeKeyPair>, Self::Error> {
        let group = Self::group_bytes(group_id)?;
        let mut key = Self::key_bytes(group_id)?;
        key.extend_from_slice(&Self::key_bytes(epoch)?);
        key.extend_from_slice(&Self::key_bytes(&leaf_index)?);
        let raw = self.read_raw(group, EPOCH_KEY_PAIRS_LABEL, &key)?;
        match raw {
            Some(bytes) => Ok(serde_json::from_slice(&bytes)?),
            None => Ok(Vec::new()),
        }
    }

    async fn key_package<
        KeyPackageRef: traits::HashReference<CURRENT_VERSION>,
        KeyPackage: traits::KeyPackage<CURRENT_VERSION>,
    >(
        &self,
        hash_ref: &KeyPackageRef,
    ) -> Result<Option<KeyPackage>, Self::Error> {
        self.read_entity(
            GLOBAL_PROVIDER_GROUP,
            KEY_PACKAGE_LABEL,
            &Self::key_bytes(hash_ref)?,
        )
    }

    async fn psk<
        PskBundle: traits::PskBundle<CURRENT_VERSION>,
        PskId: traits::PskId<CURRENT_VERSION>,
    >(
        &self,
        psk_id: &PskId,
    ) -> Result<Option<PskBundle>, Self::Error> {
        self.read_entity(GLOBAL_PROVIDER_GROUP, PSK_LABEL, &Self::key_bytes(psk_id)?)
    }

    // --- deleters ---

    async fn remove_proposal<
        GroupId: traits::GroupId<CURRENT_VERSION>,
        ProposalRef: traits::ProposalRef<CURRENT_VERSION>,
    >(
        &self,
        group_id: &GroupId,
        proposal_ref: &ProposalRef,
    ) -> Result<(), Self::Error> {
        let group = Self::group_bytes(group_id)?;
        let ref_bytes = Self::value_bytes(proposal_ref)?;
        self.remove_item_raw(
            group,
            PROPOSAL_QUEUE_REFS_LABEL,
            Self::key_bytes(group_id)?,
            &ref_bytes,
        )?;
        self.stage_delete(
            group,
            QUEUED_PROPOSAL_LABEL,
            Self::key_bytes(&(group_id, proposal_ref))?,
        )
    }

    async fn delete_own_leaf_nodes<GroupId: traits::GroupId<CURRENT_VERSION>>(
        &self,
        group_id: &GroupId,
    ) -> Result<(), Self::Error> {
        let group = Self::group_bytes(group_id)?;
        self.stage_delete(group, OWN_LEAF_NODES_LABEL, Self::key_bytes(group_id)?)
    }

    async fn delete_group_config<GroupId: traits::GroupId<CURRENT_VERSION>>(
        &self,
        group_id: &GroupId,
    ) -> Result<(), Self::Error> {
        let group = Self::group_bytes(group_id)?;
        self.stage_delete(group, JOIN_CONFIG_LABEL, Self::key_bytes(group_id)?)
    }

    async fn delete_tree<GroupId: traits::GroupId<CURRENT_VERSION>>(
        &self,
        group_id: &GroupId,
    ) -> Result<(), Self::Error> {
        let group = Self::group_bytes(group_id)?;
        self.stage_delete(group, TREE_LABEL, Self::key_bytes(group_id)?)
    }

    async fn delete_confirmation_tag<GroupId: traits::GroupId<CURRENT_VERSION>>(
        &self,
        group_id: &GroupId,
    ) -> Result<(), Self::Error> {
        let group = Self::group_bytes(group_id)?;
        self.stage_delete(group, CONFIRMATION_TAG_LABEL, Self::key_bytes(group_id)?)
    }

    async fn delete_group_state<GroupId: traits::GroupId<CURRENT_VERSION>>(
        &self,
        group_id: &GroupId,
    ) -> Result<(), Self::Error> {
        let group = Self::group_bytes(group_id)?;
        self.stage_delete(group, GROUP_STATE_LABEL, Self::key_bytes(group_id)?)
    }

    async fn delete_context<GroupId: traits::GroupId<CURRENT_VERSION>>(
        &self,
        group_id: &GroupId,
    ) -> Result<(), Self::Error> {
        let group = Self::group_bytes(group_id)?;
        self.stage_delete(group, GROUP_CONTEXT_LABEL, Self::key_bytes(group_id)?)
    }

    async fn delete_interim_transcript_hash<GroupId: traits::GroupId<CURRENT_VERSION>>(
        &self,
        group_id: &GroupId,
    ) -> Result<(), Self::Error> {
        let group = Self::group_bytes(group_id)?;
        self.stage_delete(
            group,
            INTERIM_TRANSCRIPT_HASH_LABEL,
            Self::key_bytes(group_id)?,
        )
    }

    async fn delete_message_secrets<GroupId: traits::GroupId<CURRENT_VERSION>>(
        &self,
        group_id: &GroupId,
    ) -> Result<(), Self::Error> {
        let group = Self::group_bytes(group_id)?;
        self.stage_delete(group, MESSAGE_SECRETS_LABEL, Self::key_bytes(group_id)?)
    }

    async fn delete_all_resumption_psk_secrets<GroupId: traits::GroupId<CURRENT_VERSION>>(
        &self,
        group_id: &GroupId,
    ) -> Result<(), Self::Error> {
        let group = Self::group_bytes(group_id)?;
        self.stage_delete(
            group,
            RESUMPTION_PSK_STORE_LABEL,
            Self::key_bytes(group_id)?,
        )
    }

    async fn delete_own_leaf_index<GroupId: traits::GroupId<CURRENT_VERSION>>(
        &self,
        group_id: &GroupId,
    ) -> Result<(), Self::Error> {
        let group = Self::group_bytes(group_id)?;
        self.stage_delete(group, OWN_LEAF_NODE_INDEX_LABEL, Self::key_bytes(group_id)?)
    }

    async fn delete_group_epoch_secrets<GroupId: traits::GroupId<CURRENT_VERSION>>(
        &self,
        group_id: &GroupId,
    ) -> Result<(), Self::Error> {
        let group = Self::group_bytes(group_id)?;
        self.stage_delete(group, EPOCH_SECRETS_LABEL, Self::key_bytes(group_id)?)
    }

    async fn clear_proposal_queue<
        GroupId: traits::GroupId<CURRENT_VERSION>,
        ProposalRef: traits::ProposalRef<CURRENT_VERSION>,
    >(
        &self,
        group_id: &GroupId,
    ) -> Result<(), Self::Error> {
        let group = Self::group_bytes(group_id)?;
        let refs_key = Self::key_bytes(group_id)?;
        let refs = self.read_list_raw(group, PROPOSAL_QUEUE_REFS_LABEL, &refs_key)?;
        for bytes in refs {
            let proposal_ref: ProposalRef = serde_json::from_slice(&bytes)?;
            self.stage_delete(
                group,
                QUEUED_PROPOSAL_LABEL,
                Self::key_bytes(&(group_id, &proposal_ref))?,
            )?;
        }
        self.stage_delete(group, PROPOSAL_QUEUE_REFS_LABEL, refs_key)
    }

    async fn delete_signature_key_pair<
        SignaturePublicKey: traits::SignaturePublicKey<CURRENT_VERSION>,
    >(
        &self,
        public_key: &SignaturePublicKey,
    ) -> Result<(), Self::Error> {
        self.stage_delete(
            GLOBAL_PROVIDER_GROUP,
            SIGNATURE_KEY_PAIR_LABEL,
            Self::key_bytes(public_key)?,
        )
    }

    async fn delete_encryption_key_pair<EncryptionKey: traits::EncryptionKey<CURRENT_VERSION>>(
        &self,
        public_key: &EncryptionKey,
    ) -> Result<(), Self::Error> {
        self.stage_delete(
            GLOBAL_PROVIDER_GROUP,
            ENCRYPTION_KEY_PAIR_LABEL,
            Self::key_bytes(public_key)?,
        )
    }

    async fn delete_encryption_epoch_key_pairs<
        GroupId: traits::GroupId<CURRENT_VERSION>,
        EpochKey: traits::EpochKey<CURRENT_VERSION>,
    >(
        &self,
        group_id: &GroupId,
        epoch: &EpochKey,
        leaf_index: u32,
    ) -> Result<(), Self::Error> {
        let group = Self::group_bytes(group_id)?;
        let mut key = Self::key_bytes(group_id)?;
        key.extend_from_slice(&Self::key_bytes(epoch)?);
        key.extend_from_slice(&Self::key_bytes(&leaf_index)?);
        self.stage_delete(group, EPOCH_KEY_PAIRS_LABEL, key)
    }

    async fn delete_key_package<KeyPackageRef: traits::HashReference<CURRENT_VERSION>>(
        &self,
        hash_ref: &KeyPackageRef,
    ) -> Result<(), Self::Error> {
        self.stage_delete(
            GLOBAL_PROVIDER_GROUP,
            KEY_PACKAGE_LABEL,
            Self::key_bytes(hash_ref)?,
        )
    }

    async fn delete_psk<PskKey: traits::PskId<CURRENT_VERSION>>(
        &self,
        psk_id: &PskKey,
    ) -> Result<(), Self::Error> {
        self.stage_delete(GLOBAL_PROVIDER_GROUP, PSK_LABEL, Self::key_bytes(psk_id)?)
    }
}
