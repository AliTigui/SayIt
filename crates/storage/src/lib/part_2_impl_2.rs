impl Session {
    fn decode_pairwise_remote_peer(
        &self,
        blind_index: &[u8],
        ciphertext: &[u8],
        generation: i64,
    ) -> Result<PairwiseRemotePeerRecord, StorageError> {
        let generation = u64::try_from(generation).map_err(|_| {
            StorageError::PairwiseRouteIntegrity(
                "invalid pairwise remote peer generation".to_owned(),
            )
        })?;
        let plaintext = decrypt_bytes(
            &self.subkeys.derive(Purpose::Identity),
            ciphertext,
            &self.pairwise_remote_peer_aad(generation),
        )?;
        let record = PairwiseRemotePeerRecord::from_bytes(&plaintext)
            .map_err(|error| StorageError::PairwiseRouteIntegrity(error.to_string()))?;
        if blind_index != self.pairwise_remote_peer_blind_index(record.relationship_id())
            || record.generation() != generation
        {
            return Err(StorageError::PairwiseRouteIntegrity(
                "pairwise remote peer is bound to another blind index or generation".to_owned(),
            ));
        }
        Ok(record)
    }

    /// Persist a signed binding from an active pairwise relationship to the
    /// remote contact's pairwise transport identity. Rejects generation
    /// downgrade and duplicate remote transport peers across relationships.
    pub fn store_pairwise_remote_peer(
        &self,
        record: &PairwiseRemotePeerRecord,
        credential: &PairwiseIdentityRecord,
        now: u64,
    ) -> Result<(), StorageError> {
        credential.validate_active_at(now)?;
        record.validate_with_identity(credential, now)?;
        let bytes = record
            .to_bytes()
            .map_err(|error| StorageError::PairwiseRouteIntegrity(error.to_string()))?;
        if bytes.len() > MAX_PAIRWISE_REMOTE_PEER_BYTES {
            return Err(StorageError::PairwiseRouteIntegrity(
                "pairwise remote peer exceeds storage bound".to_owned(),
            ));
        }

        // Reject cross-relationship aliasing of the same remote transport peer.
        for existing in self.pairwise_remote_peers(now)? {
            if existing.relationship_id() != record.relationship_id()
                && existing.remote_transport_peer() == record.remote_transport_peer()
            {
                return Err(StorageError::PairwiseAmbiguous);
            }
        }

        let blind_index = self.pairwise_remote_peer_blind_index(record.relationship_id());
        let encrypted_updated_at = self.seal_update_time(contact_metadata::REMOTE_PEER_TIME, &blind_index, now_seconds()?)?;
        let transaction = self.conn.unchecked_transaction()?;
        let existing: Option<(Vec<u8>, i64)> = transaction
            .query_row(
                "SELECT ciphertext, generation FROM pairwise_remote_peers WHERE blind_index = ?1",
                params![blind_index],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )
            .optional()?;

        let mut is_new = true;
        if let Some((ciphertext, generation)) = existing {
            is_new = false;
            let stored = self.decode_pairwise_remote_peer(&blind_index, &ciphertext, generation)?;
            if record.generation() < stored.generation()
                || record.remote_generation() < stored.remote_generation()
            {
                return Err(StorageError::PairwiseRouteDowngrade);
            }
            if record.remote_generation() == stored.remote_generation()
                && (record.remote_transport_peer() != stored.remote_transport_peer()
                    || record.remote_pq_application_key() != stored.remote_pq_application_key()
                    || record.remote_address() != stored.remote_address())
            {
                return Err(StorageError::PairwiseRouteDowngrade);
            }
        }
        if is_new {
            let count: i64 =
                transaction.query_row("SELECT COUNT(*) FROM pairwise_remote_peers", [], |row| {
                    row.get(0)
                })?;
            if usize::try_from(count).unwrap_or(usize::MAX) >= MAX_PAIRWISE_REMOTE_PEERS {
                return Err(StorageError::PairwiseRouteFull);
            }
        }

        let ciphertext = encrypt_bytes(
            &self.subkeys.derive(Purpose::Identity),
            &bytes,
            &self.pairwise_remote_peer_aad(record.generation()),
        )?;
        transaction.execute(
            "INSERT INTO pairwise_remote_peers (blind_index, ciphertext, generation, encrypted_updated_at)
             VALUES (?1, ?2, ?3, ?4)
             ON CONFLICT(blind_index) DO UPDATE SET
                 ciphertext = excluded.ciphertext,
                 generation = excluded.generation,
                 encrypted_updated_at = excluded.encrypted_updated_at",
            params![
                blind_index,
                ciphertext,
                record.generation().min(i64::MAX as u64) as i64,
                encrypted_updated_at,
            ],
        )?;
        transaction.commit()?;
        Ok(())
    }

    pub fn pairwise_remote_peer(
        &self,
        id: &PairwiseRelationshipId,
        now: u64,
    ) -> Result<Option<PairwiseRemotePeerRecord>, StorageError> {
        let blind_index = self.pairwise_remote_peer_blind_index(id);
        let row: Option<(Vec<u8>, i64)> = self
            .conn
            .query_row(
                "SELECT ciphertext, generation FROM pairwise_remote_peers WHERE blind_index = ?1",
                params![blind_index],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )
            .optional()?;
        match row {
            None => Ok(None),
            Some((ciphertext, generation)) => {
                let record =
                    self.decode_pairwise_remote_peer(&blind_index, &ciphertext, generation)?;
                if record.relationship_id() != id {
                    return Err(StorageError::PairwiseRouteIntegrity(
                        "pairwise remote peer is bound to another relationship".to_owned(),
                    ));
                }
                let credential = self.pairwise_route_credential(id)?;
                record.validate_with_identity(&credential, now)?;
                Ok(Some(record))
            }
        }
    }

    pub fn pairwise_remote_peers(
        &self,
        now: u64,
    ) -> Result<Vec<PairwiseRemotePeerRecord>, StorageError> {
        let mut statement = self.conn.prepare(
            "SELECT blind_index, ciphertext, generation, encrypted_updated_at FROM pairwise_remote_peers
             ORDER BY blind_index",
        )?;
        let rows = statement.query_map([], |row| {
            Ok((
                row.get::<_, Vec<u8>>(0)?,
                row.get::<_, Vec<u8>>(1)?,
                row.get::<_, i64>(2)?,
                row.get::<_, Vec<u8>>(3)?,
            ))
        })?;
        let mut records = Vec::new();
        for row in rows {
            let (blind_index, ciphertext, generation, encrypted_updated_at) = row?;
            let record = self.decode_pairwise_remote_peer(&blind_index, &ciphertext, generation)?;
            let credential = self.pairwise_route_credential(record.relationship_id())?;
            record.validate_with_identity(&credential, now)?;
            let time = self.open_update_time(contact_metadata::REMOTE_PEER_TIME, &blind_index, &encrypted_updated_at)?;
            records.push((time, blind_index, record));
        }
        records.sort_by(|a, b| a.0.cmp(&b.0).then_with(|| a.1.cmp(&b.1)));
        Ok(records.into_iter().map(|(_, _, record)| record).collect())
    }

    /// Find the active local relationship binding for one remote pairwise
    /// transport identity. Ambiguous aliases fail closed; callers must never
    /// guess which contact owns a transport peer.
    pub fn select_active_pairwise_remote_peer_by_transport(
        &self,
        transport: &PeerId,
        now: u64,
    ) -> Result<Option<PairwiseRemotePeerRecord>, StorageError> {
        let mut matches = Vec::new();
        for record in self.pairwise_remote_peers(now)? {
            if record.remote_transport_peer() != *transport {
                continue;
            }
            let credential = self.pairwise_route_credential(record.relationship_id())?;
            if credential.state() != PairwiseIdentityState::Active {
                continue;
            }
            credential.validate_active_at(now)?;
            let Some(route) = self.pairwise_route(record.relationship_id(), now)? else {
                continue;
            };
            if route.state() != PairwiseRouteState::Active
                || route.pairwise_peer() != credential.pairwise_peer()
            {
                continue;
            }
            matches.push(record);
        }
        match matches.len() {
            0 => Ok(None),
            1 => Ok(matches.pop()),
            _ => Err(StorageError::PairwiseAmbiguous),
        }
    }

    pub fn delete_pairwise_remote_peer(
        &self,
        id: &PairwiseRelationshipId,
    ) -> Result<(), StorageError> {
        let blind_index = self.pairwise_remote_peer_blind_index(id);
        self.conn.execute(
            "DELETE FROM pairwise_remote_peers WHERE blind_index = ?1",
            params![blind_index],
        )?;
        Ok(())
    }

    /// Persist one opaque message envelope. The caller supplies only bytes it
    /// has already authenticated at the application layer; this method stores
    /// them as XChaCha20-Poly1305 ciphertext with blind indexes for lookup.
    /// No plaintext message bytes reach SQLite, WAL, or SHM files.
    pub fn store_message(
        &self,
        conversation_id: &[u8; 16],
        message_id: &[u8; 16],
        envelope: &[u8],
    ) -> Result<(), StorageError> {
        if envelope.is_empty() || envelope.len() > MAX_STORED_MESSAGE_BYTES {
            return Err(StorageError::InvalidProfile(
                "message envelope length is outside safe bounds".to_owned(),
            ));
        }
        let ciphertext = encrypt_bytes(
            &self.subkeys.derive(Purpose::Db),
            envelope,
            &message_aad(&self.profile_id, conversation_id),
        )?;
        let message_bi = self.subkeys.blind_index(&index_input(MESSAGE_ID_INDEX, conversation_id, message_id));
        let conversation_bi = self.subkeys.blind_index(&index_input(CONVERSATION_INDEX, conversation_id, &[]));
        let encrypted_time = metadata::seal_time(
            &self.subkeys.derive(Purpose::Db), &self.profile_id, metadata::MESSAGE_TIME,
            &message_bi, Some(&conversation_bi), now_seconds()?,
        )?;
        let record_auth = record_integrity::seal_record(&self.subkeys.derive(Purpose::Db), &self.profile_id,
            &message_bi, &conversation_bi, &ciphertext, &encrypted_time)?;
        self.conn.execute(
            "INSERT INTO messages (message_bi, conversation_bi, ciphertext, encrypted_inserted_at, record_auth)
             VALUES (?1, ?2, ?3, ?4, ?5)
             ON CONFLICT(message_bi) DO NOTHING",
            params![message_bi.to_vec(), conversation_bi.to_vec(), ciphertext, encrypted_time, record_auth],
        )?;
        Ok(())
    }

    /// Load opaque message envelopes for one conversation. Decryption uses the
    /// same profile-bound AAD as `store_message`; a wrong vault cannot read them.
    pub fn messages_for_conversation(
        &self,
        conversation_id: &[u8; 16],
    ) -> Result<Vec<Vec<u8>>, StorageError> {
        let conversation_bi = self.subkeys.blind_index(&index_input(CONVERSATION_INDEX, conversation_id, &[]));
        let key = self.subkeys.derive(Purpose::Db);
        let mut statement = self.conn.prepare(
            "SELECT message_bi, ciphertext, encrypted_inserted_at, record_auth FROM messages WHERE conversation_bi = ?1 ORDER BY rowid",
        )?;
        let rows = statement.query_map(params![conversation_bi.to_vec()], |row| {
            Ok((row.get::<_, Vec<u8>>(0)?, row.get::<_, Vec<u8>>(1)?, row.get::<_, Vec<u8>>(2)?, row.get::<_, Vec<u8>>(3)?))
        })?;
        let mut messages = Vec::new();
        for row in rows {
            let (id, ciphertext, encrypted_time, record_auth) = row?;
            let id = fixed::<32>(&id, "message blind index")?;
            record_integrity::verify_record(&key, &self.profile_id, &id, &conversation_bi, &ciphertext, &encrypted_time, &record_auth)?;
            let timestamp = metadata::open_time(&key, &self.profile_id, metadata::MESSAGE_TIME,
                &id, Some(&conversation_bi), &encrypted_time)?;
            let plaintext = decrypt_bytes(&key, &ciphertext, &message_aad(&self.profile_id, conversation_id))?;
            messages.push((timestamp, plaintext.to_vec()));
        }
        // Stable sort preserves rowid order for equal timestamps.
        messages.sort_by_key(|(timestamp, _)| *timestamp);
        Ok(messages.into_iter().map(|(_, message)| message).collect())
    }

    /// Re-wrap the same master key with a fresh salt and the new password.
    /// No application data is re-encrypted.
    pub fn expires_at_unix(&self) -> Result<i64, StorageError> {
        self.verified_expiry()
    }

    pub fn has_duress_password(&self) -> Result<bool, StorageError> {
        let record = read_profile(&self.conn)?;
        Ok(record.duress_kdf_salt.is_some()
            && record.duress_kdf_params.is_some()
            && record.duress_wrapped_master.is_some())
    }

    /// Set or replace the local auto-delete expiry. `expires_at_unix == 0`
    /// disables auto-delete. Expiry is enforced on unlock; it is a local
    /// policy, not a secure-erasure guarantee.
    pub fn set_expires_at_unix(&self, expires_at_unix: i64) -> Result<(), StorageError> {
        if expires_at_unix < 0 {
            return Err(StorageError::InvalidProfile(
                "expires_at must be >= 0".to_owned(),
            ));
        }
        self.write_verified_expiry(expires_at_unix)
    }

    /// Configure or replace the duress password. Requires the current vault
    /// password. Entering the duress password during unlock wipes local vault
    /// data best-effort and returns [`StorageError::DuressTriggered`].
    pub fn set_duress_password(
        &self,
        current_password: &str,
        duress_password: &str,
    ) -> Result<(), StorageError> {
        if duress_password.is_empty() {
            return Err(StorageError::EmptyPassword);
        }
        let record = read_profile(&self.conn)?;
        let current_password = Zeroizing::new(current_password.to_owned());
        let old_kek = derive_kek(current_password.as_str(), &record.kdf_salt, record.params)
            .map_err(|_| StorageError::AuthenticationFailed)?;
        unwrap_key(
            &record.wrapped_master,
            &old_kek,
            &master_aad(&record.profile_id, &record.kdf_salt, record.params),
        )
        .map_err(|_| StorageError::AuthenticationFailed)?;
        // Reject if same as current vault password - we can't easily check
        // against current password here except by comparing, but we got it.
        if current_password.as_str() == duress_password {
            return Err(StorageError::InvalidProfile(
                "duress password must differ from vault password".to_owned(),
            ));
        }
        let duress_salt = fresh_salt()?;
        let duress_params = Argon2Params::RECOMMENDED;
        let duress_kek = derive_kek(duress_password, &duress_salt, duress_params)?;
        let duress_marker = Zeroizing::new(random_bytes::<KEY_LEN>()?);
        let duress_wrap = wrap_key(
            &duress_marker,
            &duress_kek,
            &tagged_aad(DURESS_AAD, &record.profile_id),
        )?;
        let mut duress_blob = Vec::with_capacity(1 + 12);
        duress_blob.push(ARGON2_ID_V1);
        duress_blob.extend_from_slice(&duress_params.to_bytes());
        self.conn.execute(
            "UPDATE profile SET duress_kdf_salt = ?1, duress_kdf_params = ?2, duress_wrapped_master = ?3 WHERE id = 1",
            params![duress_salt.to_vec(), duress_blob, duress_wrap],
        )?;
        Ok(())
    }

    pub fn clear_duress_password(&self, current_password: &str) -> Result<(), StorageError> {
        let record = read_profile(&self.conn)?;
        let current_password = Zeroizing::new(current_password.to_owned());
        let old_kek = derive_kek(current_password.as_str(), &record.kdf_salt, record.params)
            .map_err(|_| StorageError::AuthenticationFailed)?;
        unwrap_key(
            &record.wrapped_master,
            &old_kek,
            &master_aad(&record.profile_id, &record.kdf_salt, record.params),
        )
        .map_err(|_| StorageError::AuthenticationFailed)?;
        self.conn.execute(
            "UPDATE profile SET duress_kdf_salt = NULL, duress_kdf_params = NULL, duress_wrapped_master = NULL WHERE id = 1",
            [],
        )?;
        Ok(())
    }

    /// Best-effort wipe of all local vault data. Consumes the session.
    /// Not a secure-erasure guarantee on SSD/CoW/journaling/snapshot storage.
    pub fn destroy(self) -> Result<(), StorageError> {
        let dir = self.vault_dir.clone();
        drop(self.conn);
        best_effort_wipe_vault_dir(&dir)?;
        Ok(())
    }

    pub fn change_password(
        &mut self,
        current_password: &str,
        new_password: &str,
    ) -> Result<(), StorageError> {
        if new_password.is_empty() {
            return Err(StorageError::EmptyPassword);
        }
        let current_password = Zeroizing::new(current_password.to_owned());
        let new_password = Zeroizing::new(new_password.to_owned());
        let record = read_profile(&self.conn)?;
        let old_kek = derive_kek(current_password.as_str(), &record.kdf_salt, record.params)
            .map_err(|_| StorageError::AuthenticationFailed)?;
        let master = unwrap_key(
            &record.wrapped_master,
            &old_kek,
            &master_aad(&record.profile_id, &record.kdf_salt, record.params),
        )
        .map_err(|_| StorageError::AuthenticationFailed)?;

        // A password change is also an opportunity to upgrade weak vaults.
        // Never downgrade a vault that already uses stronger parameters.
        let new_params = if record.params.is_weaker_than(Argon2Params::RECOMMENDED) {
            Argon2Params::RECOMMENDED
        } else {
            record.params
        };
        let new_salt = fresh_salt()?;
        let new_kek = derive_kek(new_password.as_str(), &new_salt, new_params)?;
        let wrapped_master = wrap_key(
            &master,
            &new_kek,
            &master_aad(&record.profile_id, &new_salt, new_params),
        )?;
        let mut kdf_blob = vec![ARGON2_ID_V1];
        kdf_blob.extend_from_slice(&new_params.to_bytes());
        let mut old_kdf_blob = vec![ARGON2_ID_V1];
        old_kdf_blob.extend_from_slice(&record.params.to_bytes());

        // Guard the exact authenticated header so a concurrent password change
        // cannot be silently overwritten by this one.
        let transaction = self.conn.transaction()?;
        let changed = transaction.execute(
            "UPDATE profile SET kdf_salt = ?1, kdf_params = ?2, wrapped_master = ?3
             WHERE id = 1 AND kdf_salt = ?4 AND kdf_params = ?5 AND wrapped_master = ?6",
            params![
                new_salt.to_vec(),
                kdf_blob,
                wrapped_master,
                record.kdf_salt.to_vec(),
                old_kdf_blob,
                record.wrapped_master.clone(),
            ],
        )?;
        if changed != 1 {
            return Err(StorageError::RollbackDetected);
        }
        transaction.commit()?;
        self.params = new_params;
        Ok(())
    }
}
