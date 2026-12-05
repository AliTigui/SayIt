impl Session {
    /// Read the authenticated, encrypted local profile name after unlock.
    pub fn display_name(&self) -> Result<String, StorageError> {
        let ciphertext: Vec<u8> =
            self.conn
                .query_row("SELECT username FROM profile WHERE id = 1", [], |row| {
                    row.get(0)
                })?;
        let plaintext = decrypt_bytes(
            &self.subkeys.derive(Purpose::Db),
            &ciphertext,
            &tagged_aad(USERNAME_AAD, &self.profile_id),
        )?;
        String::from_utf8(plaintext.to_vec())
            .map_err(|_| StorageError::InvalidProfile("invalid profile name encoding".to_owned()))
    }

    pub fn identity(&self) -> &Identity {
        &self.identity
    }

    pub fn kdf_params(&self) -> Argon2Params {
        self.params
    }

    pub fn profile_id_hex(&self) -> String {
        self.profile_id
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect()
    }

    /// Open an independent connection to the same vault with the same derived
    /// subkeys. Callers can keep one session for attachments while giving the
    /// chat controller a separate session for the durable control log.
    pub fn try_clone(&self) -> Result<Self, StorageError> {
        Ok(Self {
            conn: open_connection(&self.vault_dir.join(DATABASE_NAME))?,
            subkeys: self.subkeys.clone(),
            profile_id: self.profile_id,
            identity: self.identity.clone(),
            params: self.params,
            attachment_dir: self.attachment_dir.clone(),
            vault_dir: self.vault_dir.clone(),
            mls_key_version: self.mls_key_version,
        })
    }

    /// Store a setting. The key is stored only as an HMAC blind index and the
    /// value only as authenticated ciphertext.
    pub fn set_setting(&self, key: &str, value: &str) -> Result<(), StorageError> {
        if key.is_empty() {
            return Err(StorageError::InvalidProfile("empty setting key".to_owned()));
        }
        let blind_index = self.subkeys.blind_index(key.as_bytes()).to_vec();
        let ciphertext = encrypt_bytes(
            &self.subkeys.derive(Purpose::Db),
            value.as_bytes(),
            &tagged_aad(SETTING_AAD, &self.profile_id),
        )?;
        self.conn.execute(
            "INSERT INTO settings (blind_index, ciphertext) VALUES (?1, ?2)
             ON CONFLICT(blind_index) DO UPDATE SET ciphertext = excluded.ciphertext",
            params![blind_index, ciphertext],
        )?;
        Ok(())
    }

    pub fn get_setting(&self, key: &str) -> Result<Option<String>, StorageError> {
        let blind_index = self.subkeys.blind_index(key.as_bytes()).to_vec();
        let ciphertext: Option<Vec<u8>> = self
            .conn
            .query_row(
                "SELECT ciphertext FROM settings WHERE blind_index = ?1",
                params![blind_index],
                |row| row.get(0),
            )
            .optional()?;
        match ciphertext {
            None => Ok(None),
            Some(ciphertext) => {
                let plaintext = decrypt_bytes(
                    &self.subkeys.derive(Purpose::Db),
                    &ciphertext,
                    &tagged_aad(SETTING_AAD, &self.profile_id),
                )?;
                String::from_utf8(plaintext.to_vec())
                    .map(Some)
                    .map_err(|_| StorageError::InvalidProfile("setting is not UTF-8".to_owned()))
            }
        }
    }

    fn trusted_contact_blind_index(&self, peer: &PeerId) -> Vec<u8> {
        let mut input = TRUSTED_CONTACT_INDEX.to_vec();
        input.extend_from_slice(&peer.to_bytes());
        self.subkeys.blind_index(&input).to_vec()
    }

    fn trusted_contact_aad(&self) -> Vec<u8> {
        tagged_aad(TRUSTED_CONTACT_AAD, &self.profile_id)
    }

    /// Persist a public-only trusted-contact record. The record is encrypted
    /// with a profile-bound AAD and looked up by a PeerId blind index; a row
    /// relocated to a different blind index fails closed on read.
    pub fn store_trusted_contact(&self, record: &TrustedContactRecord) -> Result<(), StorageError> {
        let bytes = record.to_bytes()?;
        if bytes.len() > MAX_TRUSTED_CONTACT_RECORD_BYTES {
            return Err(StorageError::TrustedContactIntegrity(
                "record exceeds storage bound".to_owned(),
            ));
        }
        let peer = record.peer();
        let blind_index = self.trusted_contact_blind_index(&peer);
        let exists: bool = self.conn.query_row(
            "SELECT EXISTS(SELECT 1 FROM trusted_contacts WHERE blind_index = ?1)",
            params![blind_index],
            |row| row.get::<_, i64>(0).map(|value| value != 0),
        )?;
        if !exists {
            let count: i64 =
                self.conn
                    .query_row("SELECT COUNT(*) FROM trusted_contacts", [], |row| {
                        row.get(0)
                    })?;
            if usize::try_from(count).unwrap_or(usize::MAX) >= MAX_TRUSTED_CONTACTS {
                return Err(StorageError::TrustedContactFull);
            }
        }
        let ciphertext = encrypt_bytes(
            &self.subkeys.derive(Purpose::Db),
            &bytes,
            &self.trusted_contact_aad(),
        )?;
        let encrypted_updated_at =
            self.seal_update_time(contact_metadata::TRUST_TIME, &blind_index, now_seconds()?)?;
        self.conn.execute(
            "INSERT INTO trusted_contacts (blind_index, ciphertext, encrypted_updated_at)
             VALUES (?1, ?2, ?3)
             ON CONFLICT(blind_index) DO UPDATE SET
                 ciphertext = excluded.ciphertext,
                 encrypted_updated_at = excluded.encrypted_updated_at",
            params![blind_index, ciphertext, encrypted_updated_at],
        )?;
        Ok(())
    }

    /// Read one trusted-contact record. Any damaged, misbound, or malformed
    /// record is an integrity failure; it is never treated as unverified data.
    pub fn trusted_contact(
        &self,
        peer: &PeerId,
    ) -> Result<Option<TrustedContactRecord>, StorageError> {
        let blind_index = self.trusted_contact_blind_index(peer);
        let row: Option<(Vec<u8>, Vec<u8>)> = self
            .conn
            .query_row(
                "SELECT ciphertext, encrypted_updated_at FROM trusted_contacts WHERE blind_index = ?1",
                params![blind_index],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )
            .optional()?;
        match row {
            None => Ok(None),
            Some((ciphertext, time)) => {
                self.open_update_time(contact_metadata::TRUST_TIME, &blind_index, &time)?;
                let plaintext = decrypt_bytes(
                    &self.subkeys.derive(Purpose::Db),
                    &ciphertext,
                    &self.trusted_contact_aad(),
                )?;
                let record = TrustedContactRecord::from_bytes(&plaintext)
                    .map_err(|error| StorageError::TrustedContactIntegrity(error.to_string()))?;
                if record.peer() != *peer {
                    return Err(StorageError::TrustedContactIntegrity(
                        "record is bound to another PeerId".to_owned(),
                    ));
                }
                Ok(Some(record))
            }
        }
    }

    /// Read all locally stored contact records, in last-update order.
    pub fn trusted_contacts(&self) -> Result<Vec<TrustedContactRecord>, StorageError> {
        let mut statement = self.conn.prepare(
            "SELECT blind_index, ciphertext, encrypted_updated_at FROM trusted_contacts ORDER BY blind_index",
        )?;
        let rows = statement.query_map([], |row| {
            Ok((
                row.get::<_, Vec<u8>>(0)?,
                row.get::<_, Vec<u8>>(1)?,
                row.get::<_, Vec<u8>>(2)?,
            ))
        })?;
        let mut records = Vec::new();
        for row in rows {
            let (blind_index, ciphertext, encrypted_updated_at) = row?;
            let plaintext = decrypt_bytes(
                &self.subkeys.derive(Purpose::Db),
                &ciphertext,
                &tagged_aad(TRUSTED_CONTACT_AAD, &self.profile_id),
            )?;
            let record = TrustedContactRecord::from_bytes(&plaintext)
                .map_err(|error| StorageError::TrustedContactIntegrity(error.to_string()))?;
            let expected_index = self.trusted_contact_blind_index(&record.peer());
            if blind_index != expected_index {
                return Err(StorageError::TrustedContactIntegrity(
                    "record is bound to another blind index".to_owned(),
                ));
            }
            // Re-binding to the exact peer AAD is checked separately on the
            // single-record path; here the blind index already binds the peer.
            let time = self.open_update_time(
                contact_metadata::TRUST_TIME,
                &blind_index,
                &encrypted_updated_at,
            )?;
            records.push((time, blind_index, record));
        }
        records.sort_by(|a, b| a.0.cmp(&b.0).then_with(|| a.1.cmp(&b.1)));
        Ok(records.into_iter().map(|(_, _, record)| record).collect())
    }

    fn contact_route_blind_index(&self, peer: &PeerId) -> Vec<u8> {
        let mut input = ONION_ROUTE_INDEX.to_vec();
        input.extend_from_slice(&peer.to_bytes());
        self.subkeys.blind_index(&input).to_vec()
    }

    fn contact_route_aad(&self) -> Vec<u8> {
        tagged_aad(ONION_ROUTE_AAD, &self.profile_id)
    }

    /// Persist encrypted routing state for one contact. This method never
    /// reads, writes, or changes a trusted-contact record.
    pub fn store_contact_onion_route(&self, route: &ContactOnionRoute) -> Result<(), StorageError> {
        let bytes = route
            .to_bytes()
            .map_err(|error| StorageError::TrustedContactIntegrity(error.to_string()))?;
        if bytes.len() > MAX_CONTACT_ONION_ROUTE_BYTES {
            return Err(StorageError::TrustedContactIntegrity(
                "contact route exceeds storage bound".to_owned(),
            ));
        }
        let blind_index = self.contact_route_blind_index(&route.peer());
        let exists: bool = self.conn.query_row(
            "SELECT EXISTS(SELECT 1 FROM contact_onion_routes WHERE blind_index = ?1)",
            params![blind_index],
            |row| row.get::<_, i64>(0).map(|value| value != 0),
        )?;
        if !exists {
            let count: i64 =
                self.conn
                    .query_row("SELECT COUNT(*) FROM contact_onion_routes", [], |row| {
                        row.get(0)
                    })?;
            if usize::try_from(count).unwrap_or(usize::MAX) >= MAX_TRUSTED_CONTACTS {
                return Err(StorageError::TrustedContactFull);
            }
        }
        let ciphertext = encrypt_bytes(
            &self.subkeys.derive(Purpose::Db),
            &bytes,
            &self.contact_route_aad(),
        )?;
        let encrypted_updated_at = self.seal_update_time(
            contact_metadata::CONTACT_ROUTE_TIME,
            &blind_index,
            now_seconds()?,
        )?;
        self.conn.execute(
            "INSERT INTO contact_onion_routes
                (blind_index, ciphertext, state, generation, encrypted_updated_at)
             VALUES (?1, ?2, ?3, ?4, ?5)
             ON CONFLICT(blind_index) DO UPDATE SET
                ciphertext = excluded.ciphertext,
                state = excluded.state,
                generation = excluded.generation,
                encrypted_updated_at = excluded.encrypted_updated_at",
            params![
                blind_index,
                ciphertext,
                route.state() as u8,
                route.generation().min(i64::MAX as u64) as i64,
                encrypted_updated_at,
            ],
        )?;
        Ok(())
    }

    /// Read encrypted routing state for one contact. Damaged or relocated
    /// records fail closed; no route is inferred from connection events.
    pub fn contact_onion_route(
        &self,
        peer: &PeerId,
    ) -> Result<Option<ContactOnionRoute>, StorageError> {
        let blind_index = self.contact_route_blind_index(peer);
        let row: Option<(Vec<u8>, i64, i64)> = self
            .conn
            .query_row(
                "SELECT ciphertext, state, generation FROM contact_onion_routes
                 WHERE blind_index = ?1",
                params![blind_index],
                |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
            )
            .optional()?;
        let Some((ciphertext, state, generation)) = row else {
            return Ok(None);
        };
        let plaintext = decrypt_bytes(
            &self.subkeys.derive(Purpose::Db),
            &ciphertext,
            &self.contact_route_aad(),
        )?;
        let route = ContactOnionRoute::from_bytes(&plaintext)
            .map_err(|error| StorageError::TrustedContactIntegrity(error.to_string()))?;
        if route.peer() != *peer
            || i64::from(route.state() as u8) != state
            || route.generation().min(i64::MAX as u64) as i64 != generation
        {
            return Err(StorageError::TrustedContactIntegrity(
                "contact route is bound to another peer, state, or generation".to_owned(),
            ));
        }
        Ok(Some(route))
    }

    /// Read all encrypted contact routes, in last-update order.
    pub fn contact_onion_routes(&self) -> Result<Vec<ContactOnionRoute>, StorageError> {
        let mut statement = self.conn.prepare(
            "SELECT blind_index, ciphertext, state, generation, encrypted_updated_at FROM contact_onion_routes
             ORDER BY blind_index",
        )?;
        let rows = statement.query_map([], |row| {
            Ok((
                row.get::<_, Vec<u8>>(0)?,
                row.get::<_, Vec<u8>>(1)?,
                row.get::<_, i64>(2)?,
                row.get::<_, i64>(3)?,
                row.get::<_, Vec<u8>>(4)?,
            ))
        })?;
        let mut routes = Vec::new();
        for row in rows {
            let (blind_index, ciphertext, state, generation, encrypted_updated_at) = row?;
            let plaintext = decrypt_bytes(
                &self.subkeys.derive(Purpose::Db),
                &ciphertext,
                &self.contact_route_aad(),
            )?;
            let route = ContactOnionRoute::from_bytes(&plaintext)
                .map_err(|error| StorageError::TrustedContactIntegrity(error.to_string()))?;
            let expected_index = self.contact_route_blind_index(&route.peer());
            if blind_index != expected_index
                || i64::from(route.state() as u8) != state
                || route.generation().min(i64::MAX as u64) as i64 != generation
            {
                return Err(StorageError::TrustedContactIntegrity(
                    "contact route is bound to another blind index, state, or generation"
                        .to_owned(),
                ));
            }
            let time = self.open_update_time(
                contact_metadata::CONTACT_ROUTE_TIME,
                &blind_index,
                &encrypted_updated_at,
            )?;
            routes.push((time, blind_index, route));
        }
        routes.sort_by(|a, b| a.0.cmp(&b.0).then_with(|| a.1.cmp(&b.1)));
        Ok(routes.into_iter().map(|(_, _, record)| record).collect())
    }

    /// Persist the single explicit local rotation state.
    pub fn store_local_onion_rotation(
        &self,
        rotation: &LocalOnionRotation,
    ) -> Result<(), StorageError> {
        let bytes = rotation
            .to_bytes()
            .map_err(|error| StorageError::TrustedContactIntegrity(error.to_string()))?;
        if bytes.len() > MAX_LOCAL_ONION_ROTATION_BYTES {
            return Err(StorageError::TrustedContactIntegrity(
                "local onion rotation exceeds storage bound".to_owned(),
            ));
        }
        let ciphertext = encrypt_bytes(
            &self.subkeys.derive(Purpose::Db),
            &bytes,
            &tagged_aad(LOCAL_ONION_ROTATION_AAD, &self.profile_id),
        )?;
        self.conn.execute(
            "INSERT INTO local_onion_rotation (id, ciphertext, state, generation)
             VALUES (1, ?1, ?2, ?3)
             ON CONFLICT(id) DO UPDATE SET
                ciphertext = excluded.ciphertext,
                state = excluded.state,
                generation = excluded.generation",
            params![
                ciphertext,
                rotation.state() as u8,
                rotation.generation().min(i64::MAX as u64) as i64,
            ],
        )?;
        Ok(())
    }

    /// Read the single explicit local rotation state, if one was recorded.
    pub fn local_onion_rotation(&self) -> Result<Option<LocalOnionRotation>, StorageError> {
        let row: Option<(Vec<u8>, i64, i64)> = self
            .conn
            .query_row(
                "SELECT ciphertext, state, generation FROM local_onion_rotation WHERE id = 1",
                [],
                |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
            )
            .optional()?;
        let Some((ciphertext, state, generation)) = row else {
            return Ok(None);
        };
        let plaintext = decrypt_bytes(
            &self.subkeys.derive(Purpose::Db),
            &ciphertext,
            &tagged_aad(LOCAL_ONION_ROTATION_AAD, &self.profile_id),
        )?;
        let rotation = LocalOnionRotation::from_bytes(&plaintext)
            .map_err(|error| StorageError::TrustedContactIntegrity(error.to_string()))?;
        if i64::from(rotation.state() as u8) != state
            || rotation.generation().min(i64::MAX as u64) as i64 != generation
        {
            return Err(StorageError::TrustedContactIntegrity(
                "local onion rotation is bound to another state or generation".to_owned(),
            ));
        }
        Ok(Some(rotation))
    }

    // The encrypted singleton is intentionally mandatory. A missing marker row
    // is an integrity failure, never permission to revert to a global route.
    fn enrollment_index(&self, domain: &[u8], value: &[u8]) -> [u8; 32] {
        let mut input = domain.to_vec();
        input.extend_from_slice(value);
        self.subkeys.blind_index(&input)
    }

    fn enrollment_peer_index(&self, peer: &PeerId) -> [u8; 32] {
        self.enrollment_index(
            b"p2p-messenger/pairwise-enrollment-peer/v1",
            &peer.to_bytes(),
        )
    }

    fn retired_relationship_index(&self, id: &PairwiseRelationshipId) -> [u8; 32] {
        self.enrollment_index(b"p2p-messenger/pairwise-retired-id/v1", id.as_bytes())
    }

    fn enrollment_aad(&self) -> Vec<u8> {
        tagged_aad(
            b"p2p-messenger/pairwise-enrollment-ledger/v1",
            &self.profile_id,
        )
    }

    fn read_enrollment(&self) -> Result<std::collections::BTreeSet<[u8; 32]>, StorageError> {
        let ciphertext: Vec<u8> = self.conn.query_row(
            "SELECT ledger FROM pairwise_enrollment WHERE id=1 AND length(ledger) BETWEEN 40 AND 262184",
            [], |row| row.get(0),
        )?;
        let plaintext = decrypt_bytes(
            &self.subkeys.derive(Purpose::Identity),
            &ciphertext,
            &self.enrollment_aad(),
        )?;
        if plaintext.len() % 32 != 0 || plaintext.len() > 8192 * 32 {
            return Err(StorageError::PairwiseIdentityIntegrity(
                "invalid enrollment ledger".to_owned(),
            ));
        }
        let mut markers = std::collections::BTreeSet::new();
        for chunk in plaintext.as_chunks::<32>().0 {
            if !markers.insert(fixed::<32>(chunk, "enrollment marker")?) {
                return Err(StorageError::PairwiseIdentityIntegrity(
                    "duplicate enrollment marker".to_owned(),
                ));
            }
        }
        Ok(markers)
    }

    fn seal_enrollment(
        &self,
        markers: &std::collections::BTreeSet<[u8; 32]>,
    ) -> Result<Vec<u8>, StorageError> {
        if markers.len() > 8192 {
            return Err(StorageError::PairwiseIdentityFull);
        }
        let mut plaintext = Vec::with_capacity(markers.len() * 32);
        for marker in markers {
            plaintext.extend_from_slice(marker);
        }
        Ok(encrypt_bytes(
            &self.subkeys.derive(Purpose::Identity),
            &plaintext,
            &self.enrollment_aad(),
        )?)
    }

    fn update_enrollment(
        &self,
        tx: &rusqlite::Transaction<'_>,
        markers: &std::collections::BTreeSet<[u8; 32]>,
    ) -> Result<(), StorageError> {
        if tx.execute(
            "UPDATE pairwise_enrollment SET ledger=?1 WHERE id=1",
            params![self.seal_enrollment(markers)?],
        )? != 1
        {
            return Err(StorageError::AuthenticationFailed);
        }
        Ok(())
    }

    /// V16 migration must run only on an authenticated session. Seed the
    /// independent ledger from every existing credential, including revoked ones.
    fn migrate_pairwise_enrollment(&self) -> Result<(), StorageError> {
        let tx = self.conn.unchecked_transaction()?;
        let version: i64 =
            tx.query_row("SELECT MAX(version) FROM migrations", [], |row| row.get(0))?;
        if (16..=17).contains(&version) {
            // Validate the ledger before migration. The full V17 list read
            // (including encrypted times) runs after the metadata migration.
            let markers = self.read_enrollment()?;
            {
                let mut stmt = tx.prepare(
                    "SELECT blind_index, ciphertext, state, generation FROM pairwise_identities",
                )?;
                let mut rows = stmt.query([])?;
                while let Some(row) = rows.next()? {
                    let index: Vec<u8> = row.get(0)?;
                    let ciphertext: Vec<u8> = row.get(1)?;
                    let record = self.decode_pairwise_identity(
                        &index,
                        &ciphertext,
                        row.get(2)?,
                        row.get(3)?,
                    )?;
                    if markers.contains(&self.retired_relationship_index(record.relationship_id()))
                        || !markers.contains(&self.enrollment_peer_index(&record.peer()))
                    {
                        return Err(StorageError::PairwiseIdentityIntegrity(
                            "credential conflicts with enrollment ledger".to_owned(),
                        ));
                    }
                }
            }
            tx.commit()?;
            return Ok(());
        }
        if version != 15 {
            return Err(StorageError::InvalidProfile(
                "unsupported enrollment migration version".to_owned(),
            ));
        }
        let mut markers = std::collections::BTreeSet::new();
        {
            let mut statement = tx.prepare(
                "SELECT blind_index,ciphertext,state,generation FROM pairwise_identities",
            )?;
            let mut rows = statement.query([])?;
            while let Some(row) = rows.next()? {
                let index: Vec<u8> = row.get(0)?;
                let ciphertext: Vec<u8> = row.get(1)?;
                let record =
                    self.decode_pairwise_identity(&index, &ciphertext, row.get(2)?, row.get(3)?)?;
                markers.insert(self.enrollment_peer_index(&record.peer()));
            }
        }
        tx.execute_batch("CREATE TABLE pairwise_enrollment (
            id INTEGER PRIMARY KEY CHECK (id=1),
            ledger BLOB NOT NULL CHECK(typeof(ledger)='blob' AND length(ledger) BETWEEN 40 AND 262184)
        );")?;
        tx.execute(
            "INSERT INTO pairwise_enrollment(id,ledger) VALUES(1,?1)",
            params![self.seal_enrollment(&markers)?],
        )?;
        tx.execute(
            "INSERT INTO migrations(version,applied_at) VALUES(16,0)",
            [],
        )?;
        tx.commit()?;
        Ok(())
    }

    /// Persistent enrollment survives credential removal. If a credential is
    /// present but a replayed ledger omits it, do not silently downgrade.
    pub fn pairwise_enrolled(&self, peer: &PeerId) -> Result<bool, StorageError> {
        let markers = self.read_enrollment()?;
        if markers.contains(&self.enrollment_peer_index(peer)) {
            return Ok(true);
        }
        if self
            .pairwise_identities()?
            .iter()
            .any(|record| record.peer() == *peer)
        {
            return Err(StorageError::PairwiseIdentityIntegrity(
                "credential missing from enrollment ledger".to_owned(),
            ));
        }
        Ok(false)
    }

    fn pairwise_identity_blind_index(&self, id: &PairwiseRelationshipId) -> Vec<u8> {
        let mut input = PAIRWISE_IDENTITY_INDEX.to_vec();
        input.extend_from_slice(id.as_bytes());
        self.subkeys.blind_index(&input).to_vec()
    }

    fn pairwise_identity_aad(&self) -> Vec<u8> {
        tagged_aad(PAIRWISE_IDENTITY_AAD, &self.profile_id)
    }

    fn decode_pairwise_identity(
        &self,
        blind_index: &[u8],
        ciphertext: &[u8],
        state: i64,
        generation: i64,
    ) -> Result<PairwiseIdentityRecord, StorageError> {
        let plaintext = decrypt_bytes(
            &self.subkeys.derive(Purpose::Identity),
            ciphertext,
            &self.pairwise_identity_aad(),
        )?;
        let record = PairwiseIdentityRecord::from_bytes(&plaintext)
            .map_err(|error| StorageError::PairwiseIdentityIntegrity(error.to_string()))?;
        let expected_index = self.pairwise_identity_blind_index(record.relationship_id());
        if blind_index != expected_index
            || i64::from(record.state() as u8) != state
            || record.generation().min(i64::MAX as u64) as i64 != generation
        {
            return Err(StorageError::PairwiseIdentityIntegrity(
                "pairwise identity is bound to another blind index, state, or generation"
                    .to_owned(),
            ));
        }
        Ok(record)
    }

    /// Persist a private pairwise credential. The complete derived bundle is
    /// encrypted with the dedicated `Purpose::Identity` key and a distinct AAD;
    /// the blind index is also domain-separated from contact and route records.
    /// Storing an older generation or a same-generation state rollback fails
    /// closed.
    pub fn store_pairwise_identity(
        &self,
        record: &PairwiseIdentityRecord,
    ) -> Result<(), StorageError> {
        let bytes = record
            .to_bytes()
            .map_err(|error| StorageError::PairwiseIdentityIntegrity(error.to_string()))?;
        if bytes.len() > MAX_PAIRWISE_IDENTITY_RECORD_BYTES {
            return Err(StorageError::PairwiseIdentityIntegrity(
                "pairwise identity exceeds storage bound".to_owned(),
            ));
        }
        let blind_index = self.pairwise_identity_blind_index(record.relationship_id());
        let encrypted_updated_at = self.seal_update_time(
            contact_metadata::PAIRWISE_ID_TIME,
            &blind_index,
            now_seconds()?,
        )?;
        // Serialize read-check-write so two sessions cannot race a stale
        // generation or an illegal state transition past the downgrade guard.
        let transaction = self.conn.unchecked_transaction()?;
        let mut markers = self.read_enrollment()?;
        if markers.contains(&self.retired_relationship_index(record.relationship_id())) {
            return Err(StorageError::PairwiseIdentityDowngrade);
        }
        let existing: Option<(Vec<u8>, i64, i64)> = transaction
            .query_row(
                "SELECT ciphertext, state, generation FROM pairwise_identities
                 WHERE blind_index = ?1",
                params![blind_index],
                |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
            )
            .optional()?;

        let mut is_new = true;
        if let Some((ciphertext, state, generation)) = existing {
            is_new = false;
            let stored =
                self.decode_pairwise_identity(&blind_index, &ciphertext, state, generation)?;
            if !markers.contains(&self.enrollment_peer_index(&stored.peer())) {
                return Err(StorageError::PairwiseIdentityIntegrity(
                    "credential missing from enrollment ledger".to_owned(),
                ));
            }
            if record.peer() != stored.peer()
                || (stored.state() == PairwiseIdentityState::Revoked
                    && record.state() != PairwiseIdentityState::Revoked)
                || record.generation() < stored.generation()
                || (record.generation() == stored.generation()
                    && (record.state() as u8) < (stored.state() as u8))
            {
                return Err(StorageError::PairwiseIdentityDowngrade);
            }
        }
        if is_new {
            let count: i64 =
                transaction.query_row("SELECT COUNT(*) FROM pairwise_identities", [], |row| {
                    row.get(0)
                })?;
            if usize::try_from(count).unwrap_or(usize::MAX) >= MAX_PAIRWISE_IDENTITIES {
                return Err(StorageError::PairwiseIdentityFull);
            }
        }

        let ciphertext = encrypt_bytes(
            &self.subkeys.derive(Purpose::Identity),
            &bytes,
            &self.pairwise_identity_aad(),
        )?;
        transaction.execute(
            "INSERT INTO pairwise_identities (blind_index, ciphertext, state, generation, encrypted_updated_at)
             VALUES (?1, ?2, ?3, ?4, ?5)
             ON CONFLICT(blind_index) DO UPDATE SET
                 ciphertext = excluded.ciphertext,
                 state = excluded.state,
                 generation = excluded.generation,
                 encrypted_updated_at = excluded.encrypted_updated_at",
            params![
                blind_index,
                ciphertext,
                record.state() as u8,
                record.generation().min(i64::MAX as u64) as i64,
                encrypted_updated_at,
            ],
        )?;
        if markers.insert(self.enrollment_peer_index(&record.peer())) {
            self.update_enrollment(&transaction, &markers)?;
        }
        transaction.commit()?;
        Ok(())
    }

    /// Read one pairwise credential by its random relationship id. Damaged or
    /// relocated rows fail closed instead of becoming unverified credentials.
    pub fn pairwise_identity(
        &self,
        id: &PairwiseRelationshipId,
    ) -> Result<Option<PairwiseIdentityRecord>, StorageError> {
        let blind_index = self.pairwise_identity_blind_index(id);
        let row: Option<(Vec<u8>, i64, i64)> = self
            .conn
            .query_row(
                "SELECT ciphertext, state, generation FROM pairwise_identities
                 WHERE blind_index = ?1",
                params![blind_index],
                |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
            )
            .optional()?;
        match row {
            None => Ok(None),
            Some((ciphertext, state, generation)) => {
                let record =
                    self.decode_pairwise_identity(&blind_index, &ciphertext, state, generation)?;
                let markers = self.read_enrollment()?;
                if markers.contains(&self.retired_relationship_index(id))
                    || !markers.contains(&self.enrollment_peer_index(&record.peer()))
                    || record.relationship_id() != id
                {
                    return Err(StorageError::PairwiseIdentityIntegrity(
                        "pairwise identity is bound to another relationship".to_owned(),
                    ));
                }
                Ok(Some(record))
            }
        }
    }

    /// Read all pairwise credentials in last-update order.
    pub fn pairwise_identities(&self) -> Result<Vec<PairwiseIdentityRecord>, StorageError> {
        let mut statement = self.conn.prepare(
            "SELECT blind_index, ciphertext, state, generation, encrypted_updated_at FROM pairwise_identities
             ORDER BY blind_index",
        )?;
        let rows = statement.query_map([], |row| {
            Ok((
                row.get::<_, Vec<u8>>(0)?,
                row.get::<_, Vec<u8>>(1)?,
                row.get::<_, i64>(2)?,
                row.get::<_, i64>(3)?,
                row.get::<_, Vec<u8>>(4)?,
            ))
        })?;
        let markers = self.read_enrollment()?;
        let mut records = Vec::new();
        for row in rows {
            let (blind_index, ciphertext, state, generation, encrypted_updated_at) = row?;
            let record =
                self.decode_pairwise_identity(&blind_index, &ciphertext, state, generation)?;
            if markers.contains(&self.retired_relationship_index(record.relationship_id()))
                || !markers.contains(&self.enrollment_peer_index(&record.peer()))
            {
                return Err(StorageError::PairwiseIdentityIntegrity(
                    "credential conflicts with enrollment ledger".to_owned(),
                ));
            }
            let time = self.open_update_time(
                contact_metadata::PAIRWISE_ID_TIME,
                &blind_index,
                &encrypted_updated_at,
            )?;
            records.push((time, blind_index, record));
        }
        records.sort_by(|a, b| a.0.cmp(&b.0).then_with(|| a.1.cmp(&b.1)));
        Ok(records.into_iter().map(|(_, _, record)| record).collect())
    }

    /// Find the active pairwise credential for one peer, if one exists. If a
    /// peer has multiple active generations, the highest generation wins;
    /// revoked or superseded records are never returned by this lookup.
    pub fn active_pairwise_identity(
        &self,
        peer: &PeerId,
    ) -> Result<Option<PairwiseIdentityRecord>, StorageError> {
        let mut candidates = self.pairwise_identities()?;
        candidates.retain(|record| {
            record.peer() == *peer && record.state() == p2p_identity::PairwiseIdentityState::Active
        });
        candidates.sort_by_key(PairwiseIdentityRecord::generation);
        Ok(candidates.pop())
    }

    /// Strict Phase 2 selector for one logical contact. Invalid active records
    /// and ambiguous matches fail closed instead of silently selecting a
    /// generation. The Phase 1 highest-generation helper above is unchanged.
    pub fn select_active_pairwise_identity(
        &self,
        peer: &PeerId,
        now: u64,
    ) -> Result<Option<PairwiseIdentityRecord>, StorageError> {
        self.select_active_pairwise_identity_by(now, |record| record.peer() == *peer)
    }

    /// Strict transport-to-logical translation input. The returned record keeps
    /// the relationship id, generation, logical peer, and pairwise transport
    /// peer so callers can apply existing trust/MLS/frame verification.
    pub fn select_active_pairwise_identity_by_transport(
        &self,
        transport: &PeerId,
        now: u64,
    ) -> Result<Option<PairwiseIdentityRecord>, StorageError> {
        self.select_active_pairwise_identity_by(now, |record| record.pairwise_peer() == *transport)
    }

    fn select_active_pairwise_identity_by<F>(
        &self,
        now: u64,
        predicate: F,
    ) -> Result<Option<PairwiseIdentityRecord>, StorageError>
    where
        F: Fn(&PairwiseIdentityRecord) -> bool,
    {
        let mut matches = Vec::new();
        for record in self.pairwise_identities()? {
            if !predicate(&record) || record.state() != PairwiseIdentityState::Active {
                continue;
            }
            record.validate_active_at(now)?;
            if record.pairwise_peer() == record.peer() {
                return Err(StorageError::PairwiseIdentityIntegrity(
                    "pairwise transport peer equals the logical contact".to_owned(),
                ));
            }
            matches.push(record);
        }
        match matches.len() {
            0 => Ok(None),
            1 => Ok(matches.pop()),
            _ => Err(StorageError::PairwiseAmbiguous),
        }
    }

    /// Remove only an authenticated revoked credential and its bindings.
    /// Persist both sticky enrollment and the retired relationship identifier
    /// atomically, so a deleted relationship cannot be reimported normally.
    pub fn delete_pairwise_identity(
        &self,
        id: &PairwiseRelationshipId,
    ) -> Result<(), StorageError> {
        let tx = self.conn.unchecked_transaction()?;
        let record = self.pairwise_identity(id)?.ok_or_else(|| {
            StorageError::PairwiseIdentityIntegrity("unknown relationship".to_owned())
        })?;
        if record.state() != PairwiseIdentityState::Revoked {
            return Err(StorageError::PairwiseIdentityDowngrade);
        }
        let mut markers = self.read_enrollment()?;
        markers.insert(self.enrollment_peer_index(&record.peer()));
        markers.insert(self.retired_relationship_index(id));
        self.update_enrollment(&tx, &markers)?;
        tx.execute(
            "DELETE FROM pairwise_remote_peers WHERE blind_index=?1",
            params![self.pairwise_remote_peer_blind_index(id)],
        )?;
        tx.execute(
            "DELETE FROM pairwise_routes WHERE blind_index=?1",
            params![self.pairwise_route_blind_index(id)],
        )?;
        if tx.execute(
            "DELETE FROM pairwise_identities WHERE blind_index=?1",
            params![self.pairwise_identity_blind_index(id)],
        )? != 1
        {
            return Err(StorageError::AuthenticationFailed);
        }
        tx.commit()?;
        Ok(())
    }

    fn pairwise_route_blind_index(&self, id: &PairwiseRelationshipId) -> Vec<u8> {
        let mut input = PAIRWISE_ROUTE_INDEX.to_vec();
        input.extend_from_slice(id.as_bytes());
        self.subkeys.blind_index(&input).to_vec()
    }

    fn pairwise_route_aad(&self, generation: u64, state: u8) -> Vec<u8> {
        let mut aad = tagged_aad(PAIRWISE_ROUTE_AAD, &self.profile_id);
        aad.extend_from_slice(&generation.to_le_bytes());
        aad.push(state);
        aad
    }

    fn decode_pairwise_route(
        &self,
        blind_index: &[u8],
        ciphertext: &[u8],
        state: i64,
        generation: i64,
    ) -> Result<PairwiseRouteRecord, StorageError> {
        let generation = u64::try_from(generation).map_err(|_| {
            StorageError::PairwiseRouteIntegrity("invalid pairwise route generation".to_owned())
        })?;
        let state = u8::try_from(state).map_err(|_| {
            StorageError::PairwiseRouteIntegrity("invalid pairwise route state".to_owned())
        })?;
        let plaintext = decrypt_bytes(
            &self.subkeys.derive(Purpose::Identity),
            ciphertext,
            &self.pairwise_route_aad(generation, state),
        )?;
        let record = PairwiseRouteRecord::from_bytes(&plaintext)
            .map_err(|error| StorageError::PairwiseRouteIntegrity(error.to_string()))?;
        if blind_index != self.pairwise_route_blind_index(record.relationship_id())
            || record.generation() != generation
            || record.state() as u8 != state
        {
            return Err(StorageError::PairwiseRouteIntegrity(
                "pairwise route is bound to another blind index, state, or generation".to_owned(),
            ));
        }
        Ok(record)
    }

    fn pairwise_route_credential(
        &self,
        id: &PairwiseRelationshipId,
    ) -> Result<PairwiseIdentityRecord, StorageError> {
        self.pairwise_identity(id)?.ok_or_else(|| {
            StorageError::PairwiseRouteIntegrity(
                "pairwise route has no matching relationship credential".to_owned(),
            )
        })
    }

    /// Persist one pairwise onion-route binding. The route must be signed by
    /// the active pairwise credential for the same relationship and generation.
    /// V7/V8/V9 domains are untouched; this uses a new blind-index/AAD domain
    /// with the existing `Purpose::Identity` key.
    pub fn store_pairwise_route(
        &self,
        route: &PairwiseRouteRecord,
        credential: &PairwiseIdentityRecord,
        now: u64,
    ) -> Result<(), StorageError> {
        credential.validate_active_at(now)?;
        route.validate_with_identity(credential, now)?;
        let bytes = route
            .to_bytes()
            .map_err(|error| StorageError::PairwiseRouteIntegrity(error.to_string()))?;
        if bytes.len() > MAX_PAIRWISE_ROUTE_RECORD_BYTES {
            return Err(StorageError::PairwiseRouteIntegrity(
                "pairwise route exceeds storage bound".to_owned(),
            ));
        }
        let blind_index = self.pairwise_route_blind_index(route.relationship_id());
        let encrypted_updated_at = self.seal_update_time(
            contact_metadata::PAIRWISE_ROUTE_TIME,
            &blind_index,
            now_seconds()?,
        )?;
        let transaction = self.conn.unchecked_transaction()?;
        let existing: Option<(Vec<u8>, i64, i64)> = transaction
            .query_row(
                "SELECT ciphertext, state, generation FROM pairwise_routes
                 WHERE blind_index = ?1",
                params![blind_index],
                |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
            )
            .optional()?;

        let mut is_new = true;
        if let Some((ciphertext, state, generation)) = existing {
            is_new = false;
            let stored =
                self.decode_pairwise_route(&blind_index, &ciphertext, state, generation)?;
            if route.generation() < stored.generation()
                || (route.generation() == stored.generation()
                    && (route.state() as u8) < (stored.state() as u8))
            {
                return Err(StorageError::PairwiseRouteDowngrade);
            }
        }
        if is_new {
            let count: i64 =
                transaction
                    .query_row("SELECT COUNT(*) FROM pairwise_routes", [], |row| row.get(0))?;
            if usize::try_from(count).unwrap_or(usize::MAX) >= MAX_PAIRWISE_ROUTES {
                return Err(StorageError::PairwiseRouteFull);
            }
        }

        let ciphertext = encrypt_bytes(
            &self.subkeys.derive(Purpose::Identity),
            &bytes,
            &self.pairwise_route_aad(route.generation(), route.state() as u8),
        )?;
        transaction.execute(
            "INSERT INTO pairwise_routes (blind_index, ciphertext, state, generation, encrypted_updated_at)
             VALUES (?1, ?2, ?3, ?4, ?5)
             ON CONFLICT(blind_index) DO UPDATE SET
                 ciphertext = excluded.ciphertext,
                 state = excluded.state,
                 generation = excluded.generation,
                 encrypted_updated_at = excluded.encrypted_updated_at",
            params![
                blind_index,
                ciphertext,
                route.state() as u8,
                route.generation().min(i64::MAX as u64) as i64,
                encrypted_updated_at,
            ],
        )?;
        transaction.commit()?;
        Ok(())
    }

    /// Read one pairwise route binding. Signature and credential checks fail
    /// closed; revoked routes can still be read but never returned by the
    /// active transport lookup below.
    pub fn pairwise_route(
        &self,
        id: &PairwiseRelationshipId,
        now: u64,
    ) -> Result<Option<PairwiseRouteRecord>, StorageError> {
        let blind_index = self.pairwise_route_blind_index(id);
        let row: Option<(Vec<u8>, i64, i64)> = self
            .conn
            .query_row(
                "SELECT ciphertext, state, generation FROM pairwise_routes WHERE blind_index = ?1",
                params![blind_index],
                |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
            )
            .optional()?;
        match row {
            None => Ok(None),
            Some((ciphertext, state, generation)) => {
                let route =
                    self.decode_pairwise_route(&blind_index, &ciphertext, state, generation)?;
                if route.relationship_id() != id {
                    return Err(StorageError::PairwiseRouteIntegrity(
                        "pairwise route is bound to another relationship".to_owned(),
                    ));
                }
                let credential = self.pairwise_route_credential(id)?;
                route.validate_with_identity(&credential, now)?;
                Ok(Some(route))
            }
        }
    }

    /// Read all pairwise route bindings in last-update order.
    pub fn pairwise_routes(&self, now: u64) -> Result<Vec<PairwiseRouteRecord>, StorageError> {
        let mut statement = self.conn.prepare(
            "SELECT blind_index, ciphertext, state, generation, encrypted_updated_at FROM pairwise_routes
             ORDER BY blind_index",
        )?;
        let rows = statement.query_map([], |row| {
            Ok((
                row.get::<_, Vec<u8>>(0)?,
                row.get::<_, Vec<u8>>(1)?,
                row.get::<_, i64>(2)?,
                row.get::<_, i64>(3)?,
                row.get::<_, Vec<u8>>(4)?,
            ))
        })?;
        let mut records = Vec::new();
        for row in rows {
            let (blind_index, ciphertext, state, generation, encrypted_updated_at) = row?;
            let route = self.decode_pairwise_route(&blind_index, &ciphertext, state, generation)?;
            let credential = self.pairwise_route_credential(route.relationship_id())?;
            route.validate_with_identity(&credential, now)?;
            let time = self.open_update_time(
                contact_metadata::PAIRWISE_ROUTE_TIME,
                &blind_index,
                &encrypted_updated_at,
            )?;
            records.push((time, blind_index, route));
        }
        records.sort_by(|a, b| a.0.cmp(&b.0).then_with(|| a.1.cmp(&b.1)));
        Ok(records.into_iter().map(|(_, _, record)| record).collect())
    }

    /// Strict transport-to-logical route lookup. An authenticated pairwise
    /// transport peer maps to exactly one active signed route or fails closed.
    pub fn active_pairwise_route_for_transport(
        &self,
        transport: &PeerId,
        now: u64,
    ) -> Result<Option<PairwiseRouteRecord>, StorageError> {
        let mut matches = Vec::new();
        for route in self.pairwise_routes(now)? {
            if route.pairwise_peer() != *transport || route.state() != PairwiseRouteState::Active {
                continue;
            }
            let credential = self.pairwise_route_credential(route.relationship_id())?;
            route.validate_active_with_identity(&credential, now)?;
            matches.push(route);
        }
        match matches.len() {
            0 => Ok(None),
            1 => Ok(matches.pop()),
            _ => Err(StorageError::PairwiseAmbiguous),
        }
    }

    /// Explicitly delete one pairwise route binding. No credential state is
    /// inferred from deletion.
    pub fn delete_pairwise_route(&self, id: &PairwiseRelationshipId) -> Result<(), StorageError> {
        let blind_index = self.pairwise_route_blind_index(id);
        self.conn.execute(
            "DELETE FROM pairwise_routes WHERE blind_index = ?1",
            params![blind_index],
        )?;
        Ok(())
    }

    fn pairwise_remote_peer_blind_index(&self, id: &PairwiseRelationshipId) -> Vec<u8> {
        let mut input = PAIRWISE_REMOTE_PEER_INDEX.to_vec();
        input.extend_from_slice(id.as_bytes());
        self.subkeys.blind_index(&input).to_vec()
    }

    fn pairwise_remote_peer_aad(&self, generation: u64) -> Vec<u8> {
        let mut aad = tagged_aad(PAIRWISE_REMOTE_PEER_AAD, &self.profile_id);
        aad.extend_from_slice(&generation.to_le_bytes());
        aad
    }
}
