# Phase 6 — Local storage metadata protection

Date: 2026-12-03. Task SEC-011 (P2). Status: partial IMPLEMENTED; SQL fixture TEST_PASSED; Rust integration and real vault extraction BLOCKED. Production release BLOCKED by earlier P0 findings and lack of compilation.

## Scope and threat model

A passive local attacker obtains a locked vault directory or SQL-readable database, WAL and attachment blobs, but not the password, master key, unlocked process or host administrator access during use. Existing payload encryption uses Argon2id password-derived KEK, random wrapped master key, HKDF-SHA256 per-purpose subkeys, XChaCha20-Poly1305 and HMAC-SHA256 blind indexes. The database is not full-file encrypted. This phase does not defend against live process compromise, snapshots predating migration or disk forensics beyond current file contents. An active disk attacker can delete records, replace whole vaults and alter unauthenticated legacy columns. No new broad rollback guarantee is established.

## Complete schema column classification (source V1–V13, candidate V14)

| Table | Encrypted fields | Clear or pseudonymous fields and residual leakage |
|---|---|---|
| profile | username, encrypted_identity, wrapped_master, optional duress_wrapped_master | id, profile_id, kdf_salt, kdf_params, subkey_salts, mls_key_version, duress_kdf_salt, duress_kdf_params, expires_at, created_at; public KDF parameters necessary for unlock; profile identifiers, expiry, duress configuration and creation date remain visible |
| settings | ciphertext | blind_index, rowid, count/size; equality across snapshots |
| messages | ciphertext; NEW encrypted_inserted_at | message_bi, conversation_bi, rowid; conversation equality, message counts, ordering proxy, length and access patterns |
| attachments | wrapped_key, encrypted_metadata; NEW encrypted_inserted_at | attachment_bi, rowid; also blob filename, ciphertext length, filesystem timestamps and count |
| control_log | ciphertext | sequence, record_bi, chain_hash; count and sequence retained for integrity protocol |
| control_state | none (chain integrity value) | id, sequence, chain; progress visible |
| mls_groups | ciphertext | group_bi, epoch, chain; epoch and group count visible |
| mls_state | ciphertext | group_bi, entity_bi, epoch, chain_hash; relationship, update and epoch structure visible |
| trusted_contacts | ciphertext | blind_index, state, updated_at; trust state and activity visible |
| contact_onion_routes | ciphertext | blind_index, state, generation, updated_at; route lifecycle visible |
| local_onion_rotation | ciphertext | id, state, generation, updated_at; rotation lifecycle visible |
| pairwise_identities | ciphertext | blind_index, state, generation, updated_at; enrollment and rotation lifecycle visible |
| pairwise_routes | ciphertext | blind_index, state, generation, updated_at; route lifecycle visible |
| pairwise_remote_peers | ciphertext | blind_index, generation, updated_at; remote endpoint lifecycle visible |
| migrations | none | version, applied_at; historical upgrades visible, new V14 marker uses 0 instead of actual time |

Implicit SQLite rowids/indexes, database headers and free pages are clear. Counts, encrypted record sizes and stable blind-index equality are not hidden. Existing blind-index purpose key and per-record input labels are preserved; settings currently use raw setting names under the blind-index key (no separate label); changing blind indexes requires coordinated AAD/anchor/filename migrations. No claim of cross-table unlinkability or oblivious storage.

## Candidate V14 protocol

- Both message and attachment exact insertion times move from an INTEGER field to an `encrypted_inserted_at` BLOB with `typeof(...) = 'blob'` and 48-byte length CHECK constraints. The ciphertext is 24-byte random nonce + 8-byte little-endian i64 timestamp + 16-byte AEAD tag.
- Existing Purpose::Db key is used for this compatible AEAD purpose with distinct message/attachment timestamp AAD tags. AAD also includes the fixed 16-byte profile id and 32-byte row blind index, plus the 32-byte conversation blind index for messages. No new primitive or unvalidated key-derivation change. Timestamps are not used for authentication decisions.
- Existing encrypted payloads, identifiers, blob files, keys, MLS/control chain and anchors are unchanged. No plaintext timestamps are supplied to new SQLite inserts. In-memory stable sorting by authenticated timestamp after querying in rowid order preserves chronological order and rowid ties. Existing duplicate-message idempotence is preserved. Sorting cost is O(n log n) worst case; existing list API materializes all records, no new pagination or actual benchmark. Timestamp encryption adds 40 bytes of framing overhead to the 8-byte value (actual page overhead varies).
- Existing message-by-conversation index now indexes only conversation_bi; not a plaintext timestamp. Still reveals conversation equality. The exact timestamps are hidden from ordinary SQL extraction, not chronology in general.

## Migration and compatibility

V14 runs on successful unlock after existing control and MLS anchor checks, or on fresh vault creation after control-log initialization. Legacy V1–V13 migration behavior is unchanged. The V14 implementation uses an IMMEDIATE SQLite transaction, renames both legacy tables, creates replacement tables, streams old rows into new tables with explicit rowids, checks table integrity, removes old tables and commits version 14 together. Any error before commit rolls back the schema/data changes. The encryption of old metadata authenticates the value observed during migration, not its historical truth. Existing plaintext times are preserved exactly rather than rounded or discarded. A future schema version is rejected by the new binary.

Old binaries cannot read/write the removed insertion-time column; they may still access other tables. This is a one-way application compatibility change, not a complete old-client lockout. Close all old clients before upgrading; make any necessary backup using an appropriately protected storage mechanism, since a V13 backup contains plaintext metadata. No automatic plaintext backups are created. The immediate transaction prevents competing writers during conversion. No live crash injection or multi-process migration test has been executed; migration may require substantial temporary disk space and WAL writes on large histories. No downgrade tool supplied.

## Filesystem and endpoint leakage assessment

`open_connection` already sets WAL, secure_delete=ON, temp_store=MEMORY, foreign_keys=ON and a busy timeout. Existing directory ACLs and database/WAL/SHM permission restrictions are preserved. Extend existing database sidecar symlink/reparse rejection to `-journal`. Do not create a fake rollback journal. V14 attempts WAL checkpoint TRUNCATE after commit; the result is best-effort and may be busy or fail. A concurrent reader may retain historical frames. This is not guaranteed erasure; the migration does not roll back solely because checkpointing failed.

Attachment blobs are already encrypted; file names are blind indexes but sizes, modification times and counts are clear. Existing raw-file sentinel tests cover database, WAL, SHM, anchor and attachment blobs. New SQL fixture checks a synthetic legacy timestamp marker in current database bytes before migration (positive control) and absence afterwards when no readers block checkpoint; WAL is empty if present. This does not test the production Rust crypto or disk recovery, swap, OS crash dumps, backup archives, plaintext exports, selected-file originals, OS thumbnail caches, snapshots, SSD remapping or other host artifacts. A complete cross-platform export/cache/diagnostics audit remains pending. Diagnostic redaction static check is not forensic evidence. At-rest full database encryption (e.g. SQLCipher) would be a separate migration affecting dependency graphs, password unlock and pre-auth local expiry behavior; rejected for this uncompiled milestone rather than introducing new dependency or risky crypto/database migration.

## Remaining findings / future work

- Encrypt or minimize contact update timestamps and trust/route state/generation indexes after auditing list ordering and integrity checks. Move profile creation and legacy migration timestamps into encrypted metadata; retain public unlock/KDF fields. `expires_at` is currently plaintext and evaluated before password authentication: an active local attacker can alter the expiry policy or induce destructive behavior; do not claim authenticated expiry. Fix under separate design including duress and recovery semantics. V1–V13 migrations currently run pre-auth (V12 deletes stale endpoints); authenticate those migrations before applying where feasible.
- MLS epoch and control sequence metadata participate in AAD/chaining/anchor protocols. Concealing them requires new versioned authenticated protocol/storage design rather than removing integrity checks. Blind-index equality, rowids, row counts and filesystem length/times persist. Whole-vault rollback remains unresolved.
- Existing ciphertext payload AAD for messages binds profile and conversation, not message id; timestamp AAD binds identifiers but does not retrofit payload authentication or prevent same-row replay. Old snapshots can still be restored. No full database encryption.
- Execute Rust unit and integration tests, including legacy fixture, wrong-password nonmigration, invalid legacy value rollback, exact timestamp preservation, duplicate idempotence, row substitution and real encrypted vault extraction. Then validate full Rust test suite, large-vault latency/space, crash recovery and WAL busy cases on Linux, Windows, macOS. No security property beyond executed SQL fixtures is validated here.

## Reproduction

```
python3 -m unittest discover -s scripts -p test_private_metadata_schema.py -v
cargo test --locked -p p2p-storage
cargo fmt --all -- --check
cargo clippy --locked -p p2p-storage --all-targets -- -D warnings
```

Six SQLite-only tests run with Python sqlite3 (3.46.1) using the exact SQL migration constants and synthetic placeholder BLOBs, not encryption. Three Rust tests are added (one unit, two integration); not executed. CI job private-storage-metadata is configured, not run. See security-evidence/phase-6/commands.txt. No dependency manifests or lockfiles changed; no Git commit available. P0 blockers persist. Do not ship the migration before compiling and validating it against actual legacy vault fixtures.

## Subsequent remediation R11-01 (V15)
See SECURITY_REMEDIATION_CYCLE.md. V15 adds row-specific authenticated message digest and encrypted expiry policy, with explicit legacy reconfirmation. V14 sections above describe historical schema and results, not the latest candidate. No Rust execution or production migration performed.

## Subsequent remediation R11-04 (V17)
See SECURITY_METADATA_REMEDIATION.md for latest candidate. Five contact/route/credential update times encrypted, redundant contact trust state removed, unused profile/rotation dates removed and migration dates scrubbed. V14 baseline above is historical. Actual Rust migration remains unexecuted; route generation/state, MLS epochs and control sequences remain visible.
