# Local Storage Design

> **Current worktree note (2026-11-30):** The current uncommitted work is based on `HEAD 17f927a46ff3fd75b47cf7e6eabc498a9a89e2dd`. Earlier work raised vault and identity-export Argon2id defaults to 96 MiB/t=4/p=1, rewraps weak vault KDF parameters on successful unlock, upgrades weak parameters on password change, and restricts SQLite `.db`/`-wal`/`-shm` permissions. Arti state and onion-service keystore directories are under an application-private `p2p-messenger/tor` root with `fs-mistrust` permission checks; private onion keys are never logged or exported. Pairwise credential, route, and authenticated remote endpoint state use encrypted schemas V9–V12, described in sections 6a–6c. V12 clears old remote endpoint rows that were only locally signed and cannot safely be upgraded into authenticated assertions. Schema V13 adds optional local duress wrap and `expires_at` auto-delete: duress password on unlock wipes local vault data best-effort and returns `DuressTriggered` (no real unlock); expiry on unlock wipes local vault data best-effort and returns `VaultExpired`. Local wipe is CSPRNG-random+zero best-effort defense-in-depth; primary protection is cryptographic erasure of encrypted-at-rest data/key material. **Not** media-secure erasure on SSD/NVMe, CoW/journaling, snapshots, backups, VMs, swap/page cache, or compromised endpoints. These at-rest changes do not defend against a fully compromised endpoint. Earlier 64 MiB/t=3/p=1, P2P3/v3, and older HEAD statements below are historical.

Status: **Milestone 3 implemented and tested** for the profile vault (now schema V10); message envelopes were added in Milestone 5, Milestone 7 adds a filesystem-only ciphertext quarantine, Milestone 8 adds the validation/scan/approval/release gate, an encrypted attachment store, and explicit deletion policies, Milestone 9 adds multi-member MLS group management without persistence, and Milestone 10 adds logical channels inside the existing MLS conversations without persistence. A post-M13 increment adds schema v4's encrypted, chained digest log and vault anchor for already authenticated setup/group-control frames; it preserves decisions only. ADR-0014 Phase 1 adds schema-v5 encrypted opaque MLS-value storage, Phase 2 extends the local anchor with authoritative per-group MLS watermarks, Phase 3 adds a staged, transactionally flushed OpenMLS `StorageProvider` adapter, and Phase 4 wires vault-backed MLS group restore, encrypted channel policy, bounded pending operations, receipt expectations, and offline queued ciphertext into the controller and GUI with fail-closed validation. The Phase 4 hardening pass adds identity/cross-profile rejection, removed-peer state pruning, and durable exact-retry outcomes for byte-identical group commits and Welcomes. Decrypted-message restore remains an explicit follow-up. Remaining database tables below are design targets for later milestones.

## Implementation status (Milestones 3, 5, 7, 8, 9, 10, post-M13 control log, and ADR-0014 Phases 1–4)

Implemented crates: `crates/crypto` (Argon2id, XChaCha20-Poly1305, HKDF-SHA256, HMAC blind indexes) and `crates/storage` (`Vault`, `Session`, transactional migrations through schema version V12).

- `crates/storage/src/lib.rs`: WAL, `secure_delete = ON`, `temp_store = MEMORY`, `foreign_keys = ON`, `busy_timeout = 5000`; bundled SQLite; 0700 directory and 0600 database file on Unix.
- Tables currently created: `profile`, `settings`, `messages`, `attachments`, `control_log`, `control_state`, `mls_groups`, `mls_state`, `trusted_contacts` (v7), `contact_onion_routes` and `local_onion_rotation` (v8), `pairwise_identities` (V9), `pairwise_routes` (V10), `pairwise_remote_peers` (V11, cleared by V12 to discard unauthenticated legacy bindings), and `migrations`. Standalone conversation, membership, channel, and receipt tables remain design targets; joined group policy and bounded pending state are stored as opaque authenticated MLS-state values, not plaintext columns. The control tables are described in section 5, the ADR-0014 state, anchor, provider, and application restore path in section 6, pairwise credentials in section 6a, and pairwise routes and endpoint records in sections 6b–6c.
- `profile` stores only ciphertext for the username and identity, a random KDF salt, versioned KDF parameters, the wrapped master key, per-purpose HKDF salts, and a coarse creation timestamp. The password is never stored, logged, or passed to the UI view model.
- The master key is random 32 bytes from the OS CSPRNG. Argon2id derives the KEK with current defaults 96 MiB/t=4/p=1; XChaCha20-Poly1305 wraps the master key with AAD binding profile id, salt, KDF id, and parameters. Weak vault parameters are atomically rewrapped on a successful unlock, and password change upgrades weak parameters without downgrading stronger ones. HKDF derives `storage/db`, `storage/identity`, `storage/attachments`, `storage/search-index`, `storage/backup`, and `storage/blind-index` subkeys. SQLite `.db`, `-wal`, and `-shm` file permissions are restricted on supported platforms.
- `settings` uses an HMAC blind index for the key and AEAD ciphertext for the value.
- `change_password` derives a new salt/KEK and re-wraps only the master key; no application data is re-encrypted.
- GUI flow: first run creates a vault; later runs unlock it. Argon2id and SQLite calls execute on a dedicated worker thread and the typed outcome is polled by the UI. Locking drops the session. Public identity data reaches the GUI only after a successful unlock.
- `crates/storage/tests/vault.rs` scans raw `profile.db`, `profile.db-wal`, and `profile.db-shm` bytes for username, password, setting key/value, and raw private-key sentinels; it also covers wrong password, duplicate/missing vault, password change, damaged wrap, and Unix permission modes.
- Milestone 5 added schema v2: historical pre-v3 signed message envelopes were stored as XChaCha20-Poly1305 ciphertext with HMAC blind indexes. Raw DB/WAL/SHM scans find no plaintext message sentinel. Production application wire is now v4 (`P2P4`) with random tags and MAC-based routing; v2/v3 signed envelopes are compatibility/adversarial evidence, not the current canonical proof.
- Milestones 9 and 10 add no `groups`, `members`, or `channels` table; group membership, channel metadata, pending commits, and decrypted messages remain memory-only in those milestones alone, so restart does not restore an MLS session or its channels. OpenMLS SQLite storage is still rejected without another encryption layer. ADR-0014 Phase 1 later added `mls_groups`/`mls_state` for opaque provider values; Phase 3 adds a `StorageProvider` adapter over them, and Phase 4 lets the controller reconstruct explicitly `Joined` MLS sessions with authenticated version-2 `p2p.app.conversation/v1` policy, pending operations, receipt expectations, and queued ciphertext under the same group blind index; P1e adds authenticated `p2p.app.channel-group/v1` records under derived channel group IDs. Schema v4's control log is narrower still: it records SHA-256 digests of already authenticated setup/group-control frames, not MLS group, ratchet, pending KeyPackage, or channel state.
- Milestone 7/8 does **not** add `files`/`transfers` tables. `p2p-files` writes only encrypted chunks and a hash-only manifest into a restricted per-transfer directory under the local-data quarantine path. The content key is never written there, and plaintext is assembled only in a zeroizing memory buffer for integrity verification, structural format validation, scanner input, and explicitly approved policy release. Unix permissions are `0700` for the directory and `0600` for files; Windows ACLs are a target. Integration tests scan quarantine bytes to confirm no plaintext sentinel before and after release or cancellation.
- Milestone 8 adds schema v3 `attachments`: a random 16-byte ID produces a profile-bound HMAC blind index that is the primary key and blob filename; `wrapped_key` is a per-file random key wrapped under `storage/attachments`; `encrypted_metadata` holds the name, size, SHA-256 digest, and narrow format label under that per-file key. Blob files are XChaCha20-Poly1305 ciphertext only at `attachments/<blind-index-hex>.ct`, created `0600` inside a `0700` directory. `change_password` rewraps only the vault master key, so attachment blobs are not re-encrypted. Raw DB/WAL/SHM/blob scans verify that no filename, payload, format label, or raw private key appears in plaintext.

## 1. Principles

- Every user stores their own history locally. There is no server-side mailbox.
- All sensitive values are encrypted **before** being handed to SQLite; plaintext never reaches database pages, WAL, or temporary files.
- Schema changes are explicit, versioned migrations. No implicit schema mutation at runtime.

## 2. Data model

Implemented tables: `profile`, `settings`, `messages`, `attachments`, `control_log`, `control_state`, `mls_groups`, `mls_state`, and `migrations`. The `attachments` table is described in section 4, the control tables in section 5, and the ADR-0014 Phases 1–4 tables, anchor, provider adapter, and encrypted application policy in section 6. Target tables for later milestones: `identity_envelope`, `contacts`, `conversations`, group membership, `channels`, `receipts`, `files`, and `transfers`. Joined conversation/channel policy, pending operations, receipt expectations, and offline queue entries are stored inside an opaque authenticated MLS-state value under the group blind index, not in plaintext `conversations`/`channels`/`receipts` columns.

Sensitive columns are BLOBs produced by the crypto layer: `ciphertext`, `nonce`, `aad_version`, `key_id`. Attachment rows contain only an HMAC blind index, a wrapped per-file key, and encrypted metadata. Lookup columns that would leak identifiers (PeerId, message ID, attachment ID, control-frame peer) are HMAC blind indexes using a dedicated subkey. Non-secret operational columns (created_at as a coarse integer, record type, sequence) may be plaintext; residual traffic-analysis leakage is documented.

## 3. SQLite configuration

```
PRAGMA journal_mode = WAL;        -- WAL contains ciphertext only
PRAGMA secure_delete = ON;
PRAGMA temp_store = MEMORY;
PRAGMA foreign_keys = ON;
PRAGMA busy_timeout = 5000;
```

SQLite is bundled via `libsqlite3-sys` `bundled` so behaviour does not depend on the host library. Database file and directory are created with restrictive permissions (`0700` directory, `0600` file on Unix; equivalent ACLs on Windows). WAL/SHM files inherit directory restrictions.

## 4. Attachments and quarantine

Implemented in M7/M8 by `p2p-files`, `p2p-storage`, and the native GUI:

- Incoming chunks are written as ciphertext to `<quarantine>/<transfer-id-hex>/000000.ct`, `000001.ct`, and so on, with a `manifest.bin` containing only hashes and public transfer metadata.
- The directory is created with `0700` permissions and chunk files with `0600` on Unix; the path is outside any executable directory. Names received from peers are base names only and cannot introduce path components.
- The fresh per-transfer content key is never persisted, so filesystem access alone cannot decrypt quarantined chunks.
- M8 scanner input is a bounded in-memory `ScanRequest` (name plus plaintext bytes); the scanner receives no disk path, and this interface persists no plaintext. `SecurityConfig::scan` first validates TXT/PNG/GIF structure from the bytes; a mismatch is `UnsupportedFormat`. With no scanner configured, a supported format records `Unavailable`.
- `release_file` requires a validated format, a clean independent scanner outcome, policy approval, and explicit per-file `Approved` status, then returns a zeroizing `ReleasedFile`. `cancel_file` applies only to an integrity-verified transfer, is terminal for release, and retains verified ciphertext. Active transfers instead use `abort_file`, which removes only incomplete quarantine ciphertext and drops pending request state. Release itself writes no plaintext to disk. The default policy allows no extensions, so release is denied by default.
- The desktop application immediately copies an in-memory `ReleasedFile` into the encrypted attachment store: schema v3 `attachments` stores an HMAC blind index, a per-file key wrapped under `storage/attachments`, and encrypted metadata containing the base name, size, SHA-256 digest, and narrow uppercase format label. The blob at `attachments/<blind-index-hex>.ct` is XChaCha20-Poly1305 ciphertext only, and the key is never persisted in the clear.
- `read_attachment` rejects symlinks and size mismatches, decrypts into a zeroizing buffer, and rechecks the stored SHA-256 before returning bytes. `change_password` rewraps only the vault master key, so attachment blobs are not re-encrypted.
- The native-only OS save dialog is the only plaintext disk write. It decrypts into a zeroizing buffer and writes only after the user chooses a path; a cancelled dialog writes nothing. GUI-only builds show that the OS save action is unavailable.
- Stored-attachment deletion is always explicit. Quarantine deletion defaults to `QuarantineDeletionPolicy::Retain`; under `Explicit` it requires a verified transfer that was released or whose release was cancelled. These are separate actions: neither scanning, approval, release, cancellation, nor stored-attachment deletion deletes quarantine ciphertext implicitly. Local deletion is **best-effort defense-in-depth only**: the app overwrites regular file contents with a CSPRNG random pass and a zero pass, fsyncs, then removes files. This is **not** media-secure erasure on SSD/NVMe, copy-on-write/journaling filesystems, snapshots, backups, VMs, swap/page cache, or compromised endpoints. The primary protection is cryptographic: vault data is encrypted at rest and key-wrapping material is removed/wiped as part of local vault destruction.
- Unix permissions are `0700` for directories and `0600` for database/blob files. Windows ACL hardening and secure-erasure guarantees remain targets.

## 5. Durable control-frame digest log and anchor (schema v4, post-M13)

Schema v4 is applied by the same transactional migration path as v1–v3 and adds:

- `control_log (sequence, record_bi, ciphertext, chain_hash)` — one row per already authenticated signed MLS setup/group-control frame.
- `control_state (id, sequence, chain)` — the current high-water mark for that chain.

Each record plaintext contains only the public PeerId bytes, a SHA-256 digest of the **already verified** signed frame, and a repeatable flag. Frame bodies, KeyPackages, Welcomes, commits, MLS secrets, and plaintext are never recorded. Records are XChaCha20-Poly1305 ciphertext under `Purpose::Db`, with AAD binding the profile id, sequence number, and previous chain value. Lookups use HMAC blind indexes (`record_bi`) under `Purpose::BlindIndex`, computed over a domain label, peer bytes, digest, and repeatable flag. Each row's SHA-256 chain hash covers the previous chain, sequence, peer, digest, and flag, so removing or reordering rows breaks verification.

`control.anchor` in the vault directory holds the AEAD-protected high-water mark (sequence and chain) under `Purpose::Db` with profile-bound AAD. It is written through `control.anchor.tmp` (create, sync, restrict permissions, rename) as an atomic replacement. `KeyPackageRequest` and `GroupJoinRequest` are idempotent/repeatable so a lost response can be retried; Welcomes, responses, commits, and all acknowledgements are non-repeatable. The log is bounded at 4,096 records and fails closed when full rather than evicting old decisions.

`Vault::unlock` calls `verify_control_log`: every ciphertext is decrypted and parsed, sequences are contiguous, each blind index and chain hash is recomputed, `control_state` must match the reconstructed chain, and the anchor must agree. A database-only rollback with a newer anchor, an anchor ahead of or inconsistent with the database, or a tampered/missing anchor fails closed as rollback detection. A crash after the database commit but before the anchor rename is reconciled by bringing the anchor forward. Restoring the **entire** vault directory including the anchor is not locally detectable; no external anchor exists, so this is not a backup.

This log preserves only the terminal/idempotent decisions for authenticated setup/group-control frames. The log itself does **not** restore OpenMLS group or ratchet state, pending key packages, channel metadata, or decrypted messages; ADR-0014 Phase 4 adds that restoration through the encrypted provider and application record described in section 6. It is local vault state, not a wire-format change, and is unrelated to the M13 `/p2p-messenger/control/1` opaque control protocol. `MessengerController::start_with_control_log` accepts a cloned vault `Session` (`Session::try_clone`); the GUI uses it, and an identity mismatch fails startup. `docs/DECISIONS/ADR-0013-durable-control-log-and-anchor.md` records this decision.

## 6. Encrypted MLS state storage, anchor, provider, and core restore (schema v5, ADR-0014 Phases 1–4)

ADR-0014 Phase 1 adds bounded, encrypted CRUD for **opaque** OpenMLS provider values; Phase 2 extends the existing anchor to cover those values. Phase 3 adds `StagedMlsProvider`, a vault-backed `openmls_traits::StorageProvider<CURRENT_VERSION>` adapter that stages all writes in memory, exposes staged values to reads, discards on cancellation, and flushes the whole set as one SQLite transaction with anchor advancement. Phase 4 adds a vault-backed `MlsProvider` and `MlsConversation::load_with_storage`, and wires controller/GUI restore of explicitly `Joined` groups, encrypted policy, bounded pending operations, receipt expectations, and offline queued ciphertext. No wire-format change or decrypted-message restore is included.

- `mls_groups (group_bi, ciphertext, epoch, chain)` stores one encrypted 16-byte group ID and the group's current chain summary, keyed by an HMAC blind index. `mls_state (group_bi, entity_bi, epoch, ciphertext, chain_hash, PRIMARY KEY(group_bi, entity_bi))` stores one opaque provider value per entity with a foreign key to its group.
- Values are XChaCha20-Poly1305 ciphertext under the existing `Purpose::Db` subkey with versioned AAD binding the profile ID, record version, group blind index, entity blind index, and epoch. A dedicated `Purpose::MlsState` is deferred because adding a purpose requires a stored-salt-slot migration for existing profiles. `change_password` re-wraps only the master key, so these rows are not bulk re-encrypted.
- The encrypted plaintext contains the record version, epoch, label, provider key, and value. Functional labels and keys are never plaintext columns; group and entity lookups use dedicated HMAC blind indexes under `Purpose::BlindIndex`. Returned values use zeroizing buffers and redacted `Debug`.
- Rows in a group are ordered by entity blind index and SHA-256 chained; each link covers the previous chain, group index, entity index, epoch, and ciphertext digest. Writes recompute the chain and group maximum epoch in one SQLite transaction, so replacing an entity at a lower epoch leaves a consistent group watermark.
- Bounds are 1 MiB per value, 4,096 total state rows, and 64 groups. Empty values, overlong labels/keys, negative or oversized epochs, index mismatches, chain mismatches, and cap violations fail closed.
- Phase 2 extends `<vault>/control.anchor` to a version-2 AEAD record under a new versioned AAD label. It keeps the control-log sequence/chain and adds a sorted, authoritative `group_blind_index -> (epoch, state_chain)` map capped at the same 64 groups. The v1 anchor is migrated after both databases verify.
- `Vault::unlock` verifies the control log, every group ID, row, epoch binding, blind index, chain link, and the exact anchor watermark map. A database-only rollback before an MLS write or before an explicit deletion, an authenticated-but-mismatched anchor, or a missing required group fails with `RollbackDetected`. MLS writes and deletions install the anchor before committing the SQLite transaction, so an interrupted operation fails closed; control-log appends remain database-first with bounded anchor catch-up. Restoring the whole vault including the anchor remains undetectable, as documented in section 5.
- Phase 3 `StagedMlsProvider` maps each OpenMLS group id (exactly 16 bytes; the reserved `P2PMLSGLOBALROOT` sentinel is rejected for group-scoped methods) to the Phase 1 encrypted group. Global entries such as signature keys, KeyPackages, epoch key pairs, and PSKs use the sentinel group id. `set_group_epoch` supplies the epoch stamped on every staged value in a group; a fresh provider reads only committed rows. `flush()` validates and encrypts every value, applies inserts and tombstones, recomputes affected group chains, installs the v2 anchor, and commits atomically; a failure rolls back and keeps the staging set for explicit retry or `discard()`. Draft virtual-client/extension methods are unimplemented because those features are off.
- `delete_mls_state_group` is explicit local deletion, not a secure-erasure claim. The controller calls it when a local conversation is removed, so that group's encrypted MLS and policy rows are deleted together.
- Phase 4 stores the application policy for one joined conversation as an authenticated version-2 JSON snapshot encrypted through `store_mls_state` under the compatibility label `p2p.app.conversation/v1` and the group blind index. It contains conversation status, display peer, admin, members, channels with names/creators/members/revisions/last-frame pointers, active channel, MLS epoch, next sequence, bounded pending-operation detail, receipt expectations, non-delivered outgoing states, and queued ciphertext envelopes. Legacy version-1 records remain readable; a v1 pending flag fails startup because it has no authenticated payload. All functional labels and keys remain inside authenticated ciphertext; no conversation identifier, channel identifier, name, peer list, queued envelope, or receipt expectation is a plaintext column. On controller startup with a vault `Session`, every persisted group must have this metadata; missing, version-mismatched, oversized, or inconsistent state fails startup. Only `Joined` conversations are restored; setup/failed records stay encrypted but are skipped. Group membership is cross-checked against the loaded MLS group, the default `general` channel must exist, channel creators/members must be group members, and an unknown active channel fails restore.
- Restore validates the record epoch against loaded MLS state, the conversation ID and peer/member identities, receipt peer membership, pending-operation transaction/member/target consistency, and, for legacy pre-v3 queued records, each envelope's signature, conversation/message binding, epoch, sequence, and message kind. That is historical envelope evidence; production application wire is v4 (`P2P4`), whose fresh random route tag, group-keyed exporter MAC, and MLS-protected inner frame carry the current binding, so v2/v3 signatures are not the canonical current proof. Bounds are 64 receipt expectations, 16 offline queue entries, 8 KiB per queued envelope, and 16 KiB for pending commit/Welcome material. Restored outgoing states are limited to `Queued`/`SentToPeer`; no restore path creates `Delivered`, and decrypted message text is never written to or restored from the vault. A GUI restore failure is a real `VaultState::Failed`; no joined status is fabricated. See `docs/DECISIONS/ADR-0014-encrypted-mls-state-persistence.md` for the phased design and non-claims.
- Phase 4 hardening rejects a vault/controller or KeyPackage identity that does not own the persisted local identity, keeps the reserved `P2PMLSGLOBALROOT` provider bucket out of `mls_group_ids()`, prunes receipt/queue bindings for removed members, and stores encrypted per-request outcomes keyed by peer, conversation, transaction, target, and payload. A byte-identical group-commit or group-Welcome retry after restart receives the stored ack without re-applying the epoch transition; arbitrary control frames are still governed by the authenticated control log and are not generally replayable.

## 6a. Pairwise identity credentials (schema V9)

Phase 1 core adds one additive `pairwise_identities` table. It stores private,
relationship-specific `Identity` bundles produced by
`Identity::derive_pairwise`; these records are **not** public contact payloads
and are never sent on the wire by this phase.

- Row shape: `blind_index BLOB PRIMARY KEY`, `ciphertext BLOB`, `state INTEGER
  (0 Active, 1 Superseded, 2 Revoked)`, `generation INTEGER > 0`, and
  `updated_at INTEGER`. One random `PairwiseRelationshipId` owns one row; an
  explicit rotation replaces that row's generation rather than retaining a
  history of pairwise bundles.
- The blind index is HMAC-SHA256 over a domain-separated label plus the 16-byte
  relationship id, under the existing `Purpose::BlindIndex` subkey. It is
  distinct from trusted-contact and onion-route index domains.
- The complete pairwise record is XChaCha20-Poly1305 ciphertext under the
  dedicated `Purpose::Identity` subkey with profile-bound AAD labelled
  `p2p-messenger/pairwise-identity/v1`. Plaintext state and generation columns
  are only local indexes; decode requires them to match the authenticated
  values inside the encrypted record.
- `store_pairwise_identity` decodes and validates an existing row, rejects a
  lower generation or a same-generation state rollback, enforces a 256-record
  cap for new relationships, then encrypts and upserts the row in one SQLite
  transaction. `revoke()` and `supersede()` re-sign the binding state with the
  pairwise `Application` role; raw SQL state tampering fails decryption-time
  validation.
- `pairwise_identity` and `pairwise_identities` fail closed on damaged,
  relocated, or mismatched rows. `active_pairwise_identity(peer)` returns only
  the highest-generation `Active` record for that contact. `delete_pairwise_identity`
  is an explicit local action with no trust, route, or transport side effect.
- Tests in `crates/storage/tests/vault.rs` cover restart, raw database scans for
  global identity sentinels, ciphertext/state/generation tamper rejection,
  generation/state downgrade rejection, and the 256-record cap. Controller tests
  additionally cover create/rotate/revoke/delete, restart persistence, and
  unchanged `ContactTrustState`.

Limitations: derived certificates inherit the existing 30-day validity window
and expired records fail validation; blind indexes still expose
equality/frequency to someone with the subkey; a whole-vault-plus-anchor
rollback is not locally detectable; and this table does not provide remote
mailbox delivery, per-contact routing, or wire-level unlinkability. See `docs/PSEUDONYMITY_ROADMAP.md` and
`docs/KNOWN_SECURITY_LIMITATIONS.md`.

## 6b. Pairwise route metadata (schema V10)

Phase 2 groundwork adds one additive `pairwise_routes` table for **signed
metadata only**. A `PairwiseRouteRecord` binds an Arti-generated nickname, HSID,
and `.onion` address to one active pairwise credential with that credential's
`Application` role. It does not configure Arti, start a service, publish a
descriptor, prove reachability, or change trust.

- Row shape: `blind_index BLOB PRIMARY KEY`, `ciphertext BLOB`, `state INTEGER
  (0 Active, 1 Superseded, 2 Revoked)`, `generation INTEGER > 0`, and
  `updated_at INTEGER`. One `PairwiseRelationshipId` owns one row; an explicit
  successor generation replaces that row rather than retaining a history.
- The blind index is HMAC-SHA256 over the distinct domain
  `p2p-messenger/pairwise-route-id/v1` plus the 16-byte relationship id. The
  ciphertext uses the existing `Purpose::Identity` subkey with the distinct
  profile-bound AAD `p2p-messenger/pairwise-route/v1`, extended by generation
  and state. V7/V8/V9 indexes, AADs, keys, and rows are unchanged.
- `store_pairwise_route` requires an active matching pairwise credential,
  verifies the pairwise `Application` binding, decodes any existing row, rejects
  lower generation or same-generation state rollback, enforces a 256-record cap
  for new relationships, and upserts in one SQLite transaction. Raw SQL state
  or generation tampering fails authentication on read.
- `pairwise_route` and `pairwise_routes` verify the signed record against its
  stored credential and fail closed on damaged, relocated, or mismatched rows.
  Revoked records remain readable for explicit management but never pass active
  lookup.
- Strict helpers `select_active_pairwise_identity`,
  `select_active_pairwise_identity_by_transport`, and
  `active_pairwise_route_for_transport` reject ambiguity, future-dated records,
  expired or revoked credentials, and mismatched transports. The Phase 1
  highest-generation `active_pairwise_identity` helper is unchanged.
- Controller translation APIs map an authenticated pairwise transport `PeerId`
  back to the logical contact record before existing trust, SAS, MLS, PQ, and
  frame checks. This preserves continuity; it is not a new authentication or
  trust promotion path.
- Tests cover encrypted round trip, restart, raw database sentinel scans,
  state/generation tamper rejection, explicit generation/state downgrade,
  cap enforcement, ambiguous/future record rejection, and unchanged
  `ContactTrustState`.

Limitations: an Arti-generated service identity is not a pairwise-derived onion
key; a signed route row is not proof of a live descriptor or reachable service.
No per-relationship swarm, remote mailbox, mixnet, cover traffic, bitwise
unlinkability, or traffic-analysis resistance is implemented. See
`docs/PSEUDONYMITY_ROADMAP.md` and `docs/architecture/PHASE2_COMPATIBILITY_MAPPING.md`.

## 6c. Authenticated remote pairwise endpoint (schemas V11–V12)

The `pairwise_remote_peers` table stores the remote endpoint only after the
contact sends a recipient-specific announcement. The announcement binds the
recipient's global PeerId, the sender's pairwise transport PeerId, the pairwise
ML-DSA application pin, address, and sender generation. It is authenticated by
both the sender's certified classical and ML-DSA application keys from the
recipient's already verified contact record. The sender's global PeerId and
public root proof are not present in the announcement payload.

- `PairwiseRemotePeerRecord` is encrypted with `Purpose::Identity`, uses a
  relationship-scoped blind index and generation-bound AAD, and is locally
  signed by the active pairwise application key.
- New remote generations must be greater than the stored generation. Within
  one generation, transport PeerId, PQ pin, and address cannot change; a
  successor endpoint must use a new pairwise generation. This prevents a
  replayed older address from rolling back the stored route.
- V12 deletes records created by the earlier local-only binding API. Those
  rows cannot prove that the remote contact owned the stored endpoint and are
  not migrated forward.
- `MessengerController::send_pairwise_endpoint_announcement` sends the offer
  through the authenticated contact setup channel; the receive handler verifies
  the trust anchor before saving and returns an ack. Pairwise route activation
  fails closed unless the worker has the announced PQ pin configured.

Focused tests cover recipient binding, classical and PQ signatures, rejection
of unverified contacts, tampering, freshness, global sender PeerId/root-secret
absence, encrypted storage round trip, remote-generation rollback, and
same-generation equivocation. Runtime send/receive behavior still requires a
network-capable test runner; see `docs/RELEASE_GAP_REGISTER.md`.

## 7. Backups and recovery

- Backup = versioned encrypted archive containing profile settings, encrypted identity export, encrypted database export, and encrypted attachments. A dedicated passphrase derives the backup KEK with Argon2id; the archive key is independent of the login password.
- Recovery requires the archive plus its passphrase. Losing both means unrecoverable data loss; the UI states this before the user proceeds.
- Importing a backup replaces the local profile only after explicit confirmation and integrity verification.

## 8. Testing requirements

- Unit tests: AEAD round-trip, wrong key/AAD fails, blind index determinism and key separation, versioned migrations.
- Integration tests: reopen the database, verify no plaintext sentinel appears in the database file, WAL, SHM, or attachment blobs, and confirm journal cleanup.
- File tests added in M7: multi-chunk integrity verification, tampered chunk and manifest rejection, duplicate/unexpected chunk rejection, path-like name rejection, redacted `Debug`, and raw quarantine-byte scans that find no plaintext sentinel.
- M8 scanner/release tests: no-scanner/default-denial policy, exact scanner result categories, clean-result-only `ScanOutcome` construction, TXT/PNG/GIF structural validation and mismatch rejection, threat denial, extension allowlist enforcement, release-before-scan/integrity rejection, approval-required and cancellation behavior, and in-memory released bytes with redacted diagnostics.
- M8 attachment/deletion tests: encrypted at-rest round trip, another vault cannot read a blob, password change rewraps only the master key while attachments remain readable, damaged wrap rejection, size/digest recheck, symlink rejection, explicit stored-attachment deletion, default `Retain` denial, explicit quarantine deletion after release or cancellation, transfer directory removal with parent quarantine retained, and raw DB/WAL/SHM/blob scans for plaintext names, payloads, and format labels.
- Two-controller acceptance tests: validation/scan/approval/cancel/release, released bytes stored encrypted under the vault, attachment metadata readable only through the session, explicit quarantine deletion, and no plaintext sentinel in vault files or quarantine.
- GUI model tests: completed M10 milestone/security checklists (including group admin, member, pending-operation, active-channel, channel-policy, and channel-access rows), M8 attachment-storage and quarantine-deletion security rows, and honest default-status wording. M9 group-management and M10 channel tests verify multi-member operations, channel policy, and receipt state without adding persistence or plaintext-at-rest writes. Native compile and link are checked; visual inspection requires a display host.
- Security tests implemented in M12: cross-platform safe release names, an unraisable 64 MiB release cap, redacted transport-event `Debug`, Unix symlink refusal for vault/quarantine directories, attachment deletion ordering before record removal, contact URI/query caps, and identity envelope byte caps. Unix permission checks remain platform-specific; Windows ACL verification and fuzz decoders are still future work.
- Post-M13 control-log/anchor tests in `crates/storage/tests/vault.rs`: a repeatable request is `Idempotent` and a repeated terminal frame is `Replay` across vault reopen, live and reopened `verify_control_log` checks, restoring an older database while keeping the current anchor is rejected, and a tampered `control.anchor` fails unlock. The no-plaintext scan now covers `control.anchor` and `control.anchor.tmp` as well as the database, WAL, SHM, and attachment blobs.
- Controller control-log tests: an exact authenticated non-repeatable frame replay is ignored before entering the in-memory cache after reopen, while a repeatable request retry stays idempotent after reopen with a cloned vault `Session`.
- ADR-0014 Phase 1 storage tests in `crates/storage/tests/vault.rs`: encrypted opaque-value round trip, group and entity blind indexes, per-group chain verification on unlock, tamper rejection, explicit group deletion, password-change readability, lower-epoch replacement consistency, raw DB/WAL/SHM sentinel scan, and empty/oversized/overlong-value rejection. Phase 2 adds v1-to-v2 anchor migration, an authenticated-but-mismatched MLS watermark, database-only rollback before a write or deletion, a shared control-log/MLS anchor, and an explicit whole-vault-including-anchor restore that remains undetectable. `cargo +1.100.0 test --locked -p p2p-storage -- --test-threads=1` passed **25 tests, 0 failures** on 2026-11-26. Phase 3 tests in `crates/storage/tests/mls_provider.rs` cover staged reads before flush, discard with no persistence, atomic multi-write flush with anchor advancement, staged tombstones in one transaction, unsupported/reserved group-id rejection, and a real `MlsGroup::new_with_group_id` / `MlsGroup::load` round trip after reopen; `cargo +1.100.0 test --offline -p p2p-storage -- --test-threads=1` passed **33 tests, 0 failures** (4 unit + 29 integration: 23 in `vault.rs` plus 6 in `mls_provider.rs`). The post-review-fix tests also cover discard clearing stale epoch overrides and one-window versus multi-window control-anchor lag. Phase 4 controller/GUI tests cover joined conversation and channel policy restore, pending-operation restore, receipt expectation and channel acknowledgement restore, queued ciphertext restore, raw DB/WAL/SHM plaintext scans, tampered epoch/group/peer/operation/queue rejection, v1 pending-flag fail-closed behavior, a vault-backed restart that drains the restored queue after reconnect, and a GUI startup failure that stays `VaultState::Failed`; a Phase-4-era `cargo +1.100.0 test --locked -p p2p-desktop --features gui -- --test-threads=1` run passed **16 tests, 0 failures** after the GUI UX, hardening, and P1f status passes. Hardening adds identity/cross-profile rejection, per-class provider AAD/blind-index/chain/bounds and bytewise tamper tests, interrupted anchor-first write/delete recovery, controlled-restart group flows, consumed KeyPackage deletion with the joined group, removed-peer pruning, and durable exact-retry group commit/Welcome acks. Crash-recovery, setup KeyPackage/Welcome restore, general frame replay, and decrypted-message restore are not tested or claimed.
- The Phase 4-era 2026-11-26 local integrated serialized workspace run passed **257 tests with 0 failures** after the Phase 4 hardening pass; it is historical and was superseded for its era by a historical pre-v3 post-Q 358-test gate, with chat at **66 tests** and storage at **45 tests**; historical post-PQ connection-admission and historical post-transport results are separated in `SECURITY_TESTS.md` sections 8 and 12 and section 13, and current Arti gates are in section 17 (the earlier pending-state restore run had 238 with chat 60 and storage 33; the Phase 4 core-slice run had 230 with chat 51; Phase 3 post-review-fix had 225 with chat 46; Phase 3 had 222 with storage 30; Phase 2 had 217 with storage 25; Phase 1 had 211). The earlier pushed CI/release-state run passed **207 tests with 0 failures on 2026-11-25**. The Phase 4 hardening gate rerun also passed fmt, `git diff --check`, the diagnostic guard over 54 Rust source files, locked workspace check/test/clippy, GUI/native check and clippy, and the native build; earlier Phase 4 gate runs also passed both advisory/policy checks, deterministic SBOM regeneration for both lockfiles, and six 1000-input fuzz smoke runs.
