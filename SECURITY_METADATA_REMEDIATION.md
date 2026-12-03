# R11-04 — Remaining local metadata remediation (V17 candidate)

Date: 2026-12-03. SEC-011, P2. Source candidate IMPLEMENTED; SQLite fixture TEST_PASSED; Rust validation BLOCKED. Phase 12 suspended. No release approval, no external risk acceptance, no Git commit (archive snapshot).

## Observation, threat model and selected design

Five production list methods use plaintext SQL update timestamps only to sort decrypted records, and store methods write exact local time. The profile creation timestamp and singleton local-onion-rotation update timestamp are not consumed by production reads. Migration dates are not needed for version resolution. The trusted-contact state column is a redundant index verified against encrypted trust state on list reads, not an authentication authority or lookup filter. A locked-database observer can otherwise recover activity history and contact trust distribution. Preserve exact list ordering, existing blind indexes and payload ciphertext; remove unused data rather than encrypt information with no consumers. Preserve the existing state/generation fields for routes and credentials because some are used in AAD or validation. Do not introduce database or protocol dependencies while P0 is blocked.

| Field or table | V17 action |
|---|---|
| trusted_contacts | Remove plaintext state; keep authenticated trust state in existing encrypted record; encrypt local update timestamp |
| contact_onion_routes | Encrypt local update timestamp; retain state/generation checks |
| pairwise_identities | Encrypt local update timestamp; retain ledger, state/generation checks |
| pairwise_routes | Encrypt local update timestamp; retain state/generation needed for decryption and integrity |
| pairwise_remote_peers | Encrypt local update timestamp; retain generation needed for decryption |
| profile.created_at | Remove unused exact creation time |
| local_onion_rotation.updated_at | Remove unused redundant local write time; encrypted rotation record unchanged |
| migrations.applied_at | Scrub historical wall-clock values; all new markers use zero; version still visible |

Five encrypted update-time fields use existing Purpose::Db XChaCha20-Poly1305, 24-byte nonce, 8-byte i64 little-endian value, 16-byte tag. Separate table-specific AAD labels plus existing 16-byte profile id and 32-byte blind index bind time to its table/profile/row. Each encrypted time is 48 bytes (40 bytes expansion over logical i64, excluding SQLite page overhead). Same-record replay remains possible; these timestamps are not a trusted monotonic counter. Payload AAD, keys, indices, trust record semantics and route checks are unchanged. Exact last-update order restored by in-memory sort on (decrypted timestamp, blind index), equivalent to previous ORDER BY. List cost O(n log n) with existing materialized lists; no performance measurement. Single contact lookup also authenticates its time.

## Migration and failure behavior

`contact_metadata.rs` implements V16 -> V17 after successful normal unlock, existing MLS/control checks, V14/15 and V16 migrations. Fresh vault creation follows the same path. Existing V16/V17 enrollment is checked against its authenticated ledger before migration; full pairwise listing checks the final schema. IMMEDIATE transaction renames/rebuilds five tables, streams original rowids, indices and payload ciphertext, validates legacy trusted-contact state and blind index against decrypted records before discarding state, preserves route state/generation, drops old tables and unused columns, scrubs migration dates, checks SQLite integrity and commits V17. A SQL/conversion/legacy-contact-authentication failure before commit rolls back V17. Prior migration stages are separate transactions. No plaintext automatic backup; WAL truncation best effort only. Historical plaintext time accuracy cannot be established by encrypting it now. V17 is one-way; V16 binaries reject future version; never open the upgraded database with a legacy build. Close all other instances first, and use only protected synthetic/backup copies until real migration tests pass.

## Actual evidence

Four new Python tests exercise actual V17 DDL with stand-in encrypted times and test payload/rowid preservation, removed columns, zero migration dates, retained integrity indexes, duplicate index rejection, invalid time type/length rejection and complete transaction rollback. Full Python suite 86/86 pass. Diagnostics 172 Rust files, fuzz declarations 15. Both dependency gates fail. Targeted Rust storage suite attempted and BLOCKED; no Cargo/rustc/rustup/rustfmt. Two new Rust integration tests (migration/order/tampering; legacy trust state mismatch rollback), updated V13/V15 migration fixtures and storage cap tests, all unexecuted. No real vault extraction, crypto regression, concurrency or benchmark. See `security-evidence/remediation-r11-04/`. No manifest/lockfile changes.

## Remaining work / rejected alternatives

Keep MLS epochs and control-log sequences, hashes, route states/generations, KDF parameters, duress presence, schema version, profile id, blind-index equality, rowid and counts visible for now. MLS/control values are integral to current integrity chains, AAD and ordered reads: redesign and verify them on a working Rust host, not by blindly removing columns. Full database encryption may hide structural values at rest but requires reviewed dependency/unlock/migration work; still leaks filesystem size/times. Whole-vault rollback cannot be prevented solely by encryption/authentication stored in the same replayable database; needs an independently protected freshness anchor and crash/recovery semantics. Historical WAL, backups, snapshots, SSD wear-leveling, access patterns and unlocked endpoints remain out of scope for these changes. No risk accepted. Next R11-05 privacy profile integration, or P0 dependencies/build first whenever a suitable toolchain exists. Open pairwise/MLS tasks remain outstanding.
