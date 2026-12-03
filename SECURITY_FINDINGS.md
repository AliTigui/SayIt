# Security findings — Phase 0

Snapshot `bc77734f30a762557647cef50426c616b3087173` (ZIP comment, not independently verified Git object). 2026-12-03. Static review, not an independent audit. Priority denotes remediation order, not CVSS or proven exploitability. File references refer to the original snapshot.

| ID | Priority | Finding | Evidence / root cause | Status |
|---|---|---|---|---|
| SEC-001 | P0 | Affected crypto-bigint 0.5.5 remains in both graphs | `Cargo.lock`, `fuzz/Cargo.lock`: elliptic-curve 0.13.8 -> crypto-bigint 0.5.5; old p256/p384/p521 and ecdsa/primeorder branches; Arti ssh-key-fork-arti 0.6.7. Patched 0.7.11 coexists. | INVESTIGATING |
| SEC-002 | P0 | Fuzz lock stale | `Cargo.toml` exact Arti 0.49.0 and rusqlite 0.41.0 vs fuzz 0.48.0 and 0.40.0; seven exact pin discrepancies; 87 shared package names with differing version sets (not all are defects). | BLOCKED |
| SEC-003 | P0 | RSA advisory exception lacks review | Both locks rsa 0.9.10; `deny.toml` ignores RUSTSEC-2023-0071 without rationale; security.yml separately runs cargo audit without this ignore. | INVESTIGATING |
| SEC-004 | P0 | Root SBOM stale | root SBOM namespace digest 4868ea553a049bd9fbb6b58de2a2c74941d4d355162b4b9018bcc484f67e7950 vs lock d965418015347bcc8a96200d6ce63f156b5b503cec085a188b2ad598316acfee. | INVESTIGATING |
| SEC-005 | P0 | Build/test/audit evidence unavailable | No Rust toolchain in current environment; CI uses floating stable/nightly; no rust-toolchain.toml or CI run logs supplied. | BLOCKED |
| SEC-006 | P1 | Jitter follows submission | `crates/network/src/tor/transport.rs:309-402`: poll_write schedules jitter then calls poll_flush_write_buf immediately; poll_flush drains buffer before polling jitter; close drains without waiting. | INVESTIGATING |
| SEC-007 | P1 | Batching and continuous cover traffic not operational | Same file: batch_window_ms only declaration/default/test; cover_due called on nonempty poll_write; alternate TrafficShaperWorker in privacy.rs is commented out. | INVESTIGATING |
| SEC-008 | P1 | Cover framing below application authentication; variable sizes | transport.rs:100-146, 221-307, 627-648: plaintext length prefix, dummy zero marker, sizes 512/2048/8192/16384; wrapper inside Arti onion stream but before Noise/PQ upgrade. Not visible in clear to an ordinary IP observer of Tor, but distinguishable at the onion-stream endpoint and not authenticated by Noise/PQ. No constant-rate policy established. | INVESTIGATING |
| SEC-009 | P1 | Default pairwise routing off | `chat/src/controller/impl_startup.rs:697`; `impl_pairwise.rs:257-273,431-449` returns Global when disabled. Desktop startup does not enable it; no call sites for setter found outside definition. | INVESTIGATING |
| SEC-010 | P1 | Key refresh can remain overdue | `chat/src/controller/impl_conversations.rs:455-523`: administrator self-update, all peers connected and ack required, default age 24h (`prelude_1.rs:136`). PCS under compromise not demonstrated. | INVESTIGATING |
| SEC-011 | P2 | SQLite metadata visible | `storage/src/lib/part_3.rs:168-337`: stable blind indexes, timestamps, epochs, sequence, state/generation, expiration; row counts, index equality and WAL leakage remain. Username is encrypted in part_1.rs:332. | INVESTIGATING |
| SEC-012 | P1 | Unsigned publication permitted | `.github/workflows/build.yml` publishes on tag after packaging, no explicit dependency on CI/security jobs, no attestations; signing optional in Windows/macOS scripts; Linux packages not signed by workflow. | INVESTIGATING |
| SEC-013 | P2 | Limited fuzz evidence | 11 target declarations; security.yml runs 30s smoke per target, no provided logs or prolonged campaign; required target list does not require fuzz_pq_proof although declared. | INVESTIGATING |
| SEC-014 | P1 | Independent validation absent | No external audit report supplied. Synthetic netns harness does not establish live Tor anonymity or multi-device operation. | REQUIRES_EXTERNAL_VALIDATION |
| SEC-015 | P2 | Documentation and UI claims drift | README mentions Arti 0.48 and ten targets; docs/ referenced but absent. Desktop model/part_1.rs:584 mentions QUIC hybrid although pq_transport.rs documents QUIC disabled; confirm actual modes before changing UI claims. | INVESTIGATING |

## Advisory evidence and limits

RustSec RUSTSEC-2026-0387 (2026-10-23): affected secret-dependent arithmetic may leak timing/microarchitectural information; patch >=0.7.6. Source: https://rustsec.org/advisories/RUSTSEC-2026-0387 . Both locks contain 0.5.5. Reverse edges in `security-evidence/phase-0/lock-inventory.json`. This is lock-graph evidence only, not a demonstration of secret-dependent production calls or a practical attack. Arti's key format parsing/signing vs public verification paths must be evaluated with real upstream sources, Cargo features, native TLS backends and target-specific builds. No override or exception added.

RustSec RUSTSEC-2023-0071 (last modified 2026-11-08): patched >=0.10.0. Source: https://rustsec.org/advisories/RUSTSEC-2023-0071.html . Lock parents: ssh-key-fork-arti, tor-key-forge, tor-llcrypto. Distinguish RSA public-only verification from private operations before any proposed exception. Existing deny exception is not accepted by this review. Owner and expiry unassigned; release remains blocked pending remediation or justified approval. Full advisory database scan, yanked/unmaintained and target-specific audit pending.

## Phase 1 update

SEC-001 and SEC-003 remain BLOCKED: both affected versions in both graphs. RSA exception removed; stricter advisory policy and release dependency gate implemented but GitHub CI unexecuted. SEC-012 partially mitigated (dependency policy now prerequisite for tagged publication; signing/provenance/full release gates still open). See SECURITY_DEPENDENCY_REMEDIATION.md and security-evidence/phase-1. Historical Phase 0 table above retained as baseline.

## Phase 2 update
SEC-002/004/005 remain P0 BLOCKED: 46 policy-sensitive shared lock identities differ (87 total), seven stale exact fuzz pins, root SBOM digest mismatch. New policy detects rather than resolves drift. See SECURITY_BUILD_REPRODUCIBILITY.md.


## Phase 3 update

SEC-006/007/008: candidate remediation implemented, not compiled; all remain open for runtime validation. Old Tor shaping wire format deliberately incompatible. Model evidence is not proof of transport security.

Phase 4 SEC-009 update: partial candidate prevents global application fallback for stored enrollments; automatic onboarding and root-level unlinkability remain unresolved. See SECURITY_PAIRWISE_IDENTITIES.md.

Phase 5 SEC-010 update: candidate adds opt-in offline refresh starts with local delivery guards, unknown/future timestamp treatment and explicit suite checks. Default all-connected requirement and all-ACK barrier remain. Non-admin and derived-channel refresh, secret erasure, crash-consistent persistence and actual PCS remain unvalidated. See SECURITY_MLS_LIFECYCLE.md.

## Phase 6 update

SEC-011 remains open: V14 candidate encrypts message and attachment insertion times with record-scoped AAD; remaining plaintext metadata classified in SECURITY_STORAGE_METADATA.md. New subfinding: profile expiry is plaintext and checked before password authentication; active local modification can cause deletion or suppress expiry. V1–V13 migrations also run before authentication. No exploit test or remediation of these legacy policies in this cycle.


## Phase 7 update

Phase 7 update: SEC-012 partially mitigated by mandatory signed asset inventory, build attestations, native signing gates and protected release environments; hosted execution and owner configuration remain BLOCKED. Existing unsigned manual packages remain non-production.

## Phase 8 additions

| ID | Priority | Finding | Evidence and status |
|---|---|---|---|
| SEC-017 | P2 | Pairwise identity length parser can panic on a truncated bundle-length field | Static source trace; checked read and Rust regression added; runtime reproduction BLOCKED; remote reachability not established. |

SEC-013: 15 declared targets, new campaign evidence runner and schedules, but no actual fuzz execution or measured coverage. See SECURITY_FUZZING.md.

## Phase 9 update

SEC-014 remains REQUIRES_EXTERNAL_VALIDATION; audit preparation package added. SEC-015 partial: corrected stale direct QUIC claim and README test/document paths, but full UI claims review and runtime validation remain open. `audit/INTERNAL_REVIEW.md` records channel/version binding, key confirmation and deniability questions as hypotheses for independent review, not proven exploit findings. No risk acceptance.

## Phase 10 update

| ID | Priority | Finding | Status |
|---|---|---|---|
| SEC-018 | P2 | Live Tor probe omitted reciprocal PQ pins and checked connection only | Candidate test tooling correction; Rust and real Tor execution BLOCKED |
| SEC-019 | P1 | Leakage harness could pass a case without complete capture or trace | Candidate evidence gate added; Python fixtures pass; real namespace validation BLOCKED |

## SEC-020 — Filtered regression false success and timeout handling (Phase 11)
Priority P1, validation integrity. Filtered cargo test invocations in security.yml can exit zero with zero tests. Candidate routes them through run_system_validation.py, rejects contradictory failed summaries and unknown modes, anchors summary matching, and attempts POSIX process-group cancellation on timeout. Python fixtures passed; hosted execution and intended test inventory remain unvalidated. See SECURITY_CROSS_PHASE_REVIEW.md.

## R11-01 remediation candidates
- P1 scheduler flush: idle dummy writes no longer count as real bytes in flight; paused-clock regression pending.
- P1 storage row substitution: V15 authenticated record digest binds ciphertext and encrypted time to indexed row. Historical legacy substitution and replay remain open. Rust validation pending.
- P1 pre-auth expiry: expiry wipe now requires authenticated normal unlock and authenticated policy; legacy nonzero plaintext policy requires reconfirmation. Duress and rollback integrity separate and unresolved. Rust validation pending.

R11-02 update SEC-009: independent authenticated enrollment ledger and explicit restoration candidate added; deletion of a revoked credential no longer intentionally restores global routing. Automatic bilateral enrollment, runtime verification and root-level identity separation remain unresolved. See SECURITY_PAIRWISE_REMEDIATION.md.

R11-03 update SEC-009/010: group commit sender bypassed sticky pairwise resolver; final ACK persistence could save all-ACKed pending operation rejected on restore; singleton operation could remain pending; delayed ACK could overstate key freshness. Source candidates address these, extend delivery guards and retry scheduling; Rust validation BLOCKED. No full PCS, persistence atomicity, or availability claim. See SECURITY_MLS_REMEDIATION.md.

R11-04 SEC-011: V17 candidate minimizes unused metadata and encrypts five exact contact/route/credential write timestamps; redundant trust state removed after authenticated legacy comparison. SQL fixtures pass, Rust validation BLOCKED. MLS/control and route state/generation exposure, rollback and historical storage leakage remain open; see SECURITY_METADATA_REMEDIATION.md.
