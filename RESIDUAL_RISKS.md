# Residual risk register

All risks open; none accepted on behalf of project owner. Project owner must assign accountable maintainers and review dates before release. P0 blocks production; P1 requires explicit decision. See SECURITY_FINDINGS.md for evidence.

| Risk | Related findings | Condition for closure | Status |
|---|---|---|---|
| Affected cryptographic arithmetic / RSA | SEC-001/003 | Full graph audit; compatible upstream fix or rigorously reviewed non-reachability; tests and platform analysis | INVESTIGATING |
| Stale resolution and SBOM / absent build evidence | SEC-002/004/005 | Reproduce locked native/fuzz builds, regenerate SBOMs, collect all required gates | BLOCKED |
| Timing/volume/social-graph correlation | SEC-006/007/008/009 | Authenticated scheduler, pairwise migration and measured traffic experiments; residual Tor correlation explicitly retained | INVESTIGATING |
| Key compromise and stale epochs | SEC-010 | MLS state-machine and actual compromise-recovery tests, external protocol review | INVESTIGATING |
| Local metadata leakage | SEC-011 | Column audit, migration, locked extraction and sidecar tests; host caveats remain | INVESTIGATING |
| Supply-chain compromise | SEC-012 | Signed release, protected tag workflow, required gates, attestations, artifact verification | INVESTIGATING |
| Parser/state vulnerabilities | SEC-013 | Extended fuzz, adversarial state-machine tests, reproducible results | INVESTIGATING |
| Unvalidated cryptographic and anonymity claims | SEC-014/015 | Live Tor tests, independent cryptographic audit, accurate UI and documentation | REQUIRES_EXTERNAL_VALIDATION |
| Compromised unlocked endpoint / global observer | threat model | Architecture cannot eliminate these adversaries; disclose limitations, evaluate feasible alternatives | REQUIRES_EXTERNAL_VALIDATION |

Phase 1 update: SEC-001/003 BLOCKED (not fixed); SEC-012 dependency gate added but CI execution, release signing, provenance and branch/tag protections pending. Current policy accepts no advisory exceptions. No new risk acceptance.

## Phase 2 residuals
Critical lock graph policy fails; no Cargo synchronization or SBOM regeneration, no toolchain compatibility/CI/platform execution. cargo-fuzz mutation detection is not atomic lock enforcement. Actual feature/target equivalence, native binary inventory and bit-reproducible builds remain unestablished. P0 release block retained.


## Phase 3 update

Phase 3 residual risks: uncompiled transport candidate, possible interoperability and task-lifecycle defects, bandwidth cost, pending application settings/consent, offline and idle-timeout leakage, setup/teardown and global traffic correlation. P0 dependency/build blockers unchanged; see SECURITY_TRAFFIC_SHAPING.md.

Phase 4 residual: no automatic provisioning/restoration, no full MLS/root unlinkability, no encrypted tombstone, global bootstrap/manual dials and queued frames remain, no owner-tagged events or runtime verification. Existing experimental pairwise records now require provisioning before normal traffic.

Phase 5 residual SEC-010: offline ACK starvation, old-epoch remote buffered messages, delayed ACK age ambiguity, non-admin and derived-channel recovery gaps, provider/controller persistence atomicity, whole-vault rollback, stolen signing keys and secret erasure unvalidated. Candidate is not a resolved PCS implementation.

Phase 6 SEC-011 residuals: uncompiled V14 migration; no real vault extraction, crash/rollback or large-data validation; preexisting plaintext profile/contact/epoch/control metadata; blind-index equality, rowids, counts, sizes, access patterns, historical WAL/snapshots, OS caches and compromised endpoint. Plaintext pre-auth expiry and legacy migration side effects require separate remediation. No secure erasure or whole-vault encryption guarantee.


## Phase 7 update

Phase 7 update: SEC-012 candidate policy implemented, local Ed25519 fixture tests pass. Actual GitHub attestations, platform signatures and notarization, protected environment/tag setup, key trust distribution/revocation, reproducible builds, binary composition, and update freshness remain open. No risk accepted.

Phase 8: SEC-013 remains open (no real fuzz execution or measured coverage). SEC-017 checked read candidate remains unvalidated; reproduce malformed pairwise-record handling on a Rust host, investigate reachability. Scheduler, MLS, migration, handshake and concurrency fuzz coverage is incomplete. Long-campaign resource limits, corpus review and hosted artifact retention require operational validation.

Phase 9: independent audit remains uncommissioned and unperformed; source-only protocol notes and claim mapping cannot substitute for review of a compiled exact commit. P0 gate failure, absent toolchain, incomplete formal specification, missing real-system evidence and owner authorization remain blockers. Internal review questions on handshake version/channel binding and key confirmation are open, not demonstrated exploits. No risk accepted.

Phase 10: system validation runner and corrected probes are candidates, not runtime assurance. SEC-018/019 await actual Tor/namespace execution; detector scope excludes general egress and DNS infrastructure. Multi-device, hard restart, resource, long-duration and GUI validation not established. All P0 release blockers remain; no risk acceptance.

Phase 11: SEC-020 candidate prevents zero-test success for filtered CI suites; named test coverage and hosted execution still open. Exact lockfile path trace is not runtime reachability. Review conversation-scoped message AAD vs row-scoped encrypted timestamps, scheduler flush liveness and pre-auth expiry. No risk acceptance; P0 gates remain blocked.

R11-01: scheduler flush flag, V15 record binding and expiry authentication candidates implemented; Rust execution BLOCKED. Legacy historical row authenticity, full rollback and valid-policy replay, duress integrity, remaining plaintext metadata and network liveness remain open. See SECURITY_REMEDIATION_CYCLE.md. Nonzero legacy expiry requires explicit reconfirmation; no silent destructive migration. P0 blockers retained.

R11-02: SEC-009 V16 sticky enrollment ledger and explicit managed-Tor restoration candidates implemented. Missing/corrupted singleton fails closed; prior valid ledger replay/full vault rollback remain possible. Logical credential deletion is not physical erasure. Dedicated state-directory isolation and correct original port are caller responsibilities; no automatic provisioning, startup restoration or root/MLS unlinkability. No Rust execution or risk acceptance.

R11-03: SEC-009/010 focused source fixes, all uncompiled. Legacy terminal ACK replay and completed pending records may still need recovery; separate controller/provider/log transactions, memory-only outcomes, permanent offline/rejecting members, stale in-flight requests, missing receipts, legacy timestamps, non-admin PCS and derived channels remain open. No risk acceptance.

R11-04: SEC-011 V17 source-only metadata candidate; five encrypted update times, trust state removal, removed unused timestamps and scrubbed migration dates are not validated in Rust. Historical plaintext, same-row replay, remaining route state/generation, MLS epochs, control sequences, record counts and blind-index equality, filesystem patterns and full rollback remain. No migration on production data until build and tests pass. No risk accepted.
