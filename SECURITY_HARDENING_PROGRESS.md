# Security hardening progress

**Phase 7 supply-chain policy: IMPLEMENTED (candidate), local signing tests TEST_PASSED; hosted attestations, native signing and release BLOCKED. Phase 6 storage metadata: IMPLEMENTED (partial, uncompiled); SQLite-only schema tests TEST_PASSED; real encrypted vault extraction BLOCKED. Phase 5 MLS lifecycle: IMPLEMENTED (partial, uncompiled); SEC-010 remains open and PCS/FS validation BLOCKED. Phase 4 pairwise route policy: IMPLEMENTED (partial, uncompiled); default enforcement for enrolled contacts, automatic provisioning and full unlinkability NOT_STARTED/BLOCKED. Phase 3 traffic shaping: IMPLEMENTED (uncompiled candidate), synthetic model TEST_PASSED; Rust/CI/live Tor validation BLOCKED or NOT_STARTED. Phase 1–2 P0 dependency and build blockers remain. Production release: BLOCKED.**

Date 2026-12-03; original archive commit marker `bc77734f30a762557647cef50426c616b3087173`; archive SHA256 `6e115a7236074af9b0f403386ed1d4bf963e2243372042519cf1190f175335a6`. ZIP lacks .git, so original marker is not independently authenticated; no new commit ID. Environment Debian 13 x86_64/Python 3.13.5, no Rust tools. Manifest MSRV 1.95. All 14 Cargo manifests parsed and source execution paths sampled; not exhaustive line-by-line audit or upstream feature/reachability analysis.

## Cycle P0-Baseline-01

Observation: lock inventory, manifests, CI, release packaging, production transport/controller, identity, MLS, vault schema, and available test inventory. Hypothesis confirmed by static inspection: dependency drift, stale root SBOM, incomplete traffic scheduler, pairwise flag off, refresh gating, clear storage metadata and unsigned publication. Threat analysis and root causes: SECURITY_FINDINGS.md, THREAT_MODEL.md. Design/rejected alternatives: SECURITY_DECISIONS.md. No production source or lockfiles modified. Added seven requested documents, `scripts/security_baseline.py`, `security-evidence/phase-0/lock-inventory.json`, `security-evidence/phase-0/commands.txt`. Commands and actual exits: SECURITY_VALIDATION.md. New static check produces deterministic output and correctly fails against known baseline defects. Existing Python diagnostic and target-list checks pass. No Rust tests, security gates, network measurements, performance benchmarks or audit executed. Residual risks: RESIDUAL_RISKS.md.

| Phase / task ID | Priority | Status | Next action |
|---|---|---|---|
| 0 static baseline | P0 | IMPLEMENTED | Extend review with actual resolver, upstream dependency sources and CI evidence |
| 0 runtime baseline | P0 | BLOCKED | Obtain supported Rust environment |
| 1 SEC-001/003 dependency remediation | P0 | BLOCKED | Obtain compatible upstream fix and Rust resolver/build environment; both locks still affected |
| 1 offline advisory policy | P0 | TEST_PASSED | Nine unit tests pass; actual locks correctly fail; GitHub CI not executed |
| 2 locked build policy | P0 | TEST_PASSED | Eight new Python tests pass; CI wiring statically checked only |
| 2 SEC-002/004/005 actual synchronization and builds | P0 | BLOCKED | 46 critical identity differences; resolve graph using Cargo, regenerate SBOM, execute all gates |
| 3 SEC-006/007/008 traffic | P1 | IMPLEMENTED | Candidate v2 authenticated scheduler; compile, test and benchmark after P0 |
| 3 synthetic model | P1 | TEST_PASSED | Five Python tests; live measurements pending |
| 3 live security properties | P1 | BLOCKED | Rust toolchain and Tor lab needed |
| 4 SEC-009 pairwise route policy | P1 | IMPLEMENTED | Uncompiled candidate; validate sticky enrollment and inbound route checks |
| 4 automatic provisioning / unlinkability | P1 | BLOCKED | Design bilateral migration, per-contact Arti provisioning, scoped MLS credentials and tombstones |
| 5 SEC-010 MLS lifecycle candidate | P1 | IMPLEMENTED | Compile candidate, validate opt-in and mandatory suite checks |
| 5 SEC-010 full FS/PCS and non-admin recovery | P1 | BLOCKED | Commit coordination, key erasure, crash/rollback, independent validation |
| 6 SEC-011 private insertion times | P2 | IMPLEMENTED | V14 candidate; execute Rust migration and AEAD tests |
| 6 SEC-011 SQL migration fixtures | P2 | TEST_PASSED | Six SQLite-only tests; not encryption validation |
| 6 remaining metadata and real vault extraction | P2 | BLOCKED | Protect contact and epoch/sequence metadata; test actual encrypted migration |
| 7 SEC-012 signed inventory and provenance workflow | P1 | IMPLEMENTED | Test hosted gates, configure protected environments and credentials |
| 7 local Ed25519 signing fixtures | P1 | TEST_PASSED | 12 tests; no production signatures |
| 7 native signing / production attestations | P1 | BLOCKED | Owner setup and platform/CI validation required |
| 8 SEC-013 fuzz harnesses and campaign runner | P2 | IMPLEMENTED | 15 declared targets; validate Rust and sanitizer campaigns |
| 8 SEC-013 campaign runner tests | P2 | TEST_PASSED | 8 new Python tests, not Rust fuzz results |
| 8 SEC-013 actual fuzz and coverage | P2 | BLOCKED | Cargo missing; all 15 attempts blocked |
| 8 SEC-017 truncated pairwise parser | P2 | IMPLEMENTED | Candidate checked read and regression; execute Rust test |
| 9 audit preparation | P1 | IMPLEMENTED | Source and evidence package delivered; review exact compiled revision |
| 9 SEC-014 independent audit | P1 | REQUIRES_EXTERNAL_VALIDATION | Owner selects and authorizes external auditor |
| 10 system validation infrastructure | P1 | IMPLEMENTED | Runtime validation blocked |
| 10 actual system validation | P1 | BLOCKED | Live multi-device/traffic/leak/resource validation |
| 11 cross-phase review | P1 | IMPLEMENTED | SEC-020 candidate; P0 remediation remains blocked |
| 12 persistent progress reconciliation | P1 | INVESTIGATING | Consolidate canonical handoff |
| 13 final gates | P0 | BLOCKED | See above; no production release |
| 14 final deliverables | P1 | NOT_STARTED | Phase 11 candidate, not final hardened application |

## Resume instructions

Read findings, validation, decisions, architecture, threat model, residual risks. Run `python3 scripts/security_baseline.py --check` (currently expected exit 1). Follow Rust commands in SECURITY_VALIDATION.md. First obtain exact upstream source and resolver evidence for SEC-001/003; do not modify the cryptographic primitive or add a blanket advisory exception. Establish baseline build results and then make small reviewable changes. Re-run audit and native and fuzz gates after each change. Do not assign final security scores until defined threat model and sufficient validation support them.

## Cycle P1-Dependency-01

Verified RustSec version floors and upstream SSH fork semver constraints; traced local direct parents and active keystore startup. Selected fail-closed policy instead of unvalidated crypto changes. Modified deny.toml, security.yml and build.yml; added dependency-policy.yml, scripts/check_crypto_advisories.py, scripts/test_crypto_advisories.py and SECURITY_DEPENDENCY_REMEDIATION.md. Added Phase 1 evidence JSON and command logs. Nine Python unit tests passed; actual lock check exit 1 (four violations); no Rust execution or performance measurements. Production Rust source and both lockfiles unchanged. No new Git commit (archive without .git). Residual risk and detailed resume procedure in SECURITY_DEPENDENCY_REMEDIATION.md; no exception accepted.

## Cycle P2-Build-01

Added pinned stable and candidate nightly toolchains, static shared lock identity policy, guarded fuzz invocations, regression tests, reusable locked graph and CI gates, and target-filtered workspace SBOM generation. Tagged release now depends on security, CI and package matrix. Replaced retired macOS runner. Eight new Python tests plus nine Phase 1 tests pass; SBOM internal self-tests and workflow static assertions pass. Actual graph gate exit 1 (46 critical identity differences, 87 total, seven stale exact pins, stale root SBOM); known advisory guard exit 1. Cargo metadata/build and SBOM generation blocked: cargo missing. Both lockfiles and production Rust source unchanged. No new commit or performance measurements. Detailed scope, modified components, instructions, and closure criteria: SECURITY_BUILD_REPRODUCIBILITY.md; evidence: security-evidence/phase-2/. Phase 3 may be designed, but P0 remains blocking and production transport modifications must not be claimed validated without Rust tests.

## Cycle P3-Traffic-01

Replaced pre-authentication ShapedStream on managed Tor with a scheduled stream above the existing PQ AEAD boundary. New mandatory v2 protocol; fixed records, independent timers, bounded byte batching, idle cover, provisional three profiles, backpressure, timeouts and cancellation. Direct v1 remains unchanged. Changed network Cargo manifest (test features only), lib.rs, lib/part_1.rs, lib/part_2.rs, tor/transport.rs, pq_transport.rs, privacy.rs; added traffic_shaping.rs, model and model tests; added CI job. See SECURITY_TRAFFIC_SHAPING.md for protocol, selected/rejected design, limitations and next steps. 22 total Python tests pass, diagnostic guard passes, simulation executed with 12 seeds. New Rust tests NOT executed; no compiler, formatter, real Tor or performance validation. Production source candidate may contain compile/runtime defects; both Cargo.lock files intentionally unchanged. No commit ID (archive has no .git). Existing P0 issues remain. Phase 4 design can be undertaken only with these blockers preserved; validate P3 before further protocol modifications whenever infrastructure permits.

## Cycle P4-Pairwise-01

Traced identity derivation, recipient-bound endpoint exchange, encrypted storage, workers, application sends/receives and redial. Selected sticky existing enrollment over globally flipping an unprovisioned flag. Changed controller impl_pairwise, impl_messaging, impl_setup, impl_file_transfer, impl_network, prelude_3 and tests_2; added targeted security CI job and SECURITY_PAIRWISE_IDENTITIES.md. Enrolled contacts must use validated pairwise routes for ordinary application traffic; explicit global bootstrap stays possible. Controller deletion blocked until tombstone/erasure migration. Legacy contacts remain global. 22 previous Python tests and diagnostic guard pass; both prior P0 gates fail; Rust tools absent. No Rust test, live migration, per-contact onion provisioning, runtime benchmark or independent validation completed. No lockfiles changed; no Git commit. Residual root credential linkability, owner provenance, global manual dial and pending-frame leakage remain. See phase-4 evidence and specification.

## Cycle P5-MLS-01

Reviewed OpenMLS create/join/load, signed commit authorization, epoch and pending-operation persistence, delivery guards and replay outcomes. Selected explicit guarded offline scheduling over default availability regression or unsafe multi-author commits. Added unknown/future timestamp handling, mandatory ciphersuite checks, restricted self-update proposal handling, five Rust regression scenarios including synthetic provider snapshot, and security CI job. Modified controller prelude_1, impl_conversations and tests_1; groups part_1/2/3 and mls_conversation tests; security workflow. 22 existing Python tests pass; diagnostics 164 files; YAML/TOML parse; both P0 gates fail. Rust toolchain missing; no new Rust test executed, no benchmarks or live system validation. No Git commit or lockfile changes. Full non-admin PCS, channel refresh, actual secret erasure, crash consistency and rollback remain open. Next: Phase 6 storage metadata classification and migration design, preserving P0 and prior unvalidated candidates. See SECURITY_MLS_LIFECYCLE.md and phase-5 commands.

## Cycle P6-Storage-01

Classified all 15 tables and sidecars; selected authenticated row-bound encryption of message and attachment insertion timestamps (V14) instead of unvalidated full-file encryption or changes to MLS/control integrity structures. Modified storage lib module/parts 1, 2_impl_2 and 3, attachments; added metadata.rs, Rust unit/integration tests, Python SQL fixture tests, CI job and SECURITY_STORAGE_METADATA.md. Existing payloads and keys retained; authenticated migration transaction preserves rowids and exact timestamps; old insertion-time queries fail. Added journal symlink check and best-effort WAL truncate. Six SQL-only tests pass including synthetic disk marker and rollback. Previous 22 Python tests run again; see phase-6 evidence. Rust unavailable, new Rust tests not run; no real-vault extraction, large-vault or crash validation. Existing contact update times, epochs, sequences, profile metadata and equality/size leakage remain; active unauthenticated expiry risk documented. No dependency/lock changes or Git commit. Next Phase 7 supply-chain security; P0 blockers remain.

## Cycle P7-SupplyChain-01

Observed unsigned checksum publication, optional native signing, checksum self-inclusion and lack of provenance. Selected detached Ed25519 signed full asset inventory plus per-build GitHub/Sigstore provenance, native Authenticode and Developer ID/notarization gates; no auto-updater introduced. Split read-only CI and protected release build jobs, retain P0 gates before native signing and publication, disable release build cache and checkout credential persistence, pin new attestation action. Added scripts/release_manifest.py, test_release_manifest.py, record_release_build.py, SECURITY_SUPPLY_CHAIN.md; modified workflows and Windows/macOS packaging, packaging notices and persistent documents. Twelve local test-key tests and 28 earlier Python tests passed; Linux synthetic executable packaging passed. YAML, pin and gate assertions and shell syntax checks passed. Known advisory and graph gates fail; no production signature, native validation, hosted attestation or Rust tests. No lockfiles or Rust source changed. No Git commit (archive). No performance measurements. Owner must configure protected environments, trusted public key, platform certificates and accounts. Remaining freshness, binary SBOM, key revocation and independently verified provenance risks documented. Next Phase 8: fuzzing and adversarial validation; P0 remains blocked.

## Cycle P8-Fuzz-01

Expanded from 11 to 15 declared targets using existing identity dependency; added four new harnesses and nine synthetic corpus seeds, required existing PQ proof harness, tightened source inventory, added exhaustive shaped-record bounds and fragmented/truncated stream tests. Identified SEC-017 via static review: unchecked bundle-length slice after variable-length peer and signature; candidate checked read and regression added. Replaced smoke loop with per-target runner and evidence, added nightly/manual extended CI, documented continuous 24/72-hour runs, crash triage and limitations in SECURITY_FUZZING.md. 48 Python tests passed (8 new); diagnostics 170 Rust files, YAML/TOML pass. Actual invocation blocked for 15/15 targets, zero fuzz processes; no coverage or crash findings from execution. Existing P0 gates fail. Both lockfiles unchanged; no Git commit, no Rust or hosted workflow execution. Next Phase 9 audit preparation, not external audit.

## Cycle P9-Audit-01

Phase 9 audit readiness IMPLEMENTED; independent audit REQUIRES_EXTERNAL_VALIDATION. Source-walked transport transcript, identity/trust, MLS refresh, storage unlock and release boundaries. Added audit/ protocol/key map, claim matrix (15 claims), internal review, RFP, reproduction and snapshot inventory tooling; corrected stale QUIC description and README paths. No functional protocol changes; no lockfile changes. No external auditor engaged, no production credentials, no independent verification. See SECURITY_AUDIT_READINESS.md and security-evidence/phase-9/commands.txt for actual test results. P0 blockers remain; next Phase 10 system-level validation, with real runtime prerequisites still blocked.

Fresh checks: 56/56 Python tests (8 new inventory tests), diagnostic guard 170 Rust files, 15 target declarations, 15 claim anchors, both P0 checks exit 1. No Rust tools found. Snapshot verification is byte consistency only; archive digest separately supplied.

## Cycle P10-System-01

Inspected Phase 9 snapshot, existing local Rust integration tests and managed Tor probes. SEC-018 missing reciprocal PQ pins and connection-only live success criteria; candidate corrected with bidirectional synthetic payload verification and timing markers. SEC-019 per-case capture evidence weakness; candidate requires completed packet capture, zero kernel drops, readable trace, both positive-control channels and non-skipped control. Added system validation runner, ten Python tests, CI job, coverage matrix and measurement plan (`SECURITY_SYSTEM_VALIDATION.md`). Local test runner attempted nine suites and opt-in live probe: all BLOCKED (no Cargo/rustc), no runtime measurements. Actual leakage harness attempted, blocked by missing tools/binary. No production Rust source or lockfile changes, no Git commit in archive. Existing P0 blockers remain. Next cycle Phase 11/12 reconcile evidence and prioritize unresolved dependency/build gates before any production declaration.

## Cycle P11-Review-01

Phase 11 focused cross-phase review IMPLEMENTED; not an exhaustive source or independent audit. SEC-020 evidence integrity candidate: seven filtered Rust regressions and MLS suite routed through stricter evidence runner, per-job artifacts, timeout cleanup, five new runner tests. SEC-001/003 exact lockfile dependency path trace with five new tests; both affected packages remain in both graphs. 76 Python tests passed, no Rust compilation. No production Rust source, manifests or lockfiles changed. No commit ID (archive). Remaining phase risks and selected/rejected design in SECURITY_CROSS_PHASE_REVIEW.md; commands in security-evidence/phase-11/. P0 gates remain BLOCKED. Phase 12 progress reconciliation and handoff next; Phase 13 cannot declare readiness.

## Cycle R11-01 — explicit remediation pause

Phase 12 postponed at user request. R11-01A dummy flush liveness, R11-01B message row binding, R11-01C authenticated expiry implemented as source candidates; new V15 storage migration. 79 Python tests passed (3 SQL-only V15 tests), five new Rust tests not executed. New expiry behavior requires owner reconfirmation of legacy nonzero policies. No Git commit or dependency changes. Full details, selected/rejected designs and remaining backlog in SECURITY_REMEDIATION_CYCLE.md. P0 and runtime validation BLOCKED; pairwise provisioning and MLS non-admin recovery still incomplete. Do not advance phase or use production vaults until validated.

## Cycle R11-02 — pairwise lifecycle remediation

R11-02A V16 authenticated enrollment ledger, atomic revoked credential/binding deletion, retired relationship rejection, V15 migration and restart tests: IMPLEMENTED, Rust validation BLOCKED. R11-02B explicit managed-Tor restoration API and current-trust/continuity/single-pin enforcement: IMPLEMENTED, runtime validation BLOCKED. Three new SQLite fixtures passed with dummy ciphertext. No new dependencies or Git commit. See SECURITY_PAIRWISE_REMEDIATION.md and security-evidence/remediation-r11-02/. Automatic onboarding, contact-scoped service creation, automatic restoration, worker event provenance, root/MLS unlinkability and rollback remain open. Phase 12 remains suspended. Next focus: R11-03 MLS lifecycle remediation, or P0 dependency/build remediation whenever a working toolchain is available.

## Cycle R11-03 — MLS lifecycle remediation

R11-03A owner-aware group dispatch and duplicate suppression; B single final snapshot and singleton completion; C correlated idempotent parent ACK; D delivery/connectivity guards and generation-time key age; E bounded round-robin pending Update retry. IMPLEMENTED (uncompiled). Three additional Rust tests and updated refresh regressions; 82 prior Python tests passed; two targeted Rust suites BLOCKED, existing P0 gates fail. No dependency/schema/wire changes, performance measurement, Git commit or risk acceptance. See SECURITY_MLS_REMEDIATION.md and security-evidence/remediation-r11-03/. Non-admin commit coordination, permanent offline ACK starvation, negative ACK recovery, channel refresh, atomic persistence, secret erasure and PCS remain incomplete. Phase 12 suspended; next R11-04 metadata or P0 whenever toolchain available.

## Cycle R11-04 — contact and profile metadata remediation

SEC-011: V17 candidate removes unused profile creation and singleton rotation timestamps, scrubs migration dates, removes redundant plaintext trusted-contact state, encrypts five contact/route/credential update times while preserving chronological list semantics. Existing V16 ledger checks retained before migration. Modified storage modules, older migration/cap fixtures and CI; two new unexecuted Rust integration tests and four SQL-only Python tests. 86/86 Python tests pass; Rust storage suite BLOCKED; both P0 gates fail. No dependencies/lockfiles changed, no Git commit or benchmarks. See SECURITY_METADATA_REMEDIATION.md and security-evidence/remediation-r11-04/. MLS/control epochs and sequences, route state/generation, index equality/counts, full-vault rollback and real migration verification remain open. Phase 12 suspended; next R11-05 or P0 when build host available.

## Cycle R11-05 — dynamic PQ contact authorization (source candidate)

Fixed the startup-only ML-DSA-65 pin snapshot design at source level: successful SAS publishes a vault-validated pin to the running registry; trust loss invalidates leases, suppresses redial and stops isolated pairwise workers; protocol payloads and queued outbound commands are authorization-tagged. Extended contact-trust integration and added registry/stream/queue regressions. Rust compilation, formatting, tests, Clippy and audit remain BLOCKED (toolchain unavailable; exit 127). Python suite 86/86 PASS and diagnostic guard PASS (172 files). Static inventory FAIL (existing root SBOM and fuzz exact-pin mismatches). No dependency/lockfile change. See `docs/security/PQ_AUTHORIZATION_LIFECYCLE_REMEDIATION.md` and `security-evidence/pq-authorization/`. Do not declare P0 closed or release readiness; run `bash scripts/validate_pq_authorization.sh` on the Rust-equipped host and complete remaining failure/concurrency/live-route validation.

## Cycle R11-06 — PQ fixture alignment and dependency follow-up

Developer R11-05 evidence: SAS integration and full contact-trust target passed, workspace check passed. Network unit tests 124 passed/1 ignored; network direct integration 2 failed; controller integration 12 failed; Clippy, root/fuzz audits and static baseline failed. R11-06 corrects unpinned positive fixtures, supplies a vault-backed custom file-policy constructor, strengthens plaintext fixture and preserves explicit QUIC/relay fail-closed policy, and addresses the reported Clippy lint. See `docs/security/R11_06_TEST_FIXTURES_AND_DEPENDENCIES.md`. Python 86/86 and diagnostic guard pass on R11-06; all Rust execution blocked (no cargo in this environment). Root/fuzz lock and SBOM policy still fail; no dependency exceptions added. Source candidate only; next action is local Rust test/Clippy execution, then resolver-based dependency remediation with full audit results. Release remains BLOCKED.
