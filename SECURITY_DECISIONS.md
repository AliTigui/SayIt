# Security decisions — Phase 0

- ADR-S00-01: Preserve uploaded source, manifests and lockfiles byte-for-byte. Add baseline documents and a read-only inventory script; Phase 0 is investigation, not speculative remediation. Rejected: hand-edit dependency versions or suppress advisories without an actual resolver/build.
- ADR-S00-02: Treat known affected lock entries as release blockers until eliminated or independently justified. Do not confuse vulnerable dependency presence with demonstrated exploitability. Rejected: incompatible crypto-bigint override, disabling Tor or PQ authentication to resolve dependency graph.
- ADR-S00-03: Use static evidence when runtime evidence is unavailable. New script checks exact pins and SBOM digest; it does not replace metadata, audit, deny, build or fuzz execution.
- ADR-S00-04: Prefer supported upstream upgrade of coherent Arti stack, then minimal feature reduction only if functionality and reachability validated. If upstream still pins old elliptic-curve or RSA, investigate a supported upstream fix or reviewed backport. No patch selected yet.
- ADR-S00-05: Design future traffic scheduler at authenticated record layer, not raw onion wrapper. Compare latency, overhead, replay/fragmentation, negotiation, and DoS before implementation. No wire format change authorized by this baseline.
- ADR-S00-06: Do not flip pairwise flag until onboarding, trust migration, route publication, restart and recovery tested. Fail closed instead of silent global fallback when enabled. No default change in Phase 0.
- ADR-S00-07: Do not describe this internal AI-assisted assessment as independent. No deployment, audit engagement, credential generation, or release publication performed.

## Phase 1

- ADR-S01-01: Remove unapproved advisory exception; conservatively enforce stable advisory version floors across both lockfiles, even for optional entries. Reject all exceptions until a reviewed policy is authorized. Do not confuse version checking with full audit.
- ADR-S01-02: No speculative crypto manifest/lockfile edits. Upstream fork has incompatible semver requirements; exact sources and builds unavailable.
- ADR-S01-03: Reuse dependency policy in security CI and tagged publication; independent static and database jobs prevent one failure from suppressing the other. No production signing or tag protection changes in this cycle.

## Phase 2 decisions
Pin Rust 1.100.1 and candidate nightly 2026-12-01 rather than floating channels; maintain declared MSRV. Use strict conservative shared critical package identity comparison, not blanket all-dependency equality. Reject manual lockfile/SBOM fabrication. Use locked metadata preflight and mutation detection for cargo-fuzz plus separately locked bin build. Release requires CI/security/package jobs. Target-filtered native-feature workspace inventory is not claimed binary SBOM.


## Phase 3 update

Phase 3 decision: authenticated byte-stream scheduler with fixed records over existing AEAD, mandatory v2 Tor protocol, no raw fallback. Rejected pre-auth dummy header, opportunistic writes, and custom crypto. Provisional profile rates require real benchmarks. See SECURITY_TRAFFIC_SHAPING.md.

Phase 4 decision: use persisted enrollment rather than globally enable an unprovisioned worker policy. Reject controller deletion until a durable tombstone and key erasure migration are designed. Do not change MLS or crypto primitives without reviewed migration and compiler.

Phase 5: retain serialized admin-only commits pending reviewed coordination; opt-in offline starts rather than default availability regression. Unknown/future local refresh timestamp is due, not proof of freshness. Explicit fixed-suite checks instead of changing cryptographic primitives. No key-deletion or PCS claims based on stale epoch rejection.

Phase 6: selected exact-time AEAD with distinct AAD tags and existing DB encryption purpose, transactional schema rebuild, stable rowid preservation, and best-effort WAL checkpoint. Rejected plaintext bucketing (loses exact values), order-preserving encryption (leaks order), and full-file encryption for this uncompiled milestone (changes dependency and unlock design). Deferred MLS/control/index metadata migrations to preserve integrity.


## Phase 7 update

Phase 7: detached Ed25519 inventory and GitHub OIDC provenance chosen over unsigned checksums or custom cryptographic algorithms; separate CI/production permission boundaries; native signing required, no fake credentials or auto-update. Protected environments and key distribution are owner obligations; no SLSA level claimed. See SECURITY_SUPPLY_CHAIN.md.

## Phase 8 decisions

Use public existing identity APIs and internal network regression tests rather than add unresolved fuzz dependencies or expose private production parsers. Preserve both lockfiles. Record failed/blocked/incomplete campaigns explicitly; retain synthetic inputs and artifacts without auto-import. Hosted extended runs are capped at four hours per target; continuous longer runs require approved infrastructure. SEC-017 uses a checked slice, not panic suppression.

## Phase 9

Selected a traceable, hash-bound audit preparation snapshot and explicit external review scope instead of claiming independent audit, assigning unsupported security scores or changing cryptographic composition without tests. Corrected stale QUIC UI text based on active transport code; no other runtime changes. Full protocol verification remains external and system testing pending.

Phase 10: use reciprocal synthetic PQ pins and payload checks rather than accepting connection events alone; require per-case capture evidence and positive detector control. Reuse production integration suites without altering crypto or transport behavior. Public Tor validation remains explicit opt-in; isolated fixtures do not substitute for live multi-device testing. No thresholds fabricated from blocked runs.

Phase 11: chose validation integrity and exact dependency identity tracing rather than adding new protocol changes to uncompiled candidates. Rejected manual lockfile edits and unsupported runtime reachability assertions. Reuse system runner for filtered suites; named test inventory is a separate future improvement.

R11-03: fix owner-aware group dispatch, local delivery/connectivity guards, singleton/final ACK handling and bounded exact-operation retries without weakening admin or all-ACK authorization. Rejected timeout-based ACK acceptance, uncoordinated multi-author commits and automatic eviction. Full PCS and persistence atomicity remain unresolved.

R11-04: remove unused creation/singleton update timestamps and scrub migration dates; encrypt five ordering timestamps with existing DB AEAD and distinct row/table AAD; validate old redundant trust state before removing it. Preserve route/MLS/control integrity inputs and blind indexes instead of speculative format overhaul. In-memory exact sort instead of order-preserving encryption. No whole-vault rollback guarantee without independently protected freshness anchor.
