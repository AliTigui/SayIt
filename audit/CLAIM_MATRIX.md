# Security claim traceability matrix

Source anchors refer to this candidate, not executed proof. LOCAL_FIXTURE_ONLY means a limited local test; SOURCE_ONLY means implementation inspected, not runtime verified. No claim is independently validated.

## C01 — No mandatory centralized account or message server

Status: **SOURCE_ONLY**.

Source: `README.md:3`; `crates/network/src/lib/part_6.rs:84`.

Evidence: `SECURITY_ARCHITECTURE.md`.

Acceptance: Inspect all native runtime egress and deployment dependencies.

Limitations: Tor directories and peers remain external infrastructure; offline delivery not guaranteed.

## C02 — Managed Tor has no direct fallback transport construction

Status: **SOURCE_ONLY**.

Source: `crates/network/src/lib/part_6.rs:78`; `crates/network/src/tor/transport.rs:241`.

Evidence: `SECURITY_ARCHITECTURE.md`.

Acceptance: Test two native clients, Tor failure, DNS/IPv4/IPv6 egress, restarts and proxy misconfiguration.

Limitations: Static branch review, not packet-level evidence.

## C03 — Pinned PQ transport uses signed ephemeral KEM exchange and directional AEAD

Status: **SOURCE_ONLY**.

Source: `crates/network/src/pq_transport.rs:130`; `crates/network/src/pq_transport.rs:149`; `crates/network/src/pq_transport.rs:503`.

Evidence: `SECURITY_TRAFFIC_SHAPING.md`.

Acceptance: Review authentication composition, key confirmation, replay, negotiated version binding and secret destruction; execute transport tests.

Limitations: Noise is classical, PQ protocol is custom composition; no formal proof.

## C04 — Explicit contact verification and PQ admission

Status: **SOURCE_ONLY**.

Source: `crates/chat/src/controller/impl_trust.rs:374`; `crates/network/src/pq_auth.rs:327`.

Evidence: `SECURITY_ARCHITECTURE.md`.

Acceptance: Test pin substitution, first contact, SAS mismatch, replay and revoked credentials.

Limitations: Honest out-of-band verification required; cache and restart behavior not established.

## C05 — Mandatory MLS ciphersuite and group confidentiality

Status: **SOURCE_ONLY**.

Source: `crates/groups/src/lib/part_1.rs:52`; `crates/groups/src/lib/part_2.rs:63`; `crates/groups/tests/mls_conversation.rs:266`.

Evidence: `SECURITY_MLS_LIFECYCLE.md`.

Acceptance: Execute official vectors where applicable, wrong-suite admission, membership and cross-group tests.

Limitations: Pre-release provider and draft suite support; integration unvalidated.

## C06 — Forward secrecy and post-compromise security

Status: **BLOCKED**.

Source: `crates/chat/src/controller/impl_conversations.rs:455`; `crates/groups/tests/mls_conversation.rs:386`.

Evidence: `SECURITY_MLS_LIFECYCLE.md`.

Acceptance: Test compromise model with positive controls, fresh own-leaf updates, removed members, secret erasure and rollback.

Limitations: Admin-only commit, ACK barrier, channel groups and durable state gaps remain.

## C07 — Independent scheduled authenticated idle cover traffic

Status: **SOURCE_ONLY**.

Source: `crates/network/src/traffic_shaping.rs:111`; `crates/network/src/traffic_shaping.rs:328`; `crates/network/src/pq_transport.rs:798`.

Evidence: `SECURITY_TRAFFIC_SHAPING.md`, `security-evidence/phase-3/synthetic-model.json`.

Acceptance: Compile and test real transport with idle, load, loss, churn and resource constraints.

Limitations: Simulation is not a Rust or Tor measurement.

## C08 — Global traffic correlation resistance

Status: **NOT_ESTABLISHED**.

Source: `crates/network/src/traffic_shaping.rs:106`.

Evidence: `SECURITY_TRAFFIC_SHAPING.md`, `security-evidence/phase-3/synthetic-model.json`.

Acceptance: Controlled multi-vantage lab with reproducible traffic traces and uncertainty.

Limitations: Tor is low latency; no unconditional guarantee even after experiments.

## C09 — Enrolled contact route fails closed

Status: **SOURCE_ONLY**.

Source: `crates/chat/src/controller/impl_pairwise.rs:417`; `crates/chat/src/controller/impl_pairwise.rs:472`; `crates/chat/src/controller/tests_2.rs:700`.

Evidence: `SECURITY_PAIRWISE_IDENTITIES.md`.

Acceptance: Test provisioning, restart, revoke, wrong worker and queued global traffic.

Limitations: Legacy contacts and global bootstrap remain; no complete unlinkability.

## C10 — Password-protected record encryption and timestamp migration

Status: **SOURCE_ONLY**.

Source: `crates/crypto/src/kdf.rs:34`; `crates/crypto/src/subkeys.rs:89`; `crates/storage/src/metadata.rs:65`; `crates/storage/tests/private_metadata.rs:40`.

Evidence: `SECURITY_STORAGE_METADATA.md`, `security-evidence/phase-6/commands.txt`.

Acceptance: Real legacy vault migration, wrong password, crash and extraction tests.

Limitations: SQL fixtures use dummy ciphertext; metadata indexes, counts and historical data leak.

## C11 — Authenticated expiry and rollback resistance

Status: **NOT_ESTABLISHED**.

Source: `crates/storage/src/lib/part_1.rs:407`; `crates/storage/src/lib/part_1.rs:459`.

Evidence: `SECURITY_STORAGE_METADATA.md`, `RESIDUAL_RISKS.md`.

Acceptance: Review pre-auth expiry, duress semantics, external trust anchor and crash consistency.

Limitations: Active local modification and full snapshot rollback are open risks.

## C12 — Dependency integrity and reproducible locked builds

Status: **BLOCKED**.

Source: `Cargo.lock:1413`; `fuzz/Cargo.lock:5588`; `scripts/check_locked_graphs.py:23`.

Evidence: `security-evidence/phase-2/lock-policy.json`, `security-evidence/phase-8/advisory-gate.txt`, `security-evidence/phase-8/graph-gate.txt`.

Acceptance: Resolve upstream advisories, sync graphs, validate SBOM and locked target builds.

Limitations: P0 blockers; no Rust compilation.

## C13 — Release manifest authenticates asset bytes under trusted key

Status: **LOCAL_FIXTURE_ONLY**.

Source: `scripts/release_manifest.py:17`; `scripts/test_release_manifest.py:31`.

Evidence: `SECURITY_SUPPLY_CHAIN.md`, `security-evidence/phase-7/commands.txt`.

Acceptance: Verify production key distribution, hosted provenance and native signatures.

Limitations: Test keys only; no production credentials or deployed protections.

## C14 — Fuzzing detects security-critical parser defects

Status: **BLOCKED**.

Source: `crates/identity/src/pairwise.rs:481`; `fuzz/Cargo.toml:122`.

Evidence: `SECURITY_FUZZING.md`, `security-evidence/phase-8/blocked-campaign/index.json`.

Acceptance: Compile, run bounded and extended campaigns with actual coverage and triage.

Limitations: 15 declared targets, zero executed in recorded campaign; parser fix static only.

## C15 — Independent cryptographic assurance

Status: **REQUIRES_EXTERNAL_VALIDATION**.

Source: `SECURITY_FINDINGS.md:20`.

Evidence: `RESIDUAL_RISKS.md`.

Acceptance: Independent qualified team reviews exact source, reproduces findings and retests fixes.

Limitations: No external audit has occurred.

