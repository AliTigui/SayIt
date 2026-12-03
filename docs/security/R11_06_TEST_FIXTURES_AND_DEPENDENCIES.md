# R11-06 — Mandatory PQ transport test alignment and dependency follow-up

Status: **source candidate; release blocked**. This cycle uses the R11-05 patched archive as its baseline. No Rust runtime result for this new candidate is claimed.

## Evidence supplied by the developer for R11-05

- Original SAS integration test passed (1 passed, 0 failed, 1 filtered; 57.26 seconds).
- Full contact-trust test target, format check, workspace check, diagnostics and Python tests returned 0.
- Network unit tests: 124 passed, 1 ignored. Direct-connect integration target: 1 passed, 2 failed. One was an unpinned peer; the other expected a QUIC listener.
- Controller target: 8 passed, 12 failed. Reported dial failures involve unpinned identities. Not every individual failure trace was supplied.
- Clippy failed first in identity/bundle.rs at `chunks_exact(PQ_SEED_BYTES)`.
- Root audit reported 2 vulnerabilities, fuzz audit 6. Only the tails of those logs were supplied; do not infer all advisory IDs from the counts.
- Static baseline failed.

These results apply to the previous archive on the developer's machine, not the R11-06 code.

## Source changes

- Controller fixtures provision real peer records with signed verification offers/responses and `apply_verified`, only where authentication is a precondition rather than the subject of the test. All required group peers are provisioned at creation. Restart tests rely on persisted records; they do not reseed on restart.
- Add `MessengerController::start_with_vault_and_file_policy` as a real public constructor using the same `build` path and vault-derived pin policy. File tests need both an unlocked vault and explicit scanner/quarantine/timeout policy. No arbitrary caller pin can authorize a controller peer. The original constructors remain unchanged.
- File, message, direct connection and resilience network fixtures use actual remote ML-DSA-65 keys; there is no production test-only trust bypass. The raw stalled-socket tests now use mutually pinned identities for their successful retry phase. The offline plaintext test now examines the active vault instead of a separate unrelated database.
- Retain all contact-trust/SAS tests from R11-05 unchanged. Keep positive authenticated TCP, message/file wire, group and resource-limit assertions.
- Mandatory pinned PQ transport already disables QUIC and relay paths. Replace obsolete positive QUIC/relay tests with explicit rejection checks and maintain positive direct TCP coverage. Reject UDP/QUIC direct addresses before queueing a dial. Do not reintroduce classical TLS/relay fallback. Restoring QUIC/relay functionality would require a separately designed and validated PQ-compatible protocol. This is a deliberate compatibility decision based on existing `NetworkConfig` policy.
- Legacy peer test now requires rejection during transport negotiation, checks that the listener reports a protocol failure, and verifies no connection/identify/message observation is admitted. The previously required classical connection cannot be established under current mandatory PQ transport.
- Apply the reported Clippy `as_chunks::<{ crate::PQ_SEED_BYTES }>()` change to the identity bundle decoder. The slice is already exactly five seed lengths; zeroizing copies and existing validation remain unchanged.
- Validation script now records full audit JSON output in logs and checks offline advisory floors and graph identities independently. No advisory exception or warning suppression added.

## Dependency blockers

Static lockfile tracing independently confirms these vulnerable entries in both graphs:

- `crypto-bigint 0.5.5` (RUSTSEC-2026-0387, repository policy floor 0.7.6): `p2p-network -> tor-hscrypto -> tor-key-forge -> ssh-key-fork-arti 0.6.7 -> p256 0.13.2 -> elliptic-curve 0.13.8 -> crypto-bigint 0.5.5`.
- `rsa 0.9.10` (RUSTSEC-2023-0071, repository policy floor 0.10.0): `p2p-network -> tor-hscrypto -> tor-key-forge -> rsa 0.9.10`.

These are exact lockfile dependency paths, including possible optional/target/dev edges; not proof of runtime exploitability. Root Tor packages are 0.49.0 and fuzz Tor packages are 0.48.0. Fuzz also has a stale rusqlite version. Root SBOM digest is stale. Full live audit output is needed to establish the additional four fuzz vulnerability entries and current upstream remediation options. Neither lockfile was changed by this cycle. Do not force incompatible major crypto upgrades, remove Tor, or create exceptions merely to pass the gate.

`bash scripts/reconcile_fuzz_graph.sh --apply` is an explicit local operation. It backs up the root and fuzz lockfiles/SBOMs, seeds fuzz resolution with the existing root lock, invokes Cargo metadata (unlocked only for that fuzz resolution), validates locked metadata, regenerates SBOMs from actual Cargo metadata, checks graph identities and static baseline, and rolls back on failure before graph acceptance. If graph acceptance succeeds but audits fail, the valid graph is retained and the script exits nonzero. It does not fix the root vulnerability versions. Review the diff and resulting evidence. This script is syntax-checked but not exercised with a real Cargo resolver in this environment.

## Validation of R11-06 in the available environment

- Python unittest discovery: PASS, 86 tests.
- Diagnostic guard: PASS, 173 Rust sources checked.
- Shell syntax: PASS.
- Static advisory-path trace: PASS (inventory generation only).
- Static baseline, critical graph policy and known advisory floors: FAIL (existing dependency/SBOM issues).
- Cargo fmt/check/tests/Clippy/audit: BLOCKED, executable not installed, exit 127. Full validation script was attempted. See `security-evidence/remediation-r11-06/validation-attempt.log` and corresponding local-validation directory. This is not a compile/test result for the new code.
- Root and fuzz lockfiles byte-identical to previous candidate. No cryptographic dependency version claim made.

## Developer validation order

From the new archive's `p2p-main` directory:

```bash
cargo fmt --all
cargo check --workspace --all-targets --locked
cargo test -p p2p-network --locked --test direct_connect -- --nocapture
cargo test -p p2p-chat --locked --test controller -- --nocapture
cargo test -p p2p-network --locked
cargo test -p p2p-chat --locked --test contact_trust
cargo clippy --workspace --all-targets --locked -- -D warnings
bash scripts/validate_pq_authorization.sh
```

The last script records complete per-gate logs (not only console tails). If Rust compilation or a test fails, capture the first full error and its log before changing security policy. For supply chain work separately run the opt-in resolver script and inspect `root-audit.json`, `fuzz-audit.json`, and `advisory-paths.json`. Use upstream compatible releases or a separately reviewed and tested upstream/backported dependency fix. Do not claim release readiness until all gates, independent review, and the outstanding release criteria pass. Previously ignored network unit test remains ignored; inspect its reason before declaring full coverage.
