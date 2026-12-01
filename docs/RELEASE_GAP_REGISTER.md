# Release and verification gap register

Last checked: 2026-11-30 at uncommitted HEAD
`17f927a46ff3fd75b47cf7e6eabc498a9a89e2dd`. The worktree is dirty and
uncommitted. No release, signed artifact, CI run on a clean tree, or external
review is claimed.

This register records failures honestly. Do not weaken `cargo audit`, `cargo
deny`, advisory policy, or license policy merely to force a green gate. Any
accepted-risk exception requires an explicit, named decision by the project
owner and must be recorded here with rationale and expiry.

## Gate status

| Gate | Command | Result | Boundary / blocker |
|---|---|---|---|
| Workspace static checks | `cargo fmt --all -- --check`, `git diff --check`, `cargo check --locked --workspace --all-targets`, `cargo clippy --locked --workspace --all-targets -- -D warnings`, `python3 scripts/check_diagnostics.py` | **PASS** after endpoint and worker-lifecycle changes; no compiler or clippy warnings | Local-only; not a clean-tree CI run |
| Workspace tests | `cargo test --locked --workspace` | **Historical PASS**: 531 passed, 0 failed, 1 ignored across 28 non-empty suite binaries and 42 total suite result blocks; `EXIT_STATUS=0`; see `SECURITY_TESTS.md` section 17 | Not rerun after the current edits. Historical local-only result; not a clean-tree CI run |
| Pairwise endpoint and worker lifecycle | Focused identity announcement, encrypted-storage rollback/equivocation, and network worker-unregister tests | **PASS**; endpoint is recipient-bound and dual-signed, rollback is rejected, and unregister waits for queued work before joining and removing worker policy | Controller send/receive dispatch only compile-checks here. A local loopback socket probe failed with `PermissionError: [Errno 1] Operation not permitted`; two-endpoint runtime exchange cannot run in this environment |
| Phase 1 pairwise identity core | `cargo test --locked -p p2p-identity --lib`, vault/controller pairwise tests; see `SECURITY_TESTS.md` section 17 | **Identity core tested; endpoint announcement has focused tests; end-to-end transport path remains unverified** | Pairwise credentials, encrypted records, and lifecycle APIs have prior test evidence. MLS, setup/file frames, inner envelopes, onion binding, and trust records still expose or depend on global identity material |
| CI on a clean tree | Commit + push current tree, then run GitHub Actions | **Not run** | Requires commit/push, which is not authorized. Dirty tree cannot be used as evidence of clean-tree CI |
| `cargo audit` | `cargo audit --no-fetch --stale --file Cargo.lock` | **FAIL: 3 vulnerabilities, 8 warnings** (dirty worktree, 2026-11-30) | `crypto-bigint 0.5.5` (`RUSTSEC-2026-0387`, upgrade to >=0.7.6), `libsqlite3-sys 0.38.2` (`RUSTSEC-2026-0459`, upgrade to >=0.39.0; constrained by Arti 0.48/rusqlite `=0.40.0` pin in `Cargo.toml`), `rsa 0.9.10` (`RUSTSEC-2023-0071`, upgrade to >=0.10.0). Warnings include unmaintained transitive crates. No policy weakened. |
| `cargo deny` | `cargo deny --frozen --manifest-path Cargo.toml check` | **FAIL: advisories FAILED, licenses FAILED** (dirty worktree, 2026-11-30) | License rejections: `notify 8.2.2` `CC0-1.0` (via `tor-config`/Arti) and `xxhash-rust 0.8.21` `BSL-1.0` (via `rusqlite`/`libsqlite3-sys`). Advisory failure includes `libsqlite3-sys` RUSTSEC-2026-0459. Do not accept these licenses or weaken policy without an explicit owner decision. |
| Fuzz campaign | `cargo fuzz`/nightly long run over `fuzz/` targets | **Not run** | `cargo-fuzz` and nightly toolchain are not installed locally; installing them needs network/authorization. A long campaign requires dedicated runner time |
| Fuzz lockfile | `cargo metadata --locked --offline --manifest-path fuzz/Cargo.toml` before this pass | Was stale | Regenerated offline with `cargo metadata --offline --format-version 1 --manifest-path fuzz/Cargo.toml`; locked metadata now succeeds |
| SBOM baselines | `python3 scripts/generate_sbom.py --manifest-path Cargo.toml --workspace-name root --output sbom/root.spdx.json` and equivalent fuzz command | **Regenerated locally, deterministic** | Root 749 packages/3094 relationships, lock SHA-256 `4868ea553a049bd9fbb6b58de2a2c74941d4d355162b4b9018bcc484f67e7950`, SBOM SHA-256 `4e2bcc3fb770b0b91405fb2cc8c611f7f57d054b25409c6c1f7ea65575388bda`. Fuzz 751 packages/3070 relationships, lock SHA-256 `45a89938eedf4c3c9a264c9b49fbb5a520c639a4f115d023d15acc0be64e4870`, SBOM SHA-256 `bc28d67785168f02698730780622183d4ca8d69b71e27864111b1698f5eeddc1`. A second generation of each was byte-identical. Fuzz generation required an offline `cargo metadata` lock refresh because this host has no crates.io access. Logs `/tmp/opencode/phase1-sbom.log` |
| Signed builds | Release signing keys, OIDC/provenance, signed checksums | **Not done** | No release keys, signing ceremony, or provenance identity is available here. Plain checksums only prove artifact consistency, not developer identity |
| Reproducible builds | Multi-platform byte-identical rebuilds | **Not verified** | Requires independent clean builders for Linux/macOS/Windows and comparison artifacts; not available locally |
| External cryptographic review | Reviewer package with threat model, protocol specs, tests, and negative results | **Not done** | Cannot be performed locally. Required materials listed below |
| Windows ACL and reparse-point behavior | Windows CI job `windows-private-acl` in `.github/workflows/security.yml` | **Workflow prepared; not run** | Linux host cannot exercise Windows DACLs, junctions, or symlinks. The facade rebuilds a protected current-user-only DACL and the storage tests reject reparse points; Windows CI must validate behavior before relying on it |
| Per-contact routing identities | Multiple swarms/keypairs or a custom pre-mux auth upgrade; per-relationship Arti service | **Partial; endpoint authentication and local worker retirement are tested, controller dispatch is compile-checked** | Contacts exchange recipient-bound classical+ML-DSA endpoint announcements over their previously verified global setup channel. Local storage binds the announced remote PeerId/PQ pin/address and rejects generation rollback/equivocation; activation requires a matching PQ pin. Two-endpoint exchange, restart restoration, Arti per-relationship publication, descriptor/reachability, and cross-correlation evidence remain unverified. See `docs/architecture/PHASE2_FEASIBILITY_AUDIT.md` and `docs/architecture/PHASE2_COMPATIBILITY_MAPPING.md` §5 |
| Operational onion rotation | Arti keystore/service-nickname provisioning, descriptor publication, bounded overlap, and two-instance reachability | **Not implemented** | The opt-in signed routing-state layer is implemented, but activation does not reconfigure Arti or make a route reachable. ADR-0018 records the gate |
| Private mailboxes / mixnet / cover traffic / node governance | Dedicated subsystems and measured evidence | **Not implemented** | The sender-local queue, v4 padding, and `RoleDelegation` primitive do not constitute remote mailboxes, a mixnet, cover traffic, or Sybil-resistant governance |
| Production file scanner | Explicit independent scanner adapter plus a deliberate non-empty release allowlist | **Not enabled** | `NoScanner` and an empty allowlist remain defaults; integrity verification is not a scan. ADR-0025 records the adapter contract |
| Real-Internet pcap leak evidence | `tcpdump` on a live interface around Managed Tor | **Blocked** | No `CAP_NET_RAW`, no passwordless `sudo`; user namespaces do not grant host-interface capability. Synthetic netns pcap and syscall traces are not real-Internet evidence |
| Real PT bootstrap | obfs4/snowflake with operator-supplied binary and working bridge line | **Blocked** | No PT binary or bridge line available. Config validation tests pass; bootstrap is not verified |

## External review package

A reviewer needs, at minimum:

- `docs/NETWORK_PRIVACY_AUDIT.md`, `docs/DECISIONS/ADR-0017-managed-tor-network-privacy.md`, and `docs/CI_LIMITATIONS.md`.
- `docs/architecture/PSEUDONYMITY_AUDIT.md`,
  `docs/architecture/PHASE2_FEASIBILITY_AUDIT.md`, and
  `docs/architecture/PHASE2_COMPATIBILITY_MAPPING.md` with
  `docs/PSEUDONYMITY_ROADMAP.md`, `docs/PSEUDONYMITY_THREAT_MODEL.md`,
  `docs/SECURITY_ASSUMPTIONS.md`, `docs/ARCHITECTURE_CHANGELOG.md`,
  `docs/KNOWN_SECURITY_LIMITATIONS.md`, and `docs/SECURITY_TEST_RESULTS.md`
  for the ordered seven-phase status, Phase 1 core boundaries, and source-first
  Phase 2 prerequisites. The compatibility mapping records the owner's selected
  choices in §5 but remains a design/decision record, not Phase 2 implementation
  or test evidence.
- `docs/DECISIONS/ADR-0018` through `ADR-0025` with current status labels: opt-in rotation state and fail-closed scanner defaults are implemented; Arti publication, traffic shaping, external rollback anchor, MLS compromise recovery, external review, signing, and a production scanner remain unimplemented.
- `SECURITY_ARCHITECTURE.md`, `SECURITY_LIMITATIONS.md`, `SECURITY_TESTS.md`, and `SECURITY_FINAL_REPORT.md`.
- Current `SECURITY_TESTS.md` section 17 evidence pointers and the two-instance syscall trace evidence under `/tmp/opencode/two-instance-1795967767/`.
- Fuzz target list and any campaign report once a long campaign is actually run.
- Current audit/deny failure output above, with explicit accepted-risk decisions for any exception.

## Release gate policy

A release is not ready while audit or deny fail, while the fuzz campaign is
missing, while SBOM baselines do not match locked graphs, while clean-tree CI has
not run, or while signed/reproducible builds and external review are absent.
This register records the gap; it does not authorize a release.
