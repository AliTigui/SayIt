# Release and verification gap register

Last checked: 2026-11-29. The worktree is dirty and uncommitted. No release,
signed artifact, CI run on a clean tree, or external review is claimed.

This register records failures honestly. Do not weaken `cargo audit`, `cargo
deny`, advisory policy, or license policy merely to force a green gate. Any
accepted-risk exception requires an explicit, named decision by the project
owner and must be recorded here with rationale and expiry.

## Gate status

| Gate | Command | Result | Boundary / blocker |
|---|---|---|---|
| Workspace static checks | `cargo fmt --all -- --check`, `git diff --check`, `cargo check --workspace --all-targets`, `cargo clippy --workspace --all-targets -- -D warnings`, `python3 scripts/check_diagnostics.py` | Pass locally on the static layers after the latest edits; final aggregate rerun still to be recorded in `SECURITY_TESTS.md` | Local-only; not a clean-tree CI run |
| Workspace tests | `cargo test --workspace -- --test-threads=1` | Earlier serial full-workspace run exited 0; focused desktop/storage tests pass after the latest edits | Final post-edit aggregate must be rerun before recording a final result |
| CI on a clean tree | Commit + push current tree, then run GitHub Actions | **Not run** | Requires commit/push, which is not authorized. Dirty tree cannot be used as evidence of clean-tree CI |
| `cargo audit` | `cargo audit --no-fetch --stale --file Cargo.lock` | **FAIL: 3 vulnerabilities** | `crypto-bigint 0.5.5` (`RUSTSEC-2026-0387`), `libsqlite3-sys 0.38.2` (`RUSTSEC-2026-0459`), `rsa 0.9.10` (`RUSTSEC-2023-0071`). 8 allowed/unmaintained warnings also reported. Advisory DB was already present; no authoritative fresh-fetch result is claimed |
| `cargo deny` | `cargo deny --frozen --manifest-path Cargo.toml check` | **FAIL: advisories + licenses** | Advisories include `libsqlite3-sys` and `rsa`; licenses `CC0-1.0` (`notify 8.2.2`, via Arti config) and `BSL-1.0` (`xxhash-rust 0.8.21`, via Arti onion service) are not explicitly allowed. Bans and sources passed |
| Fuzz campaign | `cargo fuzz`/nightly long run over `fuzz/` targets | **Not run** | `cargo-fuzz` and nightly toolchain are not installed locally; installing them needs network/authorization. A long campaign requires dedicated runner time |
| Fuzz lockfile | `cargo metadata --locked --offline --manifest-path fuzz/Cargo.toml` before this pass | Was stale | Regenerated offline with `cargo metadata --offline --format-version 1 --manifest-path fuzz/Cargo.toml`; locked metadata now succeeds |
| SBOM baselines | `python3 scripts/generate_sbom.py --manifest-path Cargo.toml --workspace-name root --output sbom/root.spdx.json` and equivalent fuzz command | **Regenerated locally, deterministic** | Root 748 packages/3089 relationships, lock SHA-256 `da4f07caad187ec5d777e07e61bbf605236b19098572608e781d219bc52edf2d`, SBOM SHA-256 `ed036935c297f10adc720bfca04bc981ca072f8d998c39601937dff0093dba26`. Fuzz 750 packages/3067 relationships, lock SHA-256 `cad972ce6e3d6b0d209c01e6b0b7d5577e88ab4d3b9b805c21e602951bfb71da`, SBOM SHA-256 `8362d7ac34a1bd73b56742a45ce07b9b7ed7a96726c3716ecda850db7e70ad99`. A second generation of each was byte-identical. Fuzz generation required `CARGO_NET_OFFLINE=true` after the lock refresh because this host has no crates.io access |
| Signed builds | Release signing keys, OIDC/provenance, signed checksums | **Not done** | No release keys, signing ceremony, or provenance identity is available here. Plain checksums only prove artifact consistency, not developer identity |
| Reproducible builds | Multi-platform byte-identical rebuilds | **Not verified** | Requires independent clean builders for Linux/macOS/Windows and comparison artifacts; not available locally |
| External cryptographic review | Reviewer package with threat model, protocol specs, tests, and negative results | **Not done** | Cannot be performed locally. Required materials listed below |
| Windows reparse-point behavior | Windows CI creating junction/symlink/mount-point ancestors and attachment blobs | **Not verified locally** | Linux host cannot exercise Windows reparse points. Code checks `FILE_ATTRIBUTE_REPARSE_POINT`; Windows CI must validate behavior before relying on it |
| Real-Internet pcap leak evidence | `tcpdump` on a live interface around Managed Tor | **Blocked** | No `CAP_NET_RAW`, no passwordless `sudo`; user namespaces do not grant host-interface capability. Synthetic netns pcap and syscall traces are not real-Internet evidence |
| Real PT bootstrap | obfs4/snowflake with operator-supplied binary and working bridge line | **Blocked** | No PT binary or bridge line available. Config validation tests pass; bootstrap is not verified |

## External review package

A reviewer needs, at minimum:

- `docs/NETWORK_PRIVACY_AUDIT.md`, `docs/DECISIONS/ADR-0017-managed-tor-network-privacy.md`, and `docs/CI_LIMITATIONS.md`.
- `docs/DECISIONS/ADR-0018-rotating-onion-identities-design.md`, `ADR-0019`, and `ADR-0020` as design-only boundaries, not implemented features.
- `SECURITY_ARCHITECTURE.md`, `SECURITY_LIMITATIONS.md`, `SECURITY_TESTS.md`, and `SECURITY_FINAL_REPORT.md`.
- Current `SECURITY_TESTS.md` section 16 evidence pointers and the two-instance syscall trace evidence under `/tmp/opencode/two-instance-1795967767/`.
- Fuzz target list and any campaign report once a long campaign is actually run.
- Current audit/deny failure output above, with explicit accepted-risk decisions for any exception.

## Release gate policy

A release is not ready while audit or deny fail, while the fuzz campaign is
missing, while SBOM baselines do not match locked graphs, while clean-tree CI has
not run, or while signed/reproducible builds and external review are absent.
This register records the gap; it does not authorize a release.
