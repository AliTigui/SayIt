# Phase 2 — Locked builds and graph synchronization

Date: 2026-12-03. Status: policy IMPLEMENTED; Python tests TEST_PASSED; actual graph policy TEST_FAILED; dependency synchronization, Rust builds, SBOM regeneration and CI BLOCKED. Production release BLOCKED. Input: Phase 1 archive. No new git commit (archive has no .git).

## Design and evidence

Root stable Rust pinned to 1.100.1 (released 2026-11-27, https://blog.rust-lang.org/releases/); manifest MSRV remains 1.95. Fuzz nightly candidate 2026-12-01, not installed or compatibility-tested. All workflow Rust action invocations now have explicit toolchain inputs. Release matrix uses ubuntu-24.04, windows-2025, macos-15-intel, macos-15 (retired macos-13 replaced; https://docs.github.com/en/actions/reference/runners/github-hosted-runners). Hosted images still evolve: pinning toolchains and labels does not establish bit-reproducible builds.

`check_locked_graphs.py` compares all shared name/version/source/checksum sets, enforces equality for a conservative policy of security-sensitive names, Tor stack and exact workspace pins, plus checks baseline SBOM digest and present exact pins. All other differences are reported. Current evidence: 87 shared identity differences, 46 in enforced set, seven missing exact fuzz pins, stale root SBOM. No exception mechanism added; if intentional platform/feature differences affect this policy, document and review them before implementing narrow, expiring exceptions. This comparison is not full dependency reachability, feature equivalence or target-specific analysis; absent packages are not compared. Cargo locked metadata/build is separately required. See `security-evidence/phase-2/lock-policy.json`.

`run_locked_command.py` checks both lockfiles via Cargo metadata --locked before each command, captures byte changes and propagates failure. cargo-fuzz 0.13.2 does not accept --locked for its build/run operations; guard only detects lasting mutations, not transient writes/restoration. Separate nightly `cargo build --locked --bins` gate is not sanitizer fuzzing. Fuzz smoke remains separately required. No prolonged campaign executed.

`locked-graphs.yml` reuses existing deterministic SBOM regeneration and verifies both graphs. Release packaging produces target-filtered native-feature workspace SBOMs using Cargo metadata --locked; generator accepts --features and --filter-platform. These are workspace resolution inventories (can overinclude build/dev/other workspace dependencies), not actual linked-binary inventories. Artifact-specific scope and namespace recorded; release publication copies validated committed root/fuzz baselines and collects target-scoped inventories. Actual regeneration and cross-platform builds not executed. The previous baseline files are unchanged. Publication now depends on reusable complete security and CI jobs plus package matrix, including cross-platform workspace tests. No branch protection, signing or independent audit is configured by this phase.

## Reproduction / remediation on a network-enabled development machine

Run from root of a clean checkout. Do not publish while any required gate fails. Install Rust via official rustup; Python >=3.11 required. Install OS-specific windowing dependencies as documented in CI. Commands below are instructions, not claimed executed results.

```sh
rustup toolchain install 1.100.1 --profile minimal --component rustfmt --component clippy
rustup toolchain install nightly-2026-12-01 --profile minimal
rustc -Vv
cargo -V
python3 -m unittest discover -s scripts -p 'test_*.py'
python3 scripts/check_locked_graphs.py --output /tmp/lock-policy.json
cargo metadata --locked --format-version 1 > /tmp/root-metadata.json
cargo metadata --locked --manifest-path fuzz/Cargo.toml --format-version 1 > /tmp/fuzz-metadata.json
```

Resolve Phase 1 cryptographic advisories using upstream-compatible fixes first. For the stale fuzz graph, use Cargo resolution, not hand-edited checksums or copied root lockfile. In a dedicated branch, run `cargo update --workspace --manifest-path fuzz/Cargo.toml`, inspect changes and use `cargo update --manifest-path fuzz/Cargo.toml -p PACKAGE@OLD_VERSION --precise ROOT_VERSION` for compatible packages as appropriate; exact requirements and multi-version graphs need resolver analysis. If workspace-only update cannot resolve the stale dependencies, use targeted updates and review the resulting diff. A complete regeneration may update more than intended. Preserve root lock unless changes are required. Neither copying root lock nor removing an advisory bypass is a substitute for fixing dependencies. Review platform/feature differences via `cargo tree --locked -e features` and `cargo metadata --locked --filter-platform TARGET --features p2p-desktop/native`; repeat for fuzz workspace under its pinned nightly. Compare shared security-critical resolved package identities and active features. Investigate every policy failure and rerun checks.

```sh
cargo fmt --all -- --check
cargo check --workspace --all-targets --locked
cargo build --workspace --locked
cargo build --workspace --release --locked
cargo test --workspace --locked -- --test-threads=1
cargo clippy --workspace --all-targets --locked -- -D warnings
cargo check --locked -p p2p-desktop --features gui
cargo build --locked -p p2p-desktop --features native
cargo audit --file Cargo.lock
cargo audit --file fuzz/Cargo.lock
cargo deny --locked --manifest-path Cargo.toml --config deny.toml check
cargo deny --locked --manifest-path fuzz/Cargo.toml --config deny.toml check
(cd fuzz && cargo +nightly-2026-12-01 build --locked --bins)
python3 scripts/generate_sbom.py --workspace-name root --output sbom/root.spdx.json
python3 scripts/generate_sbom.py --manifest-path fuzz/Cargo.toml --workspace-name fuzz --output sbom/fuzz.spdx.json
python3 scripts/check_locked_graphs.py
python3 scripts/check_crypto_advisories.py
```

Review generated lockfiles and SBOM diffs; commit only reviewed changes. Execute CI on Linux, Windows, macOS x86_64 and aarch64; capture logs/toolchain versions, target feature graphs and artifact hashes. Validate nightly availability and supported tool dependencies. Check actual build provenance and native artifact contents in later phases. Never claim matching SBOM digest implies safe or current dependencies.

## Closure criteria

Both lockfiles resolver-valid, security-sensitive identity policy passes (or carefully reviewed scope refinement), advisory checks pass, deterministic regenerated baseline SBOMs, supported feature and platform locked builds/tests pass, bounded fuzz gates pass, required security CI and release gates evidenced. Current environment lacks cargo/rustc/rustup. No Rust or CI execution, no regenerated graph, no native artifact SBOM, no benchmark. See commands.txt for actual checks and failures. No production source or lockfile changes.
