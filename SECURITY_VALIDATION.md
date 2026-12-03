# Security validation — Phase 0

Environment Debian 13 x86_64, Python 3.13.5. No cargo, rustc, rustup on PATH; no repository Git metadata or historical CI logs. Raw transcript: `security-evidence/phase-0/commands.txt`.

| Check | Result | Meaning |
|---|---|---|
| python3 scripts/check_diagnostics.py | TEST_PASSED (0), 163 files | Existing static diagnostics guard only |
| python3 scripts/list_fuzz_targets.py | TEST_PASSED (0), 11 targets | Required names present, not fuzz execution |
| python3 scripts/security_baseline.py --output security-evidence/phase-0/lock-inventory.json | TEST_PASSED (0) | Static inventory generation |
| python3 scripts/security_baseline.py --check --output /tmp/p2p-baseline-check.json | TEST_FAILED (1) | Known root SBOM mismatch and fuzz pin discrepancies detected |
| cmp of two inventory outputs | TEST_PASSED (0) | Deterministic for same source |
| cargo check --workspace --all-targets --locked | BLOCKED (127) | Cargo not installed, not a Rust compile failure |
| rustc --version | BLOCKED (127) | Rust compiler missing |
| fmt, debug/release builds, tests, clippy, audit, deny, metadata/SBOM regeneration | BLOCKED | Not executed; no toolchain |
| fuzz execution, live Tor, platform ACL, package signing, traffic metrics | NOT_STARTED | Need suitable environment/credentials |
| independent audit | REQUIRES_EXTERNAL_VALIDATION | No external auditor report |

The new static script checks manifest exact pins for package names present in each lock, plus SBOM digest consistency. It deliberately does not decide whether optional/target-specific packages are required, whether Cargo can resolve manifests, or whether cryptographic dependencies are safe. It is not a replacement for Cargo or RustSec tools.

## Reproduce Phase 1/2 validation on an approved Rust host

Install and pin a supported Rust >=1.95 version after confirming platform and dependency MSRVs; pin a compatible nightly for fuzzing. In a Git checkout of this snapshot, collect outputs and exit codes before changing manifests:

```sh
rustc -Vv
cargo -V
cargo metadata --locked --format-version 1 > root-metadata.json
cargo tree --locked --workspace -i crypto-bigint@0.5.5 -e features
cargo tree --locked --workspace -i rsa@0.9.10 -e features
cargo metadata --locked --manifest-path fuzz/Cargo.toml --format-version 1 > fuzz-metadata.json
cargo tree --locked --manifest-path fuzz/Cargo.toml -i crypto-bigint@0.5.5 -e features
cargo audit --file Cargo.lock
cargo audit --file fuzz/Cargo.lock
cargo deny --locked --manifest-path Cargo.toml check
cargo deny --locked --manifest-path fuzz/Cargo.toml check
cargo fmt --all -- --check
cargo check --workspace --all-targets --locked
cargo build --workspace --locked
cargo build --workspace --release --locked
cargo test --workspace --locked -- --test-threads=1
cargo clippy --workspace --all-targets --locked -- -D warnings
cargo check --locked -p p2p-desktop --features gui
cargo build --locked --release -p p2p-desktop --features native
```

Collect each independently even if a preceding command fails. Expect stale fuzz resolution to be rejected; do not hand-edit lockfiles. After approved remediation regenerate both graphs and SBOMs using Cargo, compare target/feature resolution, run native release matrix and synthetic detector control, then two real managed-Tor devices in an authorized environment. Record exact toolchain and artifact digests. No results of these future checks are asserted here.

## Phase 1 validation

- `python3 -m unittest discover -s scripts -p test_crypto_advisories.py`: exit 0, 9 tests. Expected error output from negative cases.
- `python3 scripts/check_crypto_advisories.py --output security-evidence/phase-1/known-advisories.json`: exit 1, four affected lock entries (two packages in each lock). This is a correctly failing gate, not a patched graph.
- `python3 scripts/check_diagnostics.py`: exit 0, 163 Rust files.
- `python3 scripts/list_fuzz_targets.py`: exit 0, 11 targets.
- Workflow YAML parsing and local dependency linkage assertions: see phase-1 commands log; no GitHub runner execution.
- Toolchain availability: Cargo, rustc, rustup absent; curl to static.rust-lang.org failed DNS. Cargo audit, deny, metadata, builds and tests BLOCKED.

## Phase 2
17 Python unit tests pass (8 new). SBOM generator internal self-tests pass; workflow YAML parsed and static linkage assertions pass. Actual graph gate exit 1, advisory gate exit 1, guarded build and SBOM generation exit 1 due to missing Cargo. See security-evidence/phase-2/commands.txt and lock-policy.json. No Rust builds or CI executed.


## Phase 3 update

Phase 3: 22 Python unit tests pass (5 new synthetic-model tests), 164 Rust source files checked by diagnostic guard; fuzz inventory still 11; YAML and TOML parse. Model executed, not Rust/Tor measurement. Rust tests, formatting, compile and live network experiments not executed. CI configuration only. See security-evidence/phase-3/commands.txt and SECURITY_TRAFFIC_SHAPING.md.

Phase 4: 22 existing Python tests pass; diagnostics pass (164 files); YAML parse passes. Known advisory and graph checks fail. Rust pairwise regression extension and CI job unexecuted. Commands: security-evidence/phase-4/commands.txt.

Phase 5: 22 existing Python tests pass; diagnostic guard 164 files, fuzz inventory 11, workflow YAML and manifests parse. Actual dependency and graph gates fail. Five new Rust scenarios and existing MLS tests not run (cargo absent); no live/benchmark/audit evidence. Raw commands: security-evidence/phase-5/commands.txt.

## Phase 6 validation

Six SQL-only fixture tests execute the actual V14 schema and validate structural constraints, row preservation, rollback, legacy column rejection and one synthetic on-disk marker with WAL truncation. No actual Rust AEAD or vault migration executed. Three Rust tests added; compiler unavailable. Existing gates remain blocked/failing. Raw evidence: security-evidence/phase-6/commands.txt.


## Phase 7 update

Phase 7: 40 Python regression tests (12 new OpenSSL test-key release tests), diagnostic and fuzz inventory checks, Linux fixture packaging, shell syntax and YAML/action pin assertions passed. Both P0 gates failed as expected. No Rust, GitHub Actions, Windows or macOS signing or production provenance executed. See security-evidence/phase-7/commands.txt.

## Phase 8

48 Python tests passed (8 new). Target inventory 15, diagnostic guard 170 Rust files. All 15 fuzz attempts blocked by missing Cargo (exit 1 overall, 127 per target); no sanitizer execution, coverage or crash measurements. New Rust tests and schedules unexecuted; existing advisory/graph gates fail. See `security-evidence/phase-8/` and SECURITY_FUZZING.md.

## Phase 9

See `security-evidence/phase-9/commands.txt` for fresh offline results. Claim anchors and snapshot consistency are structural checks only. No Rust execution, hosted validation, production audit or performance test occurred in this phase.

## Phase 10

See `security-evidence/phase-10/commands.txt` and `system-run/index.json` for actual results. System integration runner and leakage detector fixtures test reporting logic only. Runtime suites and opt-in live Tor invocation blocked by absent Cargo/rustc; actual leakage harness lacks observation tools and built probe. No resource benchmark or independent audit. See `SECURITY_SYSTEM_VALIDATION.md` for coverage and reproduction.

Phase 11: 76 Python regression tests passed; actual checks recorded in security-evidence/phase-11/. Rust tests and GitHub workflows unexecuted; P0 gates remain failing. Exact lockfile path trace is static, not a Cargo resolver or runtime reachability proof.

R11-03: 82 prior Python tests passed, diagnostic guard 171 Rust files, 15 fuzz targets; targeted MLS and chat-refresh execution BLOCKED (no cargo/rustc), both P0 static gates fail. No new Rust test or benchmark executed. Evidence: security-evidence/remediation-r11-03/.

R11-04: 86/86 Python tests including four V17 SQL fixtures (dummy ciphertext); diagnostic guard 172 Rust files, 15 declared fuzz targets, workflow YAML valid, lockfiles unchanged. Rust storage suite attempted and BLOCKED; no real migration/extraction or crypto validation. Both P0 static gates fail. See security-evidence/remediation-r11-04/.
