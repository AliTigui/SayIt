# Phase 8 — Adversarial validation and fuzzing

Status: source candidates and campaign infrastructure IMPLEMENTED; execution BLOCKED. No Rust compiler, Cargo or cargo-fuzz is present in this environment. Existing Phase 1/2 advisory and lock graph failures remain release blockers. This is not an audit or a completed fuzz campaign.

## Findings and scope

Phase 7 had 11 declared fuzz targets, but the inventory omitted the existing PQ proof target from its mandatory set. Only 14 corpus files were present (all in the PQ proof corpus). The CI loop stopped at the first failing command, did not retain per-target logs or corpus growth, and used an 8192-byte input ceiling for every target. No evidence of prolonged fuzzing was supplied. Existing tests cover numerous individual parsers but cannot validate all protocol state machines.

Static inspection of `PairwiseIdentityRecord::from_bytes` identified an unchecked four-byte bundle-length slice immediately after reading a variable-length peer ID and 64-byte signature. The minimum size guard assumes no peer bytes, so a syntactically valid peer ID followed by a complete signature and only 0–3 bundle-length bytes can satisfy the initial guard yet cause an out-of-bounds panic before signature validation. This is a candidate local malformed-record denial-of-service finding (SEC-017, P2); remote reachability is not established. Replace the unchecked slice with `get` and return `InvalidPairwiseIdentity`. A new Rust regression constructs synthetic peer records with all four truncations and checks the exact error. Four malformed corpus seeds reproduce the intended boundary; their acceptance by libp2p's peer decoder is not runtime verified. No original-vs-patched Rust reproduction has been executed.

## Target coverage (declared, not measured)

| Boundary | Harness / tests | Status |
|---|---|---|
| Legacy and V3/V4 envelopes, inner V3 frames | Existing fuzz_envelope, fuzz_v3_envelope, fuzz_v4_envelope | BLOCKED |
| Setup, channel, file frames | Existing fuzz_setup, fuzz_channel, fuzz_file | BLOCKED |
| Identity export, contact URI, trust and verification | Existing fuzz_identity_export, fuzz_contact_uri, fuzz_trust_contact | BLOCKED |
| PQ identity proof | Existing fuzz_pq_proof; now mandatory | BLOCKED |
| Vault database image | Existing fuzz_vault_db | BLOCKED |
| Identity certificates, rotations, identity proof | New fuzz_identity_certificates | IMPLEMENTED |
| Pairwise credential parser and authenticated lifecycle checks | New fuzz_pairwise_identity | IMPLEMENTED |
| Pairwise route, endpoint and remote peer parsers | New fuzz_pairwise_routes | IMPLEMENTED |
| Stateful pairwise rotation, revocation, serialization and generation rollback | New fuzz_pairwise_lifecycle (ephemeral synthetic identities, max 8 operations/input) | IMPLEMENTED |
| Traffic shaping record lengths, padding and partial reads | New internal exhaustive length and fragmentation/truncation tests in network crate | IMPLEMENTED |
| MLS parser and KeyPackage, PQ handshake transcripts, authentication state machines, configuration, fragmentation/reassembly, replay across connections, valid-vault migration corruption and concurrent stateful operations | No new coverage established in this cycle; use existing tests and extend direct harnesses | BLOCKED |

New harnesses use already-declared identity dependencies, avoiding new dependency graph changes. Private network/MLS internals are not exported solely for fuzzing. The network property test enumerates all 65536 16-bit record lengths and all 1023 legal payload lengths, including dummy records; a simulated stream test splits a valid record, then closes during a truncated record. These tests do not exercise authenticated encryption or establish scheduler correctness. Existing Phase 3/5/6 Rust tests must be run as well. All new Rust assertions remain unexecuted.

The inventory verifies manifest names, paths, required targets and source-file correspondence. Added nine synthetic seeds (four truncation cases, three magic prefixes, one certificate, one lifecycle sequence); existing 14 files preserved. The lifecycle harness uses ephemeral locally generated fixture keys and time-dependent certificate validation; mutation seeds alone do not reproduce the exact key material across processes. No real user keys, vaults or traffic should enter a corpus.

## Campaign runner

`scripts/run_fuzz_campaign.py` creates a new output directory, copies the approved seed corpus, invokes pinned cargo-fuzz via locked metadata/mutation guard, requests AddressSanitizer, and records separate per-target logs, initial/final corpus file hashes, artifacts, command wall time, libFuzzer-reported execution counts, coverage and feature counters, elapsed fuzz seconds, command line and lockfile hashes. A Linux process-group watchdog bounds overruns. A zero exit without sufficient libFuzzer completion evidence is INCOMPLETE; nonzero exit, timeout or any emitted artifact fails the campaign. Nonzero does not imply a crash (could be missing Cargo, build failure, timeout or configuration failure). `cov`/`ft` are tool counters, not line/branch coverage percentages. A completed campaign with no reported crash does not demonstrate absence of bugs.

On a clean, authorized Linux development checkout, first resolve P0, regenerate lockfiles with Cargo and validate all builds. Install the pinned nightly and cargo-fuzz. Use fresh output directories for every run:

```sh
rustup toolchain install nightly-2026-12-01 --profile minimal
cargo +nightly-2026-12-01 install cargo-fuzz --locked --version 0.13.2
python3 scripts/list_fuzz_targets.py
python3 scripts/run_fuzz_campaign.py --seconds 30 --output fuzz-campaigns/smoke-01
python3 scripts/run_fuzz_campaign.py --target fuzz_pairwise_lifecycle --seconds 86400 --seed 131 --output fuzz-campaigns/day-01
python3 scripts/run_fuzz_campaign.py --target fuzz_pairwise_identity --seconds 259200 --seed 132 --output fuzz-campaigns/multiday-01
```

Run dedicated long campaigns under approved resource budgets on isolated Linux hosts with adequate disk space; no background jobs were started here. The 24/72-hour commands are examples, not results. Logs, corpus and artifacts can grow substantially; inspect available disk space and protect artifacts. Watchdog wall time includes compilation and metadata overhead, not actual fuzz duration. The runner defaults to 128 KiB input cap, 10-second per-input timeout, 2 GiB libFuzzer RSS limit (not an OS resource sandbox), and one process per target. These are provisional limits; large vault images, slow Argon2 or PQ operations may need separately measured limits.

## CI and coverage

`security.yml` replaces the old smoke loop with per-target evidence and uploads results even if a target fails. `fuzz-campaigns.yml` defines a nightly 900-second per-target campaign for six high-risk targets, max parallel 2; manually selectable 4-hour runs total 24 target-hours across six jobs, not one 24-hour continuous campaign. GitHub-hosted jobs have a six-hour execution limit, so continuous 24- and 72-hour runs need separate approved infrastructure. Workflow definitions are not executed or deployed in this environment. Review scheduled CI cost before enabling in a private repository. No production secrets are used. Corpus persists via downloadable workflow artifacts, not automatic cross-run seeding. GitHub may cancel jobs before evidence upload. ASan is explicitly requested; additional sanitizer configurations, source coverage instrumentation and concurrency tools remain pending.

References: https://releases.llvm.org/23.1.0/docs/LibFuzzer.html ; https://github.com/rust-fuzz/cargo-fuzz ; https://docs.github.com/en/actions/reference/limits .

## Crash triage and regression

1. Record snapshot/commit, lock hashes, nightly and cargo-fuzz version, exact command, seed, sanitizer output and artifact hash. Separate build failure, hang, resource limit, assertion, panic and memory errors. Restrict artifact access; never include production data.
2. Reproduce using the identical instrumented build and synthetic input in an isolated checkout. From `fuzz/`, `cargo +nightly-2026-12-01 fuzz run <target> <artifact>` replays a single input; `cargo +nightly-2026-12-01 fuzz tmin <target> <artifact>` is an optional minimization step. Guard these commands with `scripts/run_locked_command.py` and preserve originals. Confirm the minimized artifact still reproduces.
3. Identify the production call path and impact. Implement the smallest safe fix, add an explicit Rust regression, and run the original/minimized input plus related security tests. Keep unresolved findings open. Do not classify all nonzero exits as vulnerabilities.
4. Once triaged, store a reviewed synthetic regression in the corpus; don't automatically import untrusted artifacts into release CI. If needed use cargo-fuzz coverage and LLVM tooling on the reviewed corpus separately. Document measured line/branch coverage rather than extrapolating from `cov` counters.

## Validation and remaining blockers

40 previous Python tests plus 8 new campaign-runner tests passed (stats parsing, incomplete classification, failure/timeout/artifact classification, digest inventory, missing Cargo, real child-process timeout and exit code). An intermediate counter-key regression was detected by a unit test and corrected before final run. Diagnostic guard checked 170 Rust sources. YAML and TOML parsing passed. Actual campaign invocation reported all 15 targets blocked (Cargo absent); zero fuzzer processes executed, no coverage metrics and no confirmed crash count available. No Rust tests, sanitizer or hosted CI runs, no completed long campaigns. Both P0 gates still fail; lockfiles preserved. Evidence under `security-evidence/phase-8/`. No Git commit because source archive has no .git. Continue with external audit preparation only with these limitations preserved.
