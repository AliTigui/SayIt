# Reproduction and evidence handoff

Run from repository root in an isolated development environment. First verify the supplied snapshot against its separately delivered archive digest. `python3 scripts/audit_inventory.py verify` checks local byte consistency, not source authenticity. Use a reviewed Git checkout and record commit/signature, dirty state, OS, compiler, resolved features, commands, exits and logs. Never use real profiles or production signing credentials in tests.

## Offline checks (expected results for this snapshot)

```sh
python3 scripts/audit_inventory.py verify
python3 -m unittest discover -s scripts -p 'test_*.py'
python3 scripts/check_diagnostics.py
python3 scripts/list_fuzz_targets.py
python3 scripts/check_crypto_advisories.py  # expected FAIL
python3 scripts/check_locked_graphs.py       # expected FAIL
```

Retain actual exits; do not suppress the two policy failures. Logs from earlier phases are historical, not current proof. A new source snapshot needs a new inventory and review.

## Rust and upstream prerequisites

Obtain the pinned stable and nightly toolchains, approved dependency sources, exact feature and target resolution, native packaging dependencies and the advisory database. Resolve SEC-001/003 compatibly (no blind override), then regenerate root and fuzz lockfiles using Cargo, rerun advisory/graph checks and regenerate matching SBOMs per SECURITY_BUILD_REPRODUCIBILITY.md. Record toolchain version and resolved dependencies. Do not hand-edit generated locks or promote a candidate build if gates fail.

```sh
cargo fmt --all -- --check
cargo check --workspace --all-targets --locked
cargo build --workspace --locked
cargo build --workspace --release --locked
cargo test --workspace --locked
cargo clippy --workspace --all-targets --locked -- -D warnings
cargo audit
cargo deny check
cargo test --locked -p p2p-network traffic_shaping::tests
cargo test --locked -p p2p-network pq_transport::tests
cargo test --locked -p p2p-chat pairwise
cargo test --locked -p p2p-groups
cargo test --locked -p p2p-chat refresh
cargo test --locked -p p2p-storage
python3 scripts/run_fuzz_campaign.py --seconds 30 --output fuzz-campaigns/audit-smoke
```

Also run native-feature builds and tests for Linux, Windows, macOS Intel and ARM as configured in CI, separate fuzz lock preflight and longer campaigns (see SECURITY_FUZZING.md). Full toolchain availability is not enough: resolve failing builds, review every change and repeat gates.

## Controlled system tests

Use two or more independent synthetic profiles, isolated hosts/VMs, agreed network capture points and no third-party targets. Test first contact, authenticated send, group update/remove, attachments, crash/restart, network outage, revocation, pairwise recovery, wrong route, malicious synthetic frames, idle traffic and congestion. For a compromised synthetic vault use controlled before/after snapshots; test positive controls, not just negative rejection. Capture only authorized packet metadata and redact secrets. Distinguish app frames, Noise records and observable IP packets. Record latency percentiles, bytes, CPU, memory, power where available, traces and confidence bounds. Check DNS/IPv4/IPv6 egress with Tor down and with proxy errors; preserve failed cases. Avoid live public Tor stress tests.

## Release evidence

Use test keys locally; production credentials and GitHub protected environments must be configured by owner. Verify exact artifact manifest, trusted release key, native OS signatures and provenance for approved commit/workflow. Check tampered artifacts, missing files, unexpected assets, rollback/freshness limits. Record binary SBOM limitations. See SECURITY_SUPPLY_CHAIN.md for commands and deployment steps.
