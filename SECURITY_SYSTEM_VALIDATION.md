# Phase 10 — System-level security validation

Status: validation infrastructure IMPLEMENTED; Rust/system execution BLOCKED; production release BLOCKED. No independent assessment. Phase 9 snapshot integrity was checked before changes. This phase changes test tooling only, not production Rust or dependency locks.

## Findings and design

- SEC-018: The two-instance probe constructed managed-Tor workers with an empty PQ pin table, which authorizes no peer. Provision reciprocal synthetic application-role pins before startup, and require exact distinct payload reception in both directions before the success marker. Record elapsed publication, connection and combined delivery times. These times are not one-way message latency. The probe uses real network workers in one process on one host, not two devices or controller-level MLS messaging. No public Tor request was executed here.
- SEC-019: A per-case leak report could pass on application markers without readable trace or completed capture. Require tcpdump startup and shutdown statistics, zero kernel drops, readable syscall evidence, and both packet and syscall hits in the intentional direct IPv4 positive control. Skipping the control cannot yield a successful overall result. Setup errors fail the namespace shell; use SIGINT for tcpdump shutdown. The detector is limited to specified synthetic endpoints and explicit IP binds, not all DNS or other outbound leakage. Host resolver configuration is not replaced by a deterministic synthetic DNS server, and the IPv4 control does not establish IPv6 observation reliability. Capture format and namespace behavior must be validated on the target host. No live netns case has passed here.
- Added `scripts/run_system_validation.py`, using exact Cargo integration targets and locked resolution, a wall-clock bound per command, positive test counts, separate blocked/inconclusive/fail statuses, logs and lockfile hashes. No arbitrary shell commands from inputs. A dedicated local-system CI job is required through the existing security workflow; the public-network probe remains opt-in and is not implied by CI success. The runner uses synthetic identities and temporary state for live tests; never reuse a production vault. Output must be a fresh directory. Timeout only bounds the launched subprocess; verify cleanup of descendants on the test host. Python fixture tests exercise runner classification and detector inputs, not the real application.

## Coverage and missing evidence

| Scenario | Existing or new test path | Scope / current status |
|---|---|---|
| Two independent workers over Tor | managed_tor_two_instance_probe | One host/process, reciprocal PQ pins and synthetic network bytes; BLOCKED |
| Multi-device Tor and end-to-end MLS | Separate lab hosts, full controller/desktop | NOT_STARTED |
| Multiple concurrent peers and request limits | network resilience, controller trio | Local synthetic connections; BLOCKED |
| Group messaging and removed member | controller and groups suites | BLOCKED |
| Reconnection and interrupted delivery | controller and network resilience | Controlled disconnect; BLOCKED |
| App restart and persisted queue/group state | controller, messaging persistence | Controlled restart; BLOCKED |
| Device restart/power interruption | Disposable VM snapshots, controlled reboot | NOT_STARTED |
| Contact identity change | contact_trust and identity suites | BLOCKED |
| Rotation, delayed commits, compromise recovery | groups and controller suites | BLOCKED; non-admin recovery still unresolved |
| Malformed and encrypted frames | network library and PQ integration | BLOCKED |
| Vault migration and extraction | storage tests and Phase 6 SQL fixtures | Rust BLOCKED; SQL-only fixture previously passed |
| Release verification | Phase 7 test key fixtures | LOCAL_FIXTURE_ONLY; no production credentials |
| Idle cover and rate scheduling | network library synthetic stream tests | BLOCKED; real Tor packet rates not measured |
| Attachment transfer | controller suite | BLOCKED |
| Long-duration connections | Dedicated 24h lab experiment | NOT_STARTED |
| Direct IPv4/IPv6/DNS/relay leakage | network_privacy_harness.py | Synthetic endpoint observation only; BLOCKED |
| Discovery, diagnostics, update/resource egress | Full process and host traffic inventory | NOT_STARTED; source review is not network evidence |

## Reproduction

On a supported Linux development host with pinned Rust, resolved dependencies and sufficient resources, run:

```sh
python3 -m unittest discover -s scripts -p 'test_*.py'
python3 scripts/check_crypto_advisories.py
python3 scripts/check_locked_graphs.py
python3 scripts/run_system_validation.py --output /tmp/p2p-system-local-01
# Explicit opt-in; real Tor traffic with synthetic identities only:
python3 scripts/run_system_validation.py --suite network-pq --live-tor --output /tmp/p2p-system-live-01
```

For the isolated synthetic leakage harness, install iproute2, tcpdump and strace, validate user/network namespaces, build the actual probe with `cargo build --locked -p p2p-network --example managed_tor_privacy_probe`, and use the existing CI invocation in `security.yml`. Repeat on dual, ipv4-only, ipv6-only and interface-flap profiles using separate evidence directories. An unavailable profile or failed detector control is not a pass. Restrict privileged tests to disposable authorized hosts; no production credentials or real conversations.

## Resource measurement plan (not executed)

Use two disposable Linux VMs and synthetic workloads. Record exact artifact hash, profile, kernel, CPU/RAM, test duration, connection count and network impairment settings. Establish idle baseline, then run 1, 2, 4 and 8 peers under balanced/high/maximum profiles, with text, attachments, reconnects and idle periods. Repeat each condition at least five times; use monotonic timing, separate process CPU time and peak RSS, interface counters, and application-confirmed payload bytes. Report median and p95 delivery latency, bootstrap/connect time, attachment goodput, application/wire bytes, CPU seconds, peak memory, missed slots, queue saturation and recovery outcomes. Capture only synthetic test data; report sample counts and uncertainty. Use long-duration 24h tests with periodic aggregate telemetry, bounded logs and explicit failure thresholds. Establish thresholds on a reference host before claiming a performance regression gate. No runtime CPU, RSS, latency, bandwidth or stability results exist from this phase; runner wall times only describe commands or prerequisite checks.

## Release decision

The five P0 findings, missing Rust execution, incomplete automated pairwise provisioning, non-admin PCS, active local expiry risk, global correlation risk and independent audit remain unresolved. No release approval. Next: Phase 11/12 iterative remediation and persistent evidence reconciliation; Phase 13 cannot pass until prerequisites and required runtime evidence are satisfied.
