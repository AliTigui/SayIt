# Network privacy workstream progress

Last updated: 2026-11-29. Work is uncommitted. No CI run, commit, push, PR,
review, merge, release, signed artifact, real-Internet packet capture,
traffic-correlation test, or anonymity claim is made.

## Completed

- Source-first audit of transport construction, Arti runtime, onion transport,
  listeners, dial/retry/redial paths, discovery, relays, DNS, IPv4/IPv6, TCP,
  QUIC, SOCKS5, GUI settings, persistence, restart, and diagnostics.
- Independent audit of configuration/lifecycle downgrade vectors. No downgrade
  path was found; non-downgrade gaps were identified and fixed.
- Formalized 18 Managed Tor invariants in `docs/NETWORK_PRIVACY_AUDIT.md`.
- Moved direct TCP/QUIC transport construction into the explicit Direct branch.
- Added worker-side Managed Tor dial guard (onion shape + expected `PeerId`).
- Added Arti bootstrap readiness gate for outbound dials and established
  connections.
- Added `OnionIdentityLifecycle`; only `Persistent` is implemented and all
  unsupported variants fail closed.
- Managed Tor rejects `onion_service_enabled = false`.
- Added optional `expected_onion_address` continuity pin; malformed pins and
  changed Arti identities fail closed.
- Redacted `TorStatus` `Debug` and bounded managed Tor startup errors.
- GUI route semantics explicitly state that external SOCKS5 Tor identity and
  anonymity are NOT verified.
- Added regression/unit tests for each guard and the route wording.
- Added `crates/network/examples/managed_tor_privacy_probe.rs`.
- Added `scripts/network_privacy_harness.py` with Linux netns/veth isolation,
  chroot for Arti strict permissions, tcpdump, strace, four network profiles,
  prohibited endpoint detection, and a positive detector self-test.
- Wrote the detailed audit: `docs/NETWORK_PRIVACY_AUDIT.md`.
- **Real-network verification:** hardened the opt-in Arti test (private 0700
  `$HOME` data dir, 600 s timeout, state-rich failure message). It passed:
  real bootstrap + onion publication in 27.30 s. Log
  `/tmp/opencode/arti-optin-test.log`.
- **Two-instance reachability:** added
  `crates/network/examples/managed_tor_two_instance_probe.rs`, started two
  independent Arti services on the real network, dialed one onion from the
  other, and observed a mutually authenticated libp2p connection. Result PASS.
  Evidence `/tmp/opencode/two-instance-1795967767/EVIDENCE.md`.
- **Observation boundary:** ran `strace -e trace=%network` around the real
  two-instance probe: 17 connects only to standard Tor relay ports, 5 IPv6
  attempts all `ENETUNREACH`, 0 `bind()`, 0 `listen()`, 0 port-53 syscalls.
  Real `tcpdump` capture on `wlp3s0` is blocked by missing `CAP_NET_RAW`; no
  real-Internet pcap result is claimed.
- **Censorship/bridge support:** enabled stable Arti `pt-client` (implies
  `bridge-client`; no forbidden experimental flags) and added
  `TorBridgeMode`/`ManagedPtTransport` with fail-closed validation: explicit PT
  protocols for every bridge, absolute literal executable operator-installed
  binaries, bounded inputs, cleared direct fallback caches, and no bridge-less
  retry. Bridge-mode config tests pass; real PT bootstrap is not verified.
- **MLS forward secrecy scheduling:** moved the key-age check into
  `MessengerController::poll()` with a monotonic 2 s throttle and at most one
  due signed Update commit per tick. Removed the GUI repaint-path refresh.
  Peer frames cannot supply timing or start commits. Bounded test passes; this
  is not full PCS or recovery from continuing compromise.
- **CI wiring:** added `network-privacy-observation` to
  `.github/workflows/security.yml` on pinned `ubuntu-24.04`, with tool install,
  namespace preflight, locked probe build, six harness cases, required positive
  detector, no `continue-on-error`, evidence upload, and a same-repo guard for
  `sudo`. Scope limits recorded in `docs/CI_LIMITATIONS.md`.
- Reconciled `SECURITY_TESTS.md` (section 16), `SECURITY_FINAL_REPORT.md`,
  `PROJECT_STATUS.md`, `docs/TOR_INTEGRATION.md`,
  `docs/NETWORK_PRIVACY_AUDIT.md`, `docs/CI_LIMITATIONS.md`, and ADR-0017.
- **Follow-on design-only work:** added ADR-0018 (rotating onion identities,
  contact migration, and verification semantics), ADR-0019 (batching, jitter,
  bounded padding, and measured cover traffic; explicitly not implemented), and
  ADR-0020 (whole-vault rollback requires trusted state outside the vault).
  None of these changes enables rotation, traffic shaping, cover traffic, or a
  local-only rollback substitute.
- **Storage honesty/hardening:** corrected the secure-erasure overclaim in
  `SECURITY_ARCHITECTURE.md`, added Windows `FILE_ATTRIBUTE_REPARSE_POINT`
  rejection for vault ancestors/database sidecars/attachment blobs, and added
  Unix lexical path regressions. Windows behavior still needs Windows CI.
- **UX/onboarding:** route labels now say configured vs observed and carry
  "anonymity not verified"; SAS scope is stated next to the displayed SAS;
  trust rows and Tor-status rows have regression tests that forbid route or
  anonymity claims.
- **Release register:** added `docs/RELEASE_GAP_REGISTER.md`; regenerated both
  deterministic SBOM baselines and the stale `fuzz/Cargo.lock` offline. `cargo
  audit`, `cargo deny`, clean-tree CI, long fuzz, signed/reproducible builds,
  and external review remain explicitly unfinished.

## Current status

Final gates after the newest changes are recorded in `SECURITY_TESTS.md`
section 17. Earlier network-privacy baseline results remain in sections 15 and
16:

- Static gates: `cargo fmt --all -- --check`, `git diff --check`,
  `cargo check --workspace --all-targets`,
  `cargo clippy --workspace --all-targets -- -D warnings`,
  `python3 scripts/check_diagnostics.py` (**83 Rust source files** after the
  new probe).
- Tests: network lib 88 pass / 0 fail / 1 ignored before the two bridge tests
  were added; targeted bridge and scheduler tests passed. Full workspace 475
  pass / 0 fail / 1 ignored before the newest additions; the final aggregate
  rerun is recorded in `SECURITY_TESTS.md` section 17.
- External harness: dual, ipv4-only, ipv6-only, interface-flap each 6/6 PASS
  with a positive detector control; evidence under
  `/tmp/opencode/network-privacy-evidence/`.
- Real-network: opt-in Arti test PASS; two-instance probe PASS; syscall-only
  observation recorded. No real pcap.

## Remaining tasks (require explicit authorization or unavailable environment)

1. Real-Internet packet-level DNS/IPv6 leak capture. Blocked locally: no
   `CAP_NET_RAW`, no passwordless `sudo`; user-namespace capabilities do not
   apply to host-owned interfaces. CI provides synthetic-netns pcap only.
2. Real obfs4/snowflake bootstrap with an operator-supplied PT binary and a
   working bridge line. No binary or bridge was available locally.
3. Persistent continuity-pin storage and contact migration before considering
   automatic onion rotation. The required design is now ADR-0018, but no
   rotation code is enabled.
4. Full PCS: external commits, recovery from continuing compromise, and
   channel-group refresh scheduling. Current change is key-age scheduling only.
5. Traffic-analysis design and measurement before any shaping or cover traffic.
   The design plan is ADR-0019; no shaping or cover traffic is implemented.
6. CI execution, external review, and commit/push/PR only if explicitly asked.
7. Release gates in `docs/RELEASE_GAP_REGISTER.md`: current audit/deny failures,
   a long fuzz campaign, signed/reproducible builds, and Windows reparse-point
   behavior remain unresolved. Do not weaken policy to force green gates.

## Decisions

- Arti remains pinned at `0.48.0`; no experimental API or discovery escape
  hatch. `pt-client` is stable and does not change that boundary.
- Fresh GUI default remains Managed Tor; library default remains fail-closed
  ExternalSocks5; direct mode is explicit.
- Onion binding remains ML-DSA-65 over HsID, PeerId, validity window, and nonce;
  it never changes contact trust state.
- No automatic onion rotation, no cover traffic, no cross-platform firewall
  management, and no direct fallback.
- External SOCKS5 is policy-only and never presented as verified Tor or as an
  anonymity guarantee.
- Bridge mode insists on explicit PTs with operator-installed literal binaries;
  no bridge-less retry and no direct guard fallback.
- MLS refresh is library-owned and throttled; inbound peers cannot trigger or
  time commits.
- The chroot in the harness is a test fixture for Arti permission checks, not a
  production containment claim.
- Syscall observation is not packet capture; the synthetic harness is not real
  Internet; neither establishes anonymity.
