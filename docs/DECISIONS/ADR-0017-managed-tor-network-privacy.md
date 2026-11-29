# ADR-0017: Managed Tor network privacy invariants and external verification

- Status: Proposed (implemented in the uncommitted worktree; not reviewed)
- Date: 2026-11-29
- Related: ADR-0016, `docs/NETWORK_PRIVACY_AUDIT.md`,
  `NETWORK_PRIVACY_PROGRESS.md`

## Context

Managed Tor must not accidentally create a direct peer connection that exposes
the user's IP address. Passing unit tests only proves local behavior and cannot
establish that the process did not open a prohibited socket. A source audit also
found several non-downgrade gaps: direct transport objects were constructed
before route selection, worker readiness preceded Tor bootstrap readiness, a
disabled onion service was accepted, no onion continuity pin existed, and some
diagnostics could expose raw values.

## Decision

1. Enforce 18 network-layer invariants for Managed Tor. The GUI is not the
   security boundary. Direct TCP/QUIC transports are constructed only in the
   explicit Direct branch, and the Managed Tor swarm installs only the Arti
   onion transport.
2. Revalidate every dial in the worker. The worker rejects non-onion addresses
   and onion addresses whose `PeerId` does not match the expected peer.
3. Treat worker readiness and Tor readiness as distinct. Managed Tor dials are
   withheld and established peer connections are closed until Arti reports
   `bootstrap_ready`.
4. Make unsupported identity lifecycles fail closed. Only `Persistent` is
   implemented. Managed Tor requires an enabled onion service and accepts an
   optional `expected_onion_address` continuity pin; a changed Arti identity
   fails startup closed.
5. Keep diagnostics bounded and redacted. `TorStatus` debug output never prints
   the onion address or raw HsID.
6. Verify externally with `scripts/network_privacy_harness.py`: real worker
   probe, Linux user/network/mount namespace, synthetic veth peer/DNS endpoints,
   `tcpdump`, `strace`, four network profiles, and a positive detector self-test.
7. Keep SOCKS5 semantics honest. External SOCKS5 is an unverified user-supplied
   proxy route, not Tor and not an anonymity guarantee.
8. Enable only stable Arti bridge/PT support (`pt-client`, which implies
   `bridge-client`). Bridges are opt-in, require explicit PT protocols and
   operator-installed absolute literal binaries, clear direct fallback caches,
   and have no bridge-less retry path. Real PT bootstrap is not claimed.
9. Own MLS key-age scheduling in the library `poll()` loop with a monotonic
   two-second check throttle and at most one signed Update commit per tick.
   Peer frames cannot supply refresh timing or trigger commits. This is bounded
   key-age scheduling, not full PCS or recovery from continuing compromise.
10. Wire the isolated synthetic-netns harness into the security workflow on
    pinned `ubuntu-24.04` with no `continue-on-error` and no skipped detector
    self-test. Fork PRs do not execute checkout-controlled code under `sudo`.

## Consequences

- Managed Tor has no direct fallback on validation failure, bootstrap failure,
  retry, reconnect, config change, restart, or transport construction failure.
- Contact reachability remains tied to the persistent onion identity. Automatic
  rotation is not implemented because contact migration and verification are
  not designed.
- A lost or replaced Arti keystore is detected only when a continuity pin is
  configured.
- The external harness proves absence of prohibited direct peer endpoints in
  isolated cases. It does not prove real Tor bootstrap, onion publication,
  two-instance reachability, DNS/IPv6 leak freedom on the real Internet,
  traffic-correlation resistance, or anonymity.
- The opt-in real Arti bootstrap/onion-publication test passed locally. The
  two-instance reachability probe is recorded in `SECURITY_TESTS.md` section 17;
  local observation is syscall-level because real packet capture needs
  `CAP_NET_RAW`, which this sandbox does not grant on host-owned interfaces.
- Arti relay sockets remain expected and are outside the direct-peer detector.

## Alternatives considered

- Trusting GUI state or tests alone: rejected because external observation is
  required.
- Cross-platform firewall management: rejected as premature and incompatible
  with embedded Arti relay egress.
- Automatic onion rotation: rejected until contact migration and verification
  semantics are specified.
- Cover traffic: rejected without a separate design, performance evaluation,
  and privacy analysis.

## Status of evidence

See `SECURITY_TESTS.md` for exact executed gates and
`docs/NETWORK_PRIVACY_AUDIT.md` for the audit, invariants, roadmap, and claim
boundary. All work remains uncommitted and unreviewed.
