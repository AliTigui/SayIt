# Managed Tor network privacy audit

Status: 2026-11-29, uncommitted worktree. This document records a source-first
audit, network-layer hardening, an external observation harness, and the honest
boundary of what those activities prove. It is not an anonymity certification.

## 1. Scope and method

The audit inspected the actual source, dependency behavior recorded in
`Cargo.lock`/registry sources, tests, GUI settings, worker lifecycle, and runtime
behavior. It did not treat passing tests as proof of correctness.

Two independent source reviews were run before any new code was changed:

1. A transport/network-path review covering libp2p construction, Arti runtime,
   onion transport/service, listeners, dials, retries, redials, discovery,
   relays, DNS, IPv4, IPv6, TCP, QUIC, SOCKS5, shutdown, and diagnostic events.
2. A configuration/lifecycle review covering validation, GUI selection,
   persistence, restart, startup/bootstrap failure, config changes, SOCKS5
   wording, onion identity persistence, and raw diagnostic exposure.

Both reviews concluded that no reachable Managed Tor path created a direct peer
connection. They identified non-downgrade gaps that are now addressed: a direct
transport object was still constructed before route selection, worker readiness
was reported before Tor bootstrap readiness, `onion_service_enabled = false` was
accepted, no application-side onion continuity pin existed, and some diagnostics
could expose raw values.

External verification used real worker code in
`crates/network/examples/managed_tor_privacy_probe.rs` and
`scripts/network_privacy_harness.py`. The harness observes packets with
`tcpdump` and process-associated syscalls with `strace` from outside the
application. It does not rely on internal state or mock transports.

## 2. Network-path diagram

```text
Fresh GUI install
  NetworkOptions::default()
    -> TransportPrivacyMode::ManagedTor
    -> NetworkConfig::managed_tor()
    -> validate_config()
       rejects SOCKS5, direct discovery, relays, relay-only policy

Network::start(identity, config)
  -> validate_config() before spawning worker
  -> TorRuntime::start() inside worker
       -> Mistrust-verified app-private state/cache/keystore
       -> TorClient::create_unbootstrapped_async()
       -> bootstrap_events() -> real Arti BootstrapStatus
       -> launch_onion_service() -> real Arti OnionServiceStatus
       -> optional expected_onion_address continuity pin
  -> build_swarm()
       -> managed branch installs only tor::transport::OnionTransport
       -> no TCP/QUIC transport object is constructed
       -> no direct listener is opened
       -> relay behaviour is omitted
  -> worker reports Startup::Ready
       (this is worker readiness, not Tor readiness)

Peer traffic
  outbound: user onion multiaddr
    -> parse_address_for_mode(ManagedTor) -> strict onion-only parser
    -> Network::dial re-validates cached mode
    -> Command::Dial worker guard re-validates onion shape + expected PeerId
    -> withhold dial until Arti bootstrap_ready
    -> OnionTransport::dial -> Arti connect_with_prefs(Hs only, no local DNS)
    -> libp2p PQ/Noise + Yamux
    -> mandatory PQ admission
    -> ML-DSA-65 onion binding to local HsId + expected PeerId
    -> application protocols

  inbound: Arti onion-service rend stream
    -> runtime inbound channel
    -> OnionTransport::poll -> libp2p TransportEvent::Incoming
    -> withhold/close before Arti bootstrap_ready
    -> endpoint gate requires onion shape
    -> mandatory PQ admission + binding as applicable
    -> application protocols

Expected IP-visible network traffic in this mode:
  Arti -> Tor relays / directory guards (Tor relay sockets)
Not expected and rejected in this mode:
  direct peer TCP/QUIC, direct listeners, peer DNS, SOCKS5, relays,
  mDNS/Kademlia/AutoNAT/DCUtR, or any direct fallback.
```

## 3. Formal invariants

All invariants are enforced in the network layer. The GUI selector is not the
security boundary.

| # | Invariant | Enforcement | Verification |
| --- | --- | --- | --- |
| 1 | No direct TCP peer transport | `build_swarm` constructs direct TCP only inside the explicit Direct branch; Managed Tor installs only `OnionTransport` | Source review; `managed_tor_swarm_construction_fails_without_artis_handles`; harness packet/syscall cases |
| 2 | No direct QUIC peer transport | Same construction gate; QUIC config is never instantiated in Managed Tor | Source review; external `direct-v6` QUIC case |
| 3 | No direct peer listeners | `forbids_direct_listener()` skips TCP/QUIC listen branch; only a local onion listener is registered when Arti reports an address | Source review; probe `Listening` events are `/onion3/...` only |
| 4 | No direct peer dials | Mode-aware public parser, `Network::dial` re-check, and worker `managed_tor_dial_target` re-check | `managed_tor_public_dial_rejects_every_direct_shape`; `managed_tor_worker_guard_rejects_direct_and_mismatched_onion_dials`; external reject cases |
| 5 | No direct IPv4 peer connections | Address parser accepts only `/onion3/.../p2p/...`; external harness uses synthetic `10.99.0.2` peer | `direct-v4` external case; positive detector self-test |
| 6 | No direct IPv6 peer connections | Same parser; Arti relay sockets are not peer sockets | `direct-v6` external case in dual/IPv6 profiles |
| 7 | No peer-related local DNS resolution | `StreamPrefs` disallow local DNS; `/dns4` peer dials are rejected before the worker; SOCKS5 DNS forwarding is unreachable in Managed Tor | `dns` external case; parser tests |
| 8 | No direct networking fallback | Managed Tor branch has one transport and no relay/proxy/direct fallback | Source review; startup-failure test; failure-path review |
| 9 | No privacy-violating discovery | `validate_config` rejects mDNS/Kad/bootstrap peers/AutoNAT/DCUtR; behaviours are not constructed; events are advisory only | `managed_tor_mode_rejects_proxy_and_direct_discovery`; discovery-control GUI tests |
| 10 | No direct relay behavior | Relay mode, relay servers, and `DialPolicy::RelayOnly` are rejected; relay behaviour omitted; `/p2p-circuit` rejected | `relay` external case; circuit-address tests |
| 11 | No downgrade during retries | Redial reuses saved address through `Network::dial`, which re-validates the cached Managed Tor mode | Controller redial source review; dial guard tests |
| 12 | No downgrade during interruption | Worker keeps its owned `NetworkConfig`; no event handler mutates mode | Worker lifecycle source review |
| 13 | No downgrade during startup failure | Validation precedes spawn; Arti failure returns `Startup::Error`; probe startup-failure path exits without network | Source review; bounded startup error test |
| 14 | No downgrade during Tor bootstrap failure | `managed_tor_traffic_allowed` withholds dials and closes established peer connections until `bootstrap_ready`; errors never select another transport | `managed_tor_traffic_requires_arti_bootstrap_readiness`; harness startup case with bootstrap 0% |
| 15 | No downgrade on restart | GUI settings are in-memory; fresh default is Managed Tor; library default remains fail-closed ExternalSocks5 | GUI default tests; config source review |
| 16 | No downgrade on config change | A running worker keeps its config; GUI changes only apply when a new worker starts explicitly | Source review; mode-mismatch review |
| 17 | No downgrade on reconnect | Reconnect/redial re-enters `Network::dial` and worker guard | Source review; dial guard tests |
| 18 | No downgrade on transport construction failure | Missing Arti handles return an error; no partial or fallback swarm is installed | `managed_tor_swarm_construction_fails_without_artis_handles` |

## 4. Reachable paths and exposure candidates

| Candidate path | Status under Managed Tor | Notes |
| --- | --- | --- |
| GUI/user onion dial | Reachable, Tor-only | Strict parser, API re-check, worker re-check, bootstrap gate, Arti `Hs` stream |
| Automatic redial | Reachable, onion-only | Saved address is revalidated on every attempt |
| Inbound onion connection | Reachable, Tor-only | Arrives as Arti rend stream, not a direct socket |
| Direct IP4/IP6/TCP/QUIC dial | Blocked | Rejected before command queue and again in worker |
| Direct TCP/QUIC listener | Blocked | Skipped by route policy |
| SOCKS5 proxy dial | Blocked | Proxy rejected in validation; transport not constructed |
| Relay dial/circuit listener | Blocked | Relay settings rejected; circuit addresses rejected |
| Kademlia/mDNS/AutoNAT/DCUtR | Blocked | Rejected in validation; behaviours not constructed; events never auto-dial |
| Tor relay connections | Expected, allowed | Required for Arti bootstrap/onion circuits; outside the direct-peer threat model |
| DNS resolver opens | Informational only | Harness records `resolv.conf` opens but treats them as non-failure unless a prohibited endpoint is contacted; parser prevents peer DNS dials |
| Raw diagnostics | Hardened | `TorStatus` debug redacts onion address and raw HsID; startup errors are bounded |
| Onion identity change | Detected when pinned | Optional `expected_onion_address` must match Arti's reported identity before startup succeeds |

## 5. Existing protections

- Upstream Arti `0.48.0` is pinned; no experimental APIs, `restricted-discovery`,
  or `__is_experimental` escape hatch is used.
- Application-private Arti state/cache/keystore with `Mistrust`, no group-ID
  trust, and no environment override.
- Real Arti bootstrap and onion-service status APIs; no simulated progress or
  fabricated onion address.
- Strict onion address shape and checksum validation through `HsId`.
- Single installed Arti onion transport; no direct/proxy/relay fallback.
- Mandatory PQ admission and ML-DSA-65 onion binding before application events.
  The binding never promotes contact trust states.
- Bounded redial, bounded error strings, redacted debug output, and no peer
  address or key material in diagnostic payloads.

## 6. Implemented changes in this workstream

1. Direct TCP/QUIC transport construction moved into the explicit Direct branch.
2. Worker-side `Command::Dial` revalidation of onion shape and expected
   `PeerId`.
3. Arti bootstrap readiness gate: dials are withheld and established peer
   connections are closed until `bootstrap_ready`.
4. `OnionIdentityLifecycle` with only `Persistent` supported; `Rotating` and
   `Ephemeral` fail closed and are honestly described as unimplemented.
5. Managed Tor now requires `onion_service_enabled = true`; there is no silent
   outbound-only mode.
6. Optional `expected_onion_address` continuity pin: malformed pins fail
   validation, and a changed Arti identity fails startup closed.
7. `TorStatus` manual `Debug` redacts local onion address and raw HsID.
8. Managed Tor startup errors are bounded with `truncate_reason`.
9. GUI route semantics explicitly state that external SOCKS5 Tor identity and
   anonymity are **NOT verified**.
10. New external probe and Linux harness with netns/veth isolation, tcpdump,
    strace, four network profiles, and a positive detector self-test.

No automatic onion rotation, cover traffic, cross-platform firewall management,
or direct fallback was added.

## 7. External harness evidence

The harness creates a user/network/mount namespace with loopback and a synthetic
veth pair. The real worker probe runs in a minimal chroot so Arti's strict
directory ownership checks succeed without weakening application code. The
probe applies one case per run:

- `startup`: no dial; observe startup and Arti status only.
- `direct-v4`: `/ip4/10.99.0.2/tcp/4001/p2p/...` must be rejected.
- `direct-v6`: `/ip6/fd00:99::2/udp/4001/quic-v1/p2p/...` must be rejected.
- `dns`: `/dns4/peer.invalid/tcp/4001/p2p/...` must be rejected.
- `relay`: a `/p2p-circuit` address via `10.99.0.2` must be rejected.
- `onion`: a valid onion address must be accepted by the public API but produce
  no synthetic peer packets or syscalls.

A case fails on any packet or socket syscall involving a synthetic peer/DNS
endpoint or explicit IPv4/IPv6 bind. Missing tools, probe failure, or wrong dial
markers are inconclusive, never a pass. The detector self-test intentionally
binds and connects to the synthetic peer and must be detected.

Executed results: all six cases passed in `dual`, `ipv4-only`, `ipv6-only`, and
`interface-flap` profiles; the positive detector self-test passed in each run.
Artifacts are under `/tmp/opencode/network-privacy-evidence/`.

What this proves: in the isolated environment, with the real worker and real
Arti client startup code, no prohibited direct peer endpoint was contacted in
the tested cases, and the observation method can detect an intentional leak.

What this does not prove: real Tor bootstrap or onion publication, real Internet
DNS/IPv6 leak freedom, two-instance onion reachability, traffic-correlation
resistance, or anonymity. Arti relay sockets are expected and are outside the
direct-peer endpoint detector.

## 8. Onion identity lifecycle

### Architecture

Arti persists the HSID keypair under the application-private keystore keyed by
`service_nickname`. The app records the `.onion` address and raw HsID that Arti
reports. The signed binding proves, per connection, that the presented HsID is
bound to the authenticated libp2p `PeerId`; it does not prove continuity with a
previously trusted address.

### Policies

- `Persistent` (implemented): identity survives restart. It supports contact
  reachability and continuity but is linkable across sessions by design.
- `Rotating` (not implemented, fails closed): a separate opt-in controller and
  encrypted vault layer now records signed routing migrations, but this
  lifecycle variant still does not schedule anything or change Arti publication.
  Operational rotation would additionally require a provisioned Arti keystore,
  a service-nickname/config change, bounded overlap, and reachability tests.
- `Ephemeral` (not implemented, fails closed): saved contacts would become
  unreachable every process lifetime.

The optional `expected_onion_address` pin detects a changed keystore or changed
data directory/nickname when the caller supplies a prior address. It does not
migrate contacts, rotate identity, or change trust state.

### Implications

Changing `data_dir`, `service_nickname`, or deleting Arti state can generate a
new onion identity. Without a pin, this is silent at the application layer.
With a pin, startup fails closed. The opt-in routing-state layer records signed
contact migration without changing trust, but it cannot change what Arti
publishes. Any real reduction in long-term address linkability would require an
operator-provisioned successor keystore, a deliberate config change and restart,
bounded overlap, and separate reachability evidence; none of that is enabled
here.

## 9. SOCKS5 semantics

External SOCKS5 remains a policy-only route: a local proxy address is required,
no direct listener or direct fallback is used, and hostnames are forwarded to
the proxy rather than resolved locally. The proxy is not verified as Tor and no
anonymity is claimed. The GUI selector and route semantics label it
"External SOCKS5 (Tor not verified)" and state that Tor identity/anonymity is
**NOT verified**. The library default is fail-closed `ExternalSocks5` with no
proxy configured; Direct is always an explicit opt-in.

## 10. OS-level containment plan (not implemented)

Linux network namespaces are already used by the test harness. A production
containment design would need to distinguish Arti relay egress from direct peer
egress inside the same process. A simple "deny all IP except loopback" policy is
incompatible with embedded Arti, which must reach Tor relays directly.

A sound future design is a sandbox architecture where the application has only
loopback plus a controlled proxy hop to a separately managed Tor process, with
firewall rules enforced outside the application. That is a different transport
architecture, not a small cross-platform firewall layer. No production firewall
management was added.

## 11. Traffic analysis

Existing fixed-bucket message padding normalizes plaintext sizes only. It is not
traffic-analysis resistance and is not claimed as such. Timing, message volume,
communication patterns, connection duration, lifecycle, batching, and shaping
remain observable at the Tor/onion layer. The harness explicitly does not test
correlation.

Incremental work, requiring a separate design and evaluation before
implementation:

1. Bounded batching and send jitter for low-volume chats.
2. Per-contact/per-group flow normalization with explicit latency budgets.
3. Measurement of padding overhead and observer advantage.
4. Only then consider cover traffic; it is not implemented.

## 12. Identity correlation analysis

- Onion identity: long-term transport pseudonym, linkable across sessions.
- libp2p `PeerId`: stable from the vault identity; bound to HsID in the onion
  binding proof.
- Application identity and MLS identity: separate cryptographic material; no
  new binding was introduced to reduce correlation.
- Group membership/contact verification: should be verified through existing
  explicit trust flows; an onion address alone never promotes trust.
- Persistent records: store the onion endpoint as a public identifier, not as a
  private key or as proof of human identity.

No authentication or contact-verification protection was weakened.

## 13. Prioritized roadmap

1. **P0 — completed:** network-layer transport isolation, worker dial/readiness
   gates, fail-closed identity configuration, honest GUI wording, external
   observation harness.
2. **P1 — completed with evidence boundary:** opt-in real Arti bootstrap and
   onion publication passed locally. A two-instance real-network onion
   reachability probe was added and executed; its observation is syscall-level
   because real packet capture requires `CAP_NET_RAW`, which is unavailable in
   this sandbox. Full real-Internet pcap and independent DNS/IPv6 leak proof
   remain open.
3. **P2 — completed at configuration level:** stable Arti `pt-client` bridge/PT
   support with fail-closed validation, no bridge-less fallback, and
   operator-supplied literal PT binary paths. Real obfs4/snowflake bootstrap is
   not verified: no PT binary or working bridge line is available here.
4. **P3:** design persistent continuity-pin storage and contact migration. Do
   not enable automatic rotation until reachability and verification semantics
   are specified.
5. **P4:** evaluate Linux sandbox/proxy-hop containment as a separate
   architecture; avoid cross-platform firewall management.
6. **P5:** traffic-analysis design with measurement before any shaping or cover
   traffic implementation.
7. **P6 — wired, not executed:** the synthetic-netns harness job was added to
   `.github/workflows/security.yml`. No CI run is claimed for this uncommitted
   tree. External review and a real Tor flakiness policy remain open.

## 14. Revised anonymity and IP-exposure assessment

Managed Tor now has strong source-level and external-harness evidence that it
does not make direct peer connections in the tested scenarios. Direct TCP,
QUIC, listeners, DNS, relays, discovery, SOCKS5, and fallbacks are rejected in
the network layer, and retry/bootstrap failure paths cannot select a less
private route.

This is **not verified anonymity**. The ISP/local network can observe Tor use;
entry guards can observe the source IP; traffic correlation and stable-onion
correlation remain possible; Arti onion services are maturity-limited; endpoint
compromise and timing/volume analysis remain in scope. External SOCKS5 is not
Tor and is not anonymous by assumption. Direct mode exposes the user's IP by
design. Real Arti bootstrap and onion publication were observed locally in the
opt-in test; the two-instance probe result and its observation boundary are
recorded in `SECURITY_TESTS.md` section 17. No production privacy validation,
real-Internet pcap leak proof, traffic-correlation test, or anonymity claim is
made.
