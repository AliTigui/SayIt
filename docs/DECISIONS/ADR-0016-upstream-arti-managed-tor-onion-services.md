# ADR-0016: Embedded upstream Arti managed Tor and signed onion binding

- Status: Accepted for the current uncommitted worktree
- Date: 2026-11-29
- Worktree: `HEAD 10d788891560e0eaad85d2dbfcc344a3af3c9c31`
- Supersedes: ADR-0015's managed-Tor deferral and rejection statements
- Related: ADR-0001, ADR-0012, ADR-0015, `docs/TOR_INTEGRATION.md`

## Context

ADR-0015 correctly refused to present a user-supplied SOCKS5 proxy as Tor.
That decision reserved `ManagedTor` and rejected it in the then-current tree.
The requirement now is to implement managed Tor with official upstream Arti
APIs, no installed Tor daemon or browser, no proxy alias, no manual circuits,
and no fallback that could expose the source IP.

Arti 0.48.0 provides stable `arti-client` client, bootstrap-event, status, and
onion-service APIs. `onion-service-service` is no longer experimental. The
workspace MSRV is 1.95 and the local toolchain is 1.97.1, above Arti's declared
1.92 MSRV. Source-first API inspection was recorded before implementation.

## Decision

1. Pin `arti-client` and the required `tor-*` crates to `=0.48.0`. Use
   `default-features = false` with `tokio`, `native-tls`,
   `onion-service-client`, and `onion-service-service`. Do not enable
   `experimental-api`, `restricted-discovery`, or `__is_experimental`.
2. Pin workspace `rusqlite` to `=0.40.0` so `tor-dirmgr 0.48.0` gets a supported
   version and only one `libsqlite3-sys` links SQLite.
3. Implement `ManagedTor` with a real `TorClient`. Construct it asynchronously
   with `create_unbootstrapped_async()`, drive `bootstrap_events()` and
   `bootstrap()` in a background task, and derive `TorStatus` from
   `bootstrap_status()` and `RunningOnionService::status_events()`. Never
   simulate progress, readiness, or errors.
4. Store Arti state, cache, and the persistent onion keystore in an
   application-private `<local-data-dir>/p2p-messenger/tor` root. Use
   `fs_mistrust` with `trust_no_group_id()` and `ignore_environment()`, and
   `TorClientConfigBuilder::from_directories`. Never display or log private
   onion keys; treat the public `.onion` address as a user-visible endpoint
   identifier only.
5. Publish a v3 onion service with `launch_onion_service(...)` and accept
   streams from `handle_rend_requests` through the existing libp2p Noise/PQ,
   Yamux, request-response, and mandatory ML-DSA-65 admission stack. Shut down
   by aborting tasks and dropping Arti handles; use no experimental stop API.
6. Accept only `/onion3/<56-char-v3-address>:<port>/p2p/<peer-id>` destinations.
   Use explicit Arti `StreamPrefs` that enable onion services and disable local
   addresses and local DNS resolution. Reject IP, IPv6, TCP, QUIC, DNS,
   `/dnsaddr`, extra `/tcp`, `/p2p-circuit`, trailing components, and port zero.
   Use mode-aware parsing everywhere so onion and direct addresses cannot be
   confused.
7. Fail closed when configuration or startup is invalid. Reject an external
   `socks5_proxy`, mDNS, Kademlia and its bootstrap peers, AutoNAT, DCUtR,
   relay client/server modes, configured relays, and `DialPolicy::RelayOnly`.
   Surface Arti errors as `TorEvent::Error` and `Startup::Error`; leave
   networking disabled. There is no proxy substitution or direct fallback.
8. Bind the onion endpoint to the existing `PeerId` with a domain-separated,
   signed `OnionBindingProof` over the raw 32-byte `HsId`, expected `PeerId`,
   nonce, and validity window. Verify it with the already verified ML-DSA-65
   `Application` proof before application events. Reject missing, malformed,
   replayed, expired, wrong-onion, or no-PQ proofs. Because a Tor client does
   not learn an inbound source onion address, only the dialer verifies the
   service's response. Never promote `Unverified`, `Verified`, `Changed`, or
   `Compromised` trust from reachability or an onion address.
9. Make `ManagedTor` the fresh desktop install default. Keep
   `NetworkConfig::default()` as fail-closed `ExternalSocks5` for library
   compatibility; callers opt in with `NetworkConfig::managed_tor()`. Direct
   and external SOCKS5 remain explicit non-anonymous routes.

## Consequences

- Users receive real Arti-derived status and an application-private onion
  address without installing Tor or configuring a proxy.
- The strict mode surface is smaller than other modes; no direct listener,
  relay, DNS, or proxy path exists in managed mode.
- Dependency count and audit surface grow substantially; the root SBOM was
  regenerated and recorded in `docs/DEPENDENCIES.md` and `docs/SBOM.md`.
- Shutdown relies on dropping Arti handles and aborting tasks because no stable
  stop API is used in this release.
- GUI copy must distinguish real status values from anonymity or trust claims.

## Verification

Local source-level gates are recorded in `SECURITY_TESTS.md` section 17 and
`docs/TOR_INTEGRATION.md`: formatting, workspace check/clippy, diagnostics,
focused network/desktop/identity/storage/chat tests, GUI/native checks, full
workspace tests, and deterministic root/fuzz SBOM generation. The opt-in
real-network test passed separately and is ignored by the normal suite.

## Non-guarantees

Opt-in local Tor bootstrap, onion descriptor publication, and two-instance onion
connection were observed, with syscall-level but not packet-level observation.
No real-Internet DNS/IPv6 leak test, packet capture, traffic-correlation test,
external privacy audit, production readiness, or anonymity claim is made. The
ISP/local network can observe Tor use, entry guards can observe the source IP,
stable onion identities are correlatable, Tor is not end-to-end encryption, and
endpoint compromise plus timing/volume analysis remain possible. Arti onion
services are maturity-limited.
