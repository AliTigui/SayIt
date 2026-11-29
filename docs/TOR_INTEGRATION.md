# Embedded Arti managed Tor integration

- Date: 2026-11-29
- Worktree: uncommitted on `HEAD 12b59dbd14ac7a8f2b94467fe3470b4ba3d461f0`.
- Authority: current source and locally executed gates. Earlier documents that
  call `ManagedTor` reserved, rejected, or unavailable describe historical trees
  and are superseded by this document.

## What changed

`ManagedTor` is now a real embedded Arti transport. A fresh GUI install selects
it by default. When Arti initialization fails, startup reports the error and
leaves networking disabled; there is no proxy substitution, direct fallback, or
simulated readiness.

Direct, external SOCKS5, and legacy `TorRequired` modes remain explicit
non-anonymous routes. The library-level `NetworkConfig::default()` is still
fail-closed `ExternalSocks5`; the GUI's fresh-install configuration is
`NetworkConfig::managed_tor()`.

There is no user-installed Tor Browser, Tor daemon, SOCKS5 proxy, external
service, manual circuit, or environment-variable override in managed Tor mode.

## Pinned dependencies

| Dependency | Pin / feature set | Reason |
| --- | --- | --- |
| `arti-client` | `=0.48.0`, `default-features = false`, features `tokio`, `native-tls`, `onion-service-client`, `onion-service-service` | Stable upstream client and onion-service APIs. No `experimental-api`, `restricted-discovery`, or `__is_experimental` feature is enabled. |
| `tor-hsservice`, `tor-hscrypto`, `tor-cell`, `tor-config` | `=0.48.0` | Onion-service state, v3 identity parsing, cells, and configuration types from the same Arti release. |
| `tor-rtcompat` | `=0.48.0`, `default-features = false`, features `tokio`, `native-tls` | Runtime compatibility matching the network worker. |
| `fs-mistrust` | `=0.16.1` | Application-private directory permission checks. |
| `safelog` | `=0.10.1` | Redacted or explicit user-facing onion-address formatting. |
| `rusqlite` | `=0.40.0` | `tor-dirmgr 0.48.0` requires `>=0.36,<0.41`; one exact version avoids two `libsqlite3-sys` copies linking SQLite. |

Arti 0.48.0 declares MSRV 1.92; the workspace declares `rust-version = "1.95"`
and was built with local Cargo/rustc 1.97.1. Arti dependency/API findings were
checked source-first against the 0.48.0 release before implementation.

## Runtime and status APIs

`crates/network/src/tor/runtime.rs` implements `TorRuntime`:

- `TorClient::builder().config(...).create_unbootstrapped_async().await` builds
  the client without blocking startup on full bootstrap.
- `bootstrap_events()` and `bootstrap()` drive a background task;
  `bootstrap_status()` supplies the initial snapshot.
- `launch_onion_service(...)` returns the running service and rendezvous
  requests; `handle_rend_requests` accepts streams using `Connected::new_empty`.
- `launch_onion_service_with_hsid` is not used: the service's persistent
  keystore identity is the application identity.
- `RunningOnionService::status_events()` supplies onion-service status. Only
  `State::Running` and `State::DegradedReachable` set `onion_published = true`.
- Shutdown aborts spawned tasks and drops the last `RunningOnionService`,
  `TorClient`, and inbound-stream receiver handles. No experimental stop API is
  used.

`TorStatus` is a snapshot of real Arti status values:

- `bootstrap_percent`: `100` when `BootstrapStatus::ready_for_traffic()` is
  true; otherwise `(as_frac().clamp(0.0, 1.0) * 100.0).round() as u8`.
- `bootstrap_ready`: `BootstrapStatus::ready_for_traffic()`.
- `bootstrap_blocked`: `BootstrapStatus::blocked().is_some()`.
- `onion_state`: `Debug` label from `OnionServiceStatus::state()`.
- `onion_published`: `Running` or `DegradedReachable` only.
- `onion_address`: the local `.onion` address reported by Arti, or `None`.
- `local_hsid`: the public raw 32-byte hidden-service identity encoded in that
  address. It is not a private key and is never logged as one.

Bootstrap updates are merged into the shared watch snapshot so a bootstrap event
does not erase the onion address or service state. Bootstrap progress is not
monotonic and may move backwards; the GUI does not turn it into a trust claim.
`TorEvent::Error` carries a bounded Arti error reason into
`MessengerController::last_error`.

## Application-private state

`ManagedTorConfig` contains:

- `data_dir: Option<PathBuf>` — `None` requires
  `<local-data-dir>/p2p-messenger/tor`, never Arti's shared default directory;
  if the OS exposes no application-local directory, validation fails closed
  instead of falling back to a relative working-directory path.
- `onion_service_enabled: bool` — default `true`.
- `service_nickname: String` — default `p2p-messenger`, constrained to 1–32
  lowercase ASCII letters, digits, or `-`; it is the persistent keystore name.
- `service_port: u16` — default `443`, non-zero.

`fs_mistrust::Mistrust` uses `trust_no_group_id()` and `ignore_environment()`.
The data, `state/`, and `cache/` directories are created through its verifier.
`TorClientConfigBuilder::from_directories(state_dir, cache_dir)` sets the same
permission policy and enables the keystore explicitly. An optional explicit
`data_dir` exists only for isolated tests and integration callers.

## Onion transport and binding

`crates/network/src/tor/transport.rs` is the only libp2p transport in managed
Tor mode. It has no TCP, DNS, QUIC, relay, or SOCKS5 path.

- Outbound: `TorClient::connect_with_prefs((host, port), &StreamPrefs)` with
  `connect_to_onion_services(Explicit(true))`,
  `connect_to_local_addrs(Explicit(false))`, and
  `resolve_local_addrs(Explicit(false))`.
- Inbound: accepted Arti `DataStream`s become libp2p streams. Tor hides the
  source IP, so pre-authentication admission charges all onion streams to one
  bounded no-observed-IP bucket; this limits pending streams without attributing
  them to one peer or IP.
- The stream is wrapped in `OnionStream` and then upgraded with the same
  Noise/PQ, Yamux, request-response, and mandatory ML-DSA-65 admission stack as
  other routes.

Addresses must have exactly the shape
`/onion3/<56-char-v3-address>:<port>/p2p/<peer-id>`. The parser validates the
checksum/version through Arti's `HsId`, rejects port zero, and refuses IP, IPv6,
TCP, QUIC, DNS, `/dnsaddr`, extra `/tcp`, `/p2p-circuit`, and trailing
components. `Network::parse_address_for_mode` prevents a direct address from
being pasted into managed Tor mode or an onion address into another mode.

`Network::dial` verifies the onion binding before application events:

1. The dialer sends a domain-separated nonce request on
   `/p2p-messenger/onion-binding/1`.
2. The service replies with `OnionBindingProof` for its local `HsId`.
3. The proof binds the raw 32-byte `HsId`, the `PeerId`, an issuance/expiry
   window, and an ML-DSA-65 `Application` signature. It is accepted only when
   the signature verifies against the already verified PQ proof for that peer,
   the peer matches, the `HsId` matches the dialed onion, the nonce matches,
   the proof is fresh, and no replay was seen on that connection.
4. Missing, malformed, replayed, expired, wrong-onion, or no-PQ proofs close the
   connection and prevent `Connected` state and application traffic.

A Tor client does not learn the source onion address of an inbound connection,
so only the dialing side verifies a binding. The service answers for its own
local `HsId`. The request/response frame bound is derived from
`MAX_ONION_BINDING_BYTES` so a valid 3309-byte ML-DSA-65 signature is not
rejected as oversized. Managed Tor uses a bounded 60-second onion-binding
request deadline rather than the 10-second direct-connection deadline, because
Tor round trips can be slower; it remains a timeout, not a reachability claim.
An onion address is an endpoint identifier only: it never promotes
`Unverified`, `Verified`, `Changed`, or `Compromised` trust.

## Fail-closed validation

`validate_config` rejects managed Tor configurations containing:

- an external `socks5_proxy`;
- mDNS, Kademlia, Kademlia bootstrap peers, AutoNAT, DCUtR, relay client or
  server mode, configured relay servers, or `DialPolicy::RelayOnly`;
- invalid service nickname or zero service port;
- no available application-local data directory when no explicit path is set;
- any Arti directory/permission or onion-service configuration error.

Arti initialization failure is returned through `Startup::Error` before the
swarm is built. There is no fallback transport in managed Tor mode.

## GUI behavior

The GUI uses `parse_address_for_mode`, shows the Arti-derived bootstrap percent,
ready/blocked flags, onion-service state, descriptor-publication state, local
onion address, and an explicit limitation statement. It does not claim
anonymity, delivery, verified human identity, or production privacy from an
onion address, bootstrap percentage, or descriptor publication. Direct
discovery controls, including Kademlia, are disabled for managed Tor and
external SOCKS5 routes instead of inviting settings that validation rejects.

Local onion addresses are user-facing public identities. Logs use Arti's
redacted formatting; private keystore material is never displayed or logged.

## Local evidence

Executed after the final code fixes:

- `cargo fmt --all`: passed.
- `cargo check --workspace --all-targets`: passed.
- `cargo clippy --workspace --all-targets -- -D warnings`: passed after fixing two
  advisory lints in the new Arti code.
- `cargo test -p p2p-network --lib`: **80 passed, 0 failed, 1 ignored**.
- `cargo test -p p2p-desktop --lib`: **23 passed, 0 failed**.
- `python3 scripts/generate_sbom.py --manifest-path Cargo.toml
  --workspace-name root --output sbom/root.spdx.json`: **747 packages,
  3065 relationships**, `Cargo.lock` SHA-256
  `832efe9a34611f2f341910866caf874f3ff3063642a5d2590da3b32078fc1fa8`; a
  second generation was byte-identical.
- `cargo test --workspace`: **466 passed, 0 failed, 1 ignored** across 28
  non-empty suite binaries, one empty `p2p_desktop` main binary, and 11 empty
  doc-test targets. The single ignored test is the opt-in real-network case
  named below. Full breakdown and claim boundary are in
  `SECURITY_TESTS.md` section 14.

The ignored test
`tor::runtime::tests::opt_in_real_arti_bootstrap_and_onion_publication` requires
a real network and was **not run**. Normal `cargo test` skips it; it is not
evidence in any passing count above.

## Limits and non-claims

Unit tests prove parsing, state-machine, binding-verification, validation,
inbound-admission, and status-label behavior only. The onion inbound-admission
test verifies that a source-IP-less inbound event is admitted under a bounded
pre-auth bucket; it is not a real Arti stream or a reachability test. These
tests do **not** establish Tor bootstrap, onion publication, two-instance onion
reachability, DNS/IPv6 leak freedom, packet-level no-leak behavior, or
anonymity.

Real Tor has important limits that remain in scope for any deployment:

- the ISP or local network can see that Tor is used;
- entry guards can observe the source IP;
- traffic correlation can link flows;
- a stable onion identity is correlatable across sessions;
- Tor is not end-to-end encryption; application MLS/PQ protections remain
  separate;
- endpoint compromise exposes decrypted memory and local state;
- timing and volume analysis remain possible;
- Arti onion services are maturity-limited, so this is not a production-grade
  anonymity claim.

No CI run, commit, push, PR, review, merge, release, signed artifact, external
verification, packet capture, real-network bootstrap, or two-machine test is
claimed for this work.
