# ADR-0015: Upstream Arti investigation and honest route-mode separation

- Status: Superseded by ADR-0016 for managed Tor; retained as the historical route-honesty decision
- Date: 2026-11-28
- Superseded: 2026-11-29 by
  [`ADR-0016`](ADR-0016-upstream-arti-managed-tor-onion-services.md)
- Milestone: Security roadmap Phase 2 (architecture slice)
- Related: ADR-0001, ADR-0012, ADR-0016, `SECURITY_IMPLEMENTATION_ROADMAP.md`

> **Current note:** The decision below accurately records an earlier tree where
> `ManagedTor` was reserved and rejected. The current uncommitted worktree is
> based on `HEAD 10d788891560e0eaad85d2dbfcc344a3af3c9c31` and implements real
> embedded Arti managed Tor. ADR-0016 and `docs/TOR_INTEGRATION.md` supersede
> the deferred/inavailable statements below.

## Context

The old `TransportPrivacyMode::TorRequired` name described a local configuration
policy, not a verified Tor circuit. The route used a user-supplied SOCKS5
address through `tokio-socks`; no bootstrap state, Tor identity, onion-address
validation, or onion-service lifecycle existed. An arbitrary SOCKS5 proxy could
therefore be presented to users as "Tor" even though it could be an ordinary
proxy, a logging service, or unavailable.

The roadmap forbids a custom onion protocol, silent downgrade, direct fallback,
and unverified anonymity claims. Before adding a Tor runtime, the maintained
upstream API was investigated:

- `arti-client` 0.48.0 documents `TorClient::connect`,
  `bootstrap_status`, `bootstrap_events`, `wait_for_stop`,
  `launch_onion_service`, and `launch_onion_service_with_hsid`. The latter two
  return a running service plus a stream of rendezvous requests; the caller
  must accept requests and translate them into streams (the documentation
  points to `tor_hsservice::handle_rend_requests`). Some onion helpers require
  feature flags such as `onion-service-service` or `experimental-api`.
  Source: <https://docs.rs/arti-client/0.48.0/arti_client/struct.TorClient.html>.
- `tor-hsservice` 0.48.0 is Arti's onion-service provider crate. The crates.io
  metadata for that release reports `rust_version = "1.92"` and edition 2024;
  the local workspace declares Rust 1.95, so MSRV alone is not the blocker.
  Source: <https://crates.io/api/v1/crates/tor-hsservice/0.48.0>.
- The local `Cargo.lock` contains no `arti-client`, `tor-hsservice`, or
  `tor-rtcompat` entry, and the local Cargo cache contained no matching crate
  archives. Adding them would introduce a substantial new dependency tree,
  keystore/bootstrap/runtime lifecycle, rendezvous-request handling, and a
  local-only application listener design. It must not be done by alias or by a
  silent proxy fallback.

### Threat model

- A user or packaging configuration could supply a non-Tor SOCKS5 proxy while
  the UI implies anonymity; the proxy operator can observe destination, timing,
  and volume and can deny service.
- A future managed mode could fail bootstrap and silently fall back to a direct
  TCP/QUIC listener, exposing the source IP.
- Configuration could conflate transport (`Direct`, external SOCKS5, managed
  Tor) with application routing policy (`DialPolicy::RelayOnly`), making a
  relay path look anonymous or a SOCKS5 path look relay-only.
- An onion address, if added later, could be treated as proof of the human
  contact instead of as an independently bound endpoint identifier.

## Decision

1. `TransportPrivacyMode` now has four explicit variants in
   `crates/network/src/privacy.rs`: `Direct`, `ExternalSocks5`, `TorRequired`,
   and `ManagedTor`.
2. `ExternalSocks5` is the fail-closed default. It requires a user-supplied IP
   literal proxy, has no direct listener, no direct dial fallback, and no
   QUIC/UDP route. Its status text says that Tor is not verified.
3. `TorRequired` is retained only as a behavioral alias for
   `ExternalSocks5` so existing callers keep the same fail-closed route. It is
   not a claim that the proxy is Tor and is described as a legacy alias.
4. `ManagedTor` is reserved for a real upstream Arti runtime. In this build
   `validate_config` rejects it with an explicit error; there is no proxy
   substitution and no local listener opened. `forbids_direct_listener()`
   covers both external SOCKS5 and managed modes.
5. `DialPolicy::RelayOnly` remains a separate application-route policy. It can
   reject direct application paths but still exposes the source IP to the
   configured relay; it is never translated into an anonymity or Tor claim.
6. Arti dependencies and onion-service code are deliberately **not** added in
   this slice. The GUI offers only implemented modes and says that managed
   Tor/onion services are unavailable. Strict `.onion` destination parsing, a
   v3 service identity bound into the contact record, bootstrap/readiness
   gating, keystore protection, and stop-on-Tor-failure remain future work with
   their own tests and ADR amendment.
7. No contact trust state is derived from a transport route, onion address,
   proxy handshake, relay observation, or discovery event.

## Verification

Local gates actually run after this change (historical ADR record; current
counts are in `SECURITY_TESTS.md` section 17):

- `cargo test -p p2p-network --lib`: **62 passed, 0 failed** on the final tree. Relevant tests
  include `transport_mode_default_is_external_socks5_and_direct_is_opt_in`,
  `managed_tor_mode_is_reserved_and_fails_closed_in_description`,
  `legacy_tor_required_alias_keeps_external_socks5_fail_closed_behavior`,
  `managed_tor_mode_fails_closed_without_a_proxy_fallback`,
  `socks5_route_requires_a_proxy_and_disables_direct_discovery`, and
  `proxy_mode_never_accepts_a_direct_listener`.
- `cargo test -p p2p-desktop --features gui --lib`: **24 passed, 0 failed**.
  `network_details_keep_the_bounded_non_claims` and
  `privacy_rows_distinguish_configuration_from_observation` assert the absence
  of managed Tor and the presence of an explicit "Tor not verified" boundary.

These are local unit tests only. They do not establish Tor bootstrap,
onion-service reachability, packet-level no-leak behavior, or anonymity.

## Consequences

- Existing configurations that used `TorRequired` keep the same route behavior
  but receive more honest labels.
- Selecting `ManagedTor` fails closed instead of pretending that a SOCKS5 proxy
  or relay is Tor.
- Users do not yet get managed Tor/onion addresses in this build. That is an
  explicit limitation, not a hidden fallback.
- Relay-only and direct configurations remain distinct and non-anonymous.

## Non-guarantees

- No Tor, I2P, mixnet, onion-service, or IP-anonymity claim.
- No proof that an external proxy is Tor, reachable, honest, or non-logging.
- No DNS-leak, packet-capture, two-machine, or real-network verification.
- No onion address bound to a contact identity; no automatic contact trust from
  any transport observation.
