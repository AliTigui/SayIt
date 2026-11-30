# Phase 2 source-feasibility audit

Date: 2026-11-29. Tree: uncommitted work based on
`17f927a46ff3fd75b47cf7e6eabc498a9a89e2dd`. This is a source-first
feasibility record for the ordered Phase 2 prerequisite in
`docs/PSEUDONYMITY_ROADMAP.md`. It is not an implementation, a design approval,
an interoperability test, or evidence that per-contact routing identities
exist. No files outside this documentation update were changed for this audit,
and no network access was used.

## Scope and method

The audit read pinned local sources only:

- workspace pins in `Cargo.toml`: `libp2p = "=0.57.1"` and
  `arti-client = "=0.48.0"`;
- local runtime code in `crates/network/src/lib.rs`,
  `crates/network/src/tor/runtime.rs`, and
  `crates/network/src/tor/transport.rs`;
- Phase 1 pairwise credential code in `crates/identity/src/pairwise.rs`,
  `crates/identity/src/bundle.rs`, and `crates/identity/src/lib.rs`;
- pinned Arti sources in the local Cargo registry for `arti-client 0.48.0`,
  `tor-hsservice 0.48.0`, `tor-hscrypto 0.48.0`, and `tor-persist 0.48.0`.

Source-backed facts are distinguished from inference. Where the API shape
suggests a capability but the source does not prove operational behavior, the
statement is explicitly labeled inference.

## Finding 1: one vault keypair still selects one libp2p `PeerId`

`Network::start` imports the root identity's transport private key once and
moves one `Keypair` into one worker:

- `crates/network/src/lib.rs:1174-1190` —
  `libp2p::identity::Keypair::from_protobuf_encoding(&identity.export_keypair_bytes())`.
- `crates/network/src/lib.rs:1209-1230` — one `p2p-network` worker receives that
  keypair and the root `Identity`.
- `crates/network/src/lib.rs:3424-3431` — `build_swarm` derives one
  `local_peer_id = keypair.public().to_peer_id()`.
- `crates/network/src/lib.rs:3672` and `3684` — each `SwarmBuilder` path calls
  `with_existing_identity(keypair.clone())`.
- `crates/network/src/lib.rs:2198-2249` — `connected`, `expected_peers`, the
  cached `local_peer_id`, and the message/setup/file/control request maps are
  single-instance worker state.

**Source-backed conclusion:** libp2p authentication is bound to one keypair per
`Swarm`. Changing a post-authentication mux or behaviour cannot change the
`PeerId` that peers see. Per-contact `PeerId`s therefore require multiple
swarms/workers (or a different pre-authentication transport design), not just a
different identity object inside the existing swarm.

**Inference:** multiple `SwarmBuilder::with_existing_identity(...)` instances
are mechanically possible, but the current `Network`, controller, request-ID,
connection, PQ, and onion-binding state are not namespaced by a swarm or
relationship. A per-contact swarms design needs a routing layer keyed by at
least relationship id and generation, in addition to the remote `PeerId`.

## Finding 2: Phase 1 already derives a pairwise libp2p keypair, but nothing uses it

- `crates/identity/src/pairwise.rs:116-124` — `PairwiseIdentityRecord` contains
  a complete derived private `Identity`, the global contact `PeerId`,
  relationship id, generation, issue time, state, and an `Application`-role
  binding signature.
- `crates/identity/src/pairwise.rs:207-225` — `pairwise_peer()` returns the
  derived transport `PeerId`; `identity()` returns the full derived identity.
- `crates/identity/src/bundle.rs:204-219` — pairwise derivation includes a
  distinct Ed25519 `transport` key.
- `crates/identity/src/lib.rs:519-530` — `export_keypair_bytes()` exports the
  transport private keypair as protobuf for libp2p use only.

This is the same protobuf boundary already used by `Network::start`, so a
future per-contact swarm could import `record.identity().export_keypair_bytes()`
through `libp2p::identity::Keypair::from_protobuf_encoding`.

**Source-backed boundary:** no current call path does this. The controller's
pairwise APIs explicitly do not change trust, SAS, MLS, onion routes, or the
transport `PeerId` (`crates/chat/src/controller.rs:2348-2449`). The derived
pairwise `PeerId` is not a routable address and is not a public contact payload.

## Finding 3: Arti 0.48.0 has nickname-scoped service APIs

Pinned Arti source shows:

- `arti-client 0.48.0/src/client.rs:1989-2038` —
  `TorClient::launch_onion_service(&self, OnionServiceConfig)` is a `&self`
  method. It returns `Option<(Arc<RunningOnionService>, RendRequest stream)>`,
  requires a keystore, and builds `tor_hsservice::OnionService` with the
  client's state directory and runtime resources.
- `tor-hsservice 0.48.0/src/config.rs:24-38` — `OnionServiceConfig` has a
  required `nickname` and an `enabled` flag.
- `tor-hsservice 0.48.0/src/lib.rs:288-317` — service launch acquires
  `state_dir.acquire_instance(&config.nickname)`.
- `tor-hsservice 0.48.0/src/lib.rs:580-658` — `maybe_generate_hsid` looks up or
  generates an `HsIdKeypair` under a nickname-scoped key specifier.
- `tor-hsservice 0.48.0/src/lib.rs:672-679` — the onion address is read from the
  nickname-scoped `HsIdPublicKeySpecifier`.
- `tor-hsservice 0.48.0/src/lib.rs:698-705` — service keys are listed under
  `hss/<nickname>/*`.

**Source-backed fact:** different nicknames select different key namespaces and
state instances. A distinct nickname yields a distinct service identity when
its `HsIdKeypair` differs.

**Inference:** because `launch_onion_service` borrows the client and returns
independent service handles, one `TorClient` appears capable of launching
multiple services with distinct nicknames. No explicit client-side "only one
service" guard was found. This is an API-shape inference, not a published
guarantee, a production-hardening claim, or a test result. Concurrent launch
with the same nickname is not treated as safe: key and state scopes collide.

## Finding 4: stable Arti APIs do not inject a pairwise-derived onion identity

- `arti-client 0.48.0/src/client.rs:2040-2049` —
  `launch_onion_service_with_hsid` is the API that inserts a supplied
  `HsIdKeypair`, but it is behind `experimental-api`, which this workspace does
  not enable. Its documentation warns that the key may be persisted in the
  primary keystore.
- `tor-hsservice 0.48.0/src/lib.rs:295-297` — normal launch hardcodes
  `KeystoreSelector::Primary` with a TODO to make it configurable.
- `tor-hsservice 0.48.0/src/lib.rs:299-303` and `433-437` — offline `HsId` is not
  implemented.
- `tor-hsservice 0.48.0/src/lib.rs:424-444` —
  `generate_identity_key` accepts a selector, but comments note custom
  non-default keystores are not currently supported.
- `crates/network/src/tor/runtime.rs:604-614` — this application uses only the
  stable `OnionServiceConfigBuilder` path with one configured nickname and does
  not inject an `HsIdKeypair`.

**Source-backed conclusion:** stable Arti 0.48.0 can generate and publish a
per-nickname onion identity, but the current stable high-level path does not
prove that the onion identity is cryptographically derived from the Phase 1
pairwise root. A design that claims pairwise-derived onion keys would either
need an experimental API, lower-level keystore provisioning, or an additional
authentication binding between the pairwise credential and an Arti-generated
onion identity. None exists in this tree.

## Finding 5: descriptor publication is service-local, not a manual API

- `tor-hsservice 0.48.0/src/publish/reactor.rs` — descriptor publication is
  reactor-driven by introduction-point, config, consensus, and scheduled
  republish events; it is not exposed here as a "publish now" call.
- `tor-hsservice 0.48.0/src/status.rs` — `OnionServiceStatus` exposes state and
  change events.
- `tor-hsservice 0.48.0/src/lib.rs:503-533` —
  `RunningOnionService::status()` and `status_events()` are per-service.
- `crates/network/src/tor/runtime.rs:295-308` and `706-760` — the local runtime
  maps one service's status into global `TorStatus`; it marks
  `onion_published` only for `Running | DegradedReachable`.

**Source-backed conclusion:** a multi-service runtime would need per-service
status routing. A single boolean or address in `TorStatus` cannot represent
several relationship-specific services honestly.

## Finding 6: current `TorRuntime` is single-service

- `crates/network/src/tor/runtime.rs:100-120` — `ManagedTorConfig` has one
  `service_nickname`, one `service_port`, one `expected_onion_address`, and one
  lifecycle.
- `crates/network/src/tor/runtime.rs:211-218` — `TorRuntime` holds one
  `RunningOnionService`, one inbound receiver, one onion address, and one HSID.
- `crates/network/src/tor/runtime.rs:279-299` — `start()` launches one service
  and stores one address/HSID.
- `crates/network/src/tor/runtime.rs:377-383` — `transport_parts()` moves the
  single inbound stream receiver into the single libp2p onion transport.
- `crates/network/src/tor/runtime.rs:136-178` — only `Persistent` lifecycle is
  accepted. `OnionIdentityLifecycle::Rotating` and `Ephemeral` fail closed.
- `tor-hsservice 0.48.0/src/config.rs:226-259` — `nickname` and `enabled` cannot
  be changed by runtime reconfiguration; starting/stopping services while the
  client is running is a TODO.

**Source-backed conclusion:** the present runtime cannot add, remove, rotate, or
select per-contact onion services without a structural refactor of config,
runtime state, inbound demultiplexing, status reporting, and continuity pins.

## Finding 7: managed-Tor fail-closed invariants are a hard boundary for any refactor

A Phase 2 implementation must preserve all of the following source-backed
gates:

- `crates/network/src/lib.rs:1900-1921` — managed Tor rejects external SOCKS5,
  mDNS, Kademlia, AutoNAT, DCUtR, relays, relay-only policy, bootstrap peers,
  and relay servers.
- `crates/network/src/lib.rs:1133-1161` — managed-mode dial targets must be
  canonical `/onion3/<v3-address>:<port>/p2p/<peer-id>`.
- `crates/network/src/lib.rs:1871-1890` and `3130-3142` — traffic is withheld
  until real Arti bootstrap readiness; early or mismatched connections fail.
- `crates/network/src/tor/transport.rs:63-70` and `179-207` — the sole managed
  transport forces onion-service streams, performs no local resolution, and
  registers no direct fallback.
- `crates/network/src/lib.rs:2320-2365` — established managed-mode connections
  must parse as onion endpoints with the expected PeerId; relayed connections
  are rejected.
- `crates/network/src/pq_auth.rs:83-147` and
  `crates/network/src/onion_binding.rs:206-298` — PQ admission precedes
  application traffic and onion binding checks peer, HSID, proof, and time.

No pairwise credential or multi-swarm design may introduce a direct TCP/QUIC
listener, direct dial, peer DNS/IP route, discovery source, relay path,
external SOCKS5 presentation, or policy downgrade on failure/restart/reconnect.

## Decision from this audit

1. Phase 2 remains **not implemented**. This document only completes the
   source-verification prerequisite.
2. With pinned libp2p 0.57, the only source-compatible way to expose distinct
   classically authenticated `PeerId`s is a pre-authentication identity change:
   separate swarms/workers, each built with its own imported keypair. The
   pairwise credential already supplies such keys, but the current `Network`
   state is single-swarm.
3. Distinct per-contact Arti onion addresses are API-feasible by distinct
   nicknames, but a pairwise-derived onion key is not available through the
   enabled stable Arti path. Until that is resolved, an onion address must be
   treated as an Arti-generated service identity, not as proof of pairwise
   derivation.
4. A safe Phase 2 implementation must first define mapping and compatibility
   rules for relationships, global contacts, SAS records, MLS credentials, PQ
   pins, onion routes, and request/connection namespaces. It must then add
   per-contact swarms and per-service Arti state without changing fail-closed
   routing.
5. No comparative Session score or anonymity/traffic-analysis claim is earned
   by this audit. Phase 2 will be marked implemented only when the behavior is
   in source and exercised by adversarial and restart tests.

## Post-audit groundwork note (2026-11-30)

After this source audit, a crate-private adapter was added at
`crates/network/src/pairwise_transport.rs`. It validates
`PairwiseIdentityRecord::validate_active_at` at a caller-supplied time, imports
`record.identity().export_keypair_bytes()` through
`libp2p::identity::Keypair::from_protobuf_encoding`, and checks that the
imported key's `PeerId` equals `record.pairwise_peer()`. Its `Debug` output is
redacted. Tests cover distinct relationship and generation `PeerId`s, root and
contact `PeerId` mismatch rejection, revoked/superseded rejection,
future-dated/expired rejection, and debug redaction.

This does not change any finding above. The adapter has no caller in
`Network::start`, the controller, the Tor runtime, or any listener, dial,
swarm, or service path. It is an import/validation primitive only. Phase 2
remains **not implemented**, and the adapter earns no per-contact routing,
unlinkability, traffic-analysis, or comparative-session credit.
