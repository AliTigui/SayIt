# Architecture changelog

## 2026-11-29 — Phase 1 core: pairwise identity layer

Tree: uncommitted work based on `17f927a46ff3fd75b47cf7e6eabc498a9a89e2dd`.
No commit, push, PR, CI run, release, or external review is claimed.

### Added

- `crates/identity/src/pairwise.rs`:
  - `PairwiseRelationshipId`, a random 16-byte local relationship handle with
    redacted `Debug`.
  - `PairwiseIdentityState` (`Active`, `Superseded`, `Revoked`).
  - `PairwiseIdentityRecord`, containing a complete derived private `Identity`,
    the contact `PeerId`, relationship id, generation, issue time, state, and
    an `Application`-role binding signature.
  - Explicit `rotate`, `revoke`, `supersede`, `validate_at`,
    `validate_active_at`, `check_generation`, bounded encode/decode, and
    relocation/replay rejection.
- `Identity::derive_pairwise` and `IdentityBundle::derive_pairwise`:
  - HKDF-SHA256 from the global root secret with versioned domains and
    length-prefixed context `(relationship id, generation, local PeerId)`.
  - Independent derived classical and PQ keys for root, device, transport, MLS,
    application, and file roles.
  - Pairwise proof chains rooted in derived material. The global root, global
    proof, and global fingerprint are not emitted in pairwise material.
- `p2p_identity` errors `InvalidPairwiseIdentity`, `PairwiseRevoked`, and
  `PairwiseDowngrade`, plus pairwise exports and constants.
- Vault schema V9 and `p2p_storage::Session` APIs:
  - `store_pairwise_identity`, `pairwise_identity`, `pairwise_identities`,
    `active_pairwise_identity`, and `delete_pairwise_identity`.
  - Encrypted `Purpose::Identity` rows, dedicated blind-index and AAD domains,
    256-record cap, authenticated state/generation columns, and transactional
    downgrade rejection.
- `p2p_chat::MessengerController` APIs:
  - `create_pairwise_identity`, `pairwise_identity`, `pairwise_identities`,
    `active_pairwise_identity`, `rotate_pairwise_identity`,
    `revoke_pairwise_identity`, and `delete_pairwise_identity`.
  - Vault requirement, one-active-credential-per-peer creation rule, and no
    trust/SAS/MLS/onion/transport side effects.
- `hkdf` added as a direct dependency of `p2p-identity`; `Cargo.lock` updated.

### Preserved

- Encrypted vault, Argon2id master-key wrapping, purpose-separated subkeys,
  HMAC blind indexes, and restricted filesystem permissions.
- Mutual SAS verification and the rule that only a verified SAS transcript can
  promote contact trust.
- MLS `0x0051`, signed setup/file frames, PQ admission, envelope protections,
  and receipt-bound delivery state.
- Managed Tor fail-closed routing: no direct peer listeners/dials, no IPv4/IPv6
  peer routing or peer DNS, no relay/external-proxy fallback, and strict onion
  target parsing.
- `NoScanner`, empty release allowlist, and the rule that integrity validation
  is not a malware scan.
- Advisory/license policy unchanged despite existing `cargo audit` and
  `cargo deny` failures.

### Explicitly not changed

- Global transport `PeerId`, PQ admission identity, setup/file frames, MLS
  `BasicCredential`, inner message sender field, onion binding, and trusted
  contact records still use the global identity.
- No pairwise credential is sent on the wire or used to authenticate a libp2p
  swarm in this change.
- No Arti service publication, onion migration, mailbox, mixnet, cover traffic,
  or node governance was added.
- Root rotation still preserves the global transport `PeerId`; it does not
  invalidate stored pairwise records.
- Whole-vault rollback including the anchor remains undetectable locally.

### Evidence and limits

See `docs/SECURITY_TEST_RESULTS.md` and `SECURITY_TESTS.md` section 17 for the
current test/gate record. The implementation is Phase 1 core, not full
relationship pseudonymity and not a production-readiness claim.

## 2026-11-29 — Phase 2 source-feasibility prerequisite

Tree: the same uncommitted work based on
`17f927a46ff3fd75b47cf7e6eabc498a9a89e2dd`. This entry is documentation only;
it adds no Phase 2 behavior and no implementation claim.

### Added

- `docs/architecture/PHASE2_FEASIBILITY_AUDIT.md`, a source-first review of
  pinned libp2p 0.57 and Arti 0.48 APIs. It records that distinct libp2p
  `PeerId`s require separate swarms/workers, that pairwise credentials already
  contain derived transport keys but are not used by the network worker, and
  that Arti nicknames scope onion keys/state while the enabled stable API does
  not inject a pairwise-derived onion identity.
- Roadmap and release-gap pointers to that audit.

### Preserved

- Phase 2 remains **not implemented** in `docs/PSEUDONYMITY_ROADMAP.md`.
- Managed Tor remains fail closed with one single-service Arti runtime; no
  direct listener, direct dial, peer DNS/IP route, relay path, external
  SOCKS5 presentation, or policy downgrade was added.
- No comparative Session score, anonymity, unlinkability, or traffic-analysis
  claim follows from source feasibility.

## 2026-11-30 — Phase 2 groundwork: pairwise transport key adapter

Tree: the same uncommitted work based on
`17f927a46ff3fd75b47cf7e6eabc498a9a89e2dd`. This is narrowly scoped groundwork,
not Phase 2 implementation.

### Added

- `crates/network/src/pairwise_transport.rs`: a crate-private
  `PairwiseTransportKeypair` adapter that validates an active, correctly signed,
  unexpired `PairwiseIdentityRecord` at a caller-supplied time, imports its
  derived transport key through `Keypair::from_protobuf_encoding`, and verifies
  the imported `PeerId` against the signed record's pairwise `PeerId`.
- `NetworkError` variants that distinguish invalid, revoked, and
  superseded/downgraded pairwise transport credentials.
- Five adversarial tests: distinct pairwise `PeerId`s across relationships and
  rotations, root/contact `PeerId` mismatch rejection, revoked and superseded
  rejection, future-dated and expired rejection, and redacted `Debug` output.

### Preserved and not claimed

- `Network::start` still imports and authenticates with the global root keypair.
  The adapter is not called by any listener, dialer, swarm, Tor service, or
  controller path.
- No listener, dial, swarm, Arti service, keystore, route authorization, trust
  promotion, SAS change, MLS change, or policy change was added.
- Managed Tor remains fail closed; Phase 2 stays **not implemented**. No
  per-contact routing, unlinkability, traffic-analysis resistance, or
  comparative Session score is claimed.

## 2026-11-30 — Phase 2 compatibility-mapping prerequisite

Tree: the same uncommitted work based on
`17f927a46ff3fd75b47cf7e6eabc498a9a89e2dd`. This entry is documentation only;
it adds no Phase 2 behavior, test evidence, or implementation claim.

### Added

- `docs/architecture/PHASE2_COMPATIBILITY_MAPPING.md`, a source-first mapping of
  `PairwiseRelationshipId`, logical contact `PeerId`, pairwise transport
  `PeerId`, verified PQ pins, HsId/onion state, request/connection namespaces,
  and storage index/AAD domains. It records unchanged compatibility rules,
  owner decision points, and a versioned implementation order.
- Pointers in `docs/PSEUDONYMITY_ROADMAP.md`,
  `docs/RELEASE_GAP_REGISTER.md`, and `docs/SECURITY_TEST_RESULTS.md`
  identifying the mapping as a prerequisite/design record only.

### Preserved and not claimed

- Phase 2 remains **not implemented**. The compatibility mapping changes no
  code, no route, no trust/SAS/MLS state, and no Arti configuration.
- No pairwise key is consumed by a listener, dialer, swarm, or Tor service;
  `Network::start` still authenticates with the global root keypair.
- No owner decision is silently resolved by the mapping. Unresolved choices
  remain blockers for PQ admission, MLS/setup/file continuity, onion service
  identity, request-ID ownership, replay-cache keys, and multiple-active-record
  policy.
- No unlinkability, anonymity, traffic-analysis resistance, comparative Session
  score, or production-readiness claim follows from this documentation entry.

## 2026-11-30 — Phase 2 groundwork: recorded choices, route metadata, and correlation owners

Tree: the same uncommitted work based on
`17f927a46ff3fd75b47cf7e6eabc498a9a89e2dd`. This is narrow groundwork, not
Phase 2 implementation.

### Added

- Recorded owner choices in `docs/architecture/PHASE2_COMPATIBILITY_MAPPING.md`
  §5: reuse the verified logical-contact PQ pin through a relationship mapping;
  keep global logical credentials and sender fields for MLS/setup/file/message
  continuity; use Arti-generated nickname-scoped services bound by a signed
  pairwise route record; qualify request correlation by
  `(relationship_id, generation, id)`; keep the logical replay-cache peer; and
  reject multiple active pairwise records without inferring rotation.
- `crates/identity/src/pairwise_route.rs`: `PairwiseRouteRecord` binds a
  pairwise credential to an Arti-generated service nickname, HSID, `.onion`
  address, optional continuity pin, generation, state, and issue time with the
  pairwise `Application` role. Encoding is bounded and strict; explicit revoke
  and supersede re-sign the record.
- Vault schema V10 `pairwise_routes` with a dedicated blind-index/AAD domain,
  encrypted `Purpose::Identity` rows, 256-record cap, transactional
  generation/state downgrade rejection, and strict active-route lookup.
- Storage and controller translation helpers that map an authenticated pairwise
  transport `PeerId` to the logical contact record for existing trust, SAS, MLS,
  PQ, and frame continuity. Ambiguity, revoked/superseded records, future dates,
  and mismatched credentials fail closed.
- Internal network `RequestOwner` keys with `Global` and pairwise
  `(relationship_id, generation)` variants. All twelve worker correlation maps
  and the four protocol event handlers now include the owner key; the current
  single-swarm worker still passes `Global`, and public IDs, counters, events,
  and behavior are unchanged.

### Preserved and not claimed

- The global account `PeerId` still authenticates libp2p, PQ admission, setup,
  file, MLS, onion binding, and message envelopes. No pairwise keypair is
  consumed by a listener, dialer, swarm, or Arti service.
- A signed route row is metadata only: no Arti keystore, descriptor publication,
  reachability proof, automatic rotation, trust promotion, or SAS change.
- Managed Tor remains fail closed; Phase 2 remains **not implemented**. No
  unlinkability, anonymity, traffic-analysis resistance, remote mailbox,
  mixnet, cover traffic, node governance, or comparative Session score is
  claimed.

### 2026-11-30 follow-up — TorRuntime per-service groundwork (step 5 start)

- `crates/network/src/tor/runtime.rs`: `TorRuntime` now stores per-service
  handles in an internal map keyed by service nickname and keeps a primary
  service for existing single-service APIs. Inbound onion streams are wrapped as
  `TaggedOnionStream { service_nickname, stream }`. Shared status now carries a
  per-service snapshot vector while mirroring the primary service into legacy
  `TorStatus` fields. `ManagedTorConfig` now has additive
  `additional_services: Vec<ManagedOnionServiceConfig>` and
  `allow_additional_services_groundwork: bool` (default false). Config validation
  strictly checks nickname/port/pin shape, uniqueness, and bounded count; it
  fails closed when additional services are present unless the explicit opt-in is
  set. When opt-in is set, runtime startup launches each configured Arti
  nickname-scoped service, publishes per-service status snapshots, and tags/demuxes
  inbound streams by service nickname. This is groundwork only: no pairwise-derived
  onion keys, no per-contact transport selection, no pairwise routing, no
  unlinkability claim, and Phase 2 remains **not implemented**.
- `crates/network/src/tor/transport.rs`: the onion transport accepts tagged
  inbound streams and demuxes them to the listener bound for that service
  nickname; unknown or ambiguous service mappings fail closed. A pure lookup
  helper is covered by a focused unit test.
- Behavior preserved: default single managed service, same fail-closed validation,
  same bootstrap/onion status semantics, same `local_onion_address`/`local_hsid`
  accessors, and same default single-listener transport behavior. Multi-service
  activation is explicit opt-in groundwork only; no pairwise-derived key is
  consumed by Arti; Phase 2 remains **not implemented**.

### 2026-11-30 follow-up — Network Phase 2 owner-routing scaffolding

- `crates/network/src/lib.rs`: `RequestOwner` is now public. Network send/respond
  APIs gained `*_with_owner` variants (existing APIs delegate to `Global`).
  `Network` can register additional pairwise workers via
  `register_pairwise_worker(owner, keypair, identity, config)`; commands route to
  the owner’s registered sender, and unknown pairwise owners fail closed.
  `disconnect_all`/`Drop` fan out to pairwise workers. Worker event senders are
  retained for merging pairwise worker events into the existing channels.
- `crates/network/src/pairwise_transport.rs`: `PairwiseTransportKeypair` is
  public for explicit, audited use by callers constructing pairwise workers.
- Tests: unregistered pairwise owner fails closed; registered pairwise owner
  routes to its worker and does not leak to global.
- **At this stage, not implemented / no claim**: no controller-driven pairwise lifecycle, no
  per-relationship Tor service selection bound to a pairwise route, no
  pairwise-derived Arti HSID, no relationship-qualified swarm lifecycle policy,
  no descriptor publication/reachability proof, no cross-correlation evidence,
  no unlinkability/anonymity/traffic-analysis resistance. Phase 2 remains
  **not implemented**.

## 2026-11-30 — Recipient-authenticated pairwise endpoint exchange

This follow-up advances the pairwise path but does not complete the pseudonymity
or release goals.

### Added

- `PairwiseEndpointAnnouncement` in `crates/identity/src/pairwise_route.rs`:
  a bounded, strict, recipient-bound endpoint frame signed with both the
  sender's classical and ML-DSA account `Application` keys. The frame contains
  the recipient PeerId, sender pairwise transport PeerId, pairwise PQ pin,
  generation, and optional address; it omits the sender global PeerId and
  public root proof.
- Controller send/receive handling on the setup request-response path. The
  receiver verifies the announcement against the already verified contact
  record, requires it to arrive over that contact's global bootstrap channel,
  stores an encrypted local binding, and acknowledges acceptance.
- Pairwise route activation now fails closed unless the worker config contains
  the exact contact-attested pairwise PQ pin.
- `PairwiseRemotePeerRecord` stores both local and remote generations. Storage
  rejects remote-generation rollback and same-generation endpoint equivocation;
  schema V12 clears old endpoint rows signed only by the local pairwise key.
- Focused tests for recipient binding, verified-contact gate, freshness, both
  signatures, tampering, root identity omission, and storage rollback.

### Verification and boundary

- `cargo fmt --all -- --check`, workspace check, workspace clippy with
  `-D warnings`, diagnostics, and `git diff --check` pass without warnings.
- The endpoint identity and vault rollback tests pass. The controller exchange
  has not been run because loopback socket creation is denied in this execution
  environment.
- Local pairwise workers now stop and join when routing is disabled or a
  credential is rotated, revoked, deleted, or explicitly deactivated. A focused
  network test covers shutdown with a queued command. Restart restoration and
  remote contact rollover are still missing.
- No per-contact Arti service
  publication, global-identity removal from MLS/setup/file/message frames,
  mailbox, cover traffic, mixnet, or independent assurance result is claimed.
  See `docs/SECURITY_GOALS_STATUS.md`.
