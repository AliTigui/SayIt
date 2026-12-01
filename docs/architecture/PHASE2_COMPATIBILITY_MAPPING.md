# Phase 2 compatibility mapping

Date: 2026-11-30. Tree: uncommitted work based on
`17f927a46ff3fd75b47cf7e6eabc498a9a89e2dd`. This is a source-first prerequisite
for the ordered Phase 2 work in `docs/PSEUDONYMITY_ROADMAP.md`. It changes no
code, provisions no route, and does not implement Phase 2. No network access was
used. The source snapshot below predates the later uncommitted endpoint
announcement and controller worker-routing changes summarized in §8; statements
about the earlier adapter-only state are historical snapshot facts.

Labels below are deliberate:

- **[FACT]** — directly supported by the cited current source.
- **[INFERENCE]** — compatibility reasoning or a proposed rule; not currently
  implemented and not a test result.
- **[DECISION]** — required an explicit project-owner choice before code; the
  choices made for this work are recorded in §5.
- **[BOUNDARY]** — a claim that must not be made from this document.

## 1. Current decision status

**[FACT]** `Network::start` imports one global vault keypair and moves it into
one worker (`crates/network/src/lib.rs:1103-1127`, `:1190-1238`). `build_swarm`
derives one local `PeerId` and passes one keypair to `with_existing_identity`
(`crates/network/src/lib.rs:3431-3439`, `:3675-3702`). The earlier source audit
records that libp2p 0.57 authenticates one keypair per swarm, so a post-auth mux
cannot expose distinct `PeerId`s (`docs/architecture/PHASE2_FEASIBILITY_AUDIT.md:29-56`).

**[FACT — snapshot]** The only pairwise transport code in the source snapshot
was the crate-private adapter at
`crates/network/src/pairwise_transport.rs:22-98`. It validates a pairwise
record, imports its derived transport key, and binds the imported `PeerId` to
the signed record. It is declared at `crates/network/src/lib.rs:57` but has no
non-test caller, listener, dialer, swarm, Tor service, or controller path.

**[FACT]** Therefore Phase 2 remains **not implemented**. This document only
resolves what must be mapped before a refactor is safe.

**[FACT]** The project owner delegated the six decision points with "do what you
see the best". §5 records the conservative choices before the corresponding
code groundwork. Those choices are not additional test evidence and do not make
Phase 2 implemented.

## 2. Canonical identity domains

**[INFERENCE]** These domains must stay distinct. Collapsing them is the main
silent re-key and downgrade hazard.

| Domain | Current source anchor | Required Phase 2 role | Compatibility rule |
|---|---|---|---|
| `PairwiseRelationshipId` | `crates/identity/src/pairwise.rs:34-69`; storage key at `crates/storage/src/lib.rs:61-62`, `:796-831` | Stable local relationship key for credential storage, rotation/revocation, and any relationship-scoped routing state | Do not replace it with a transport `PeerId`; rotation changes the latter but retains the relationship |
| Global contact `PeerId` (`record.peer()`) | `crates/identity/src/pairwise.rs:109-124`, `:199-209`; trusted contact at `crates/identity/src/trust.rs:139-150` | Logical identity for contacts, SAS, trust, MLS credential continuity, existing onion proofs, UI, and legacy replay semantics | Do not overwrite with `pairwise_peer()` in signed or persisted records |
| Local root `PeerId` | `crates/identity/src/lib.rs:298-328` (HKDF context input) | Private derivation root for pairwise credentials; not a pairwise wire identity | Keep as the vault secret root; do not accidentally select its keypair for a pairwise swarm |
| Pairwise transport `PeerId` (`record.pairwise_peer()`) | `crates/identity/src/pairwise.rs:207-209`; adapter at `crates/network/src/pairwise_transport.rs:39-61` | Authenticated libp2p identity for a relationship/generation | Bind to `(relationship_id, generation)`; reject revoked, superseded, expired, stale, and mismatched records |
| Verified PQ application pin | `crates/chat/src/controller.rs:2231-2289`; `crates/network/src/pq_transport.rs:54-70` | Trust anchor currently keyed by the authenticated global `PeerId` | Do not inherit a global pin for a pairwise peer without an explicitly verified pairwise pin domain |
| HsId / onion address | `crates/network/src/tor/mod.rs:17-33`; `crates/network/src/tor/runtime.rs:100-134`, `:279-366` | Per-service Arti identity; currently one service, one address, one HSID | Keep per-relationship service identity, continuity pin, and status separate; do not claim pairwise-derived Arti keys on the stable API |
| Request and connection namespace | `crates/network/src/lib.rs:1103-1127`, `:2219-2256` | Per-swarm/worker state in the current design | Add an owner qualifier if more than one swarm can allocate IDs |
| Storage index / AAD / key domain | `crates/storage/src/lib.rs:48-77`, `:463-728`, `:796-996` | Authentication boundary for persisted state | Do not change a blind-index tag, AAD, or `Purpose` in place without versioned migration |

## 3. Source-backed current state

### 3.1 Pairwise credential lifecycle is relationship-scoped

**[FACT]** `PairwiseIdentityRecord` stores the relationship ID, bound contact
`PeerId`, generation, issue time, state, complete derived identity, and an
`Application`-role binding signature (`crates/identity/src/pairwise.rs:109-124`,
`:227-243`). Rotation preserves the relationship ID and increments generation;
revocation and supersession are explicit re-signed transitions (`:163-197`).
`validate_active_at` rejects `Superseded` and `Revoked` (`:268-276`), and
`check_generation` rejects zero and stale generations (`:278-285`). Strict
decode bounds reject malformed records (`:331-425`).

**[FACT]** Storage uses a domain-separated blind index over the relationship ID
and `Purpose::Identity` encryption with a pairwise-specific AAD
(`crates/storage/src/lib.rs:61-62`, `:796-909`). One row exists per relationship
ID; a rotation replaces the generation rather than adding history. The read
helper `active_pairwise_identity(peer)` filters active records by bound global
contact and chooses the highest generation (`:969-981`).

**[INFERENCE]** Selection must remain explicit and generation-bound. Highest
generation selection is storage convenience, not permission for automatic
rotation on retry, restart, reconnect, or transport-construction failure.

### 3.2 Trust, SAS, and PQ pins are global-contact state

**[FACT]** A trusted contact record embeds the global `PeerId`; validation
requires the stored transport public key to derive that exact peer
(`crates/identity/src/trust.rs:133-150`, `:278-384`). `apply_verified`
re-evaluates proofs, stores root/PQ pin/proofs and `verified_at`, and verification
requires SAS agreement (`crates/identity/src/trust.rs:386-416`;
`crates/chat/src/controller.rs:2821-2875`). Proof evaluation binds the
transport role key and PQ application key to that global peer
(`crates/identity/src/trust.rs:479-517`).

**[FACT]** `verified_pq_pins()` only inserts pins from `Verified` records, and
`apply_trusted_pq_pins()` replaces caller pins with verified vault-backed pins
and rejects unpinned caller keys (`crates/chat/src/controller.rs:2231-2289`).
`PqTransportConfig.application_keys` is a `BTreeMap<PeerId, [u8; 32]>` keyed by
the classically authenticated peer (`crates/network/src/pq_transport.rs:54-70`).

**[INFERENCE]** SAS and trust continuity authenticate a long-term logical
contact, not a rotating transport pseudonym. Rekeying these records to
`pairwise_peer()` would silently change the trust anchor and invalidate the
meaning of `verified_at`, `trusted_root`, `pinned_pq_application_key`, and the
SAS summary.

### 3.3 MLS, setup, file, and message frames use global credentials

**[FACT]** MLS credentials use `BasicCredential::new(identity.peer_id().to_bytes())`
with the global identity (`crates/groups/src/lib.rs:251-255`). Setup envelopes
store `sender: identity.peer_id()` and sign with the global identity's
application/PQ role keys (`crates/chat/src/setup.rs:616-640`, `:740-804`,
`:829-842`). File envelopes likewise embed the global peer
(`crates/files/src/frame.rs:340-369`, `:458-489`), and message envelopes use the
global sender (`crates/messaging/src/envelope.rs:160`,
`crates/messaging/src/conversation.rs:187`).

**[FACT]** Receive checks compare the authenticated transport peer with the
sender embedded in these frames and with MLS member sets
(`crates/chat/src/controller.rs:4647-4655`, `:6339-6389`, `:6499-6510`,
`:7018-7157`, `:7235-7360`).

**[INFERENCE]** A pairwise transport peer is not interchangeable with these
global credential fields. If transport authentication changes but frames stay
global, the receive path must translate authenticated `pairwise_peer()` to the
logical `record.peer()` before proof/MLS verification. If frames and MLS
credentials become pairwise-derived, all persisted member lists, receipts,
offline queues, and restore checks need a versioned migration.

### 3.4 Onion routes and proofs bind a signed `PeerId`

**[FACT]** `ContactOnionRoute` stores the peer, generation, active/proposed
HSIDs, proofs, and state (`crates/identity/src/route.rs:154-167`, `:183-292`).
Onion binding proofs embed `identity.peer_id()` and an HsId, and verification
requires the expected peer plus a certified PQ application key
(`crates/identity/src/onion.rs:43-51`, `:140-161`, `:228-259`). Rotation proofs
bind peer, previous HsId, next HsId, generation, nonce, and time
(`:282-298`, `:315-386`, `:475-521`).

**[FACT]** Storage keys contact routes by the global peer
(`crates/storage/src/lib.rs:58-59`, `:592-728`). Local onion rotation is a
singleton controller-wide record signed by the global identity
(`crates/chat/src/controller.rs:2615-2723`; `crates/storage/src/lib.rs:730-794`).

**[INFERENCE]** Replacing the peer inside an existing proof invalidates its
signature semantics. A pairwise onion identity needs a new authenticated
binding chain; an Arti-generated service identity may be bound to a pairwise
identity, but the stable Arti 0.48 path does not inject a pairwise-derived HSID
(`docs/architecture/PHASE2_FEASIBILITY_AUDIT.md:111-135`).

### 3.5 Request/connection state is single-instance

**[FACT]** `Network` owns one command sender, one connection-state receiver,
one PQ pin table, one pending-address map, four request-ID counters, and one
worker handle (`crates/network/src/lib.rs:1103-1127`, `:1260-1264`). The worker
owns one `connected` set, one `expected_peers` set, one `local_peer_id`, one PQ
session table, one onion-binding session table, and one map set per protocol
(`:2202-2268`). Commands carry only a peer and request ID (`:1052-1095`).

**[INFERENCE]** Local request IDs are not globally unique across multiple
swarms. Without central allocation or an owner-qualified key such as
`(relationship_id, generation, request_id)`, separate relationship workers can
correlate responses to the wrong relationship.

### 3.6 Tor runtime and status are single-service

**[FACT]** `ManagedTorConfig` has one `service_nickname`, one `service_port`,
one continuity pin, one lifecycle, one bridge mode, and one data root
(`crates/network/src/tor/runtime.rs:100-134`). `TorRuntime::start` launches one
service and stores one address, HSID, service handle, and inbound receiver
(`:279-366`, `:377-383`). `OnionTransport` polls one inbound receiver and one
optional listener (`crates/network/src/tor/transport.rs:72-88`, `:143-207`).

**[FACT]** `TorStatus` has one bootstrap state, one onion publication state,
one onion address, and one local HSID (`crates/network/src/tor/mod.rs:17-33`).
Arti bootstrap readiness and onion publication are separate status streams
(`crates/network/src/tor/runtime.rs:621-703`).

**[INFERENCE]** A single status cannot honestly answer a per-contact question.
A multi-service refactor needs global bootstrap/bridge status plus per-service
publication, address, HSID, binding, and admission state. Inbound streams need
one receiver per service or HSID-tagged demultiplexing; an untagged shared
receiver can deliver one relationship's stream to another worker.

### 3.7 Managed Tor fail-closed gates are global invariants

**[FACT]** `validate_config` rejects external SOCKS5, mDNS, Kademlia, AutoNAT,
DCUtR, relays, relay-only policy, bootstrap peers, relay servers, and invalid
connection limits in managed mode (`crates/network/src/lib.rs:1907-2027`).
Managed dial targets must parse as canonical
`/onion3/<v3>:<port>/p2p/<peer-id>` (`crates/network/src/tor/address.rs:37-93`),
and worker-side gates recheck readiness and onion target
(`crates/network/src/lib.rs:1887-1897`, `:3142-3163`). Managed transport uses
onion-only preferences and registers no direct, proxy, relay, or discovery
fallback (`crates/network/src/tor/transport.rs:63-70`, `:179-207`).

**[INFERENCE]** Every relationship worker must inherit the same strict policy.
A missing pairwise record, failed Arti service, bridge failure, restart,
reconnect, or transport-construction failure must fail that relationship route;
it must not select the global root peer, direct TCP/QUIC, peer DNS/IP,
discovery, relay, external SOCKS5, or a weaker policy.

### 3.8 Storage migrations are additive

**[FACT]** Schema V7 adds trusted contacts, V8 adds onion routes and local
rotation, and V9 adds pairwise identities (`crates/storage/src/lib.rs:1370-1414`).
Migrations are sequential transactional `CREATE TABLE` steps; there is no data
rewrite (`crates/storage/src/lib.rs:1421-1446`). Distinct blind-index tags and
AADs separate trusted contacts, onion routes, and pairwise identities
(`:48-77`, `:463-728`, `:796-996`). MLS state is bound to group IDs, epochs,
entity indexes, chain hashes, and per-profile key version
(`crates/storage/src/mls_state.rs:94-142`, `:449-458`).

**[INFERENCE]** Any Phase 2 mapping must add versioned state or use an explicit
authenticated migration. In-place changes to a blind-index tag, AAD, encryption
`Purpose`, MLS epoch AAD, chain hash, or control-log watermark would make
existing rows undecryptable or fail closed.

## 4. Compatibility rules before implementation

These are **required rules**, not implemented behavior.

1. **Stable join key.** Keep `PairwiseRelationshipId` as the stable join key.
   Store the mapping from `(relationship_id, generation)` to the logical contact
   `PeerId`; never derive a contact from a pairwise transport peer alone.
2. **Active credential selection.** Validate with `validate_active_at(now)`
   through the adapter before a transport key is used. Reject revoked,
   superseded, future-dated, expired, stale, and `PeerId`-mismatched records.
   Explicit user/controller rotation is the only generation transition;
   retry, restart, reconnect, and construction failure do not rotate.
3. **Trust/SAS preservation.** Keep `TrustedContactRecord`, SAS summaries,
   `verified_at`, trust state, trusted root, and proof continuity keyed by the
   logical `PeerId`. Selecting or rotating a pairwise transport key must not
   promote trust, reset SAS time, or mark a contact verified.
4. **PQ pin continuity.** Keep the existing verified-contact pin domain
   intact. If pairwise transport needs PQ admission, either map a verified
   logical pin to the selected relationship without rewriting it, or introduce
   a new authenticated pairwise pin domain and proof format. **[DECISION]**
5. **MLS/setup/file/message continuity.** Preserve global credential fields
   unless an explicit versioned MLS migration is designed and tested. With
   global credentials, translate authenticated pairwise peer to logical peer
   before existing verification. Do not mix pairwise-signed frames with
   global-contact trust validation. **[DECISION]**
6. **Onion continuity.** Existing binding and rotation proofs remain bound to
   the logical `PeerId`. A per-relationship service must bind its Arti-generated
   HsId to the selected pairwise identity with a new, authenticated proof. Do
   not reuse or rewrite an existing proof. **[BOUNDARY]** Stable Arti 0.48 does
   not prove a pairwise-derived onion key.
7. **Request/connection namespaces.** Key all per-swarm worker state by
   relationship and generation, or allocate request IDs centrally. A response
   must carry enough owner information to select the correct swarm, PQ state,
   onion binding, connection, and response channel.
8. **Routing fail-closed.** All workers inherit one global policy: no direct
   TCP/QUIC listener, direct dial, peer DNS/IP address, mDNS, Kademlia,
   AutoNAT, DCUtR, relay, external SOCKS5 presented as Tor, or fallback on
   failure. Managed routes must remain canonical onion targets.
9. **Restart/reconnect atomicity.** Pairwise record, generation, state,
   transport key, PQ pin, Arti nickname, onion continuity pin, route address,
   and inbound demultiplexer tag must all match before a route is used. Any
   mismatch fails closed; no new identity is silently generated as a
   replacement.
10. **Versioned migration.** Preserve V7/V8/V9 rows. Add new tables/indexes
    with new domain tags if relationship-scoped state is needed. Never change
    an existing AAD, `Purpose`, blind-index input, proof format, or MLS/control
    anchor in place without an explicit authenticated migration.

## 5. Owner decision points and recorded choices

The project owner delegated these choices with "do what you see the best" on
2026-11-30. The conservative selections below are recorded before code; they
prefer trust continuity, additive migrations, and fail-closed behavior over
silent re-keying or broader identity migration.

| Decision | Selected choice | Why |
|---|---|---|
| PQ admission for pairwise swarms | Use a relationship-scoped pairwise PQ application pin, attested in a recipient-specific announcement by the already verified contact's classical and PQ application keys | Preserves the global pin and trust record while preventing an unverified caller-supplied pairwise key from activating a worker |
| MLS/setup/file/message identity continuity | Keep global logical credentials and sender fields; translate authenticated pairwise transport peers to the logical peer | Avoids invalidating persisted MLS member lists, receipts, offline queues, and trust proofs |
| Onion service identity | Use Arti-generated nickname-scoped services and bind each HSID to the selected pairwise identity with a new signed route record | Stays within pinned stable Arti 0.48 APIs; does not claim a pairwise-derived onion key |
| Request ID ownership | Qualify worker correlation keys by `(relationship_id, generation, id)` with a global sentinel during the single-swarm phase | Central allocation alone does not disambiguate libp2p request/connection IDs across swarms |
| Replay cache key | Keep logical peer across rotations while frames remain globally signed | Prevents replay reuse across pairwise generations without rewriting trust semantics |
| Multiple active pairwise records | Reject ambiguity; never infer rotation from retry, restart, reconnect, or construction failure | Avoids silent trust promotion and preserves explicit rotation semantics |

The unselected options remain documented for completeness. The selected choices
in the previous table are in force; the alternatives below are not in force and
are not test evidence.

| Decision | Alternatives not selected | Compatibility-safe rule if reconsidered |
|---|---|---|
| PQ admission for pairwise swarms | Reuse the global verified PQ pin for every pairwise transport PeerId without a recipient-specific attestation | Do not dial with a pairwise peer unless its relationship-scoped PQ pin is authenticated |
| MLS credential identity | Keep global logical credential and map transport peer, or version a pairwise MLS migration | Keep global logical credential; accept that MLS wire identity remains linkable |
| Setup/file/message sender fields | Keep global signed sender and translate, or version pairwise frames | Keep global signed sender; no mixed mode |
| Onion service identity | Arti-generated nickname service bound to pairwise proof, or audited alternative keystore path | Treat HSID as Arti-generated; bind explicitly; no pairwise-derived key claim |
| Request ID ownership | Central allocation, or `(relationship_id, generation, id)` qualifier | No second swarm until one of these is implemented |
| Replay cache key | Logical peer across rotations, or pairwise peer plus generation | Keep logical peer if frames stay global; include generation if pairwise transport is used |
| Multiple active pairwise records | Reject ambiguity, or explicit highest-generation selection policy | Reject ambiguous selection rather than implying automatic rotation |

## 6. Required implementation order for the Phase 2 refactor

1. Add and test versioned storage for the relationship/generation map and
   pairwise route metadata without touching V7/V8/V9 domains.
2. Add rejection tests for stale, revoked, superseded, expired, mismatched, and
   ambiguous pairwise records before any worker consumes them.
3. Define the transport-to-logical translation boundary and test it against
   setup, file, message, MLS, trust, SAS, and replay paths.
4. Add request/connection namespace qualification and tests that two
   relationship workers cannot cross-correlate responses.
5. Refactor `TorRuntime` into per-service config/status/receiver state or an
   explicitly tagged demultiplexer while preserving all current fail-closed
   gates.
6. Only then build per-relationship swarms from validated pairwise keys.
7. Mark Phase 2 implemented only after adversarial, restart, reconnect, and
   multi-relationship tests exercise the actual routing behavior.

## 7. Non-claims

**[BOUNDARY — original snapshot]** This mapping did not implement per-contact
routing, pairwise libp2p authentication, pairwise onion services, pairwise MLS
credentials, or remote mailbox behavior. The later state is summarized below.
The repository still does not establish transport unlinkability,
application-layer unlinkability, anonymity, traffic-analysis resistance, or a
comparative Session score.

**[BOUNDARY]** Even after a future transport-only Phase 2, global contact
PeerIds would remain in trust records, SAS summaries, MLS credentials, setup
and file frames, inner message envelopes, and existing onion proofs unless a
separate versioned migration is implemented and tested.

**[BOUNDARY]** Whole-vault rollback including the control anchor remains
outside local detection (`crates/storage/src/control_log.rs:6-9`;
`crates/storage/tests/vault.rs:1160-1174`). This document supplies no external
monotonic anchor.

**[BOUNDARY]** No Arti service was launched, no descriptor publication was
observed, no real-Internet packet capture was taken, and no Windows, CI, audit,
deny, signing, or external-review result is claimed here.

## 8. Later pairwise endpoint implementation status

After the source snapshot above, the local code added a recipient-bound
`PairwiseEndpointAnnouncement`. It contains the target PeerId, pairwise transport
PeerId, ML-DSA application pin, generation, and optional address; it carries no
sender global PeerId or global root proof. The sender signs it with both
classical and ML-DSA application keys. The receiver verifies those signatures
against the already verified contact record, rejects unverified contacts and
stale offers, and stores the endpoint in schema V11/V12 with remote-generation
rollback/equivocation checks. V12 clears old local-only endpoint bindings.

The controller now sends and receives these offers over the authenticated
global contact setup channel, registers a separate pairwise worker, translates
inbound transport peers back to the logical contact, and requires the worker's
PQ pin to match the announcement. Explicit deactivation and local credential
rotation/revocation/deletion stop and join the pairwise worker; a focused
network test covers queued-command shutdown. Runtime controller dispatch is
not exercised here because the environment denies loopback socket creation.
Pairwise route restoration, distributed rollover, per-relationship Arti service
provisioning/publication, and two-endpoint reachability remain incomplete.
Application payloads and MLS still use global contact identity material as
recorded in §3.3.
