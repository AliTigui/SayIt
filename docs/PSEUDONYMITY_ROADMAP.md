# Relationship pseudonymity roadmap

Date: 2026-11-30. Worktree: dirty and uncommitted at
`17f927a46ff3fd75b47cf7e6eabc498a9a89e2dd`. This is an implementation status
record, not a promise that later phases are complete. See
`docs/architecture/PSEUDONYMITY_AUDIT.md` for the source-first baseline and
`docs/SECURITY_TEST_RESULTS.md` for current evidence.

## Ordering rule

The phases stay in the requested order. A phase is marked implemented only when
the behavior is in source and exercised by tests. A design document, an ADR, a
local data structure, or a status string is not implementation. Later phases do
not retroactively grant earlier phases properties they do not have.

## Phase status

| Phase | Goal | Status | Implemented in this tree | Not yet implemented / claim boundary |
|---|---|---|---|---|
| 1 | Pairwise pseudonymous identities | **Pairwise credentials and endpoint bootstrap implemented locally; end-to-end lifecycle not yet validated** | `crates/identity/src/pairwise.rs`; recipient-bound endpoint announcements signed with classical and ML-DSA account keys; encrypted storage and generation rollback checks; controller send/accept path; separate pairwise workers and owner-aware message/setup/file routing | Pairwise activation and restart/retirement behavior still need two-endpoint runtime evidence. The default global worker remains enabled, and application protocols still use global identity material: MLS `BasicCredential`, setup/file sender fields, inner message envelopes, onion binding, and trust records. No cross-contact unlinkability is claimed. |
| 2 | Per-contact routing identities | **Local bootstrap and route path implemented; not independently verified** | Recipient-specific endpoint announcement carries no sender root PeerId/proof; verified contact roots authenticate it; pairwise activation requires the announced PQ pin; local endpoint rows are encrypted and reject generation rollback/equivocation; explicit deactivation and local credential changes stop the dedicated worker | Network dispatch is compile-checked, but runtime exchange needs a socket-capable test runner. No worker restoration across restart or authenticated remote rollover; no per-relationship Arti service provisioning tied to the route; no descriptor publication/reachability proof; no cross-correlation evidence. One global worker remains the default. See `docs/architecture/PHASE2_FEASIBILITY_AUDIT.md`. |
| 3 | Operational onion rotation | **Not implemented** | Signed proposal/state records and opt-in multi-service Arti startup/status/demultiplexing groundwork | The per-relationship controller does not provision a successor Arti service, wait for publication/reachability, announce and acknowledge a new route, preserve bounded overlap, or retire the prior service. `OnionIdentityLifecycle::Rotating` and `Ephemeral` still fail closed. |
| 4 | Private asynchronous mailboxes | **Not implemented** | Only the existing sender-local, bounded, ciphertext-only offline queue | No remote mailbox, opaque capability, replica writes, 3-of-5 quorum, expiry/quota, private retrieval, or independent operator model. |
| 5 | Mixnet architecture | **Not implemented** | Existing fixed-size padding and v4 group-keyed outer frames are useful primitives only | No Sphinx/Loopix-style packet format, mix node abstraction, layered encryption, Poisson delays, replay caches, collusion model, or measured anonymity set. |
| 6 | Cover traffic and metadata defenses | **Not implemented** | v4 fresh route tags, MLS plaintext padding, and bounded retry exist | No dummy-frame scheduler, batching/fixed-rate link, coordinated polling/jitter, or measured reduction in attacker advantage. Timing, direction, volume, and coarse size remain observable. |
| 7 | Independent node governance | **Not implemented** | Existing `RoleDelegation` primitive and chained local control log are not a governance system | No signed roster, operator/ASN diversity, threshold-signed updates, transparency log/gossip, admission/removal rules, Sybil resistance, or collusion-degradation analysis. |

## Phase 1 acceptance record

Implemented properties:

- A fresh 16-byte `PairwiseRelationshipId` identifies a relationship. It is not
  a routable address and is not promoted to contact trust or SAS state.
- `Identity::derive_pairwise` uses HKDF-SHA256 with a versioned domain, a
  length-prefixed context containing the relationship id, generation, and local
  `PeerId`, and per-role labels. All classical and PQ role keys, the derived
  root, and the derived transport key are relationship-specific.
- A `PairwiseIdentityRecord` signs the relationship id, contact `PeerId`,
  generation, issue time, state, pairwise transport `PeerId`, and a SHA-256
  digest of the exact encoded pairwise bundle with the pairwise `Application`
  role.
- Records are stored only through the encrypted vault in schema V9. The row is
  keyed by a domain-separated HMAC blind index, encrypted with the dedicated
  `Purpose::Identity` subkey and a distinct profile-bound AAD. Plaintext state
  and generation columns are checked against authenticated values on read.
- Storage rejects a lower generation or a same-generation state rollback in a
  transaction. Revocation and supersession are explicitly re-signed. Rotation
  replaces the one row for that relationship rather than accumulating history.
- Controller create/rotate/revoke/delete operations require a vault and do not
  change `ContactTrustState`, SAS, MLS membership, root-rotation state, onion
  routes, or the transport `PeerId`.
- Tests cover ten distinct pairwise public values, absence of the global root
  proof/fingerprint in encoded records, record tamper/truncation/relocation,
  state/generation downgrade, cap enforcement, restart, and global root
  rotation not invalidating an existing pairwise record.

Explicit non-properties:

- Pairwise identity derivation alone does not hide which libp2p `PeerId` is
  used on a connection.
- Pairwise records are private credential material and are not public contact
  payloads. Do not send them to a peer as authentication material.
- The pairwise identity is bound to the contact's current global `PeerId` for
  local lookup; relationship pseudonymity is not contact identity privacy from
  the local vault owner.
- The root secret remains wholly available to a compromised endpoint. No
  external monotonic anchor protects a whole-vault rollback.
- Pairwise bundles inherit the existing 30-day certificate validity window.
  An expired record fails validation; nothing renews it automatically, and a
  revoked record cannot be rotated in place.
- No comparative Session score is assigned. Any eventual comparison must cite
  implemented, tested behavior for each dimension and give no credit to design
  documents.

## Phase 2 prerequisites before starting

1. Verify the Arti `0.48.0` API for multiple service nicknames/keystores and
   descriptor publication against the pinned dependency, without relying on
   newer documentation.
2. Decide whether to use multiple swarms/processes or a custom pre-mux
   authenticated transport. libp2p 0.57 authenticates one keypair per swarm; a
   post-authentication mux choice cannot change the `PeerId`.
3. Define a compatibility path so existing contacts, SAS records, MLS groups,
   and onion routes are not silently re-keyed. The source-first mapping and the
   owner's recorded conservative choices are in
   `docs/architecture/PHASE2_COMPATIBILITY_MAPPING.md` §5.
4. Keep all managed-Tor fail-closed invariants: canonical onion targets only,
   no direct TCP/QUIC listener, no direct dial, no DNS-bearing discovery,
   no relays, no external SOCKS5 proxy, and no fallback on failure.
5. Do not relabel the Phase 1 identity-local credential as a transport
   pseudonym.
6. Treat the pairwise transport key adapter as groundwork only. It validates
   local credential material but does not select a route or change transport
   authentication.

Source-first result (`docs/architecture/PHASE2_FEASIBILITY_AUDIT.md`): Arti
`0.48.0` has nickname-scoped service APIs and appears to support multiple
services from one borrowed client, but the enabled stable path does not inject
a pairwise-derived onion key. With libp2p 0.57, distinct `PeerId`s require
separate swarms/workers; a post-authentication mux cannot change the
authenticated identity. These findings resolve the API-verification question,
but they do not complete the compatibility design or constitute Phase 2
implementation.

A second source-first prerequisite,
`docs/architecture/PHASE2_COMPATIBILITY_MAPPING.md`, maps the distinct
relationship, logical contact, pairwise transport, PQ, onion, request, and
storage domains. §5 records the owner's delegated conservative choices before
code and the versioned-migration order; it changes no code, provisions no route,
and is not Phase 2 implementation or test evidence.

A later code addition on 2026-11-30 in the same worktree adds a crate-private
`PairwiseTransportKeypair` adapter under `crates/network/src/`. It proves that
an active, signed, unexpired pairwise record can be converted into a libp2p
`Keypair` whose authenticated `PeerId` matches the signed record, and that
invalid states fail closed. This remains groundwork: no network worker calls
it, no listener/dial/swarm or Arti service is created, and the global
`PeerId` still authenticates all current connections. It does not change the
Phase 2 status above.

Additional 2026-11-30 groundwork adds a signed `PairwiseRouteRecord` and schema
V10 encrypted `pairwise_routes` rows, plus strict transport-to-logical
translation helpers that keep the existing logical contact `PeerId` for trust,
SAS, MLS, PQ, and frame continuity. Network worker correlation state is now keyed
by an internal owner tuple `(relationship_id, generation, id)` with a `Global`
sentinel; the single-swarm worker still uses `Global`, and public request/response
IDs, counters, and events are unchanged. None of this provisions a service,
selects a transport key, publishes a descriptor, proves reachability, or changes
the Phase 2 status above. See `docs/STORAGE.md` §6b and the recorded choices in
`docs/architecture/PHASE2_COMPATIBILITY_MAPPING.md` §5.
