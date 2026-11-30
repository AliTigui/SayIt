# Pseudonymity Architecture Audit

Status: source-first baseline audit, written before Phase 1 implementation.
Date: 2026-11-29.
Tree: `17f927a46ff3fd75b47cf7e6eabc498a9a89e2dd` with pre-existing local edits to
`SECURITY_TESTS.md` and `docs/RELEASE_GAP_REGISTER.md`. No commit, push, CI run,
or external review is authorized or claimed.

> **Post-implementation status note:** The findings below remain the baseline
> snapshot taken before code changes. Phase 1 core has since added the local
> pairwise identity, encrypted V9 storage, and controller APIs described in
> `docs/PSEUDONYMITY_ROADMAP.md` and `docs/ARCHITECTURE_CHANGELOG.md`. The
> structural linkability findings for transport, MLS, setup/file frames, PQ
> admission, and onion binding still apply: Phase 1 core is identity-local and
> is not wire or transport pseudonymity.

This document is an independent audit of the implementation, not a restatement of
existing security documentation. Documentation and ADRs are used only to record
claims and decisions that are then checked against source. Passing tests are
evidence of the behavior they exercise; they are not evidence of anonymity,
unlinkability, traffic-analysis resistance, or production readiness.

## 1. Executive conclusion

The current application is a working encrypted, locally authenticated,
relay/onion-capable messenger with a mature encrypted vault and MLS integration.
It is **not** currently a relationship-pseudonymous messenger.

The dominant linkability problem is structural: one long-term libp2p `PeerId`,
derived from one persistent Ed25519 transport key, is the authentication anchor
for nearly every protocol and storage surface:

- `crates/identity/src/lib.rs:151-187` stores one `Identity` with one `peer_id`.
- `crates/identity/src/bundle.rs:28-40` holds one global root, device, transport,
  MLS, application, and file key set.
- `crates/network/src/lib.rs:1174-1194` imports that single keypair into one
  network worker.
- `crates/network/src/lib.rs:3424-3431` derives the swarm's `local_peer_id` from
  that one keypair.
- `crates/identity/src/contact.rs:29-77` puts the global `PeerId` and transport
  public key into every contact URI.
- `crates/identity/src/trust.rs:133-150` stores the same global peer identity,
  proofs, and root in each trusted-contact record.
- `crates/groups/src/lib.rs:251-255` uses raw global `PeerId` bytes as the MLS
  `BasicCredential`.
- `crates/messaging/src/envelope.rs:674-702` still carries a global sender
  `PeerId` inside the MLS-protected inner frame.
- `crates/network/src/pq_auth.rs:371-394` sends a self-contained PQ proof bound
  to the global `PeerId` during mandatory admission.
- `crates/network/src/onion_binding.rs:275-289` binds onion identities to the
  same global `PeerId`.

Role separation inside the single identity is real and useful
(`crates/identity/src/lib.rs:204-238`, `crates/identity/src/roles.rs:75-85`), but
it is separation of purposes, not separation of relationships. Two contacts see
different role keys only in the sense that signatures are domain-separated; they
still see the same `PeerId`, the same long-term proof chain, and the same
transport credential.

The v4 message envelope is a meaningful metadata-hardening step: clear outer
tags are fresh and group-keyed (`crates/messaging/src/envelope.rs:497-556`), and
application plaintext is padded to fixed buckets
(`crates/groups/src/lib.rs:2558`). It does not provide sender anonymity or
traffic-analysis resistance: the inner frame still names the sender, transport
metadata remains observable, timing and direction remain visible, and no cover
traffic exists.

Managed Tor is real Arti integration with strict fail-closed routing guards
(`crates/network/src/tor/runtime.rs:234-354`,
`crates/network/src/tor/transport.rs:90-207`,
`crates/network/src/lib.rs:1900-2020`, `2307-2365`, `3495-3694`). It currently
supports one persistent onion identity per network worker
(`crates/network/src/tor/runtime.rs:35-70`). The implemented onion rotation
state is opt-in signed local state; it does not publish a successor Arti
descriptor or rotate the transport `PeerId`
(`crates/identity/src/onion.rs`, `crates/identity/src/route.rs`, ADR-0018).

There is no remote mailbox, mixnet, cover-traffic scheduler, node governance
record, quorum replica protocol, or private retrieval mechanism in the source.
The offline queue is sender-local, ciphertext-only, bounded, and deleted only
after MLS-authenticated receipts
(`crates/chat/src/controller.rs:1249-1323`, `3856-3947`, `7146-7256`). It is not
asynchronous delivery through independently operated infrastructure.

Therefore the project cannot honestly claim to be stronger than Session on
relationship pseudonymity, traffic analysis, distributed mailboxes, or Sybil
resistance yet. The strongest defensible current statement is: *this build has
a real encrypted vault, MLS encryption, verified-contact gating, strict
relay/onion routing policy, and outer-frame linkability reduction; it does not
yet hide a globally reusable identity from contacts or network observers.*

## 2. Current architecture

### 2.1 Identity and key hierarchy

`Identity` is generated or restored from an encrypted bundle
(`crates/identity/src/bundle.rs:42-150`, `254-400`). It contains:

- one libp2p Ed25519 transport keypair, which determines `PeerId`;
- one root Ed25519 key, which certifies the device key;
- one device key, which certifies transport, MLS, application, and file keys;
- independent MLS, application, and file Ed25519 keys;
- parallel ML-DSA-65 seeds and a self-contained PQ proof bound to the global
  `PeerId` (`crates/identity/src/pq.rs:118-186`).

The encrypted vault stores the whole bundle under `Purpose::Identity`
(`crates/storage/src/lib.rs:158-239`, `269-277`). The vault uses Argon2id,
random master key, HKDF purpose subkeys, XChaCha20-Poly1305, HMAC blind indexes,
and restrictive filesystem ACLs (`crates/crypto/src/kdf.rs:96-122`,
`crates/crypto/src/aead.rs:20-93`, `crates/crypto/src/subkeys.rs:87-124`,
`crates/platform-acl/src/lib.rs:23-70`).

Implemented strengths:

- independent cryptographic purposes rather than key reuse;
- bounded decoding and redacted `Debug`;
- encrypted private identity bundle, no private keys in logs or contact URIs;
- root continuity and signed root rotation
  (`crates/identity/src/lib.rs:302-422`);
- role revocation and device-signed role delegation primitive
  (`crates/identity/src/lib.rs:424-464`,
  `crates/identity/src/delegation.rs:29-306`);
- mutual SAS verification with root/PQ pin binding
  (`crates/identity/src/trust.rs:386-416`, `483-517`, `942-964`).

Implemented weaknesses for this mission:

- no pairwise credential layer is wired into contact exchange, MLS, transport,
  or storage;
- `RoleDelegation` is explicitly unwired
  (`crates/identity/src/delegation.rs:1-6`);
- root rotation preserves the same transport `PeerId`
  (`crates/identity/src/lib.rs:318-422`), so it is not endpoint rotation;
- the stored proof chain and PQ proof are globally reusable across
  relationships.

### 2.2 Contact exchange and trust

`ContactPayload` is `p2pmsgr://contact/v1/<peerid>?pk=...`
(`crates/identity/src/contact.rs:17-35`, `68-77`). It validates that the public
key derives the supplied `PeerId` (`crates/identity/src/contact.rs:37-65`).

`TrustedContactRecord` stores public-only state: global peer, transport public
key, display name, classical proof, PQ proof, trusted root, pinned PQ
application key, local verification time, trust state, and change reason
(`crates/identity/src/trust.rs:133-150`). Verification never promotes state from
connection or proof validity alone; `Verified` requires a mutual SAS transcript
(`crates/identity/src/trust.rs:386-416`, `483-517`).

This is a good account-authentication design, but it authenticates one global
account per contact. Alice learns the same peer identity that Bob learns. It
does not establish pairwise pseudonyms.

### 2.3 MLS and messaging

The only MLS ciphersuite is `0x0051`
(`crates/groups/src/lib.rs:31-42`). The MLS credential is the raw global
`PeerId` (`crates/groups/src/lib.rs:251-255`), and join/sender/key checks compare
MLS credentials to global `PeerId`s (`crates/groups/src/lib.rs:605-610`,
`686-744`, `1126-1163`, `1288-1326`).

Envelope evolution:

- v2 has clear `sender_public_key`, `sender: PeerId`, and identity proof
  (`crates/messaging/src/envelope.rs:123-139`);
- v3 hides stable outer identity but uses a deterministic per-epoch route tag
  (`crates/messaging/src/envelope.rs:341-356`);
- v4 uses fresh random route tag/nonce and group-keyed MAC
  (`crates/messaging/src/envelope.rs:497-556`);
- v3/v4 inner MLS frame still includes `sender: PeerId`
  (`crates/messaging/src/envelope.rs:674-702`).

Thus v4 reduces stable outer-tag linkability but does not make messages
relationship-pseudonymous. An MLS group member still learns the sender's global
identity from plaintext inside theMLS-protected payload.

### 2.4 Network and routing

`NetworkConfig` supports explicit modes:

- `Direct`: non-private, explicit only;
- `ExternalSocks5`: library default but fail-closed without a proxy;
- `TorRequired`: legacy alias for external SOCKS5;
- `ManagedTor`: embedded Arti.

Definitions and honest status text are in
`crates/network/src/privacy.rs:11-73`. Library default is fail-closed
`ExternalSocks5` with `socks5_proxy: None`
(`crates/network/src/lib.rs:1009-1042`); the desktop fresh-install default is
`ManagedTor` (`apps/desktop/src/model.rs:74-117`).

Fail-closed guards are substantial:

- managed Tor forbids external proxy, mDNS, Kademlia, AutoNAT, DCUtR, relays,
  and relay-only (`crates/network/src/lib.rs:1901-1921`);
- managed Tor accepts only canonical onion targets
  (`crates/network/src/lib.rs:1122-1161`, `1273-1305`, `1871-1890`,
  `2307-2365`, `3130-3156`);
- no direct TCP/QUIC listener exists in managed Tor or SOCKS5 modes
  (`crates/network/src/lib.rs:2111-2144`);
- transport construction uses only the selected mode
  (`crates/network/src/lib.rs:3495-3694`);
- pinned PQ mode refuses relay paths and classical downgrade
  (`crates/network/src/lib.rs:1962-1978`).

These are routing-policy guarantees, not anonymity guarantees. Noise and
libp2p TLS PeerId authentication remain classical; mandatory PQ admission does
not replace transport authentication
(`crates/network/src/pq_auth.rs:1-14`). One swarm uses one keypair and one
`PeerId` (`crates/network/src/lib.rs:3424-3431`, `3668-3684`).

Managed Tor uses Arti `0.48.0` with stable `onion-service-service` and
`pt-client` features (`Cargo.toml:62-80`). Runtime startup, bootstrap events,
onion service launch, status mapping, and rendering are implemented in
`crates/network/src/tor/runtime.rs:234-354`, `604-703`. Only
`OnionIdentityLifecycle::Persistent` is accepted; `Rotating` and `Ephemeral`
fail closed (`crates/network/src/tor/runtime.rs:35-70`). Bridges require an
operator-installed PT binary and never silently fall back to direct routing
(`crates/network/src/tor/runtime.rs:396-506`, `524-602`).

### 2.5 Storage and offline delivery

Schema versions V1-V8 are in
`crates/storage/src/lib.rs:1069-1217`. The vault stores encrypted trusted
contacts, encrypted per-contact onion routes, local rotation state, messages,
attachments, MLS provider state, and a chained control log. Plaintext local
columns are limited to state, generation, epoch, timestamps, and similar
operational indexes; authoritative values are inside AEAD ciphertext.

Important limitations:

- blind indexes leak equality/frequency to someone with the subkey;
- trusted contacts and routes are keyed by HMAC of the global `PeerId`
  (`crates/storage/src/lib.rs:450-457`, `579-587`);
- whole-vault rollback including the anchor is not locally detectable
  (`crates/storage/src/control_log.rs:6-9`, storage test
  `restoring_whole_vault_including_anchor_is_not_detected`).

Offline delivery is local-only:

- bounded queue (16 items, 8 KiB ciphertext, 24 h local TTL)
  (`crates/chat/src/controller.rs:277-285`);
- ciphertext-only persistence;
- retry only after an observed `Connected` event
  (`crates/chat/src/controller.rs:2890-2903`, `3856-3947`);
- deletion only after exact MLS-authenticated receipt
  (`crates/chat/src/controller.rs:1313-1323`, `7146-7256`).

No remote mailbox or replica protocol exists.

### 2.6 Desktop, diagnostics, and CI

The desktop application uses one vault and one chat controller
(`apps/desktop/src/app.rs:316-355`, `406-433`). Fresh network options default to
managed Tor with discovery and relay features off
(`apps/desktop/src/model.rs:74-117`). The GUI forces
`ContactTrustPolicy::RequireVerified` after chat start
(`apps/desktop/src/app.rs:406-433`).

Rotation controls are explicit opt-in and do not claim Arti publication,
Tor verification, anonymity, SAS re-run, or trust promotion
(`apps/desktop/src/app.rs:649-806`, `1718-1779`;
`apps/desktop/src/model.rs:767-816`).

Diagnostics are guarded by `scripts/check_diagnostics.py`; no GUI log panel
exists, only a copied last error string
(`apps/desktop/src/app.rs:2127-2129`). This reduces accidental identity leakage
but does not address protocol metadata.

CI contains diagnostic, synthetic netns privacy, Windows ACL, SBOM, fuzz-smoke,
and audit/deny jobs (`.github/workflows/security.yml:25-175`). None is a
clean-tree successful CI claim; the current tree is uncommitted. Local audit and
deny currently fail on three advisories and two license categories
(`SECURITY_TESTS.md:653-654`, `docs/RELEASE_GAP_REGISTER.md:18-19`).

## 3. Existing strengths to preserve

1. Encrypted vault with Argon2id-wrapped random master key, purpose-separated
   HKDF subkeys, XChaCha20-Poly1305, blind indexes, and bounded records.
2. Role-separated classical and PQ keys with certificate/proof validation.
3. Mutual SAS verification that never auto-promotes trust.
4. MLS `0x0051` with fixed-size padded application plaintext and v4 outer-frame
   fresh route tags.
5. Strict routing fail-closed rules: no direct fallback in managed Tor, no
   external proxy in managed Tor, no direct listener in SOCKS5/managed Tor,
   canonical onion parsing.
6. Real Arti bootstrap/onion-service implementation with opt-in evidence and no
   anonymous-network overclaim.
7. Bounded offline queue with ciphertext-only persistence and receipt-bound
   deletion.
8. Explicit, opt-in rotation state that does not modify trust or SAS.
9. Scanner/release fail-closed defaults with no “safe”, “clean”, or
   “malware-free” claims.
10. Diagnostic redaction script and careful GUI wording.

Any redesign must preserve these properties. In particular, do not weaken MLS,
vault encryption, contact verification, fail-closed routing, or scanner release
policy to simplify pseudonymity work.

## 4. Linkability findings

### 4.1 Identity linkability

| Surface | Current identifier | Cross-relationship effect |
|---|---|---|
| Transport | global `PeerId` from Ed25519 transport key | Same value observed by every contact and every transport observer |
| Contact URI | global `PeerId` + public key | One URI identifies one global account |
| Trust record | global `PeerId`, root, proofs, PQ pin | Contacts can compare notes and see they talk to the same account |
| PQ admission | proof bound to global `PeerId` | Contact and transport-level observers see one stable identity |
| MLS credential | raw global `PeerId` | Every group member learns the global identity |
| Inner message frame | global sender `PeerId` | Every recipient learns the global sender |
| File frame | global sender `PeerId` + proof | File counterparties learn the global identity |
| Onion binding/rotation | HSID bound to global `PeerId` | Rotating onion address does not break identity linkability |
| Vault indexes | HMAC of global `PeerId` | Cross-contact association exists locally, albeit blinded |

Root rotation does not solve this: it changes the certified root while
preserving the same transport key and `PeerId`
(`crates/identity/src/lib.rs:318-422`).

### 4.2 Network linkability

- libp2p Noise/TLS authenticates the same transport key on every connection.
- Optional identify publishes the same keypair's identity when enabled
  (`crates/network/src/lib.rs:3484-3490`).
- PQ admission binds both global PeerIds and sends a self-contained proof
  (`crates/network/src/pq_auth.rs:371-495`).
- Onion binding proves the onion HSID belongs to the global `PeerId`
  (`crates/network/src/onion_binding.rs:240-297`).
- Managed Tor hides direct IP exposure when bootstrapped, but does not defeat
  timing, volume, direction, circuit-fingerprinting, or endpoint correlation
  attackers.

Arti services are currently one persistent service per worker. Even multiple
onion addresses would not automatically give independent anonymity because
shared process state, circuit selection, timing, and service publication can
still correlate them.

### 4.3 Metadata exposure

Observable without decrypting application payloads:

- connection timing, duration, and direction;
- packet size buckets and frequency;
- onion address and reachability windows;
- mailbox polling would be visible once such a system exists;
- attachment transfer timing and size;
- online/offline behavior inferred from connection events;
- startup/shutdown patterns;
- error and retry timing.

Implemented mitigations:

- v4 outer frames remove stable sender/conversation/message/epoch tags
  (`crates/messaging/src/envelope.rs:497-556`);
- MLS application plaintext is padded
  (`crates/groups/src/lib.rs:2558`);
- discovery and identify are off by default in managed Tor;
- diagnostic output is guarded.

Not implemented: batching, jitter, cover traffic, dummy MLS messages,
fixed-rate links, private retrieval, mailbox count concealment, or
coordinated schedule shaping. ADR-0019 explicitly records these as design-only.

## 5. Missing functionality for the requested architecture

1. **Pairwise identities.** No local pairwise credential derivation or
   per-relationship authentication path.
2. **Per-contact routing identities.** One swarm keypair and one persistent
   Arti service per worker.
3. **Operational onion rotation.** Signed state exists; Arti descriptor
   publication and contact-authenticated migration do not.
4. **Private asynchronous mailboxes.** Only a local sender queue exists.
5. **Mixnet.** No Sphinx/Loopix-style layered packet format, mix nodes, Poisson
   delays, replay caches, or collusion model in code.
6. **Cover traffic.** No scheduler or cryptographically indistinguishable dummy
   frames.
7. **Decentralized node governance.** No signed roster, operator/ASN diversity,
   threshold updates, transparency log, or Sybil resistance.
8. **Root identity API boundary.** Root key is protected locally but there is no
   pairwise layer that keeps it hidden while deriving relationship credentials.
9. **Adversarial traffic measurements.** No precision/recall/ROC-AUC traffic
   correlation evaluation, anonymity-set measurement, or meaningful baseline
   beyond random guessing.
10. **External verification.** No commissioned audit, clean-tree CI, signed
    reproducible builds, or real-Internet packet-level leak evidence.

## 6. Dependency and compatibility risks

- `libp2p = =0.57.1` has one local transport identity per swarm and stock
  Noise/TLS authenticates one keypair. A different local transport credential
  per peer requires either multiple swarms/identities or a custom authenticated
  transport upgrade. The upgrade trait surface authenticates before selecting
  multiplexing, so a post-authentication mux choice cannot change the PeerId.
- `openmls = =0.10.0-rc.1` and `openmls_rust_crypto = =0.7.0-rc.1` are release
  candidates. Do not fork MLS signature semantics; use credentials/identities
  compatible with OpenMLS.
- `arti-client` and `tor-*` are pinned to `=0.48.0`. Only stable features are
  enabled. Multiple services, keystores, and descriptor publication APIs need
  direct verification against this exact version before design claims.
- `rusqlite = =0.40.0` is pinned for Arti graph compatibility; only one
  `libsqlite3-sys` may link.
- Current `cargo audit` failures: `crypto-bigint 0.5.5`
  (`RUSTSEC-2026-0387`), `libsqlite3-sys 0.38.2`
  (`RUSTSEC-2026-0459`), `rsa 0.9.10` (`RUSTSEC-2023-0071`).
- Current `cargo deny` license failures: `CC0-1.0` via `notify 8.2.2` and
  `BSL-1.0` via `xxhash-rust 0.8.21`. Do not blanket-exempt these without a
  recorded policy decision.
- Arti PT support requires operator-installed absolute PT binaries. No binary
  or working bridge line is present locally.
- Long fuzz campaign is blocked locally: `cargo-fuzz`/nightly unavailable.
- Windows ACL behavior is prepared in code and CI but not locally verified on
  Linux.

## 7. Required architectural changes

The seven requested improvements map to the following concrete code surfaces.

| Phase | Required design change | Primary files/types | Existing primitives to reuse | Feasibility / blocker |
|---|---|---|---|---|
| 1 Pairwise pseudonymous identities | Add a root-owned pairwise identity layer: domain-separated derivation, per-relationship auth keys, relationship id, generation, revocation, replay/downgrade binding, and encrypted storage. Wire it into contact/auth paths without weakening SAS. | `crates/identity/src/lib.rs`, `bundle.rs`, new `pairwise.rs`; `crates/storage/src/lib.rs`; `crates/chat/src/controller.rs`; `crates/identity/src/trust.rs` | Ed25519 role keys, PQ role keys, HKDF/HMAC in `crates/crypto`, `RoleDelegation`, trusted-contact pins | Identity/storage core is implementable. Full transport and wire unlinkability is blocked by one libp2p swarm/PeerId; must be addressed in Phase 2 with multiple identities/swarms or a custom security upgrade. |
| 2 Per-contact routing identities | Replace one `Network`/`Identity` with a per-relationship network context: pairwise transport keypair, pairwise onion endpoint, route authorization bound to relationship. | `crates/network/src/lib.rs` `Network`, `NetworkConfig`, `build_swarm`, `Command`; `crates/network/src/tor/runtime.rs` `TorRuntime`, `ManagedTorConfig`; `crates/network/src/tor/transport.rs`; `crates/network/src/onion_binding.rs`; `crates/chat/src/controller.rs` | `OnionTransport`, strict onion parsing, PQ admission, route records | Feasible only as a real refactor. One Arti service nickname/keystore per relationship must be verified against Arti 0.48.0. Multiple processes/swarms or distinct service configs are needed. |
| 3 Operational onion rotation | Implement actual Arti service lifecycle: create successor, authenticate migration, bounded overlap, retire old service, recover interrupted state. | `crates/network/src/tor/runtime.rs`, `crates/identity/src/onion.rs`, `crates/identity/src/route.rs`, `crates/storage/src/lib.rs`, `crates/chat/src/controller.rs`, desktop rotation rows | `OnionRotationProof`, `LocalOnionRotation`, `ContactOnionRoute`, explicit GUI controls | Currently blocked: no operational publication path; `OnionIdentityLifecycle::Rotating` fails closed. Must not relabel signed state as completed rotation. |
| 4 Private asynchronous mailboxes | Add mailbox key schedule from pairwise secret, opaque capability ids, encrypted fixed-size frames, replica writes/quorum, expiry/quota/replay, and private retrieval. | new `crates/mailbox/` or `crates/network/src/mailbox/`; `crates/crypto/src/subkeys.rs`; `crates/storage/src/lib.rs`; `crates/chat/src/controller.rs` offline queue; `crates/groups/src/lib.rs` v4 envelope | HKDF/HMAC/AAD, encrypted snapshots, control-log replay semantics, v4 ciphertext | Local queue exists; remote mailbox, replicas, 3-of-5 writes, retrieval privacy, and operator-resistance are absent. This is a new subsystem, not a small extension. |
| 5 Mixnet architecture | Add a researched packet format and mix node abstraction; do not invent crypto. Start as an isolated research prototype/adapter with explicit non-production status. | new `crates/mixnet/`; `crates/messaging/src/envelope.rs`; `crates/network/src/protocol.rs`; benchmark/test harness | fixed-size padding, v4 group-keyed MAC, bounded queues pattern | No mature dependency present. Requires protocol choice, threat model, and independent review before production labeling. |
| 6 Cover traffic and metadata | Audit all observable fields and implement configured schedules, dummy frames, fixed-size frames, randomized polling, and measured effectiveness. | `crates/network/src/privacy.rs`, `crates/network/src/lib.rs`, `crates/messaging/src/envelope.rs`, `crates/chat/src/controller.rs`, `apps/desktop/src/model.rs` | v4 fresh tags, plaintext padding, bounded retry, GUI privacy rows | ADR-0019 is design-only. Must measure attacker advantage, not just count dummy packets. Battery/bandwidth/DoS trade-offs need profiles. |
| 7 Independent node governance | Add signed node records, operator identity, roster versions, threshold-signed updates, transparency log/gossip, admission/removal, and collusion degradation analysis. | new `crates/governance/`; `crates/identity/src/delegation.rs`; `crates/storage/src/control_log.rs`; `crates/network/src/lib.rs`; desktop status rows | `RoleDelegation`, chained control log, local anchor | No governance primitives beyond delegation. Avoid blockchain unless a demonstrated requirement exists. |

## 8. Migration implications

1. Existing vaults must upgrade schema monotonically. New pairwise records should
   be additive; existing trusted-contact records and MLS groups must remain
   readable.
2. Existing contacts must not be silently re-keyed or marked trusted. Pairwise
   creation should be explicit and should leave SAS state unchanged.
3. Existing MLS conversations contain global `PeerId` credentials. They cannot
   be converted into pairwise MLS groups without group re-initialization or a
   credential migration that OpenMLS supports; do not rewrite historical
   ciphertext or claim retroactive pseudonymity.
4. Root rotation should not silently invalidate active pairwise records. Store
   derived pairwise key material encrypted and version it.
5. Route records and onion bindings should be rebound only through explicit
   user action. Never downgrade trust on rotation, bootstrap failure, restart,
   config change, reconnect, or transport construction failure.
6. If transport pseudonyms are introduced, one network worker per pseudonym or
   a custom transport upgrade is required. Existing single-peer APIs need a
   compatibility layer so desktop code does not break.
7. Whole-vault rollback remains undetectable locally; pairwise state needs the
   same external monotonic anchor design as control/MLS state if strong rollback
   protection is claimed.

## 9. Threat model sketch for redesign

The full threat model belongs in `docs/PSEUDONYMITY_THREAT_MODEL.md`, but the
audit establishes these boundaries:

- **Malicious contact:** can observe one pairwise relationship. After Phase 1,
  should not learn unrelated pairwise credentials or the root identity. Before
  Phase 1, learns the global `PeerId` and proof chain.
- **Malicious transport node:** observes transport metadata and PeerId. Without
  per-contact transport credentials, can correlate a pseudonym across
  relationships by transport identity.
- **Malicious mailbox operator:** not applicable yet; no mailbox exists.
- **Colluding infrastructure:** current managed Tor evidence explicitly does
  not resist timing/volume correlation; multiple onion addresses would not by
  themselves prevent collusion.
- **Global passive observer:** can observe timing, direction, volume, and
  connection-level patterns; no defense is implemented.
- **Active adversary:** current replay/downgrade defenses exist at application
  and routing layers, but cross-layer downgrade from pairwise proofs to global
  proofs must be designed.
- **Endpoint attacker:** can compromise plaintext, root secret, pairwise
  identities, and vault keys. Compromise recovery needs external anchors and
  explicit rekey; cannot be solved inside one vault.

## 10. Phase 1 immediate engineering plan

Phase 1 will be implemented in the smallest honest increment:

1. Add a `pairwise` module to `crates/identity` that derives a complete,
   relationship-specific `Identity` from the local root secret using HKDF with
   explicit domain separation and a relationship id/generation. The derived
   proof contains only derived roots, never the global root key.
2. Add a bounded, signed, encrypted `PairwiseIdentityRecord` with relationship
   id, peer binding, generation, state, and an application-role signature over
   the binding.
3. Add vault schema V9 and encrypted storage keyed by a distinct blind-index
   domain from trusted contacts and routes.
4. Add controller APIs to create, read, rotate, revoke, and delete pairwise
   identities without changing `ContactTrustState`, SAS, root rotation, or
   onion routing state.
5. Add adversarial tests: ten pairwise identities cannot be correlated by
   public roots/keys; encoded records do not contain the global root secret or
   fingerprint; a compromised record does not expose unrelated identities;
   revoked/low-generation bindings fail; root rotation does not silently
   invalidate stored pairwise records.
6. Record remaining Phase 1 blockers honestly: transport packets and existing
   MLS/file/setup frames still expose the global `PeerId` until Phase 2 wire and
   routing integration.

No phase will be marked complete merely because this design or its tests pass.
