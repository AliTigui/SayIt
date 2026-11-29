# ADR-0018: Rotating onion identities and contact migration

Status: **explicit opt-in cryptographic/state layer implemented; operational
Arti publication path not implemented; automatic rotation not enabled**. Date:
2026-11-29.

## Decision

Do not ship automatic onion-identity rotation. A stable onion address remains
correlatable by design, but rotating it without a migration and verification
protocol would break reachability and could silently weaken contact trust.

The current uncommitted tree implements the signed proposal and monotonic
contact/local state layer only. `OnionIdentityLifecycle` remains `Persistent`
only, with an optional `expected_onion_address` continuity pin; unsupported
lifecycle variants still fail closed. There is no timer, no background rotation,
no trust promotion, and no SAS re-verification. Routing state is stored in
separate encrypted vault tables and is not part of a trusted-contact record.

The operational Arti path is deliberately **not** wired: activating local state
does not change `service_nickname`, create or select a keystore, publish a new
descriptor, or alter `TorStatus`. An operator must separately provision a
successor service and restart with a configuration that selects it. Until that
path exists and is tested, activated state must not be described as a reachable
or published route.

## Threat model and goal

- Goal: reduce long-term linkability of a single stable onion address across
  unrelated time periods without changing the long-term identity key or contact
  trust state.
- Adversary: a network observer or relay/guard that records onion addresses,
  timing, and descriptor publication; a local attacker who can restore vault
  files; and a peer who presents a changed address.
- Non-goal: anonymity proof, traffic-analysis resistance, guard-discovery
  resistance, or hiding that the endpoint uses Tor. ISP/local network still sees
  Tor use; entry guards still see source IP; timing/volume correlation remains
  possible.
- Rotating the onion address does **not** rotate the long-term `PeerId`/identity
  key. A stable identity key remains linkable to anyone who observes the
  authenticated handshake or already knows that key.

## Identity model

1. Long-term identity: ML-DSA-65 identity key and derived `PeerId`. This is the
   subject of SAS verification and contact trust.
2. Routing capability: onion address plus its ML-DSA-65 HsID binding. This is a
   reachability fact signed by the long-term identity, not an anonymity proof
   and not a new trust root.
3. Contact record: stores the long-term identity, trust state, SAS verification
   time, current onion binding, signed generation/validity window, and the last
   accepted generation. A binding from an unverified contact is accepted only as
   routing data; it never promotes trust.

## Required state machine

```
Stable(P) -> Proposed(N) -> Active(N) -> Retired(P)
```

- `Stable(P)`: current published onion `P`, generation `g`.
- `Proposed(N)`: operator explicitly requests rotation. Generate `N` locally and
  sign `Rotate(PeerId, N, g+1, validity_window, nonce)` with the long-term key.
  Announce the proposal over the already-authenticated existing channel and, for
  verified contacts, out of band or through a channel bound to the verified key.
- `Active(N)`: contacts accept and record `N` for generation `g+1`. This is the
  required operational design; the current code records local activation state
  but does not yet publish or use `N` through Arti. `P` may remain reachable
  only for an explicit, bounded migration window; there is no silent fallback.
- `Retired(P)`: the required design is to stop publishing `P`, delete local
  descriptor state for `P`, and mark generation `g+1` final. Current code
  records retirement in routing state only. A later offer of `g` or lower is
  rejected by the state machine.

Overlap during migration remains linkable: both addresses are reachable from the
same endpoint and can be correlated by an observer. Rotation must therefore be
an explicit user action with a visible warning, never a background timer.

## Contact migration semantics

- A contact accepts a new binding only if it is signed by the same long-term key
  already recorded for that contact and the generation is strictly greater than
  the last accepted generation.
- A changed root key, malformed signature, stale validity window, lower
  generation, or missing/ambiguous contact triggers fail-closed rejection. No
  downgrade to an older onion is permitted after `Retired(P)`.
- If the contact trust state is `Verified`, a valid signed migration preserves
  that state but does **not** reset or invent a new SAS verification time. The
  UI says "routing address updated for a verified key"; it must not say "SAS
  re-verified", "anonymity verified", or "Tor verified".
- If the contact trust state is `Unverified`, `Changed`, or `Compromised`, a
  signed migration updates only routing data and never changes trust.
- Contacts that never receive the migration are unreachable until they perform a
  fresh out-of-band address exchange. No auto-fallback to the old address after
  retirement.

## Verification semantics

- SAS continues to compare key material from the public offer/response
  transcript only. It does not verify the onion address, network route, IP
  hiding, traffic-analysis resistance, or real-world identity.
- Onion bindings are authenticated by the long-term key. This is a routing
  continuity claim, not a SAS event and not an anonymity claim.
- The GUI must show the observed route, the configured route, and the contact
  trust state separately. A verified contact with a newly rotated onion is
  still "configured route, anonymity not verified".
- Contact trust rows must never mention Tor, SOCKS5, onion, route, anonymity,
  or IP-hiding state.

## Implementation gate status

| Gate | Status in this tree |
| --- | --- |
| Persistent per-contact routing store with monotonic generation and bounded staging | Implemented with separate encrypted `contact_onion_routes` records. Whole-vault rollback remains an ADR-0020 problem. |
| Signed proposal, activation, rejection and retirement with replay/downgrade/changed-key/stale-window tests | Implemented in `OnionRotationProof`, `ContactOnionRoute` and `LocalOnionRotation`. A routing update never changes `TrustedContactRecord` or `verified_at`. |
| Operational Arti publication across a two-instance migration, bounded overlap, retirement, and no direct fallback | **Not implemented.** The existing two-instance probe validates a single published service only. Activated state does not alter Arti configuration or `TorStatus`. |
| GUI claim-boundary tests separating route status from trust | Implemented in `apps/desktop/src/model.rs`; trust rows still exclude route/anonymity terms. |
| Explicit threat-model note on overlap and stable-identity linkability | Documented above and in the GUI warning. |

`OnionIdentityLifecycle` remains `Persistent`-only and the continuity pin stays
optional and explicit. No schedule, automatic trigger, trust promotion, SAS
change, or operational publication path is enabled by this change. The local
activation control is safe only as a signed, encrypted routing-state record until
the Arti publication gate is implemented and separately reviewed.
