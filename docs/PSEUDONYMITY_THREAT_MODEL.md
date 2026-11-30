# Pseudonymity threat model

Date: 2026-11-29. This document covers the pairwise identity layer added in
Phase 1 core. It does not replace the broader project threat model in
`THREAT_MODEL.md` or `docs/SECURITY.md`, and it does not claim anonymity,
unlinkability on the wire, or traffic-analysis resistance.

## Assets

- **Global root secret and global identity proof.** Long-term account anchor.
  They are never emitted in a pairwise proof or encoded pairwise record.
- **Pairwise private bundles.** Relationship-specific classical and PQ keys.
  They are secret, held in memory when in use, and persisted only as vault
  ciphertext.
- **Pairwise relationship id and generation.** Local handles used for HKDF
  context, authenticated binding, and downgrade checks. The relationship id is
  random and is not an address.
- **Contact trust and SAS state.** Separate from pairwise credentials. Creating,
  rotating, revoking, or deleting a pairwise identity never changes it.
- **Routing and transport state.** Currently still based on the global
  `PeerId`; not covered by Phase 1 core.

## Adversaries and current boundary

| Adversary | Capability | What Phase 1 core changes | What remains exposed |
|---|---|---|---|
| Malicious contact | Receives application-level material for one relationship | A pairwise credential can be distinct from every other relationship's credential, and its public proof is rooted in a derived key rather than the global root | Existing wire paths still expose the global `PeerId`, proof chain, MLS credential, and PQ admission identity. Nothing in Phase 1 core is sent over the wire, so a contact does not yet see a pairwise credential at all |
| Two colluding contacts | Compare identifiers they observe | Ten-identity test shows distinct derived public roots, `PeerId`s, classical application keys, and PQ application keys; no global root proof/fingerprint in encoded pairwise records | Both still observe the same global transport `PeerId` and other global frames, so they can trivially link the account |
| Passive network observer | Observes connection metadata | No change | Timing, direction, volume, coarse packet size, onion address, and transport `PeerId` remain observable; no cover traffic or per-contact transport identity exists |
| Malicious relay or configured proxy | Forwards/authenticates transport bytes | No change | Sees the global transport `PeerId` and connection metadata. Managed Tor policy prevents direct fallback but does not defeat correlation |
| Local attacker with database file only | Reads vault files without the password | Pairwise rows contain only AEAD ciphertext and domain-separated HMAC blind indexes; authoritative state and generation are inside authenticated plaintext | Blind indexes leak equality/frequency to someone with the subkey; plaintext `state` and `generation` columns are operational indexes. Database-only rollback of a pairwise row is detected; whole-vault-plus-anchor rollback is not |
| Local attacker with unlocked application memory | Reads decrypted process state | Cannot be defended against inside the vault | Can read the root secret, all pairwise bundles, vault subkeys, plaintext messages, and derived credentials |
| Active vault tamperer | Modifies ciphertext, blind index, state, or generation columns | Decode validates the pairwise signature, blind index, state, generation, and exact bundle digest; stale or lower-state updates fail closed | An attacker who can replace the entire vault including the external anchor would need the separate monotonic anchor work that is not implemented |
| Active protocol downgrader | Attempts to substitute an old credential | `check_generation` rejects stale generations; revoked and superseded records cannot authenticate; storage rejects generation/state downgrade | No cross-layer wire protocol binds a pairwise credential yet, so this is currently a local record primitive, not a network downgrade defense |
| Global root-rotation actor | Rotates the account root | A stored pairwise record remains independently valid because its proof is rooted in derived material; test covers this | Existing global root rotation preserves the same global transport `PeerId` and does not rotate routes or pairwise wire identity |
| Infrastructure operator (future mailbox/mixnet) | Operates nodes and may collude | Not applicable; no such infrastructure exists | No mailbox, mixnet, node governance, Sybil resistance, or collusion measurement is implemented |

## Security properties actually established

1. **Derivation separation.** Different relationship ids or generations produce
   different public pairwise roots, transport `PeerId`s, classical role keys,
   and PQ role keys under HKDF-SHA256 with explicit domain separation.
2. **No global root disclosure in pairwise material.** The encoded pairwise
   record test searches for the global secret, global proof bytes, and global
   fingerprint and finds none. The pairwise proof chain is rooted in derived
   keys.
3. **Authenticated local record binding.** The pairwise `Application` role
   signs all relationship metadata plus a digest of the exact private bundle.
   State changes are re-signed, and relocation to another peer or relationship
   fails verification.
4. **Transactional local downgrade resistance.** Storage compares the incoming
   generation and state against the stored authenticated record inside one
   transaction and fails closed on rollback.
5. **Trust isolation.** Controller tests show `Unverified` trust and unchanged
   SAS/onion state across create, rotate, revoke, restart, and delete.

## Properties explicitly not established

- No anonymity, unlinkability, or pseudonymity on any live transport or wire
  protocol.
- No unlinkability of a user's global `PeerId` across contacts; it is still the
  same value everywhere.
- No unlinkability of MLS group membership or message authorship.
- No private asynchronous delivery, mailbox unobservability, or mixnet
  anonymity set.
- No resistance to timing, volume, direction, packet-size, or rendezvous
  correlation.
- No protection against whole-vault-plus-anchor rollback, endpoint compromise,
  malicious OS, or forced key disclosure.
- No operational onion rotation, Arti descriptor publication, or successor
  route reachability.
- No comparison score against Session. Any such score requires the full
  implemented phases and measured evidence.
