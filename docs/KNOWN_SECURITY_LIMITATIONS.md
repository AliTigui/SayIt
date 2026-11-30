# Known security limitations

Date: 2026-11-29. This is a current-tree limitation register for the pairwise
identity work. It supplements, rather than replaces, `SECURITY_LIMITATIONS.md`,
`SECURITY_FINAL_REPORT.md`, and `docs/RELEASE_GAP_REGISTER.md`.

## Phase 1 core limitations

1. **No transport pseudonymity.** The libp2p swarm still authenticates one
   global Ed25519 transport key and `PeerId`. Every contact and transport
   observer can link connections to the same account.
2. **No wire-level pairwise identity.** Pairwise records are local private
   credentials. Setup frames, file frames, PQ admission proofs, MLS
   `BasicCredential`s, and the inner message `sender` field still expose or use
   the global `PeerId`.
3. **No pairwise MLS groups.** Existing MLS state is bound to global peer
   identities. Creating a pairwise identity does not re-key a group or rewrite
   history.
4. **No SAS change.** Pairwise operations do not run SAS, verify a contact, or
   promote trust. This preserves existing semantics but means pairwise records
   are not an authentication replacement.
5. **Global root remains on the endpoint.** A process compromise exposes the
   root secret and every derived pairwise bundle. Pairwise derivation limits
   what public material reveals; it does not limit a local attacker.
6. **Whole-vault rollback remains undetectable locally.** Partial row rollback
   is rejected, but restoring the whole vault including the anchor needs the
   external monotonic anchor work that is not implemented.
7. **Pairwise credential expiry.** Derived certificates inherit the existing
   30-day validity window. Expired records fail validation; there is no
   automatic renewal, and revoked records cannot be rotated in place.
8. **Blind-index leakage.** Vault blind indexes are HMACs, but equality and
   frequency are still visible to someone with the subkey and database access.
9. **No operational onion rotation.** Only signed local routing-state records
   exist. `Rotating` and `Ephemeral` onion lifecycles fail closed. No Arti
   successor descriptor is published or verified.
10. **No mailbox or asynchronous privacy.** The offline queue is sender-local,
    ciphertext-only, bounded, and receipt-bound. It is not remote delivery.
11. **No mixnet.** There is no packet format, node roster, layered relay, delay
    strategy, replay cache, or collusion analysis.
12. **No cover traffic.** No dummy frames, fixed-rate schedule, jittered
    polling, or measured attacker-advantage reduction exists.
13. **No node governance or Sybil resistance.** No signed roster, operator
    diversity, threshold update, transparency log, or admission/removal policy
    exists.
14. **No traffic-analysis evidence.** Timing, direction, volume, and coarse
    length remain observable. No real-Internet pcap or correlation evaluation
    is available; `CAP_NET_RAW` is absent on this host.
15. **Scanner still fails closed.** `NoScanner` and an empty release allowlist
    are defaults. Integrity verification is not a malware scan and no
    “safe/clean/malware-free” claim is made.
16. **Supply-chain gates remain red.** `cargo audit` reports three advisories
    and `cargo deny` reports those advisories plus two license-policy failures.
    No policy was weakened.
17. **External verification remains absent.** No clean-tree CI, signed or
    reproducible builds, external review, fuzz campaign, Windows ACL execution,
    production PT binary, or real bridge line is available.
18. **No Session comparison is asserted.** Comparative scoring is withheld until
    the phases are implemented and each score has cited evidence.

## Claim discipline

Do not describe pairwise credentials as anonymous identities, transport
pseudonyms, onion identities, or mailbox capabilities. Do not describe schema
V9 as a remote delivery mechanism. Do not describe HKDF-derived distinctness as
measured network unlinkability. Do not describe any local test as proof of
traffic-analysis resistance or production readiness.
