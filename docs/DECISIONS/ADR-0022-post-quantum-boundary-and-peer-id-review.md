# ADR-0022: Post-quantum boundary and long-term PeerId review

Status: **implemented boundary recorded; quantum-resistant identity not
implemented; review not completed**. Date: 2026-11-29.

## Current boundary

The workspace uses library primitives from published crates, not custom
cryptography. The implemented post-quantum-related pieces are:

- MLS suite `0x0051`
  (`MLS_192_MLKEM768_AES256GCM_SHA384_MLDSA65`) from the pinned OpenMLS RC
  provider. It is the only enabled MLS suite for new group state.
- PQ admission and signature checks on setup v5 and file v3 records using
  ML-DSA-65 (`ml-dsa 0.1.2`), with bounded public keys and signatures.
- An opt-in, pinned ML-KEM-768 transport upgrade combined with ML-DSA-65
  signatures, HKDF-SHA256, and the existing framed AEAD. It never silently
  replaces an established transport or relaxes PeerId authentication.
- Direct QUIC using the libp2p QUIC stack, where the TLS configuration can
  negotiate a hybrid key exchange. This is transport key exchange only.

The long-term libp2p `PeerId` remains classical Ed25519. Tor onion identity is
an Ed25519 hidden-service key. SAS verification compares current public
transcript material; it is not a quantum-resistant identity proof and does not
verify a route, onion address, or anonymity.

## Threat-model distinction

Hybrid key exchange protects a recorded session from a future quantum attacker
only if both endpoints negotiate it and the authentication chain remains valid.
It does **not** make the long-lived identity quantum-resistant. An attacker who
later derives an Ed25519 private key from a recorded public key can impersonate
that PeerId in future sessions unless the identity is replaced and contacts
reverify it through an independent channel. ML-DSA-65 application signatures do
not change the libp2p transport PeerId, and an ML-KEM transport upgrade does not
retroactively protect sessions established without it.

## Review requirements

A PQ review, if commissioned, must cover at minimum:

1. Exact primitive versions, feature flags, parameter sets, and the absence of
   custom constructions or experimental APIs.
2. Domain separation and transcript binding for ML-DSA setup/file proofs,
   ML-KEM upgrade messages, HKDF labels, and MLS exporter use.
3. Downgrade behavior: no fallback from PQ admission to classical-only
   application frames; no silent transport upgrade failure; no peer-supplied
   algorithm choice.
4. Key lifecycle: seed generation, zeroization, KeyPackage consumption,
   rotation, and what happens after a classical PeerId is suspected exposed.
5. Migration design for a PQ long-term identity: new PeerId format or parallel
   PQ identity record, explicit contact re-verification, no trust promotion,
   and separate onion-route migration in ADR-0018.
6. Negative tests for malformed lengths, wrong domain labels, stale nonces,
   crossed conversation/transaction bindings, and mixed-version peers.
7. An explicit statement that none of the above establishes anonymity,
   traffic-analysis resistance, or protection from an endpoint compromise.

## Decision

Keep the current implementation boundary. Do not describe the application as
post-quantum secure, quantum anonymous, or quantum-resistant as a whole. Do not
change `PeerId`, SAS semantics, trust promotion, or onion binding without a
separate design, migration path, and independent review. A reviewer package may
record the current facts; no external review has been commissioned.
