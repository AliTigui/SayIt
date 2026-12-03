# Protocol and key lifecycle — review specification

Status: source-derived review notes, not a normative interoperable specification or formal proof. The exact source snapshot and anchors in CLAIM_MATRIX.md prevail over this description. Audit scope includes upstream provider code and feature resolution, not just wrapper code.

## Transport and admission

```
Desktop/controller → selected libp2p route → Noise authentication
  → pinned PQ transport handshake → directional PQ AEAD
  → ScheduledStream (managed Tor only) → Yamux → application protocols
```

The arrows describe initialization order, not the direction of byte encapsulation. Managed Tor uses raw Arti onion streams as the underlying carrier; direct uses TCP, external SOCKS uses a separately configured proxy. No direct transport object in the managed branch. The classical Noise layer is composed with, not mixed into, the PQ KDF. The separate PQ admission protocol also gates application events. Source: `crates/network/src/pq_transport.rs`, `pq_auth.rs`, `pending_admission.rs`, `lib/part_6.rs`, `tor/transport.rs`.

### PQ handshake (source walk)

1. Noise yields an authenticated transport PeerId; its application public key must be present in the PQ pin map.
2. Responder generates an ephemeral ML-KEM-768 keypair and 32-byte nonce. Server hello: tag 1, 1184-byte encapsulation key, nonce, 3309-byte ML-DSA-65 role signature.
3. Initiator verifies responder signature using the pinned key, encapsulates, generates 32-byte nonce and signs the full transcript. Client finish: tag 2, initiator nonce, 1088-byte ciphertext, role signature.
4. Responder validates finish length/signature and decapsulates. Directional keys derive via HKDF-SHA256 with transcript hash as salt, shared KEM secret as input and distinct client/server labels. There is no separate explicit finish acknowledgement in this code path; audit whether first authenticated records provide adequate key confirmation for each application guarantee.
5. Directional record counters and transcript bind XChaCha20-Poly1305 records. Managed Tor requires v2 protocol and fixed record size; v1 is separately negotiated by direct/SOCKS paths. Review version/Noise channel binding: signed transcript contains PeerIds, key, nonces and ciphertext, but the negotiated protocol identifier is not explicitly included in those handshake transcript functions. Shaped record AAD includes v2. This is a review question, not a demonstrated downgrade exploit.

The transcript hashes each field with its label length and value length as big-endian u64, starting with `p2p-messenger/pq-transport/challenge/v1`. Verify complete serialization and bounds in source; exact parser and wire fixture tests must be executed. Review implicit rejection, unknown-key-share, reflection, forward secrecy, classical/PQ composition, timing, session pinning, concurrent admission and error behavior. No production peer traffic was tested in this phase.

### Traffic records

In managed Tor, `ScheduledStream` queues at most 8176 outbound bytes plus an in-flight record. Each plaintext is 1024 bytes: u16 BE payload length, 0–1022 bytes, zero padding. Zero means dummy. PQ AEAD produces 1064 bytes, plus four-byte length. Scheduling is independent of message writes; see SECURITY_TRAFFIC_SHAPING.md for deadlines, intervals and cancellation. Audit lower-layer congestion, handshake and lifetime leakage; no claim of fixed IP packet rate.

## Identity and contact trust

```
Root identity → device certificate → role keys / signatures
             → pairwise relationship + generation → relationship credentials
Contact verification transcript + out-of-band SAS → trusted key / PQ pins
Verified contact + enrolled route → dedicated worker (no intentional global app fallback)
```

Inspect `identity/src/{certificate,proof,pq,roles,pairwise,rotation}.rs`, `identity/src/trust/`, `chat/src/controller/{impl_trust,impl_pairwise}.rs`. Ed25519 classical keys coexist with ML-DSA-65 proof and role keys. Certificate default validity is 30 days in source. Root-derived relationships are not independent of root compromise; enrollment is sticky but provisioning/restoration incomplete. Account-level setup/MLS identifiers and initial bootstrap can link contacts. Review SAS entropy, certificate validity and revocation, trust-reset UX, PIN changes, cross-role signatures, root rotation, relationship generation and encrypted storage. Inspect proof parsing and SEC-017 regression. No full unlinkability claim.

## MLS state and key lifecycle

Pinned OpenMLS 0.10.0-rc.1 and RustCrypto 0.7.0-rc.1 with draft PQ suite feature. Suite 0x0051 (ML-KEM-768, ML-DSA-65, AES-256-GCM, SHA-384). This is a pure PQ suite, not hybrid KEM. Group creation, KeyPackage, Welcome, commit and encrypted application flows are in `groups/src/lib/part_*.rs` and controller setup/conversations/state. Parent and channel groups have separate keys and epochs.

```
KeyPackage → validated add / Welcome → epoch N
        → authorized commit + fresh leaf → epoch N+1
        → persist provider/controller state → acknowledgements → resume sends
```

Admin-only commit authorization remains. Default refresh 24h; all-online by default; manual and automatic starts are gated by local outstanding deliveries and connectivity policy. R11-03 candidate records local age at commit generation, keeps the all-ACK barrier, and retries a pending Update at a bounded cadence. Refreshing one leaf cannot guarantee recovery of another compromised leaf. Audit RFC 9420 consistency, draft suite interop, credentials, key package use, concurrent commits, stale state, rollback, actual secret erasure and atomic persistence across failure. Use test-only snapshots with positive controls; stale epoch refusal alone is insufficient to prove inability to decrypt. No full FS/PCS guarantee.

## Vault and attachment keys

```
Password + salt + bounded Argon2id parameters → KEK
KEK + authenticated wrapped random master key → master
Master + separate purpose salts + HKDF-SHA256 labels
  → Db | Attachments | Identity | SearchIndex | Backup | BlindIndex | MlsState
```

Source `crypto/src/{kdf,aead,subkeys}.rs`, `storage/src/lib/part_1.rs`, `storage/src/metadata.rs`, `storage/src/{attachments,mls_provider,mls_state,control_log}.rs` (provider/state implementations in subdirectories). Default KDF 96 MiB, 4 iterations, 1 lane. XChaCha20-Poly1305 uses random 24-byte nonce and 16-byte tag. HMAC-SHA256 blind indexes reveal equality. Legacy MLS records may use Db key until migration. V14 insertion-time records use row/profile/purpose-bound AAD, not full-file database encryption. V15 candidate authenticates expiry after password/anchor checks and binds message records. Legacy V1–V13 schema migration still precedes password authentication; legacy expiry is not trusted for deletion. Audit destructive behavior, duress, restore, backup and key zeroization. Review actual sidecars, OS storage, access pattern and local tamper model; no secure erasure claim.

## Release trust and evidence

Root/fuzz lock graphs, toolchain pins, CI policy, native signing, source-linked provenance, Ed25519 manifest under independently distributed public key. `scripts/release_manifest.py`, `record_release_build.py`, `.github/workflows/build.yml`, packaging. Test-only signature fixtures have run, hosted attestation/native signing has not. Trust distribution, protected environments, tag rules and rotation/revocation are operator dependencies. Manual distribution lacks automatic freshness guarantees. See SECURITY_SUPPLY_CHAIN.md.

## Cryptographic dependencies and references

`Cargo.toml`, both Cargo.lock files, `SECURITY_DEPENDENCY_REMEDIATION.md`, `security-evidence/phase-1/known-advisories.json` are the inventory and advisory evidence. Audit resolved native target/feature graphs once Cargo is available, including Arti key-management and provider dependencies. Relevant reference standards for reviewer cross-checking: RFC 9420 (MLS), RFC 5869 (HKDF), RFC 9106 (Argon2), FIPS 203 (ML-KEM), FIPS 204 (ML-DSA), RFC 8032 (Ed25519), Noise specification and the exact MLS PQ draft implemented by the pinned provider. This phase does not independently certify conformance or draft status.
