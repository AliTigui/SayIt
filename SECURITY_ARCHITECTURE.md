# Security architecture — observed baseline

## Workspace inventory

12 root members: core (wire types), crypto (Argon2id, HKDF, AEAD), identity (role keys, trust, delegation, contact/pairwise/onion records), groups (OpenMLS), chat (controller and setup/control/message/file lifecycle), messaging (envelopes/receipts), files (attachment framing/transfers), security (file scan interface and release policy), network (libp2p/Arti/PQ), storage (SQLite and MLS provider), platform-acl (OS file permissions), apps/desktop (egui/eframe native). Separate fuzz workspace. No independent CLI binary identified; desktop no-native binary is a guidance stub.

## Production execution map (static)

`apps/desktop/src/main.rs` native -> `app/part_2_impl_1.rs::start_chat` -> `MessengerController::start_with_control_log` (`chat/controller/impl_startup.rs`) -> `network/lib/part_3.rs::start` -> `network/lib/part_6.rs::build_swarm` -> selected transport. Fresh desktop options default ManagedTor (`model/part_1.rs:107`); library NetworkConfig::default uses ExternalSocks5 without proxy, not the desktop default. Managed Tor branch builds only onion transport (`part_6.rs:75-97`). Direct and SOCKS branches separate; fail-closed architecture visible, but network observation still required.

Managed Tor I/O layering (bottom to top): Arti DataStream -> OnionStream -> ShapedStream -> libp2p negotiation -> PqNoiseConfig (classical Noise + pinned PQ handshake and additional AEAD) -> Yamux -> protocol behaviors -> application signed envelopes / MLS ciphertext. Inbound and outbound streams constructed in `network/src/tor/transport.rs:540-610`; authenticated stack at 627-648. Mandatory admission and nonce protections are implemented in network pq_auth and pending_admission modules. No direct fallback construction in managed branch. Real bootstrap, peer reachability, DNS and IPv4/IPv6 leak absence untested.

Important: ShapedStream currently wraps raw onion-stream bytes below Noise/PQ; dummy/real outer prefix is not protected by those upgrades. Move cover/batch scheduler to an authenticated record boundary with explicit version negotiation, bounded fragmentation and admission after authentication; do not blindly add a background task to this raw pre-authentication wrapper.

## Identity and content

`identity/src/lib`, `certificate.rs`, `proof.rs`, `trust`, `pairwise.rs`, `pairwise_route`, `rotation.rs`: role-separated identities, Ed25519 and ML-DSA-65, trust records, contact-bound keys and signed route state. Desktop creates a controller with the global identity. Pairwise workers exist but are opt-in and no setter call outside its definition was found. The derivation derives a pairwise identity from root secret, relationship ID and generation; root compromise implications must be considered. No full cross-contact unlinkability claim.

`groups/src/lib/part_1.rs` pins MLS ciphersuite 0x0051, ML-KEM-768/AES-256-GCM/SHA-384/ML-DSA-65; `part_2.rs:422` pads plaintext before MLS create_message; receive strips validated padding. The suite/provider are release candidates. `network/src/pq_transport.rs` composes classical Noise with pinned PQ exchange, AEAD and transcript/sequence-bound AAD. Separate protocol authentication layer requires independent review. Group controller refreshes admin leaf when all members connected, not generic recovery for every member. Channel groups have separate setup lifecycle; include in PCS tests.

## Storage and file boundaries

`crypto/src/kdf.rs` Argon2id default 96 MiB, 4 iterations, parallelism 1; random master key wrapped by derived KEK. `crypto/src/subkeys.rs` purpose separation. `storage/src/lib/part_1.rs` encrypts username and identity and configures SQLite WAL, secure_delete, memory temp store, foreign keys; `part_3.rs` migrations through V13. Record encryption and blind indexes do not hide index equality, counts and clear lifecycle fields. `storage/src/mls_provider` and `mls_state` handle persistent MLS state; inspect rollback anchors and crash consistency separately. Attachments use files and storage attachment code, with policy/scanner interface in security crate; no scanner is an explicit unavailable state. No host-level secure deletion guarantee.

## Build and validation

CI has Linux Rust checks and GUI features; build.yml native package matrix Linux/Windows/macOS; security.yml diagnostics, synthetic namespace leakage probe, Windows ACL tests, SBOM, fuzz smoke, dependency policy. Action SHAs pinned; Rust toolchain channels float. Tag release workflow independently publishes package artifacts and SHA256SUMS; signing optional, no provenance attestation observed. SBOM generator uses cargo metadata, not binary inspection. All Rust/security job execution results unavailable.


## Phase 3 update

Phase 3 candidate supersedes original managed-Tor shaping topology: Yamux -> ScheduledStream -> PqStream AEAD -> Noise -> raw OnionStream -> Arti. New v2 protocol only on managed Tor; direct/SOCKS v1 remains. Details and unvalidated status in SECURITY_TRAFFIC_SHAPING.md.

Phase 4 candidate: existing persisted pairwise credentials enforce sticky route selection for ordinary application messages, setup and files. Unenrolled contacts remain global; explicit verified global bootstrap retained. Root setup/MLS credentials and global manual dials remain linkable. See SECURITY_PAIRWISE_IDENTITIES.md.

Phase 5 candidate: mandatory MLS suite checks at add/join/load; optional guarded offline admin refresh; ACK barrier preserved. Parent and derived-channel MLS groups have independent state. No non-admin commit coordination. See SECURITY_MLS_LIFECYCLE.md.

Phase 6: candidate V14 adds row-bound XChaCha20-Poly1305 ciphertext for message and attachment insertion timestamps; authenticated unlock triggers transaction, no changes to payload AAD or MLS/control anchors. In-memory sorting after decryption; SQLite is not full-file encrypted. See SECURITY_STORAGE_METADATA.md.


## Phase 7 update

Phase 7 release architecture candidate: security and CI gates -> protected tag-only native builds/signing -> build output provenance -> verify per-build inventory and attestations -> protected release signature -> publish exact asset set. Consumer validates trusted release key, expected source identity and asset hash; native OS checks and provenance additional. Runtime architecture unchanged.

## Phase 9

See `audit/PROTOCOL_AND_KEYS.md` for current candidate boundary/key lifecycle map and `audit/CLAIM_MATRIX.md` for exact source references. Historical baseline sections above are not the current implementation. Independent review still pending.

R11-04 storage update (candidate V17, supersedes historical storage description above): V14 private insertion times, V15 authenticated message-record binding/expiry, V16 enrollment ledger and V17 contact/route ordering-time encryption and data minimization. Exact metadata classification and remaining visible MLS/control/route/index fields in SECURITY_METADATA_REMEDIATION.md. No full database encryption or rollback protection established.
