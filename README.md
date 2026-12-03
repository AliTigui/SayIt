# P2P Messenger

A local-first, device-scoped messenger prototype. There is no mandatory account
server, message server, or central discovery service. Conversations use pinned
OpenMLS `0x0051` (ML-KEM-768 / ML-DSA-65), v4 application frames, an encrypted
local vault, and an explicit trusted-contact workflow.



## What is implemented

- Device-scoped, role-separated identities with Ed25519 and ML-DSA-65 keys.
- Mutual verification transcript with nonces, SHA-256 binding, and an explicit
  out-of-band SAS comparison. A proof or certificate alone never promotes
  contact trust.
- Persistent contact trust classes, including `Changed` and `Compromised`
  states; recovery requires an explicit trust reset.
- MLS encrypted conversations and channels, strict v4 frame decoding, random
  route tags, bounded replay caches, and MLS state stored encrypted at rest.
- Argon2id-protected vaults and identity exports, XChaCha20-Poly1305 wrapping,
  restricted Unix file and SQLite sidecar permissions, and fail-closed
  password-change rewrap.
- Embedded upstream Arti `0.48.0` managed Tor with real bootstrap status,
  an application-private identity, and a v3 onion service selected by default
  for fresh desktop installs; strict validation removes direct, relay, DNS,
  and external-proxy paths in that mode.
- Explicit relay-only policy, fail-closed external SOCKS5 route policy,
  bounded pre-authentication transports, and a bounded PQ request-nonce cache.
- Bounded local key-refresh scheduling; a refresh timestamp advances only after
  a fully acknowledged MLS `Update`.
- Local fuzz harnesses, deterministic locked SBOM generation, pinned workflow
  actions and security-tool versions, and a diagnostic redaction guard.


## Repository layout

- `apps/desktop` — egui desktop application.
- `crates/` — identity, crypto, network, messaging, groups, files, storage, and
  chat controller libraries.
- `tests/` — cross-crate suites and historical test notes.
- `fuzz/` — ten bounded codec and state-boundary fuzz targets.
- `scripts/` — diagnostic and SBOM generation checks.
- `packaging/` — native packaging scripts.
- `docs/DECISIONS/` — architecture decision records.

