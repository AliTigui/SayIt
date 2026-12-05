# P2P Messenger

A local-first, device-scoped messenger prototype. There is no mandatory account
server, message server, or central discovery service. Conversations use pinned
OpenMLS `0x0051` (ML-KEM-768 / ML-DSA-65), v4 application frames, an encrypted
local vault, and an explicit trusted-contact workflow.

Run the desktop with `cargo run --locked -p p2p-desktop --features native`.
See the [desktop guide](docs/DESKTOP_GUIDE.md) for adding contacts, verification,
chatting and optional local file scanning, and the
[current release assessment](docs/RELEASE_READINESS.md) for implemented repairs
and remaining blockers.



## Implemented features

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
- Embedded upstream Arti `0.49.0` managed Tor with real bootstrap status,
  an application-private identity, and a v3 onion service selected by default
  for fresh desktop installs; strict validation removes direct, relay, DNS,
  and external-proxy paths in that mode.
- Explicit relay-only policy, fail-closed external SOCKS5 route policy,
  bounded pre-authentication transports, and a bounded PQ request-nonce cache.
- Bounded local key-refresh scheduling; the local key age begins when an MLS
  `Update` is generated, with normal sends blocked until required ACKs arrive.
  This is an unvalidated candidate, not a post-compromise recovery guarantee.
- Local fuzz harnesses, deterministic locked SBOM generation, pinned workflow
  actions and security-tool versions, and a diagnostic redaction guard.


## Repository layout

- `apps/desktop` — egui desktop application.
- `crates/` — identity, crypto, network, messaging, groups, files, storage, and
  chat controller libraries.
- `crates/*/tests/` — crate integration tests.
- `fuzz/` — fifteen bounded codec and state-boundary fuzz targets.
- `scripts/` — diagnostic and SBOM generation checks.
- `packaging/` — native packaging scripts.
- `SECURITY_DECISIONS.md` — architecture decision records.
- `audit/` — audit scope, source traceability and reproduction instructions.


## Security build status

Production release is blocked. The native Linux desktop builds with the locked
dependencies. The lock/SBOM consistency check passes, but the cryptographic
dependency policy still fails. See [release readiness](docs/RELEASE_READINESS.md)
for current limitations and verification commands. Older `SECURITY_*.md` phase
reports describe historical snapshots rather than the current build result.


### Phase 3 transport candidate
Managed Tor requires authenticated shaping protocol v2; older Tor builds are
incompatible. See [security traffic shaping](SECURITY_TRAFFIC_SHAPING.md) for
profile rates, bandwidth and migration limitations. Live traffic-analysis
validation and dependency remediation remain release blockers.

### Audit status

No independent audit has been demonstrated. See
[audit readiness](SECURITY_AUDIT_READINESS.md) and
[claim matrix](audit/CLAIM_MATRIX.md). Compilation and tests are not independent
cryptographic or anonymity guarantees.
