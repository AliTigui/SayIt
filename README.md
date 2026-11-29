# P2P Messenger

A local-first, device-scoped messenger prototype. There is no mandatory account
server, message server, or central discovery service. Conversations use pinned
OpenMLS `0x0051` (ML-KEM-768 / ML-DSA-65), v4 application frames, an encrypted
local vault, and an explicit trusted-contact workflow.

**Status:** locally hardened prototype, not an audited or production-ready
messenger. Current source and locally executed gates are authoritative. This
worktree is uncommitted on `HEAD 10d788891560e0eaad85d2dbfcc344a3af3c9c31`; no
clean-tree CI run, commit, push, PR, review, merge, release, signed artifact,
real-Internet packet capture, traffic-correlation test, Windows ACL execution,
or external verification is claimed here. Opt-in local Arti bootstrap, onion
publication, two-instance reachability, and isolated synthetic-network
observation passed; they do not establish anonymity.

## Start here

- Build and run: [`docs/BUILDING.md`](docs/BUILDING.md)
- Architecture: [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md)
- Protocol and wire formats: [`docs/PROTOCOL.md`](docs/PROTOCOL.md)
- Cryptography: [`docs/CRYPTOGRAPHY.md`](docs/CRYPTOGRAPHY.md)
- Storage: [`docs/STORAGE.md`](docs/STORAGE.md)
- Networking: [`docs/NETWORKING.md`](docs/NETWORKING.md)
- Embedded Arti managed Tor: [`docs/TOR_INTEGRATION.md`](docs/TOR_INTEGRATION.md)
- Threat model and non-goals: [`THREAT_MODEL.md`](THREAT_MODEL.md),
  [`SECURITY_LIMITATIONS.md`](SECURITY_LIMITATIONS.md)
- Decisions: [`docs/DECISIONS/`](docs/DECISIONS/)
- Current local gate record: [`SECURITY_TESTS.md`](SECURITY_TESTS.md)
- Current evidence summary: [`SECURITY_FINAL_REPORT.md`](SECURITY_FINAL_REPORT.md)
- Ranked remaining work: [`SECURITY_IMPLEMENTATION_ROADMAP.md`](SECURITY_IMPLEMENTATION_ROADMAP.md)
- CI gate scope and limits: [`docs/CI_LIMITATIONS.md`](docs/CI_LIMITATIONS.md)
- SBOM baselines: [`docs/SBOM.md`](docs/SBOM.md), [`sbom/`](sbom/)

Older milestone, privacy, and audit documents are retained as historical
records. Where they name older `HEAD` values, `TorRequired` as the default,
schema v5/v6 without current context, seven fuzz targets, `ManagedTor` as
rejected or unavailable, no onion service, or superseded test counts, the
current source, `docs/TOR_INTEGRATION.md`, and the two current evidence
documents above win.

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

## What is not claimed

- No production-grade anonymity claim. The freshly integrated managed Tor
  route has not completed a real bootstrap/onion-publication test, two-instance
  onion connection, DNS/IPv6 leak test, packet capture, external review, or
  maturity evaluation. `ExternalSocks5` remains the library default and legacy
  `TorRequired` is an unverified user-supplied SOCKS5 route.
- No full metadata confidentiality or traffic-analysis defense. Managed Tor
  still exposes Tor use to the ISP/local network and the source IP to entry
  guards; traffic correlation, stable-onion correlation, endpoint compromise,
  and timing/volume analysis remain possible. Relays and proxies also observe
  metadata.
- No automatic forward secrecy or post-compromise recovery guarantee. Key
  refresh is locally scheduled and must be acknowledged.
- No default full post-quantum transport identity. The libp2p `PeerId` and TCP
  Noise authentication remain classical; `pq_transport` is opt-in.
- No full rollback protection, legal identity authentication, trusted contact
  promotion from network observations, verified delivery from `Queued` or
  `SentToPeer`, or protection from a fully compromised endpoint.
- No traffic shaping, server mailbox, external audit, CI success, release
  signing, build provenance, or production readiness.

## Repository layout

- `apps/desktop` — egui desktop application.
- `crates/` — identity, crypto, network, messaging, groups, files, storage, and
  chat controller libraries.
- `tests/` — cross-crate suites and historical test notes.
- `fuzz/` — ten bounded codec and state-boundary fuzz targets.
- `scripts/` — diagnostic and SBOM generation checks.
- `packaging/` — native packaging scripts.
- `docs/DECISIONS/` — architecture decision records.

The root evidence documents (`SECURITY_TESTS.md`, `SECURITY_FINAL_REPORT.md`,
and `SECURITY_IMPLEMENTATION_ROADMAP.md`) are the consolidation point for
current assurance claims. Historical reports remain for provenance only.
