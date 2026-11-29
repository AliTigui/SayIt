# ADR-0023: External audit scope and reviewer packet (prepared, not commissioned)

Status: **reviewer packet prepared from local evidence; no external review
commissioned or completed**. Date: 2026-11-29.

## Decision

Do not claim an external cryptographic or security audit. Prepare a bounded
reviewer packet that lets a future reviewer reproduce local evidence, inspect
the trust boundaries, and identify negative results. Commissioning, paying for,
or publishing a review requires explicit authorization and is outside this
work.

## Scope requested

1. **Protocol and state machines:** v4 application frames, trusted-contact/SAS
   workflow, MLS commit/Welcome control log, onion binding proofs, explicit
   opt-in onion routing state, QR setup, and file transfer framing.
2. **Cryptography:** pinned ML-DSA-65 admission, opt-in ML-KEM-768 transport
   upgrade, MLS `0x0051`, AEAD/AAD domains, blind indexes, KDF/wrap boundaries,
   and the classical `PeerId` limitation in ADR-0022.
3. **Storage:** schema migrations, encrypted records, local rollback detection,
   path/ACL hardening, Windows reparse behavior, and the whole-vault rollback
   limitation in ADR-0020.
4. **Network privacy:** Managed Tor policy enforcement, absence of direct peer
   listeners/dials/DNS in managed mode, strict bridge/PT configuration,
   observed route status, and the evidence boundaries in ADR-0017 and
   `docs/NETWORK_PRIVACY_AUDIT.md`.
5. **Release surface:** dependency policy, SBOM determinism, diagnostic
   redaction, feature gates, and the unsigned/unprovenanced state in ADR-0024.

## Out of scope unless separately authorized

- An anonymity or traffic-analysis audit. Current evidence does not establish
  anonymity, unlinkability, or real-Internet packet-level leak freedom.
- Live Tor bridge/PT verification without an operator-supplied binary and
  working bridge line.
- Production readiness, platform installer review, or user/manual trials.
- Review of generated release artifacts, because no signed artifacts exist.
- A finding that any CI job passed for this worktree; no clean-tree CI run is
  claimed.

## Reviewer packet contents

- `SECURITY_ARCHITECTURE.md`, `SECURITY_LIMITATIONS.md`,
  `SECURITY_FINAL_REPORT.md`, and the current authoritative section of
  `SECURITY_TESTS.md`.
- `docs/DECISIONS/ADR-0017` through `ADR-0024`, with ADR-0019/0020/0021/0022
  and the recovery/provenance documents labeled design-only where applicable.
- Strict codec sources and their positive/negative tests in `crates/identity`,
  `crates/messaging`, `crates/files`, `crates/groups`, and `crates/storage`.
- Managed Tor policy and probe sources under `crates/network`, plus
  `scripts/network_privacy_harness.py` and its local evidence directory.
- Lockfiles, deterministic SBOM baselines, `cargo audit`/`cargo deny` failures,
  and diagnostic-guard results. Failures are included as evidence, not hidden.
- A written list of non-claims: no anonymity, no traffic-analysis resistance,
  no verified SOCKS5 identity, no safe/clean/malware-free file claim, no whole
  device compromise defense, no external rollback anchor, and no release gate
  approval.

## Reviewer questions to answer

- Can any retry, reconnect, bootstrap failure, restart, config change, or
  transport construction failure downgrade Managed Tor to a direct route?
- Can a routing update promote trust, alter SAS semantics, or fabricate a
  published onion address?
- Can whole-vault or anchor restore be confused with a freshness proof?
- Can partial MLS recovery or stale KeyPackages be treated as complete PCS?
- Can a file format check, integrity hash, or `Unavailable` scan be presented
  as malware scanning or a release decision?
- Can an unsigned artifact or cached SBOM be presented as signed provenance?

## Decision boundary

The packet is a preparation artifact only. It does not authorize a release,
establish an audit result, or convert local tests into external validation.
