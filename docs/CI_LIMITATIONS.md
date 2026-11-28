# CI Gate Scope and Limitations

This document describes what `.github/workflows/security.yml` is designed to
check. It is not a record of a successful CI run. No CI result is claimed for
the current worktree; the workflow has not been executed from this checkout.

## Gates defined in the workflow

- Diagnostic redaction: runs `scripts/check_diagnostics.py`.
- SBOM baselines: regenerates the committed root and fuzz SPDX documents from
  locked Cargo metadata, compares them with `sbom/root.spdx.json` and
  `sbom/fuzz.spdx.json`, and checks a second regeneration byte-for-byte.
- Bounded fuzz smoke: pins `cargo-fuzz 0.13.2`, verifies its reported version,
  derives the target list from `fuzz/Cargo.toml` with
  `scripts/list_fuzz_targets.py`, and runs every declared target for at most
  30 seconds with bounded input size, timeout, and RSS.
- Dependency policy: pins `cargo-audit 0.23.0` and `cargo-deny 0.22.1`, verifies
  their reported versions, and checks both root and fuzz lockfiles.

`scripts/list_fuzz_targets.py` fails closed if any required codec,
trust/contact, or at-rest boundary target is missing or duplicated.

## What these gates do not verify

- No anonymity or Tor claim. A configured SOCKS5 route is not verified Tor, and
  the gates do not test proxy identity, DNS/IPv6 leaks, relay-reservation leaks,
  reachability, timing correlation, unlinkability, or traffic-analysis defense.
- No two-machine, NAT traversal, relay, or packet-capture test.
- No visual GUI inspection, user/manual trial, or platform installer execution.
- No long coverage-guided fuzz campaign, corpus minimization, crash triage, or
  coverage measurement. The workflow runs only short smoke campaigns.
- No compiled-binary SBOM, vendored-source analysis, runtime dependency
  inspection, signed release identity, build attestation, provenance, or
  reproducibility proof.
- No external security audit, code review approval, merge, release, production
  deployment, or operational monitoring.
- No claim that passing these tools establishes forward secrecy, automatic key
  refresh, full post-quantum protection, rollback safety, or a fully
  compromised-endpoint defense.

For local evidence actually executed in the current worktree, see
`SECURITY_TESTS.md` and `SECURITY_FINAL_REPORT.md`. Historical CI and release
results belong to older committed trees and are not evidence for this worktree.
