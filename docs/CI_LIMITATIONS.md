# CI Gate Scope and Limitations

This document describes what `.github/workflows/security.yml` is designed to
check. It is not a record of a successful CI run. No CI result is claimed for
the current worktree; the workflow has not been executed from this checkout.

## Gates defined in the workflow

- Diagnostic redaction: runs `scripts/check_diagnostics.py`.
- Windows private ACL and reparse behavior: on `windows-2022`, lints the
  `p2p-platform-acl` facade, verifies that private files and directories have a
  protected DACL with exactly one current-user entry, and runs the storage tests
  that reject Windows reparse points for vault directories and attachment
  blobs. This is a workflow definition only; no Windows CI run is claimed for
  the current worktree.
- SBOM baselines: regenerates the committed root and fuzz SPDX documents from
  locked Cargo metadata, compares them with `sbom/root.spdx.json` and
  `sbom/fuzz.spdx.json`, and checks a second regeneration byte-for-byte.
- Bounded fuzz smoke: pins `cargo-fuzz 0.13.2`, verifies its reported version,
  derives the target list from `fuzz/Cargo.toml` with
  `scripts/list_fuzz_targets.py`, and runs every declared target for at most
  30 seconds with bounded input size, timeout, and RSS.
- Dependency policy: pins `cargo-audit 0.23.0` and `cargo-deny 0.22.1`, verifies
  their reported versions, and checks both root and fuzz lockfiles.
- Isolated direct-leak observation (`network-privacy-observation` job): on
  `ubuntu-24.04`, installs `iproute2`, `tcpdump` and `strace`, preflights
  `sudo unshare -Urmn true`, builds `managed_tor_privacy_probe` with `--locked`,
  and runs `scripts/network_privacy_harness.py` in the `dual` profile with all
  six cases. The job requires the harness's positive detector control to pass;
  it fails with no `continue-on-error` and no `--skip-self-test`. It is restricted
  to same-repository events so checkout-controlled code is not executed with
  `sudo` for fork PRs. Pcap evidence is uploaded as an artifact.

`scripts/list_fuzz_targets.py` fails closed if any required codec,
trust/contact, or at-rest boundary target is missing or duplicated.

## What these gates do not verify

- No anonymity or Tor claim. A configured SOCKS5 route is not verified Tor, and
  the gates do not test proxy identity, real-Internet DNS/IPv6 leaks,
  relay-reservation leaks, reachability, timing correlation, unlinkability, or
  traffic-analysis defense.
- No real Tor bootstrap or onion publication test, no two-instance/onion
  reachability test, no NAT traversal test, and no real-Internet packet capture.
  The `network-privacy-observation` job captures packets only inside an isolated
  synthetic network namespace with synthetic peer and DNS endpoints; it proves
  absence of prohibited direct-peer endpoints in those cases, not anonymity or
  real Tor behavior. GitHub-hosted runner kernel/user-namespace availability can
  make this job environment-sensitive; it is evidence, not a security property.
- No visual GUI inspection, user/manual trial, or platform installer execution.
  Windows ACL behavior is compiled and exercised only by the Windows job; the
  Linux host cannot validate Windows DACLs or reparse points.
- No long coverage-guided fuzz campaign, corpus minimization, crash triage, or
  coverage measurement. The workflow runs only short smoke campaigns.
- No compiled-binary SBOM, vendored-source analysis, runtime dependency
  inspection, signed release identity, build attestation, provenance, or
  reproducibility proof.
- No external security audit, code review approval, merge, release, production
  deployment, or operational monitoring.
- No claim that passing these tools establishes complete forward secrecy or
  post-compromise security, full post-quantum protection, rollback safety, or a
  fully compromised-endpoint defense. The library-owned, throttled MLS age check
  is exercised by unit tests, not by these CI gates.

For local evidence actually executed in the current worktree, see
`SECURITY_TESTS.md` and `SECURITY_FINAL_REPORT.md`. Historical CI and release
results belong to older committed trees and are not evidence for this worktree.
