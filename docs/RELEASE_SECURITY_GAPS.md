# Release verification, signing, and provenance gaps

- Date: 2026-11-28
- Scope: local source, lockfiles, workflow files, packaging scripts, and current
  host tool inventory.
- Evidence boundary: local-only. No CI result, release upload, signed artifact,
  build attestation, reproducible-build matrix, external audit, or installer
  run on Windows/macOS is claimed here.

## Current release verification path

`docs/BUILDING.md` and `.github/workflows/build.yml` define the packaging path.
A user with an authenticated copy of the release channel should:

1. Download the release artifacts and the `SHA256SUMS` file from the same
   release.
2. Run `sha256sum -c SHA256SUMS` from the artifact root.
3. For individual platform sidecars, run the corresponding `sha256sum -c`
   command from `dist/` as documented in `docs/BUILDING.md`.
4. Treat the checksums as integrity checks against that release channel only.
   They do not prove developer identity without an authenticated channel or a
   signature.

## What is verified locally

- Root and fuzz SBOMs were regenerated from the current manifests and lockfiles.
  Both deterministic-regeneration checks passed by byte comparison.
- Exact current host values:

  | Artifact | SHA-256 |
  | --- | --- |
  | `Cargo.lock` | `e3d1117924e2183740d309a6f3f6a49ecd31b1c8b61ab01432de1594e15b5a11` |
  | `fuzz/Cargo.lock` | `8857a0034651772d93b2d745f9351ae50d59e5aa5fea0baa53c1221d3757588f` |
  | `sbom/root.spdx.json` | `8180257847b5ddb600ab43cef3879b4943998e0fa08e6b5e77a79dc350707090` |
  | `sbom/fuzz.spdx.json` | `cd22084c2b0a9971d43262d82c10e53702cd5fa37c9ff881ab8d778b7e00c502` |

- `cargo fuzz --version` is unavailable on this host (`error: no such command:
  \`fuzz\``). `cargo-fuzz` builds, coverage instrumentation, corpus growth, and
  a long fuzzing campaign are therefore **not** currently verified.
- Installed local tooling: `cargo-audit 0.23.0`, `cargo-deny 0.22.1`,
  `rustc 1.97.1`, and `cargo 1.97.1`.

## Signing and key rotation gap

Packaging defaults to unsigned artifacts. The macOS script accepts an installed
Developer ID Application identity and the Windows script accepts a locally
installed certificate-store thumbprint, but no signing keys, passwords, or
notarization credentials are stored in this repository and no signed artifact
was produced locally.

There is no repository-controlled release-signing key, no published signing
key fingerprint, no key-rotation record, and no detached-signature verification
instructions. Checksum files are not signatures: a compromised release channel
can replace both the artifact and its checksum. A future release process needs:

- a documented signing key hierarchy and offline key storage;
- an authenticated public key distribution path;
- detached signatures for every artifact and for `SHA256SUMS`;
- a key-rotation and revocation procedure; and
- local verification instructions using the published key, not just checksums.

## Build provenance and reproducibility gap

External workflow actions are pinned to commit SHAs, and builds use committed
lockfiles with `--locked`. That is not provenance. No SLSA attestation, signed
provenance statement, builder identity, source-to-build binding, or
reproducible-build matrix was generated locally.

`docs/BUILDING.md` explicitly does not claim bit-for-bit reproducibility because
timestamps and toolchains can differ. This remains an open gap: independent
rebuilds on at least Linux, macOS, and Windows and a published comparison
method are required before any reproducibility claim.

## Fuzz coverage gap

The current fuzz workspace has ten targets. Three were added for this work:
`fuzz_v4_envelope`, `fuzz_trust_contact`, and `fuzz_vault_db`. The workflow now
runs a bounded 30-second smoke campaign per target on nightly `cargo-fuzz`.
Locally, only `cargo check` and `cargo clippy` for the fuzz workspace were run;
no fuzzing execution or corpus building is claimed. The new vault target feeds
arbitrary bytes into a short-lived SQLite `profile.db` and calls `Vault::unlock`;
it exercises parsing/migration robustness, not a valid-profile KDF campaign.

## Claim boundary

This document records controls and gaps. It does not establish that any future
release is signed, reproducible, attested, externally audited, or safe to
install. No release was created, uploaded, signed, or verified here.
