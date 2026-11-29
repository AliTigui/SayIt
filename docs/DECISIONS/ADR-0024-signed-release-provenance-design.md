# ADR-0024: Signed release provenance (design only)

Status: **design only; no signing keys, OIDC identity, attestation, or verified
reproducible build exists**. Date: 2026-11-29.

## Problem

The current workflow builds packages and plain SHA-256 checksums. Checksums show
that downloaded bytes match a manifest; they do not prove who produced the
bytes, that the source tree was clean, or that an independent builder reproduced
the artifact. No release key, signing ceremony, provenance identity, or
multi-platform rebuild evidence is available locally.

## Required design

1. **Source identity.** Tag from a clean commit whose CI run is green with
   `--locked`, including SBOM comparison and static gates. Record the exact
   commit, tag, toolchain, target triples, lock hashes, and source digest.
2. **Deterministic artifacts where feasible.** Build each platform from the
   same source digest with pinned dependencies. Record environment differences
   that prevent byte equality; do not claim full reproducibility from a single
   builder.
3. **Artifact signing.** Sign each release artifact and the checksum manifest
   with a project-controlled key held outside the CI runner. Separate the
   signing identity from the GitHub token used to upload files. Verify signatures
   from an independent machine before publication.
4. **Provenance.** If OIDC-backed provenance is used, pin the workflow identity,
   require same-repository events, bind the attestation to source digest and
   artifact digests, and document which claims the attestation actually makes.
   Plain workflow logs are not provenance.
5. **Verification instructions.** Publish a short verifier flow: obtain the
   trusted signing key out of band, verify artifact signatures, verify
   `SHA256SUMS` with the signed manifest, compare SBOM/lock hashes, and check
   the attested source digest. Do not ask users to trust a checksum copied from
   the same untrusted channel as the binary.
6. **Key compromise handling.** Define key rotation, revocation, and release
   invalidation. A compromised signing key invalidates the trust of artifacts
   signed after the last known-good key event; checksum consistency is not a
   defense.
7. **Failure behavior.** A build without signature verification or with an
   unexpected identity fails the release gate. No `continue-on-error`, no
   unsigned fallback, and no release on a dirty or untagged tree.

## Evidence required before a claim

- At least one clean-tree CI run for the exact release commit.
- Signed checksum manifest plus signed artifacts, verified independently.
- Multi-platform rebuild comparison or an explicit documented boundary that
  reproducibility was not achieved.
- Recorded signing key fingerprint, ceremony participants, and revocation plan.
- Published verifier instructions and a test that rejects an unsigned or
  wrongly signed artifact.

## Decision

Keep the existing package/checksum workflow as build automation only. Do not
describe any artifact as signed, attested, reproducible, or release-ready. No
release is authorized by this ADR.
