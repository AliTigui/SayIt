# Software Bill of Materials

P2P Messenger publishes SPDX 2.3 JSON SBOMs generated from the locked Cargo
dependency graphs. The generator is `scripts/generate_sbom.py`; it uses only the
Python standard library and `cargo metadata --locked`.

## Generate locally

From the repository root:

```bash
python3 scripts/generate_sbom.py \
  --manifest-path Cargo.toml \
  --workspace-name root \
  --output sbom/root.spdx.json

python3 scripts/generate_sbom.py \
  --manifest-path fuzz/Cargo.toml \
  --workspace-name fuzz \
  --output sbom/fuzz.spdx.json
```

Both commands run fail-closed self-tests before invoking Cargo. The generated
`sbom/root.spdx.json` and `sbom/fuzz.spdx.json` are committed baselines for the
current lockfiles. Regenerate them whenever `Cargo.lock` or `fuzz/Cargo.lock`
changes; the security workflow compares the committed files byte-for-byte with
fresh output and with a second regeneration.

## Record boundary

Package counts, relationship counts, and `Cargo.lock` SHA-256 digests quoted in
older milestone/security records are historical results where presented as
final. The current uncommitted root graph was regenerated on 2026-11-29 with
**749 packages, 3093 relationships**, `Cargo.lock` SHA-256
`4a026ff03ee01e125111a7a718d75415225cb6809c45b92820bb744007917378`, and
`sbom/root.spdx.json` SHA-256
`37f3d7462bea7875775ecadd39a19e0ce76d98628de841a692afe4908548a2db`. The fuzz
graph has **751 packages, 3069 relationships**, `fuzz/Cargo.lock` SHA-256
`1b30387460af9390632e3e83bc15e99fd9bc9f144d8b0aa0be210b0376537cd0`, and
`sbom/fuzz.spdx.json` SHA-256
`a2d46882d69038b4daf52a3c8a22c8118102f4219f113e042844c2d07a87a5f1`. A second
generation of each was byte-identical. Exact current gates are recorded in
`SECURITY_TESTS.md` section 17; no current CI baseline comparison is claimed.

## What is recorded

Each document contains:

- every package in the corresponding locked Cargo graph;
- package name, version, declared license, crates.io download location where
  applicable, and a cargo package URL;
- workspace-relative manifest locators for local crates;
- `DESCRIBES` relationships from the document to workspace members;
- `DEPENDS_ON` relationships from Cargo's resolved graph;
- the SHA-256 digest of the exact `Cargo.lock` used.

The security workflow checks the committed baselines against fresh generation
and verifies that a second regeneration is byte-for-byte identical. Release
builds copy them into `dist/` as `sbom-root.spdx.json` and
`sbom-fuzz.spdx.json`, so the published `SHA256SUMS` covers them as well.

## Determinism and privacy

The document creation time is fixed to `1970-01-01T00:00:00Z`; it is not a claim
about when the SBOM was generated. The document namespace is derived from the
workspace name and lockfile digest. Absolute checkout paths are normalized to
workspace-relative paths, and the generator rejects a document if an absolute
workspace path or dangling relationship endpoint remains. Deprecated SPDX slash
license separators such as `MIT/Apache-2.0` are normalized to `MIT OR
Apache-2.0`.

## Scope limits

- This is a source/lockfile SBOM, not a binary composition analysis. It does not
  inspect compiled artifacts, statically linked C code, vendored source, or
  runtime-loaded components.
- License strings are copied from Cargo metadata; generated SBOMs do not replace
  `cargo deny` policy enforcement or legal review.
- An SBOM does not sign the release, establish build provenance, provide
  reproducible binaries, or prove that dependencies are free of vulnerabilities.
- The fuzz SBOM describes the fuzz tool workspace and is not part of the native
  application's runtime dependency graph.
