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
**747 packages, 3065 relationships**, `Cargo.lock` SHA-256
`832efe9a34611f2f341910866caf874f3ff3063642a5d2590da3b32078fc1fa8`, and
`sbom/root.spdx.json` SHA-256
`db019455c65682957125c4f8f98ff3d74b74211398982a275f24333bd90af18a`; a second
generation was byte-identical. Exact current gates are recorded in
`SECURITY_TESTS.md` section 14; older trees are separated there and in earlier
sections. The fuzz SBOM was not regenerated for the Arti workstream, and no
current CI baseline comparison is claimed.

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
