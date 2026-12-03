#!/usr/bin/env bash
# Explicit opt-in: resolve fuzz against the current root lock and regenerate
# both SBOMs with Cargo metadata. Never suppress a security advisory.
set -euo pipefail
cd "$(dirname "$0")/.."
if [[ ${1:-} != --apply ]]; then
    echo 'Usage: bash scripts/reconcile_fuzz_graph.sh --apply (changes fuzz/Cargo.lock and SBOMs; creates backups)'
    exit 2
fi
command -v cargo >/dev/null || { echo 'Cargo is required'; exit 127; }
out="security-evidence/fuzz-graph-reconciliation/$(date +%Y%m%d-%H%M%S)"
mkdir -p "$out"
cp Cargo.lock "$out/root.lock.before"
cp fuzz/Cargo.lock "$out/fuzz.lock.before"
cp sbom/root.spdx.json "$out/root.spdx.before.json"
cp sbom/fuzz.spdx.json "$out/fuzz.spdx.before.json"
committed=0
trap 'if [[ $committed == 0 ]]; then cp "$out/root.lock.before" Cargo.lock; cp "$out/fuzz.lock.before" fuzz/Cargo.lock; cp "$out/root.spdx.before.json" sbom/root.spdx.json; cp "$out/fuzz.spdx.before.json" sbom/fuzz.spdx.json; echo "Resolution/graph validation failed: restored previous fuzz lock and SBOMs; see $out"; fi' EXIT
# Seed with the already-resolved root versions; Cargo removes irrelevant
# packages and resolves the additional fuzz-only packages. No hand-edited graph.
cp Cargo.lock fuzz/Cargo.lock
cargo metadata --manifest-path fuzz/Cargo.toml --format-version 1 > "$out/fuzz-metadata.json" 2> "$out/resolution.log"
cargo metadata --locked --manifest-path fuzz/Cargo.toml --format-version 1 > /dev/null
cmp Cargo.lock "$out/root.lock.before"
python3 scripts/generate_sbom.py --manifest-path Cargo.toml --workspace-name root --output sbom/root.spdx.json
python3 scripts/generate_sbom.py --manifest-path fuzz/Cargo.toml --workspace-name fuzz --output sbom/fuzz.spdx.json
python3 scripts/check_locked_graphs.py --output "$out/locked-graphs.json"
python3 scripts/security_baseline.py --check --output "$out/static-baseline.json"
committed=1
# Report security failures separately, retaining the valid reconciled graph.
failed=0
cargo audit --json > "$out/root-audit.json" 2> "$out/root-audit.stderr" || failed=1
cargo audit --file fuzz/Cargo.lock --json > "$out/fuzz-audit.json" 2> "$out/fuzz-audit.stderr" || failed=1
python3 scripts/check_crypto_advisories.py --output "$out/advisory-floors.json" || failed=1
python3 scripts/trace_advisory_paths.py --output "$out/advisory-paths.json" || failed=1
printf 'Evidence: %s\n' "$out"
exit "$failed"
