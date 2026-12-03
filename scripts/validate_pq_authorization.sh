#!/usr/bin/env bash
# Run the local validation matrix without editing dependency lockfiles.
set -u
cd "$(dirname "$0")/.." || exit 1
out="security-evidence/pq-authorization/local-validation-$(date +%Y%m%d-%H%M%S)"
mkdir -p "$out" || exit 1
failed=0
run() {
    local name=$1 code
    shift
    printf '\n== %s ==\n' "$name"
    printf '%q ' "$@" > "$out/$name.log"
    printf '\n' >> "$out/$name.log"
    "$@" >> "$out/$name.log" 2>&1
    code=$?
    printf '%s exit=%s\n' "$name" "$code" | tee -a "$out/results.txt"
    if [ "$code" -ne 0 ]; then
        failed=1
        tail -n 30 "$out/$name.log"
    fi
}
run format cargo fmt --all -- --check
run contact_trust cargo test -p p2p-chat --locked --test contact_trust -- --nocapture
run network cargo test -p p2p-network --locked
run workspace_check cargo check --workspace --all-targets --locked
run workspace_tests cargo test --workspace --all-targets --locked
run clippy cargo clippy --workspace --all-targets --locked -- -D warnings
run audit cargo audit --json
run fuzz_audit cargo audit --file fuzz/Cargo.lock --json
run advisory_floors python3 scripts/check_crypto_advisories.py --output "$out/advisory-floors.json"
run locked_graphs python3 scripts/check_locked_graphs.py --output "$out/locked-graphs.json"
run advisory_paths python3 scripts/trace_advisory_paths.py --output "$out/advisory-paths.json"
run diagnostics python3 scripts/check_diagnostics.py
run python_tests python3 -m unittest discover -s scripts -p 'test_*.py'
run static_baseline python3 scripts/security_baseline.py --check --output "$out/static-baseline.json"
printf '\nEvidence: %s\n' "$out"
exit "$failed"
