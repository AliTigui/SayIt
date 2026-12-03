# Phase 11 — Cross-phase regression review

Date: 2026-12-03. Base: Phase 10 archive (no Git history). Release BLOCKED.

## Cycle P11-01 — Evidence integrity and dependency trace

Observation: Phase 3/4/5 CI jobs used filtered cargo test commands directly. A filter matching no tests can exit successfully. Phase 10 runner rejected total zero passes, but its regex was unanchored, its verdict accepted contradictory FAILED summaries if aggregate failed count was zero, and unknown modes defaulted to success. Timeout killed only the immediate process through subprocess.run. These are validation defects, not demonstrated production protocol vulnerabilities.

SEC-020 (P1): enforce nonzero passing test counts and reject any FAILED summary. The existing runner is now reused for all seven filtered regression invocations, plus the existing MLS suite. CI retains separate logs per gate. Unknown modes raise errors. POSIX timeout kills the launched process group; escaped groups and non-POSIX descendant termination are not guaranteed. Output is captured in a temporary file rather than a pipe, but the final log is read into memory. This is not a sandbox. A nonzero count establishes that some matching tests ran, not that every intended test ran; future CI should compare a reviewed named test inventory and expected counts. Exact test names, compilation and hosted CI remain unverified.

SEC-001/003: added `scripts/trace_advisory_paths.py` to resolve name/version/source dependency references without conflating crypto-bigint generations. Ambiguous or missing references fail. Reverse BFS lists one shortest path per local p2p package; graph contains optional, target-specific and development edges and is not actual compiled feature reachability. Report: `security-evidence/phase-11/advisory-paths.json`. Both graphs have one direct parent and 29 transitive ancestors for affected crypto-bigint, three direct parents and 30 ancestors for affected RSA. Root paths include desktop/chat/network; fuzz paths include fuzz/chat/network. The shortest path via tor-hscrypto -> tor-key-forge complements the earlier tor-keymgr path. No version, lockfile, or cryptographic primitive changed. Need actual cargo tree inverse and feature graphs, upstream compatibility review and compiled regression tests to close P0.

## Cross-phase residual review

- P0: do not regenerate locks by hand, accept advisories, or substitute a version-incompatible dependency override. First get supported toolchain, run locked metadata and audit, inspect actual dependency constraints, remediate and regenerate locks/SBOMs together. Preserve failure evidence.
- Phase 3: uncompiled scheduler; dummy writes can delay flush even with no queued real bytes. Review liveness, cancellation, queue ownership, profile cost, and real Tor behavior before changing scheduling semantics. No network anonymity claim.
- Phase 4: enrollment enforcement remains partial. Automatic route provisioning, recovery and root/MLS linkability remain open.
- Phase 5: explicit offline refresh still retains ACK barrier. Non-admin recovery and rollback/erasure remain unresolved.
- Phase 6: authenticated timestamp binds to blind index, but existing message ciphertext AAD is conversation-scoped, not row-scoped. Cross-row ciphertext substitution within one conversation must be evaluated at the controller/envelope validation boundary before any new format or migration; no end-to-end exploit established. Legacy migration can authenticate historical timestamps without establishing their original integrity; pre-auth plaintext expiry still open. No new storage migration attempted.
- Phase 7: local signature fixtures are not platform credentials or production provenance; freshness and key lifecycle need owner setup.
- Phase 8: harness inventory is not executed coverage. Phase 9: audit not commissioned. Phase 10: live integration and capture incomplete.

## Next work

Stop adding new high-risk protocol features before compilation. Phase 12 should consolidate the canonical progress and reproducibility handoff; Phase 13 must fail release while P0 and mandatory P1 gates are unresolved. Local Python suite is only infrastructure/fixture evidence. No independent audit, live testing or benchmarks claimed. See actual command logs and snapshot inventory.
