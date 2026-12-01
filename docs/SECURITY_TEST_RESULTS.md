# Current security test results

Date: 2026-11-30. Tree: uncommitted work based on
`17f927a46ff3fd75b47cf7e6eabc498a9a89e2dd`. All results below are local-only.
No commit, push, PR, CI run, release, external review, clean-tree evidence, or
production-readiness claim is made.

`SECURITY_TESTS.md` section 17 is the authoritative gate log. This document
summarizes the evidence relevant to the seven-phase pseudonymity roadmap and
states its boundaries.

## Phase 1 core evidence

| Area | Evidence | Result | Boundary |
|---|---|---|---|
| Pairwise derivation | `crates/identity/src/pairwise.rs` tests and `Identity::derive_pairwise` | Distinct pairwise roots, transport `PeerId`s, classical application keys, and PQ application keys across ten relationships; encoded records contain no global root secret, proof, or fingerprint | Cryptographic distinctness in memory/encoding; not observed network unlinkability |
| Tamper/downgrade | Pairwise record and storage tests | Modified state, truncated records, relocation to another peer/relationship, stale generation, and state rollback fail closed | Local record integrity only; no wire downgrade protocol is implemented |
| Encrypted storage | Schema V9 vault tests | Round trip, restart, raw database sentinel scan, 256-record cap, and authenticated state/generation checks pass | Blind-index equality/frequency and whole-vault rollback remain outside this evidence |
| Trust isolation | Controller lifecycle test | Create/rotate/revoke/delete and restart leave `ContactTrustState::Unverified`; SAS, MLS, onion, and transport state are unchanged | Pairwise identities are not an authentication or trust replacement |
| Root rotation | Identity test | A stored pairwise record remains valid after global root rotation | Global root rotation still preserves the same transport `PeerId` |

## Phase 2 groundwork evidence (not Phase 2 implementation)

| Area | Evidence | Result | Boundary |
|---|---|---|---|
| Pairwise key adapter | `crates/network/src/pairwise_transport.rs` tests | An active, signed, unexpired pairwise record imports to a libp2p `Keypair`; relationship and rotation `PeerId`s are distinct from each other, the root, and the contact; imported-key mismatch, revoked, superseded, future-dated, and expired records fail closed; `Debug` is redacted | Crate-private import/validation primitive only. No listener, dial, swarm, Tor service, route, trust, SAS, or MLS behavior is exercised |
| Signed route metadata | `crates/identity/src/pairwise_route.rs` tests | A route binds an Arti-generated nickname/HSID/address to one pairwise `Application` key; wrong credential, tampering/trailing bytes, revoked state, future dates, and global-root exclusion fail closed | Metadata only; no Arti service, descriptor publication, or reachability proof |
| Encrypted route storage | Schema V10 vault tests | Round trip, restart, raw sentinel scan, state/generation tamper and downgrade rejection, 256-record cap, and ambiguous/future strict selection fail closed | The signing key is the stored pairwise credential, not a proven Arti onion key; whole-vault rollback remains outside this evidence |
| Transport-to-logical translation | `p2p_chat::MessengerController` route test | An authenticated pairwise transport peer maps to the logical contact record and active signed route; revoke removes the translation while `ContactTrustState` stays `Unverified` | Continuity helper only; not a new authentication or trust promotion path |
| Request correlation owners | `crates/network/src/lib.rs` unit tests | Owner keys do not collide across relationship and generation; the current global namespace preserves public `MessageRequestId` behavior | Internal worker-key groundwork only; no second swarm or per-relationship worker exists |

Source-only prerequisites and the owner's recorded choices are in
`docs/architecture/PHASE2_COMPATIBILITY_MAPPING.md` §5; that document is a
compatibility/decision record and supplies no Phase 2 implementation or test
evidence.

## Aggregate and gates

`SECURITY_TESTS.md` section 17 is the authoritative log with exact commands.
The current local results are:

| Gate | Result |
| --- | --- |
| Formatting, diff hygiene, workspace `check`/`clippy`, diagnostics | Pass on the current worktree; 89 Rust source files checked. Current commands: `cargo fmt --all -- --check`, `git diff --check`, `cargo check --locked --workspace --all-targets`, `cargo clippy --locked --workspace --all-targets -- -D warnings`, and `python3 scripts/check_diagnostics.py`. Earlier log paths remain historical. |
| Desktop `gui` and `native` check/clippy/build | Pass. No visual GUI or native-dialog execution is claimed. Log `/tmp/opencode/phase1-final-focused.log`. |
| Identity library | 95 passed, 0 failed, 0 ignored, including pairwise derivation, root exclusion, cross-relationship separation, tampering, and rotation/revocation tests. |
| Vault integration | 36 passed, 0 failed, 0 ignored, including schema-V9 pairwise encryption, restart, 256-record cap, and downgrade rejection. |
| Pairwise controller lifecycle | 1 passed, 0 failed, 0 ignored; trust remains `Unverified` and SAS/MLS/onion/transport state is unchanged. |
| Pairwise transport adapter groundwork | 5 passed, 0 failed, 0 ignored; strict validation/import only, no transport path. Log `/tmp/opencode/phase2-groundwork-focused.log`. |
| Identity pairwise-route record | 5 passed, 0 failed, 0 ignored; wrong-credential, tamper, revocation, future-date, and root-exclusion tests. Log `/tmp/opencode/phase2-route-identity-focused.log`. |
| Vault pairwise-route storage and strict selection | 4 passed, 0 failed, 0 ignored across two focused commands; encrypted round trip, restart, raw scan, tamper/downgrade, cap, ambiguity, and future-date tests. Log `/tmp/opencode/phase2-route-storage-focused.log`. |
| Pairwise route translation | 1 passed, 0 failed, 0 ignored; logical contact and trust state remain unchanged. Log `/tmp/opencode/phase2-route-controller-focused.log`. |
| Request owner correlation groundwork | 2 passed, 0 failed, 0 ignored; owner non-collision and unchanged global/public ID behavior. Log `/tmp/opencode/phase2-owner-focused.log`. |
| Tor per-service config validation | 1 passed, 0 failed, 0 ignored; duplicates/invalid pin/bounds fail closed; additional services require explicit `allow_additional_services_groundwork=true`; opt-in validates. Log `/tmp/opencode/phase2-multisvc-net-lib.log`. |
| Tor tagged demux lookup | 1 passed, 0 failed, 0 ignored; unknown and ambiguous service mappings fail closed. Log `/tmp/opencode/phase2-tor-demux-test.log`. |
| Tor per-service status snapshot | 2 passed, 0 failed, 0 ignored; primary mirrors legacy fields; non-primary updates do not mirror legacy fields. Log `/tmp/opencode/phase2-multisvc-net-lib.log`. |
| Network pairwise owner routing | 2 passed, 0 failed, 0 ignored; unregistered pairwise owner fails closed; registered owner routes only to its worker. Log `/tmp/opencode/phase2-impl-net-lib.log`. |
| Locked workspace aggregate | 531 passed, 0 failed, 1 ignored across 28 non-empty suite binaries and 42 total suite result blocks; `EXIT_STATUS=0` on clean rerun. Logs `/tmp/opencode/phase2-impl-workspace-tests-rerun2.log` (clean), prior attempts with isolated-passing chat timeouts `/tmp/opencode/phase2-impl-workspace-tests.log`, `/tmp/opencode/phase2-impl-workspace-tests-rerun.log`, `/tmp/opencode/phase2-rerun-chat.log`, `/tmp/opencode/phase2-rerun-chat2.log`. |
| Root SBOM | 749 packages, 3094 relationships; `Cargo.lock` SHA-256 `4868ea553a049bd9fbb6b58de2a2c74941d4d355162b4b9018bcc484f67e7950`; `sbom/root.spdx.json` SHA-256 `4e2bcc3fb770b0b91405fb2cc8c611f7f57d054b25409c6c1f7ea65575388bda`. Regeneration byte-identical. |
| Fuzz SBOM | 751 packages, 3070 relationships; `fuzz/Cargo.lock` SHA-256 `45a89938eedf4c3c9a264c9b49fbb5a520c639a4f115d023d15acc0be64e4870`; `sbom/fuzz.spdx.json` SHA-256 `bc28d67785168f02698730780622183d4ca8d69b71e27864111b1698f5eeddc1`. Regeneration byte-identical after an offline lock refresh. |
| `cargo audit` | Fail: 3 vulnerabilities and 8 unmaintained warnings. Log `/tmp/opencode/phase1-audit.log`. |
| `cargo deny` | Fail: advisories plus `CC0-1.0` and `BSL-1.0` license policy; bans and sources pass. Log `/tmp/opencode/phase1-deny.log`. |
| Fuzz campaign, clean-tree CI, Windows execution, signing/reproducibility, external review | Not run or unavailable locally. |

All results are local commands on a dirty worktree; they are not clean-tree CI
or external verification. Network observations in section 17 of
`SECURITY_TESTS.md` are explicitly earlier-tree evidence and are not rerun for
Phase 1.

## Pairwise endpoint update on 2026-11-30

The later endpoint-announcement implementation adds the following current
local evidence beyond the historical rows above:

| Area | Evidence | Result | Boundary |
|---|---|---|---|
| Recipient-bound endpoint announcement | `pairwise_route::tests::endpoint_announcement_is_recipient_scoped_and_dual_signed` | **1 passed**; both signatures verify against the already verified contact record; wrong recipient, unverified contact, stale offer, tampering, and global sender PeerId/root-secret leakage are rejected/absent | Identity codec/authentication test only; the controller event exchange was not run |
| Remote endpoint rollback | `p2p-storage --test vault remote_pairwise_endpoint_store_rejects_generation_rollback_and_equivocation` | **1 passed**; lower remote generation and same-generation endpoint substitution are rejected | Storage API test; does not prove the remote offered the endpoint unless the controller verification path is used |
| Pairwise worker shutdown | `p2p-network unregister_pairwise_worker_waits_for_shutdown_and_clears_policy` | **1 passed**; unregister waits for a full queue to drain, sends shutdown, joins the worker, and clears its identity/config | Unit test uses a controlled worker; does not exercise live network connections |
| Workspace compile and lint | `cargo check --locked --workspace --all-targets`; `cargo clippy --locked --workspace --all-targets -- -D warnings` | **PASS**; no warnings | Static checks only |
| Runtime endpoint exchange | Local TCP bind probe | **Unavailable**: socket creation is denied with `PermissionError: [Errno 1] Operation not permitted` | No two-endpoint network behavior is claimed |
| Dependency/release gates | `cargo audit --no-fetch --stale --file Cargo.lock`; `cargo deny --frozen --manifest-path Cargo.toml check` | Audit still reports three vulnerabilities; deny could not acquire the advisory database lock under the read-only Cargo home | No fresh advisory fetch, waiver, CI, external audit, signed release, or reproducible-builder result |

## Non-claims

The evidence above does not establish transport pseudonymity, wire-level
unlinkability, MLS pseudonymity, mailbox delivery, mixnet operation, cover
traffic, node governance, Sybil resistance, traffic-analysis resistance,
anonymity, Arti descriptor publication from rotated state, Windows ACL
behavior, passing advisory/license gates, fuzz-campaign coverage, or
comparative Session scoring. See `docs/PSEUDONYMITY_ROADMAP.md` and
`docs/KNOWN_SECURITY_LIMITATIONS.md`.
