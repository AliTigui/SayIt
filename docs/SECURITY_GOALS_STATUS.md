# Security and privacy goals: implementation status

Date: 2026-11-30. This is the status of the current uncommitted worktree. It
does not claim that the complete checklist is finished.

| # | Goal | Status | Local work completed | Remaining gate |
|---|---|---|---|---|
| 1 | Complete pairwise transport identities | **Partial** | Distinct relationship-scoped transport keys, separate worker registration, recipient-specific endpoint announcements signed by classical and ML-DSA account keys, encrypted endpoint storage, generation rollback/equivocation rejection, pairwise PQ pin enforcement, and worker shutdown on opt-out or credential rotation/revocation/deletion | Run two live endpoints; restore pairwise workers across restart; provision per-relationship Tor services; prove each contact sees only its own transport identity |
| 2 | Remove global identity leakage from application protocols | **Not complete** | Endpoint bootstrap announcement omits the sender's global PeerId and root proof and binds the offer to one recipient | MLS `BasicCredential`, setup frames, message sender fields, file frames, onion proofs, and trust records still use global contact identity. A versioned MLS/member/receipt/queue migration and pairwise group credential design are required |
| 3 | Implement real onion-service rotation | **Not complete** | Signed rotation records and opt-in multi-service Arti startup/status/demultiplexing groundwork | Pairwise controller does not provision and publish a successor service, distribute an authenticated route update, verify reachability, hold a bounded overlap, and retire the prior service |
| 4 | Add private asynchronous mailboxes | **Not complete** | Existing sender-local ciphertext queue only | Remote delivery while both endpoints are offline needs an operated or peer-hosted mailbox/replica path, capability design, quotas, expiry, retrieval, abuse control, and deployment. No mailbox service exists |
| 5 | Add traffic-analysis resistance | **Not complete** | Existing MLS padding and fresh v4 outer tags | No cover scheduler, batch/fixed-rate transport, mixnet packet format, relay set, or measured reduction in attacker advantage |
| 6 | Complete post-quantum transport authentication | **Partial** | Mandatory ML-DSA admission and opt-in ML-KEM/ML-DSA transport layer exist; pairwise route activation now requires the contact-attested pairwise PQ pin | Classical libp2p PeerId and Noise still anchor transport identity; the pinned PQ transport remains optional for global routes and does not establish PQ authentication on every path |
| 7 | Establish independent assurance | **Not complete** | Local checks, targeted identity/storage tests, existing SBOM baselines and CI gate definitions | Current lockfile has three reported advisories; `cargo deny` could not acquire its advisory DB lock here; fuzzing toolchain/campaign, clean-tree CI, Windows validation, external audit, signing keys/ceremony, and independent reproducible builders are missing |

## Verification performed for the pairwise endpoint changes

- `cargo fmt --all -- --check`, `cargo check --locked --workspace --all-targets`,
  `cargo clippy --locked --workspace --all-targets -- -D warnings`,
  `python3 scripts/check_diagnostics.py`, and `git diff --check` — passed.
- The identity announcement test passed: recipient binding, trust-state gate,
  freshness, classical and ML-DSA signatures, tamper rejection, and absence of
  the sender global PeerId/root secret from the encoded offer.
- The storage test passed: remote-generation rollback and same-generation
  endpoint equivocation are rejected.
- The network shutdown test passed with a queued command: unregister waits for
  queue capacity, joins the dedicated worker, and removes its route policy.
- A loopback socket probe failed with `PermissionError: [Errno 1] Operation not
  permitted`. Controller/network runtime exchange could not be exercised in
  this environment.
- `cargo audit --no-fetch --stale --file Cargo.lock` still reports
  `crypto-bigint 0.5.5`, `libsqlite3-sys 0.38.2`, and `rsa 0.9.10`; no fresh
  advisory fetch was available. `cargo deny` was blocked by the read-only Cargo
  advisory database lock.

The full release and external assurance gates are tracked in
`docs/RELEASE_GAP_REGISTER.md`. The detailed pairwise compatibility rules and
claim boundaries are in `docs/architecture/PHASE2_COMPATIBILITY_MAPPING.md` and
`docs/PSEUDONYMITY_ROADMAP.md`.
