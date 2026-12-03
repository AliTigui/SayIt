# Internal review — 2026-12-03

This is an AI-assisted static review of selected boundaries, not an external audit. No CVSS scores or exploitability claims are assigned without evidence. Historical findings remain in SECURITY_FINDINGS.md and RESIDUAL_RISKS.md. Prior phases' logs are inherited evidence, not fresh execution.

| Review item | Source-level result | Next evidence |
|---|---|---|
| Transport composition | Separate Noise and signed ephemeral KEM; version bound in shaped AEAD but not explicit in signed handshake transcript | Independent protocol analysis; mixed version and key confirmation tests |
| Contact verification | Explicit SAS completion and bounded admission nonce tracking present | Wrong pin, restart, replay and trust reset tests |
| Traffic scheduling | Candidate above PQ AEAD; source tests present | Actual Rust and two-client timing capture; congestion and idle teardown |
| Pairwise routes | Enrolled routes enforced; no complete provisioning or root unlinkability | Cross-contact collusion fixture, wrong worker, pending global queues |
| MLS lifecycle | Admin self-update and ACK barrier remain | Non-admin healing, offline state, rollback and erasure analysis |
| Vault | V14/V15 migration after authentication and anchor checks; V15 candidate removes plaintext expiry authority; legacy schema migrations still precede auth | Legacy/crash fixtures; active local tamper and duress policy redesign |
| Dependencies | Existing affected versions and mismatched locks remain | Real resolver, authoritative audit and deny; upstream reachability |
| Release | Test-key manifest evidence; protected signing configuration only | Owner controls and hosted attestation/native signing |
| Fuzzing | SEC-017 checked parser read, corpus, 15 declared targets | Actual Rust test and sanitizer campaigns |
| User-facing claims | Desktop panel incorrectly stated direct QUIC hybrid negotiation; active branch is TCP/Noise + PQ | Corrected text in this phase; compile/UI validation remains pending |

## Open questions, not newly proven vulnerabilities

- The PQ handshake transcript omits an explicit negotiated protocol label and Noise session hash; assess whether the outer negotiation, pinning, signed PeerIds, fresh nonces and v2 record AAD jointly provide the required channel and version binding. Do not infer a working downgrade from omission alone.
- Does the sender-side PQ finish adequately establish peer key possession before application delivery? Review key confirmation semantics and admission ordering.
- The desktop authorship-deniability statement needs a precise adversary and review of transferable evidence, including signed setup/control/file messages. Do not promote it into a general deniability claim.
- Does the user-facing duress and expiry policy match the local active attacker model? The known plaintext expiry is not authenticated before destructive action.

Corrected only the inaccurate QUIC label and README references; no cryptographic primitives, protocol or dependency changes. These questions are scoped as audit work, not accepted risks.
