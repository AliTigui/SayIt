# Request for proposal — independent security assessment

Draft for project owner approval. No auditor has been contacted, retained, paid or selected. No credentials or real user records should be shared in the initial request.

## Objective and scope

Assess the exact P2P Messenger candidate on an identified source commit, release configuration, toolchain and lockfile digest. Evaluate confidentiality, integrity, authentication, anonymity limits, local storage and software supply chain. The baseline contains unresolved P0 issues; quotes may cover design review now and implementation assessment after gate closure. Do not treat prior AI-assisted findings as independent evidence.

Required workstreams: (1) cryptographic protocol composition including Noise/PQ handshake, transcript and key confirmation; (2) PQ primitives/provider integration and draft MLS suite; (3) trust, SAS, identity changes and pairwise routing; (4) MLS membership, epoch, channel, recovery and crash consistency; (5) managed Arti network egress and no-fallback behavior; (6) metadata and traffic analysis using authorized synthetic lab traffic; (7) encrypted vault, migration, backup/duress and local attacker model; (8) dependency/supply-chain/packaging and release authentication; (9) parser, concurrency and resource exhaustion; (10) user-facing security claims and residual risk.

## Qualifications and proposal format

Seek independent applied-cryptography consultancies with Rust and protocol-review expertise, MLS/PQ specialist teams, Tor/anonymity researchers and supply-chain/native application security specialists. A combined team may be appropriate. Require disclosure of upstream/project involvement and financial conflicts; named reviewer expertise, references to relevant public work (when permitted), methodology, workstream allocation, dates, fixed scope or time-and-materials estimate, prerequisites, reporting and retest terms. Project owner selects and authorizes the provider.

## Rules of engagement

Use isolated, authorized lab environments, synthetic profiles, test credentials and approved traffic endpoints. No production users, unapproved Tor network load, public infrastructure probing or actual production signing keys. Establish responsible disclosure, encrypted evidence transfer, data retention/deletion, incident reporting and coordinated publication terms before testing. Document any out-of-scope areas and evidence gaps.

## Deliverables and acceptance

- Signed-off scope, exact source and build identity, environment and threat assumptions.
- Findings with affected versions, severity rationale, reproducible safe test cases, impact, affected boundary, remediation and residual risk. Differentiate exploitable issues from hypotheses and limitations.
- Protocol and key lifecycle review, dependency reachability assessment and actual measurements with raw sanitized evidence where possible.
- Explicit untested claims, review depth, test coverage, limitations and negative results.
- Retest report against a new exact commit after fixes, and a public summary approved by both parties without misleading assurance statements.

No independent audit completion until written report delivered by qualified external team, project owner has reviewed scope, and critical findings are remediated/retested. An audit does not prove absence of vulnerabilities. No high-assurance release while P0 is unresolved or independent validation remains outstanding.
