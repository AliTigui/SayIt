# Phase 9 — independent audit readiness

Status: IMPLEMENTED (audit preparation only); SEC-014 REQUIRES_EXTERNAL_VALIDATION. Production release BLOCKED. No independent audit performed, commissioned or paid for.

The audit package supplies source-derived protocol/key lifecycle notes, machine-readable claim mapping, internal review questions, auditor RFP, reproduction plan and snapshot inventory. Existing phase-specific specifications, findings, threat model, residual risk register and evidence remain integral to the package. This is a preparation baseline, not a final complete protocol specification or certified build.

| Deliverable | Location |
|---|---|
| Review scope and external procurement draft | audit/AUDITOR_RFP.md |
| Protocol and key lifecycle map | audit/PROTOCOL_AND_KEYS.md |
| Claim-to-evidence matrix | audit/CLAIM_MATRIX.md, audit/claims.json |
| Internal source review | audit/INTERNAL_REVIEW.md |
| Reproduction instructions | audit/REPRODUCE.md |
| Snapshot integrity and references | audit/SNAPSHOT.json, scripts/audit_inventory.py |
| Existing risks and validation | SECURITY_FINDINGS.md, RESIDUAL_RISKS.md, SECURITY_VALIDATION.md, security-evidence/ |

Claims are categorized by evidence, not scored by feature count. SOURCE_ONLY means candidate observed in code, LOCAL_FIXTURE_ONLY means a limited local test, BLOCKED means required evidence unavailable or gate failing, NOT_ESTABLISHED means no adequate support, REQUIRES_EXTERNAL_VALIDATION means external assessment pending. These evidence classes are distinct from the mission's task-completion states. No claim is independently validated. The snapshot is not an authenticated Git checkout; SHA-256 inventories establish byte identity only. Owner must provide actual commit, external reviewer, authorized infrastructure and production signing credentials.

Phase 9 review confirmed a stale direct-QUIC label in the desktop security panel, corrected to the active classical Noise plus separate pinned PQ transport description. README now points to actual integration test paths and audit materials. Runtime UI compilation is pending. Open protocol review questions are documented without presenting them as demonstrated vulnerabilities.

Before a full implementation audit: resolve P0 dependency and reproducibility issues, compile all accumulated Rust candidates, run targeted and workspace tests, then execute Phase 10 controlled system tests. A design review can begin earlier provided its scope is clearly stated. Retest the exact fixed revision before high-assurance release. No risk is accepted on behalf of the owner.
