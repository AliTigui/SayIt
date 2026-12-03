# Phase 4 — Pairwise enrollment and downgrade resistance

Status: IMPLEMENTED (partial, uncompiled candidate). Full automatic pairwise provisioning, authenticated migration and cross-contact unlinkability are BLOCKED pending design, infrastructure and validation. No release approval. No new Git commit (source ZIP has no .git).

## Observation and threat model

The previous default `pairwise_routing_enabled: false` made `resolve_pairwise_send` select the Global worker irrespective of stored credentials. No desktop onboarding call site creates/activates a pairwise worker. Simply flipping the bool blocks all application setup without provisioning an endpoint. A route lost on restart or disabled by the switch must not silently disclose global identity through ordinary traffic. This is a local-policy / accidental-downgrade threat, not a proof against active global observation or endpoint collusion.

| Identifier | Current scope | Residual exposure |
|---|---|---|
| Identity root and role keys | Account | SetupEnvelope uses self.identity; trust records and group membership remain root-based |
| Pairwise identity | Random relationship ID and generation, HKDF domain-separated from account root (`identity/src/lib/part_1.rs`) | Root compromise plus derivation context can recover derived keys; no independent root-compromise security |
| Transport PeerId and PQ application pin | Account on global worker; relationship on dedicated worker | Global bootstrap and explicit global dials remain possible |
| Endpoint announcement | Recipient-bound, signed by account application role and PQ key | Recipient knows/verifies account identity; not anonymous onboarding |
| Onion service | Global on ordinary worker; pairwise route binding supported | Caller supplies worker config; no automatic service provisioning or publication verification |
| MLS credentials, group membership, signed setup | Existing logical account | Unrelated recipients comparing stable account credentials can correlate; no contact-level MLS redesign |
| Encrypted local pairwise records | Relationship | Counts, blind indexes and state metadata may leak; rollback of whole vault not addressed |

## Selected incremental design

Existing stored credentials (active, superseded or revoked) mean a contact is enrolled. Default for contacts with no enrollment remains legacy global routing, to avoid breaking existing profiles before provisioning is implemented. The existing boolean now means strict all-contact policy; disabling it does not unenroll or stop workers. Dedicated route activation no longer requires toggling the global flag: it still requires validated credential, signed route and authenticated remote PQ key. Ordinary send and response owner selection use a single policy; if a route is missing or invalid, fail closed. Inbound normal setup, message and file frames are checked against selected transport PeerId before application processing. Explicit verified endpoint-offer bootstrap is exempt so provisioning can occur; that channel still exposes stable global identity. Existing queued global redial is suppressed for enrolled contacts. Manual global dial APIs remain available for bootstrap and are not an anonymity boundary.

State table (intended, not executed against Rust):

| Enrollment | Strict all-contact flag | Worker/route | Ordinary application route |
|---|---|---|---|
| None | false | None | Global (legacy) |
| None | true | None | Reject |
| Stored | either | Missing, stale, revoked, expired, mismatch | Reject |
| Stored | either | Valid registered worker and route | Pairwise |
| Storage error | either | Any | Reject (via validation or lookup) |

Deletion through controller is rejected until a dedicated encrypted enrollment tombstone and credential erasure migration exist. Revocation remains supported. This deliberately changes an existing API and retains sensitive credentials; do not treat retention as secure erasure. Raw storage deletion, older app versions, and vault rollback are outside this guard. Existing contacts who previously created a pairwise record only for experimentation will now fail closed until provisioned. No schema rewrite, automatic trust reset or cryptographic primitive change. Explicit global endpoint announcements remain a separate path; this is not a complete downgrade-resistant wire protocol.

## Rejected alternatives

- Flip global flag on for every profile: breaks all unprovisioned routes.
- Automatically fall back after failure: violates the privacy policy.
- Invent per-contact Arti service identifiers or MLS keys: requires actual Arti key management and a reviewed protocol migration.
- Delete record and treat absence as legacy: loses sticky enrollment on restart.

## Validation and remaining issues

Extended `pairwise_identity_lifecycle_survives_restart_without_changing_trust` to cover legacy routing, enrollment without worker, disabling strict mode, rejecting ordinary global inbound traffic, restart after revocation, and rejection of deletion. Added targeted CI job for existing chat/identity/network/storage pairwise tests. No new Rust test executed. Existing 22 Python tests and diagnostic guard passed; workflow YAML parses; known advisory and graph guards fail as expected. See `security-evidence/phase-4/commands.txt`. No network measurements, migrations on real data or independent review performed.

Required follow-up:
1. Add encrypted enrollment marker with independent credential deletion, atomic state transitions, rollback handling and indexed lookup; current lookup decrypts bounded list (up to 256 records) per legacy policy check, potentially expensive.
2. Build explicit provisioning UX, verified invitation flow, bilateral capability/activation acknowledgements and retry/resume after interruption. Do not enroll automatically until provisioning and recovery are usable.
3. Integrate per-contact Arti service creation/publication, isolated configuration and resource budgets, route restoration and redial. Global listeners/dials are not removed, events still lack request-owner provenance, and requests already queued before enrollment may still transmit. A matching PeerId is not proof of worker provenance.
4. Design a scoped MLS/setup identity protocol with authenticated migration, stable trust verification, group interoperability and recovery; current root-level application credentials remain linkable. Group recipients may learn the social graph by design.
5. Validate with actual compiler, storage, two independent clients and colluding-contact identifier tests; run restart, migration, expiration, revoked/stale pin, wrong worker, queued request and route loss cases. Measure service count, descriptors, CPU, bandwidth and latency. Validate Phase 3 first; all earlier P0 blockers remain.

No claim of general cross-contact unlinkability, automatic onboarding, safe key erasure or completed atomic migration is supported by this candidate.

## R11-02 update (supersedes credential-retention decision above)

V16 introduces a mandatory authenticated enrollment ledger and atomic logical deletion of revoked credentials and route bindings; retired relationship IDs remain blocked. Added explicit managed-Tor restore API and trust/continuity checks. Automatic provisioning, startup restore, directory isolation and full identity unlinkability remain open. See SECURITY_PAIRWISE_REMEDIATION.md. All Rust changes remain uncompiled.
