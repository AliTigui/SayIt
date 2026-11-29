# Security Final Report

- Date: 2026-11-29
- Scope: local, uncommitted worktree based on `HEAD 10d788891560e0eaad85d2dbfcc344a3af3c9c31`. Current source, `docs/TOR_INTEGRATION.md`, and the locally executed gates in `SECURITY_TESTS.md` section 17 are authoritative; older documents that name `522017f`, `34968e4`, `1b17ef7`, `SCHEMA_V5`/`V6`, seven fuzz targets, `ManagedTor` as rejected, no onion service, or old test counts are historical.
- Evidence boundary: local source review, locally executed Rust tests, local static checks, local advisory/SBOM commands, isolated synthetic-network observation, opt-in real Arti bootstrap/onion-publication and two-instance onion reachability probes with syscall-level observation, and official public documentation for Signal/Session comparisons. No CI run, commit, push, PR, review, merge, release, external audit, real-Internet packet capture, two-machine/user trial, visual GUI inspection, Windows ACL execution, signed artifact, build attestation, traffic-correlation test, or production-readiness verification is claimed.

## 1. Executive conclusion

The roadmap phases 0–9 were completed as source-backed engineering work with explicit limits:

- A public-only, persistent trusted-contact workflow now exists with mutual Ed25519/ML-DSA application-signature transcripts, SHA-256 transcript binding, and an out-of-band SAS comparison. A valid proof or certificate never promotes trust by itself.
- Production application frames use v4 random route tags and group-keyed MAC-based route selection, with fail-closed rejection of malformed, wrong-MAC, cross-conversation, and ambiguous routes.
- MLS remains the group encryption layer on the pinned hybrid ciphersuite `0x0051` (`MLS_192_MLKEM768_AES256GCM_SHA384_MLDSA65`). Key refresh is library-owned and bounded: `MessengerController::poll()` performs a throttled key-age check and starts at most one signed Update commit per interval. Peer frames cannot supply refresh timing. This is not full post-compromise security or recovery from continuing compromise; ADR-0021 records the separate recovery design.
- Transport modes are explicit: `ExternalSocks5` is the fail-closed library default, `TorRequired` is an unverified legacy alias, `Direct` is an explicit non-anonymous opt-in, and `ManagedTor` is a real embedded Arti route with a persistent v3 onion service selected by default for fresh GUI installs. No production-grade anonymity claim is made; see ADR-0016 and `docs/TOR_INTEGRATION.md`.
- The encrypted vault has Argon2id, XChaCha20-Poly1305, profile/conversation-bound AAD, HMAC blind indexes, schema-v8 trusted contacts and encrypted onion routing state, Unix parent-chain/database-sidecar symlink rejection, and Windows reparse-point rejection code. Whole-vault-plus-anchor restore, compromised-endpoint access, and locally unverified Windows ACL/reparse behavior remain outside its protection.
- PQ pins are derived only from verified trusted-contact records; changed pins fail closed until explicit re-verification. PQ transport is opt-in and still anchored by classical `PeerId`s; ADR-0022 records that boundary and the missing PQ identity migration.
- The offline queue is local, bounded, ciphertext-only, locally expired, and deleted only after a verified MLS receipt. There is no server mailbox and no delivery while both endpoints are offline.
- Onion rotation is explicit and opt-in. Signed proofs update encrypted contact/local routing state only; activation does not reconfigure Arti, publish a descriptor, change `TorStatus`, promote trust, or alter SAS semantics. Operational Arti publication and automatic rotation are not implemented (ADR-0018).
- File scanning remains fail-closed: `NoScanner` and an empty release allowlist are the defaults, integrity verification is not a scan, and GUI status rows report configuration without claiming a clean result (ADR-0025).
- A Windows ACL facade and Windows CI job were prepared, but Windows DACL and reparse-point behavior cannot be executed on this Linux host.
- Ten workflow fuzz targets exist; root and fuzz SBOMs were regenerated deterministically. `cargo-fuzz`, current advisory/policy passes, signed releases, build provenance, reproducibility evidence, and long fuzz campaigns remain unavailable or failing locally.

No claim of Tor/onion anonymity or production readiness follows from this work. The managed Tor implementation uses real Arti APIs and reports real status values; an opt-in local test observed real bootstrap and onion publication, and a two-instance probe observed mutually authenticated onion reachability with syscall-level observation. Synthetic isolated-network observation passed, but real-Internet packet capture, traffic-correlation testing, two-machine/user trials, and external review were not performed. Tor use remains visible to the ISP/local network, entry guards see the source IP, traffic correlation and stable-onion correlation remain possible, Tor is not end-to-end encryption, and endpoint compromise plus timing/volume analysis remain in scope. No full metadata confidentiality, traffic-analysis resistance, default full post-quantum identity, complete forward secrecy/PCS, legal identity authentication, full rollback protection, external audit, CI success, or production readiness follows either.

## 2. Threat model and decision boundaries

### In scope

- A malicious relay, proxy, discovery source, or peer that supplies malformed frames, stale proofs, wrong-role keys, cross-conversation frames, or ambiguous route tags.
- A local attacker who can read vault files, observe symlink-swapped database paths, restore an old database without a matching anchor, or feed legacy records with hostile expiry values.
- A certificate/proxy/connection event being incorrectly interpreted as contact trust or anonymity.
- A compromised or misconfigured SOCKS5 proxy, an Arti bootstrap/onion-service failure presented as readiness, and UI status labels that overclaim route privacy.
- Dependency/advisory drift and stale SBOM artifacts, operational Arti publication for opt-in onion rotation, automatic rotation, production scanner adapters, and Windows ACL behavior on this Linux host.

### Out of scope or explicitly deferred

- A fully compromised endpoint, OS, memory reader, or coercive user-interface observer.
- Real-Internet DNS/IPv6 leak testing, packet capture, traffic-correlation testing, and maturity/production evaluation of Arti onion services. Opt-in local bootstrap/publication and two-instance onion reachability were observed, but they do not establish these properties or anonymity (ADR-0016).
- Server-side mailbox delivery, mandatory central infrastructure, and malicious mailbox simulations.
- Signed release identity, key rotation, build provenance, reproducible builds, installer verification, and external security review (`docs/RELEASE_SECURITY_GAPS.md`).
- Traffic shaping: batching, randomized scheduling, idle padding, and cover traffic were reviewed and deliberately not implemented (`docs/METADATA_VISIBILITY.md`).

## 3. Implemented controls and remaining limitations

### 3.1 Cryptographic security

**Implemented.** XChaCha20-Poly1305 with fresh nonces in `crates/crypto/src/aead.rs`; bounded Argon2id parameters and 96 MiB/t=4/p=1 defaults in `crates/crypto/src/kdf.rs`; purpose-separated HKDF labels in `crates/crypto/src/subkeys.rs`; role-separated Ed25519 and ML-DSA keys in `crates/identity/src/`; OpenMLS pinned to suite `0x0051` in `crates/groups/src/lib.rs`; v4 HMAC-SHA256 route MAC and fresh random tags in `crates/messaging/src/envelope.rs`.

**Limits.** No custom primitive is claimed, but the application composes RC-stage OpenMLS and a separate PQ transport layer; no external cryptographic review was performed. Fixed-bucket padding coarsens length only. HMAC blind indexes preserve equality/frequency information.

### 3.2 Identity authentication

**Implemented.** `crates/identity/src/trust.rs` stores public-only `TrustedContactRecord`s with `Unverified`, `Verified`, `Changed`, and `Compromised` states. The mutual flow binds peers, nonces, timestamps, offer hash, classical and PQ proofs, and both classical and PQ application signatures. SAS is SHA-256 transcript-derived and displayed as `XXXXX-XXXXX`. Offer structure, freshness, classical/PQ signatures, role-key uniqueness, seed/proof consistency, and unsafe display-name characters are validated strictly; future-dated delegations are rejected. `apply_verified` revalidates proof, root, and PQ pin state. The library defaults to `AllowUnverified`; the desktop opts into `RequireVerified`. Changed SAS/root discontinuity marks `Changed`; revoked state marks `Compromised`; recovery requires an explicit reset workflow.

**Limits.** SAS is a 40-bit human comparison value, not a legal-identity proof. The first verification has no prior root anchor. Verification strings do not contain display names. Trust is never derived from a valid proof, certificate, proxy, relay, or connection. Contact labels are local and may be embedded in an out-of-band contact URI.

### 3.3 Forward secrecy

**Implemented.** MLS epoch-based encryption, member removal, and `self_update_commit` are present. `KeyRefreshPolicy` is bounded to 1 hour–30 days (default 24 hours), persisted locally as `last_key_refresh`, and exposed through `refresh_due_conversations()`/`refresh_due_keys()`. Due refresh excludes non-joined, non-admin, and pending-operation conversations.

**Limits.** `poll()` is the only automatic scheduler and is throttled to one due commit per tick; inbound frames and peer messages do not supply timing. The desktop no longer triggers refresh from its repaint loop. This is scheduling, not a post-compromise-security guarantee. Local plaintext, decrypted memory, and currently available epoch state are not removed by forward secrecy; ADR-0021 remains design-only.

### 3.4 Post-quantum protection

**Implemented.** Production MLS uses ML-KEM-768 and ML-DSA-65 under suite `0x0051`. Mandatory PQ proof admission runs before application events. Optional pinned PQ transport uses ML-DSA-65/ML-KEM-768 with HKDF and framed AEAD, and rejects unpinned, wrong-pin, and classical-only downgrade attempts. `MessengerController::verified_pq_pins()` derives pins only from verified trusted-contact records; unverified/changed/compromised records and missing certified application keys fail closed.

**Limits.** `pq_transport` defaults to `None`. The classical libp2p `PeerId` remains the transport anchor, including in the optional PQ path. QUIC is disabled in PQ transport mode. `pq_auth` is an admission check, not a post-quantum replacement for transport identity. No global PQ claim is made.

### 3.5 IP anonymity

**Implemented.** `TransportPrivacyMode::{Direct, ExternalSocks5, TorRequired, ManagedTor}` separates explicit direct routing, user-supplied external SOCKS5, a legacy unverified alias, and embedded Arti. External proxy mode has no direct listener, no direct fallback, and no QUIC/UDP route; validation requires a proxy address and disables mDNS/AutoNAT/DCUtR. Managed Tor uses pinned `arti-client 0.48.0` without experimental features: nonblocking client creation, real bootstrap events and status, a persistent application-private keystore, an Arti-managed v3 onion service, and only `/onion3/<v3-address>:<port>/p2p/<peer-id>` destinations. Strict validation rejects external proxies, direct TCP/QUIC/DNS/mDNS/Kad/AutoNAT/DCUtR/relay configuration, and startup errors disable networking. Outbound onion binding is verified with an ML-DSA-65 signature over the `HsId`, `PeerId`, nonce, and validity window; reachability never changes contact trust.

**Limits.** The application cannot verify that an external SOCKS5 proxy is Tor. Managed Tor has real Arti status and binding tests; opt-in local tests observed bootstrap, onion publication, and two-instance onion reachability, and synthetic isolated-network cases observed no prohibited direct peer endpoints. No real-Internet DNS/IPv6 leak test, packet capture, traffic-correlation test, or production maturity evaluation was performed. The ISP/local network can see Tor use; entry guards can see the source IP; traffic correlation, stable-onion correlation, endpoint compromise, and timing/volume analysis remain possible. Arti onion services are maturity-limited. Opt-in signed rotation changes encrypted routing state only; it does not publish a replacement descriptor or make a successor route reachable. `ExternalSocks5` may hide a source IP from a direct peer as a policy effect only; proxy operators and network observers still see routing metadata.

### 3.6 Metadata protection

**Implemented.** v4 outer frames contain only protocol/version, a fresh random route tag, a fresh nonce, body length, MLS-protected body bytes, and a group-keyed MAC. Stable sender, conversation, channel, message, and epoch identifiers remain inside MLS-authenticated content. Ambiguous or zero-MAC matches fail closed. Fixed-bucket MLS padding remains.

**Limits.** Direct peers, relays, SOCKS5 operators, and network observers still see timing, direction, volume, connection patterns, coarse body buckets, and transport/proxy addresses. No batching, jitter, idle padding, cover traffic, or traffic-analysis defense is implemented. The detailed observer inventory is in `docs/METADATA_VISIBILITY.md`.

### 3.7 Pseudonymity

**Implemented.** Stable network identities are Ed25519-derived libp2p `PeerId`s; local profile names and trusted-contact labels are encrypted at rest. Verification payloads bind peers and proofs without display names. v4 application frames carry no clear sender name.

**Limits.** `PeerId` is stable and linkable; it is not an anonymous or rotating identity. A display name is a user label, not authenticated identity, and can be shared in a contact URI.

### 3.8 Local storage security

**Implemented.** Schema-v8 `trusted_contacts`, `contact_onion_routes`, and `local_onion_rotation` records are encrypted with profile-bound AAD and indexed by HMAC blind index; authoritative trust state is inside authenticated ciphertext. Vault creation uses Argon2id with bounded import parameters, a random master key, wrapped per-purpose keys, restrictive permissions through the platform ACL facade, and weak-vault rewrap. Password change guards the exact old profile header in one transaction and fails closed with `RollbackDetected` if that header changed; WAL and SHM sidecars are created and restricted. Unix parent-chain/database-sidecar symlink and Windows reparse-point rejection is in `crates/storage/src/lib.rs`. MLS state, attachments, control logs, and routing state have size/count bounds.

**Limits.** Whole-vault restore including the anchor is undetectable locally (ADR-0020). Windows ACL and reparse-point code is covered by a prepared Windows CI job but is not executed on this Linux host. Explicit deletion is not secure erasure on SSD/CoW media. Blind indexes leak equality/frequency. No protection exists against a compromised endpoint, OS, or memory reader.

### 3.9 Offline delivery

**Implemented.** The queue is bounded at 16 envelopes of at most 8 KiB each, stored as ciphertext in the vault, locally expired after 24 hours, and legacy `expires_at = 0` records receive a fresh local expiry on restore. Peer timestamps are never authoritative. Only an MLS-authenticated receipt for the exact peer and message deletes a queued envelope; a transport acknowledgement is insufficient. The controller checks the expected recipient before MLS decryption, and the conversation records one receipt per sender for each outgoing message so a group peer cannot change delivery state with another member's acknowledgement. Retry occurs only after an observed local `Connected` event.

**Limits.** There is no remote mailbox, no server-side store-and-forward, and no delivery if the recipient never returns. `Queued` is not `Delivered`; `SentToPeer` remains unconfirmed. Expiry is local only.

### 3.10 Engineering maturity

**Implemented.** Current-tree formatting, diff hygiene, locked workspace check/clippy, diagnostics, focused network/desktop tests, desktop GUI/native checks, full serialized workspace tests, and deterministic root/fuzz SBOM regeneration were run locally. The security workflow defines diagnostic, synthetic-network observation, Windows ACL, advisory, SBOM, and bounded fuzz jobs, pins `cargo-audit 0.23.0`, `cargo-deny 0.22.1`, and `cargo-fuzz 0.13.2`, and derives its fuzz smoke from all ten declared targets. CI scope limits are recorded in `docs/CI_LIMITATIONS.md`; exact current-tree results are in `SECURITY_TESTS.md` section 17.

**Limits.** `cargo-fuzz` is unavailable locally; no fuzz campaign or corpus evidence is claimed. Current `cargo audit` and `cargo deny` runs fail on known advisories and licenses, and those failures are not suppressed. The workflow fuzz smoke is only 30 seconds per target. No clean-tree CI result is available for this dirty tree. Signed artifacts, build provenance, reproducible builds, key rotation, external review, and production-readiness evidence are absent (ADR-0023/0024).

## 4. Exact local gate evidence

The authoritative, command-by-command record is `SECURITY_TESTS.md` section 17. Summary results from the current worktree:

| Gate | Result |
| --- | --- |
| Formatting and diff hygiene | `cargo fmt --all -- --check` and `git diff --check` pass on the current tree. |
| Workspace check and clippy | `cargo check --locked --workspace --all-targets` and `cargo clippy --locked --workspace --all-targets -- -D warnings` pass. |
| Diagnostics and focused libraries | `python3 scripts/check_diagnostics.py`, focused network, desktop, identity, storage, and chat tests pass, including strict HSID parsing, route-only rotation status, scanner configuration status, and routing-state-only trust preservation. |
| GUI and native features | `p2p-desktop` `gui` and `native` feature check/clippy/builds pass locally; no visual GUI inspection is claimed. |
| Real and synthetic network | Opt-in real Arti bootstrap/onion publication and two-instance onion reachability passed locally; isolated synthetic-network pcap/strace cases passed. No real-Internet pcap or traffic-analysis result is claimed. |
| SBOM baselines | Root and fuzz SPDX baselines regenerate byte-for-byte from the current locked graphs; exact hashes and counts are in section 17. |
| Full workspace aggregate | `cargo test --locked --workspace -- --test-threads=1`; exact counts and log path are in section 17. |
| Not claimed | No clean-tree CI, commit, release, Windows ACL execution, fuzz build/campaign, passing `cargo audit`/`cargo deny`, external review, anonymity, traffic-analysis defense, or production-readiness result. |

A read-only source review after the first Arti aggregate found that IP-less
inbound onion events were dropped by the pre-authentication wrapper. That path
was fixed with a bounded no-observed-IP bucket and two unit tests; the review
also led to the bounded onion-binding deadline, route-aware discovery controls,
and fail-closed data-directory resolution. Later opt-in and two-instance probes
established local bootstrap, publication, and reachability only; they did not
establish anonymity or leak freedom.

These gates demonstrate local build/test/static consistency only. They do not prove runtime anonymity, external interoperability on two machines, absence of all vulnerabilities, or production safety.

## 5. Comparison method

Scores are **evidence-confidence scores for this review**, not absolute product rankings and not a substitute for a source audit of Signal or Session.

- `0`: absent or contradicted by reviewed evidence.
- `1`: minimal, planned, or explicitly deferred.
- `2`: partial implementation with major gaps.
- `3`: substantive implementation with important unverified or unresolved boundaries.
- `4`: strong published architecture/evidence with residual limitations.
- `5`: strong evidence including mature deployment, public specifications, and substantial external/formal review relevant to the category.

For this project, scores are capped by the absence of external review, current CI evidence, production history, and verified anonymity/release claims. Signal and Session were assessed only from official documentation and public specifications listed in section 8; their source trees and deployments were not inspected here. Where official documentation does not support a score, the score is explicitly evidence-limited.

## 6. Category-by-category comparison

| Category | This project | Signal | Session | Basis and boundary |
| --- | ---: | ---: | ---: | --- |
| Cryptographic security | 3/5 | 5/5 | 3/5 | This project uses standard libraries and bounded codecs but has no external review and pins an RC OpenMLS stack. Signal's X3DH/Double Ratchet/PQXDH specifications and published formal analyses support a high evidence score. Session's published protocol uses Signal protocol for 1:1 and sender keys for groups, with V2 in development; no source review here. |
| Identity authentication | 3/5 | 4/5 | 3/5 | This project has mutual SAS and persistent public-only records, but first use is TOFU-like and SAS does not prove personhood. Signal safety numbers require out-of-band comparison and changes must be manually approved; Signal support explicitly says this does not verify identity. Session Account IDs are Ed25519-derived and pseudonymous, with address-based encryption; no human identity proof is established. |
| Forward secrecy | 3/5 | 5/5 | 1/5 | This project has MLS epochs and library-owned, throttled key-age refresh, but not full automatic rotation, external commits, or PCS. Signal's Double Ratchet is explicitly designed for forward secrecy and self-healing. Session's current protocol documentation says V2 plans to re-implement PFS, implying the deployed V1 design does not provide it. |
| Post-quantum protection | 3/5 | 4/5 | 1/5 | This project has PQ MLS suite, mandatory PQ admission, and opt-in pinned transport, but classical `PeerId` anchoring remains. Signal publishes PQXDH. Session V2 plans post-quantum cryptography and is still in development. |
| IP anonymity | 2/5 | 2/5 | 4/5 | This project has embedded Arti managed Tor with real status and binding gates; opt-in local bootstrap/publication, two-instance reachability, and synthetic-network observation passed, but real-Internet leak evidence, packet capture, traffic-correlation measurement, maturity evaluation, and external review are absent. External SOCKS5 remains unverified. Signal's sealed sender reduces what the service learns about senders but is not an onion/anonymity system. Session documents default onion requests specifically to protect IP addresses, while noting the protocol is limited. No real-Internet packet capture was performed for any product. |
| Metadata protection | 2/5 | 3/5 | 4/5 | This project removes stable v4 outer tags and fails closed, but timing/size/volume/peer remain visible and no cover traffic exists. Signal's sealed sender and documented data-minimization reduce service-side metadata, but delivery/contact metadata and phone-number identifiers remain. Session documents minimal metadata and onion routing, but message timestamps, expiry, namespace, recipient Account ID, and swarm routing are visible in the protocol description. |
| Pseudonymity | 3/5 | 2/5 | 5/5 | This project uses stable `PeerId`s and encrypted local labels. Signal accounts are phone-number based. Session explicitly documents Ed25519 Account IDs with no phone/email requirement and new key pairs generated on-device. |
| Local storage security | 3/5 | 3/5 | 2/5 | This project has Argon2id/XChaCha20-Poly1305/AAD/blind indexes/symlink checks but no full-vault rollback or secure erasure guarantee. Signal/Session local storage implementations were not source-reviewed; the evidence-limited score reflects public architectural awareness rather than verified code. Session's local-storage specifics were not established by the reviewed official pages. |
| Offline delivery | 2/5 | 5/5 | 4/5 | This project only retries local ciphertext after reconnect; no server mailbox exists. Signal's Sesame specification defines server mailboxes, prekeys, and asynchronous delivery. Session nodes store messages until expiry in the recipient swarm. |
| Engineering maturity | 3/5 | 5/5 | 3/5 | This project passed local gates and now has committed SBOM baselines, pinned security tools, and a bounded workflow design, but lacks CI confirmation for the dirty tree, external audit, signing, provenance, reproducibility, and fuzz campaigns. Signal has mature public specifications, deployments, and extensive published analysis. Session has public protocol docs and deployment, but V2 is in development and no source audit/release verification was performed here. |

### Interpretation

- This project is strongest relative to the comparison in local-storage controls, explicit trust-state transitions, and honest fail-closed routing.
- It is weakest in verified IP anonymity, complete metadata protection, and release/provenance maturity.
- Signal leads on cryptographic protocol maturity, forward secrecy, and asynchronous delivery evidence.
- Session leads on pseudonymous account architecture and documented onion-routed IP protection, while currently lagging on forward secrecy and post-quantum support according to its own official V2 plans.

## 7. Resolved, partial, and open roadmap status

| Phase | Status | Final source-backed outcome |
| --- | --- | --- |
| 0 — source-first audit | Resolved | Roadmap created after source-first inspection of the dirty worktree at `HEAD 522017f...`. |
| 1 — identity/trust | Resolved with limits | Persistent encrypted trust records, mutual SAS flow, trust policy, GUI wiring, and verified-pin source. |
| 2 — route honesty | Implemented with bounded runtime evidence | Embedded Arti managed Tor with real bootstrap/onion status and strict fail-closed validation; fresh GUI default is managed Tor, library default remains fail-closed `ExternalSocks5`. Opt-in local bootstrap/publication and two-instance reachability passed; no real-Internet leak, packet-capture, maturity, or anonymity proof. |
| 3 — metadata review | Resolved as review | v4 adversarial tests, synthetic isolated-network observation, and observer inventory; no traffic-shaping features added. |
| 4 — key age/refresh | Resolved with limits | Library-owned throttled refresh in `poll()` and persistence; no PCS or compromised-device recovery (ADR-0021). |
| 5 — storage hardening | Resolved with limits | Schema-v8 encrypted rotation state, Unix symlink/parent-chain and sidecar checks, Windows reparse checks and ACL facade prepared; Windows execution and whole-vault rollback remain open. |
| 6 — PQ pins | Resolved with limits | Verified-contact-only pins and fail-closed changed-pin lifecycle; no default full-PQ transport identity or PQ `PeerId` migration (ADR-0022). |
| 7 — offline delivery | Resolved with limits | Local queue expiry and verified-receipt deletion; no mailbox. |
| 8 — supply chain/release | Partial | Ten fuzz targets, deterministic root/fuzz SBOMs; current audit/deny fail, and no signing, provenance, reproducibility, or fuzz campaign (ADR-0024). |
| 9 — full regression | Resolved locally | All available local gates recorded in `SECURITY_TESTS.md` section 17; no CI/external claim. |

## 8. Sources used for external comparison

- Signal, *The Double Ratchet Algorithm*, Revision 4 (2025-11-04): <https://signal.org/docs/specifications/doubleratchet/>
- Signal, *X3DH Key Agreement Protocol*: <https://signal.org/docs/specifications/x3dh/>
- Signal, *PQXDH Key Agreement Protocol*, Revision 3 (2023-05-24, updated 2024-01-23): <https://signal.org/docs/specifications/pqxdh/>
- Signal, *The Sesame Algorithm*: <https://signal.org/docs/specifications/sesame/>
- Signal, *Technology preview: Sealed sender for Signal*: <https://signal.org/blog/sealed-sender/>
- Signal Support, *What is a safety number and why do I see that it changed?*: <https://support.signal.org/hc/en-us/articles/360007060632-What-is-a-safety-number-and-why-do-I-see-that-it-changed>
- Session Docs, *Session Protocol*: <https://docs.getsession.org/session-network/session-protocol>
- Session Docs, *Onion requests and message routing*: <https://docs.getsession.org/session-network/session-protocol/onion-requests-and-message-routing>
- Session Docs, *Account IDs and self managed keys*: <https://docs.getsession.org/session-network/session-protocol/account-ids-and-self-managed-keys>
- Session, *Session Protocol: Technical implementation details*: <https://getsession.org/session-protocol-technical-information>
- Session, *Session Protocol V2: PFS, Post-Quantum and the Future of Private Messaging*: <https://getsession.org/blog/session-protocol-v2>

## 9. Final claim boundary

This report records what the current local source and gates support. It does **not** certify the application. The largest unresolved gaps are verified anonymity, real-Internet packet-level leak evidence, complete traffic-analysis protection, full post-quantum transport identity, external cryptographic review, current CI evidence for this tree, signed release identity, reproducible build provenance, real bridge/PT bootstrap, and two-machine/user validation. Real Arti bootstrap/onion publication and two-instance onion reachability were observed locally with syscall-level evidence, which is narrower than packet-level anonymity verification. No commit, push, pull request, review, merge, release, CI run, or external verification was performed.

## 10. Managed Tor network privacy reassessment (2026-11-29)

A source-first audit and an external observation harness were added after the
original report. The audit found no reachable direct-peer connection path in
Managed Tor mode, and hardened the remaining non-downgrade gaps: direct
transport construction was moved into the explicit Direct branch, worker dials
are revalidated, peer traffic is withheld until Arti bootstrap readiness,
unsupported identity lifecycles and disabled onion services fail closed, an
optional onion continuity pin detects a replaced keystore, and diagnostics are
redacted/bounded. External SOCKS5 wording now explicitly says Tor identity and
anonymity are NOT verified.

The external harness ran the real worker in Linux network namespaces with
synthetic peer/DNS endpoints, `tcpdump`, and `strace`. All six cases passed in
dual-stack, IPv4-only, IPv6-only, and interface-change profiles, and the positive
detector control proved that an intentional direct bind/connect is detected.
Final gates for that historical workstream were `cargo test --workspace`
**475 passed, 0 failed, 1 ignored**; formatting, check, clippy, diagnostic guard,
and all harness profiles passed. Exact commands, evidence paths, and limitations
are in `SECURITY_TESTS.md` section 15; the full audit is in
`docs/NETWORK_PRIVACY_AUDIT.md`. Sections 16 and 17 record the later opt-in real
Arti test, two-instance reachability probe, stable bridge/PT configuration,
library-owned MLS refresh scheduler, CI harness job, and current-tree aggregate.

This improves **IP-leak resistance against direct peer connections**, not
verified anonymity. Tor use remains visible to the ISP/local network, entry
guards can observe the source IP, timing/volume correlation remains possible,
stable onion identities are linkable, and Arti onion services are
maturity-limited. Real Arti bootstrap/onion publication and a two-instance
onion connection were subsequently observed locally (see sections 16–17 of
`SECURITY_TESTS.md`), with syscall-level but not packet-level observation. No
real Internet DNS/IPv6 pcap proof, traffic-correlation test, real bridge/PT
bootstrap, production validation, CI run, commit, or release is claimed.

## 11. Follow-on workstreams (2026-11-29, uncommitted)

Three follow-on items are **design-only** and change no product behavior:

- `docs/DECISIONS/ADR-0018-rotating-onion-identities-design.md` defines the
  rotation, contact-migration, and verification semantics required before any
  rotation can be enabled. Rotation remains disabled and unsupported lifecycles
  fail closed.
- `docs/DECISIONS/ADR-0019-traffic-analysis-defenses-design.md` specifies
  batching, jitter, bounded padding, and a measured cover-traffic design.
  **None are implemented**; no anonymity or traffic-analysis-resistance claim
  is made.
- `docs/DECISIONS/ADR-0020-external-rollback-anchor-design.md` records why
  whole-vault rollback protection requires trusted monotonic state outside the
  vault. No local-only substitute was added.

Implemented follow-on hardening:

- `SECURITY_ARCHITECTURE.md` no longer claims cryptographic erasure from vault
  destruction or rekeying.
- Storage path checks reject Windows reparse points for vault ancestors,
  database sidecars, and attachment blobs, with Unix regression tests. Windows
  behavior still requires Windows CI before it can be relied upon.
- GUI route status and SAS wording separate configured routes, observed Arti
  status, and key-only verification; new model tests reject route/anonymity
  claims in trust rows and Tor-status rows.
- Both SPDX baselines and the stale fuzz lockfile were regenerated offline with
  deterministic verification. `docs/RELEASE_GAP_REGISTER.md` records the
  remaining failures: current `cargo audit` and `cargo deny` advisories/license
  gates, no clean-tree CI, no long fuzz campaign, no signed/reproducible builds,
  and no external review. No policy was weakened to force a green gate.

These additions do not change the anonymity boundary in section 10. No rotation,
cover traffic, traffic-analysis protection, whole-vault rollback protection, CI
success, release, or external verification is claimed.
