# Security Implementation Roadmap

> Evidence boundary (2026-11-29): the original roadmap was written after a
> source-first audit at `HEAD 522017f52bb0ce69e9f2b10fc1f208492fcd5570`; the
> current uncommitted worktree is based on
> `HEAD 10d788891560e0eaad85d2dbfcc344a3af3c9c31` and adds embedded Arti
> `0.48.0` managed Tor. Historical documentation refers to older trees,
> defaults, and rejected-ManagedTor statements; the current source,
> `docs/TOR_INTEGRATION.md`, and `SECURITY_TESTS.md` section 17 are authoritative.
> Everything below is local engineering evidence, not CI, release, external
> audit, real-network Tor bootstrap, two-machine onion, packet-capture, or
> production-readiness evidence.

## 1. Evidence policy

A security property is recorded as implemented only when all of the following
hold:

1. The exact source file and API are identified.
2. The property is enforced in code, not only in documentation or a UI label.
3. An adversarial or regression test is added and actually run locally.
4. The relevant targeted gate and the final workspace/GUI gates pass with
   recorded counts.
5. The claim boundary says what remains unverified.

Documentation is never treated as proof. A successful connection to a fake
SOCKS5 server is not proof of Tor. A valid proof or certificate is not proof of
a human contact. A passed unit test is not an external audit.

## 2. Existing protections verified in current source

| Area | Current protection | Representative source |
|---|---|---|
| Message encryption | Pinned OpenMLS suite `MLS_192_MLKEM768_AES256GCM_SHA384_MLDSA65` (`0x0051`); parent and derived channel groups; MLS leaf credentials bound to certified PQ `Mls` keys | `crates/groups/src/lib.rs`, `crates/chat/src/controller.rs` |
| Application wire | Production v4 `P2P4` envelope with fresh random route tag and nonce, exporter-wrapped MLS ciphertext, group-keyed exporter MAC; v1–v3 rejected in production | `crates/messaging/src/envelope.rs`, `crates/chat/src/controller.rs` |
| Setup/file authentication | Signed PQ v5 setup over `/p2p-messenger/mls-setup/2` and signed PQ v3 file frames, with self-contained `PqIdentityProof`, role signatures, suite `0x0051`, transaction/peer binding, legacy versions adversarial-only | `crates/chat/src/setup.rs`, `crates/files/src/frame.rs`, `crates/identity/src/pq.rs` |
| Identity primitives | Independent classical and ML-DSA-65 roles, certificates with expiry/revocation, authenticated root rotation, PeerId binding, bounded identity export, redacted `Debug` | `crates/identity/src/{lib.rs,bundle.rs,certificate.rs,pq.rs,rotation.rs,envelope.rs}` |
| Transport | Library `ExternalSocks5` is the fail-closed default: user-supplied SOCKS5 proxy required, no direct listener, no direct fallback, no QUIC in that mode; legacy `TorRequired` keeps that unverified behavior; fresh GUI installs select real embedded Arti `ManagedTor` with an application-private v3 onion service; direct mode is explicit opt-in and labelled non-anonymous; relay-only policy is separate | `crates/network/src/{privacy.rs,socks5.rs,lib.rs,tor/mod.rs,tor/runtime.rs,tor/transport.rs,onion_binding.rs}` |
| PQ transport | Optional `/p2p-messenger/noise-pq/1` layered ML-DSA-65 pin check plus authenticated ML-KEM-768 exchange and sequence-bound AEAD framing; disabled by default and not a PQ PeerId | `crates/network/src/pq_transport.rs`, `crates/network/src/pq_auth.rs` |
| Storage | Argon2id-wrapped random master key (new vault defaults 96 MiB/t=4/p=1, weak-vault rewrap), HKDF subkeys, XChaCha20-Poly1305 records, HMAC blind indexes, schema v4 control digest log and vault-local anchor, schema v5/v6 encrypted MLS state, schema-v8 encrypted trusted contacts and onion routing state, restricted permissions through `p2p-platform-acl` plus Unix/Windows reparse rejection | `crates/storage/src/{lib.rs,control_log.rs,mls_state.rs,mls_provider.rs}`, `crates/platform-acl/`, `crates/crypto/src/subkeys.rs` |
| Resource controls | Bounded codecs, pending-socket caps, per-IP pre-auth admission, aggregate and per-protocol request budgets, rate-limiter cleanup, offline queue cap 16, file transfer inactivity deadline | `crates/network/src/lib.rs`, `crates/chat/src/controller.rs`, `crates/files/src/transfer.rs` |
| Supply-chain basics | Locked builds, pinned dependencies, local audit/deny, fuzz targets, deterministic SBOM generator, SHA-pinned workflow actions, diagnostic redaction guard | `Cargo.lock`, `fuzz/`, `deny.toml`, `.github/workflows/`, `scripts/check_diagnostics.py`, `scripts/generate_sbom.py` |

None of these facts establishes anonymity, full metadata confidentiality,
global post-quantum transport protection, full-vault rollback resistance,
compromised-endpoint protection, or production readiness.

### Current implementation status (2026-11-29)

| Phase | Status | Source-backed result |
| --- | --- | --- |
| 0 — source-first audit | Implemented | This roadmap was created after source-first inspection of an earlier dirty tree at `HEAD 522017f52bb0ce69e9f2b10fc1f208492fcd5570`; current work is based on `HEAD 10d788891560e0eaad85d2dbfcc344a3af3c9c31`. Stale documentation is explicitly superseded by current source. |
| 1 — contact identity and trust | Implemented with claim limits | `crates/identity/src/trust.rs`, schema-v8 encrypted `trusted_contacts`, controller trust policy/verification APIs, and GUI trust actions. Rotation routing state is stored separately and never promotes trust or changes SAS. Exact current counts are in `SECURITY_TESTS.md` section 17. |
| 2 — route honesty | Implemented with bounded runtime evidence | Embedded Arti `ManagedTor` uses real status/onion APIs with strict validation and an ML-DSA-65 binding gate; fresh GUI installs select it. Library default remains fail-closed `ExternalSocks5` and legacy `TorRequired` is unverified. Opt-in local bootstrap/publication, two-instance reachability, and isolated synthetic-network observation passed; real-Internet leak, packet-capture, and anonymity evidence is absent. See ADR-0016/0017. |
| 3 — metadata review | Implemented as a bounded review | v4 malformed-header, wrong-MAC, cross-conversation, and ambiguous-route tests were added and passed; `docs/METADATA_VISIBILITY.md` records observer-by-observer visibility. Synthetic isolated-network observation was added. Batching, jitter, idle padding, and cover traffic were reviewed and not introduced (ADR-0019). |
| 4 — key age/refresh | Implemented with limits | `MessengerController::poll()` owns a monotonic throttle and starts at most one due signed Update commit per tick; peer frames do not supply timing. This is scheduling, not post-compromise security; ADR-0021 remains design-only. |
| 5 — local storage hardening | Implemented with limits | Schema-v8 encrypted routing state, Unix parent-chain/database-sidecar symlink rejection, Windows reparse-point rejection code, and a Windows ACL facade with prepared CI. Windows behavior is not executed locally; whole-vault rollback remains open (ADR-0020). |
| 6 — PQ pins | Implemented with fail-closed lifecycle | Pins come only from verified trusted-contact records; changed pins require explicit re-verification. Identity changed-pin and chat pin tests passed. |
| 7 — offline delivery | Implemented without a mailbox | Local 24-hour expiry, fresh local expiry for legacy records, bounded queue, and verified-receipt deletion. Offline helper tests passed; chat offline integration **2 passed, 0 failed**. No central mailbox or server trust was introduced. |
| 8 — supply chain/release | Implemented with documented gaps | Ten fuzz targets are declared and boundary coverage is checked by `scripts/list_fuzz_targets.py`; workflow pins `cargo-fuzz 0.13.2`, `cargo-audit 0.23.0`, and `cargo-deny 0.22.1`; committed root/fuzz SBOM baselines are compared with fresh generation. `cargo-fuzz`, signing keys, build provenance, reproducible builds, long coverage-guided campaigns, and CI execution remain unavailable locally. |
| 9 — full regression | Resolved locally | Current-tree formatting, `git diff --check`, locked workspace check/clippy, diagnostics, focused network/desktop/identity/storage/chat tests, GUI/native feature checks, deterministic root/fuzz SBOM regeneration, and the final serialized `cargo test --locked --workspace -- --test-threads=1` all passed locally. Exact counts, hashes, and boundaries are in `SECURITY_TESTS.md` section 17; older 466/0 and 442/0 evidence is historical. No clean-tree CI, fuzz, passing audit/deny, Windows ACL execution, external, or production evidence is claimed. |

## 3. Original weakness analysis and implementation plan (historical baseline)

The status table in section 2 records what is implemented now. The baseline
weaknesses and planned changes below are retained for provenance; where a gap is
still open, the current status table and `SECURITY_LIMITATIONS.md` state it.

### Phase 1 — Contact identity verification and trust anchors (Critical)

**Baseline weakness (historical).** `ContactPayload` carries only a PeerId, transport public
key, and optional display name. The GUI never imports it or displays a peer
fingerprint for comparison. `IdentityProof` and `PqIdentityProof` validate a
self-contained certificate chain against a PeerId but are not anchored in a
persistent, locally trusted contact record. `PqTransportConfig.application_keys`
is the only local pin mechanism and is opt-in, configuration-only, and not
persisted. A valid proof therefore authenticates key possession, not the human
contact expected by the user.

**Relevant files.** `crates/identity/src/contact.rs`, `crates/identity/src/lib.rs`,
`crates/identity/src/pq.rs`, `crates/identity/src/proof.rs`,
`crates/identity/src/fingerprint.rs`, `crates/storage/src/lib.rs`,
`crates/chat/src/controller.rs`, `apps/desktop/src/{app.rs,model.rs}`.

**Required changes.**

1. Add a public-only trusted-contact record with versioned fields: trusted root
   key, current transport identity and PeerId binding, classical and PQ role
   keys, certificate/proof bytes, verified fingerprint, root-rotation history,
   local verification time, last validated identity state, revocation state,
   trust state, and history-preserving revocation/removal semantics. Private
   keys must never enter this record.
2. Add an authenticated, bounded, encrypted vault table for these records. Use
   explicit AAD and blind indexes; fail closed on malformed, oversized, or
   duplicate records. Enforce a low record cap.
3. Add a mutual verification workflow using fresh nonces, both parties'
   PeerIds/keys, an explicit protocol context, existing role signatures, and a
   short authentication string derived from the transcript. Replay, stale
   challenges, wrong-peer bindings, and mismatched SAS must fail.
4. Wire trusted/untrusted/changed/compromised states into the controller and
   GUI. Importing a legacy v1 contact URI must produce an unverified state.
   A connection or discovery event must never promote trust.
5. On identity change, validate the signed rotation chain against the stored
   trusted root. Unexplained substitution must require re-verification and
   must not silently replace the old record.

**Dependencies.** Storage schema migration must precede controller/GUI wiring.
The verification transcript must use existing identity proof helpers rather
than introduce a new cryptographic primitive. Controller trust checks depend
on both the storage API and identity verification types.

**Verification.** Identity unit tests for record encoding, root continuity,
invalid rotation, expiry, revocation, nonce replay, wrong transcript and SAS
mismatch; storage tests for encryption at rest, blind indexes, corruption,
bounds, and restart; controller tests for substitution detection; GUI tests for
the four trust states. No trust claim is external or multi-machine.

**Non-guarantees.** No distributed revocation service, no proof that a human is
the real-world person expected, no automatic trust from network connectivity,
no anonymous identity, and no PQ transport identity merely because a contact
record contains a PQ proof.

### Phase 2 — Managed Tor and onion-service architecture (source-implemented; runtime unverified)

**Implemented (2026-11-29).** `ManagedTor` is a real embedded Arti `0.48.0`
runtime. `crates/network/src/tor/runtime.rs` creates an unbootstrapped
`TorClient`, drives real `bootstrap_events()`, publishes a persistent v3 onion
service through upstream `launch_onion_service`, and derives status from
`bootstrap_status()` and onion-service status events. Shutdown aborts tasks and
drops Arti handles; no experimental stop API is used. There is no installed Tor
daemon, Tor Browser, SOCKS5 proxy, external service, manual circuit, or
environment override in managed mode.

**Strict boundary.** `validate_config` rejects an external proxy, mDNS,
Kademlia, AutoNAT, DCUtR, relay client/server mode, configured relays, and
`DialPolicy::RelayOnly`. Only
`/onion3/<56-char-v3-address>:<port>/p2p/<peer-id>` is accepted. Startup errors
surface to the GUI and leave networking disabled. Inbound service streams and
outbound Arti streams both use the same Noise/PQ, Yamux, request-response, and
mandatory ML-DSA-65 admission stack. A signed `OnionBindingProof` binds the raw
`HsId`, `PeerId`, nonce, and validity window to the verified PQ identity; it
never promotes contact trust. The legacy `Unverified`, `Verified`, `Changed`,
and `Compromised` states are unchanged.

**Relevant files.** `crates/network/src/{privacy.rs,lib.rs,onion_binding.rs}`,
`crates/network/src/tor/{address.rs,runtime.rs,transport.rs,mod.rs}`,
`crates/identity/src/onion.rs`, `apps/desktop/src/{app.rs,model.rs}`,
`Cargo.toml`, `Cargo.lock`, `docs/DECISIONS/ADR-0016-upstream-arti-managed-tor-onion-services.md`,
and `docs/TOR_INTEGRATION.md`.

**Dependencies.** Pinned `arti-client`, `tor-hsservice`, `tor-hscrypto`,
`tor-rtcompat`, `tor-cell`, `tor-config`, `fs-mistrust`, and `safelog` come from
the Arti 0.48.0 release. Experimental API/config features are excluded.
`rusqlite` is pinned to `=0.40.0` to satisfy `tor-dirmgr 0.48.0` and avoid two
`libsqlite3-sys` copies linking SQLite. See `docs/DEPENDENCIES.md`.

**Verification.** Focused network, desktop, identity, storage, and chat tests,
locked workspace check/clippy, diagnostics, GUI/native checks, the synthetic
harness, opt-in real-network probes, and the full local workspace aggregate were
run; exact commands and counts are in section 17. The opt-in real-network test
passed separately and stays ignored by the normal suite. Real-Internet DNS/IPv6
leak, packet-capture, traffic-correlation, and two-machine tests remain required
before any anonymity claim.

**Non-guarantees.** The GUI now distinguishes real Arti status from verified
anonymity. Tor use is visible to the ISP/local network, entry guards see the
source IP, traffic correlation and stable-onion correlation remain possible,
Tor is not end-to-end encryption, and endpoint compromise plus timing/volume
analysis remain in scope. Arti onion services are maturity-limited; this is not
production-grade anonymity. Relay-only still exposes the source IP to the
relay, and direct/external SOCKS5 remain non-anonymous configurations.

### Phase 3 — Metadata and traffic-analysis reduction (High)

**Baseline weakness (historical).** v4 random tags remove link-by-tag but not timing,
direction, volume, connection patterns, or coarse outer-size observation.

**Relevant files.** `crates/messaging/src/envelope.rs`,
`crates/groups/src/lib.rs`, `crates/chat/src/controller.rs`,
`crates/network/src/lib.rs`.

**Required changes.** Evaluate optional batching, randomized scheduling, idle
padding, and configurable cover traffic without introducing traffic by
default. Review stable identifiers exposed outside encrypted MLS payloads.
Add adversarial tests for cross-conversation correlation, replayed frames,
route-tag collisions, malformed headers, invalid MACs, and wrong-group
selection. Document visibility separately for connected peers, relays, SOCKS5
operators, Tor guards, network observers, and ISPs.

**Dependencies.** Depends on v4 envelope stability and Phase 2 route honesty;
must not weaken MLS authentication.

**Verification.** Wire-level tests, bounded scheduler tests, and explicit
metadata-inventory documentation. No claim of complete metadata confidentiality.

### Phase 4 — Forward secrecy and post-compromise recovery (High)

**Baseline weakness (historical).** `self_update_commit` exists, and MLS epoch validation is
strict, but key refresh is manual/admin-driven. There is no automatic rotation
policy, compromise-recovery workflow, concurrent-commit policy, or verified
post-compromise-security claim.

**Relevant files.** `crates/groups/src/lib.rs`, `crates/chat/src/controller.rs`,
`crates/storage/src/{mls_state.rs,mls_provider.rs}`.

**Required changes.** Define a configurable maximum key age and safe refresh
points; handle simultaneous updates and pending commits; define removal/rejoin
and restart recovery; ensure fresh entropy and bounded persisted state.

**Dependencies.** Requires reliable encrypted MLS state restore and controller
state guards. Trusted-contact compromise states from Phase 1 should trigger
re-verification, not silently refresh membership.

**Verification.** Long-running epoch tests, restart during pending commits,
concurrent membership changes, malformed update rejection, rollback attempts,
offline member handling. No PCS claim without the full lifecycle test.

### Phase 5 — Storage and endpoint hardening (High)

**Baseline weakness (historical).** Windows ACLs and reparse-point protection are absent;
Unix parent-chain symlink protection for the vault is incomplete; private-key
copies and temporary buffer lifetimes need review; encrypted backup/restore is
not implemented; full-vault rollback including the local anchor is undetectable.

**Relevant files.** `crates/storage/src/{lib.rs,control_log.rs}`,
`crates/crypto/src/subkeys.rs`, `crates/identity/src/{lib.rs,envelope.rs}`,
`crates/files/src/transfer.rs`.

**Required changes.** Add platform-specific secure file creation/ACLs and
ancestor checks; reduce key cloning and verify zeroization behavior; define a
versioned authenticated backup format with atomic restore; investigate an
optional user-controlled external rollback anchor.

**Dependencies.** Backup format depends on schema versioning and authenticated
AAD. External anchor, if any, must be outside the replaceable vault directory.

**Verification.** Unix/Windows-specific tests where the host supports them,
corruption/truncation/rollback tests, interrupted-restore tests, and diagnostic
secret scans. No claim of protection from a fully compromised OS.

### Phase 6 — Post-quantum completeness and dependency stability (High)

**Baseline weakness (historical).** MLS KEM/signatures, setup/file signatures, direct QUIC
hybrid KEX, and the opt-in PQ transport are PQ-backed, but libp2p PeerId/TLS
and TCP/SOCKS5 Noise authentication remain classical. Pins are not persisted
or user-verified. OpenMLS is pinned to a release candidate.

**Relevant files.** `crates/network/src/{pq_auth.rs,pq_transport.rs,lib.rs}`,
`crates/identity/src/pq.rs`, `Cargo.toml`, `Cargo.lock`.

**Required changes.** Complete pin lifecycle tied to trusted contacts from
Phase 1; investigate stable OpenMLS support for ciphersuite `0x0051`; avoid
silent downgrade and custom primitives; preserve the working locked stack if
no compatible stable release exists.

**Verification.** Pin persistence/rotation tests, downgrade rejection, and
dependency compatibility checks. No global post-quantum claim without a PQ
transport identity replacement supported upstream.

### Phase 7 — Offline delivery improvements (Medium)

**Baseline weakness (historical).** The offline queue is ciphertext-only, bounded at 16, and
encrypted in the vault, but there is no optional authenticated mailbox,
expiration, malicious-operator resistance, or delivery-receipt deletion flow.

**Relevant files.** `crates/chat/src/controller.rs`, `crates/storage/src/lib.rs`,
`crates/network/src/lib.rs`.

**Required changes.** If implemented, keep it optional and separate: servers
store only opaque authenticated ciphertext, never keys; add bounds, expiry,
replay protection, and explicit deletion after verified receipts. No mandatory
central infrastructure.

**Verification.** Malicious mailbox simulations, oversized/expired/replayed
ciphertext rejection, and receipt-driven deletion tests.

### Phase 8 — Supply-chain and release security (High)

**Current status.** Local audit/deny, ten fuzz targets, committed deterministic
SBOM baselines, SHA-pinned actions, and pinned security-tool versions exist. The
workflow verifies tool versions, compares committed SBOMs with regenerated
output, and derives its smoke loop from every declared fuzz target. No signed
artifacts, build provenance, reproducible-build evaluation, long
coverage-guided fuzz campaign, or current fuzz build on this host exists.

**Relevant files.** `.github/workflows/security.yml`, `deny.toml`, `fuzz/`,
`sbom/`, `scripts/generate_sbom.py`, `scripts/list_fuzz_targets.py`,
`docs/CI_LIMITATIONS.md`, `docs/SBOM.md`, `packaging/`.

**Remaining work.** Keep SBOM baselines synchronized with lockfile changes,
run the pinned workflow in CI, expand fuzz corpora and campaign duration, add
signed release identity/key rotation, build attestation, reproducibility
evidence, and release-verification instructions.

**Verification.** Exact local command results and unavailable tools are
recorded in `SECURITY_TESTS.md`; workflow scope limits are in
`docs/CI_LIMITATIONS.md`. No CI, release, or external campaign claim is made
from local files.

### Phase 9 — Full regression and adversarial verification (Critical)

Run all available gates after implementation and record actual results:
formatting, diff hygiene, diagnostics, locked workspace check/test/clippy, GUI
features, native features/build, fuzz checks, audit/deny for both lockfiles,
and SBOM regeneration. Add integration, adversarial, regression, network,
and storage tests for every changed boundary. Produce
`SECURITY_FINAL_REPORT.md` with source-backed findings, resolved/partial/open
items, exact gates, remaining attack surfaces, and separate Signal/Session
scores based only on implemented and verified evidence.

## 4. Strict engineering rules

- No custom cryptographic primitives or onion-routing protocol.
- No silent cryptographic downgrade or direct fallback.
- No private keys in logs, diagnostics, contact records, or GUI status.
- No trust from a valid certificate, proof, connection, proxy, or discovery
  event without the explicit trusted-contact workflow.
- No arbitrary SOCKS5 server treated as Tor.
- No public listener in an anonymity mode.
- No peer-provided timestamp treated as authoritative.
- No malformed version accepted; no unbounded remote allocation.
- No PCS, anonymity, metadata-confidentiality, PQ completeness, external
  audit, CI, release, or production-readiness claim without evidence.

## 5. Current non-guarantees

This roadmap itself changes no behavior. After the implemented phases, the
product has an embedded Arti Tor route but still does not provide verified
Tor/onion anonymity, production-grade Arti onion-service maturity evidence,
complete traffic-analysis resistance, full-vault rollback resistance, a complete
application ACL for parent/default channel metadata, automatic MLS recovery,
a server mailbox, signed release identity, build provenance, reproducible-build
evidence, or protection against a compromised endpoint. A persistent
trusted-contact workflow now exists, but it is public-only, first-contact
TOFU-like, and does not prove legal identity. Local tests recorded in older
`SECURITY_TESTS.md` sections 1–13 are historical; section 17 records the current
tree.
