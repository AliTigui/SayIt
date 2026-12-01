# Security Test Execution

This document explains how to execute the security-relevant tests that exist in the repository and records exact local results. All results in this document are local-only; no CI, release, commit, push, PR, review, merge, user/manual, or external verification claim is made. Section 17 is the authoritative current gate record; earlier sections and `SECURITY_MILESTONE_REPORTS.md` are historical, with additional test-suite history in `tests/README.md`.

> **Current worktree note (2026-11-29):** Section 17 is authoritative for the current uncommitted work based on `HEAD 17f927a46ff3fd75b47cf7e6eabc498a9a89e2dd`; all earlier tables are historical for older trees. Earlier work added a persistent trusted-contact/SAS trust workflow, fail-closed `ExternalSocks5`, v4 production frames, bounded MLS refresh, storage hardening, PQ pins, embedded Arti `0.48.0` managed Tor, strict mode validation, an ML-DSA-65 onion-binding gate, bridge/PT configuration, explicit opt-in signed routing-state rotation, honest scanner/status wording, strict HSID parsing, and a Windows ACL facade with prepared Windows CI. The current work adds the identity-local Phase 1 pairwise credential layer: HKDF-derived per-relationship keys, signed encrypted V9 vault records, and explicit controller lifecycle APIs. It does not change transport, MLS, setup/file, PQ admission, onion binding, or trust semantics and is not wire or transport unlinkability. Unit tests do not establish Arti publication from rotation state, real-Internet leak freedom, traffic-analysis resistance, anonymity, Windows ACL behavior on this Linux host, or production readiness. `cargo-fuzz` is not installed on this host, so no current fuzz build or campaign is claimed. See `docs/TOR_INTEGRATION.md`, `docs/PSEUDONYMITY_ROADMAP.md`, and `docs/CI_LIMITATIONS.md` for the boundaries.

## 1. Baseline locked verification

Run from the repository root:

```bash
cargo fmt --all -- --check
cargo check --locked --workspace --all-targets
cargo test --locked --workspace -- --test-threads=1
cargo clippy --locked --workspace --all-targets -- -D warnings
```

Feature builds:

```bash
cargo check --locked -p p2p-desktop --features gui
cargo clippy --locked -p p2p-desktop --features gui --all-targets -- -D warnings
cargo check --locked -p p2p-desktop --features native
cargo clippy --locked -p p2p-desktop --features native --all-targets -- -D warnings
cargo build --locked -p p2p-desktop --features native
```

Diagnostic guard:

```bash
python3 scripts/check_diagnostics.py
```

Targeted channel-isolation primitive:

```bash
cargo +1.100.0 test -p p2p-groups --test channel_isolation --locked
cargo +1.100.0 test -p p2p-groups --test channel_group_lifecycle --locked
cargo +1.100.0 test -p p2p-chat --lib --locked
```

The first command is the adversarial proof for the P1a primitive; the second proves the P1b bound lifecycle API; the third covers P1c channel-scope round trips, tampering/substitution rejection, controller scope binding, excluded-parent-member rejection, the P1d controller tests for injected ciphertext, derived-group receipts, and rejection of non-default text on the parent group, and the P1e restart tests for bound receipts, queued ciphertext, tampered/incomplete records, and lifecycle deletion. These tests prove cryptographic exclusion and authenticated channel-group restore for non-default controller text, not parent policy metadata confidentiality. P1f adds GUI model tests for default parent-group status, derived readiness, derived setup state, and absence of a complete-ACL claim; the historical post-v3 and historical post-PQ connection-admission GUI-feature runs each passed **22 tests, 0 failures**, and a historical post-transport GUI-feature run also passed **22 tests, 0 failures**; exact commands/results are recorded in sections 8–12.

Targeted P2/P3/P4 adversarial gates:

```bash
cargo +1.100.0 test -p p2p-identity --locked -- --test-threads=1
cargo +1.100.0 test -p p2p-messaging -p p2p-files --locked -- --test-threads=1
cargo +1.100.0 test -p p2p-chat --lib --locked -- --test-threads=1
cargo +1.100.0 test -p p2p-storage --locked -- --test-threads=1
cargo +1.100.0 test -p p2p-crypto --locked -- --test-threads=1
```

The identity run covers wrong-role/expired/revoked/substituted-proof rejection and certified role-key extraction. The messaging/files runs cover role-domain rejection at the envelope, setup, and file layers plus transport-signature reuse rejection. The chat run covers channel-bound durable acks and parent/channel ack separation. The storage run covers the dedicated MLS HKDF purpose, legacy key-version migration, fail-closed unknown versions, full control-log fail-closed behavior, and anchor-first crash recovery. Exact counts and results are recorded in `PROJECT_STATUS.md`.

Targeted P5–P13 adversarial gates:

```bash
cargo +1.100.0 test -p p2p-network --lib --locked -- --test-threads=1
cargo +1.100.0 test -p p2p-identity --lib --locked -- --test-threads=1
cargo +1.100.0 test -p p2p-chat --lib --locked -- --test-threads=1
cargo +1.100.0 test -p p2p-groups --lib --locked -- --test-threads=1
cargo +1.100.0 test -p p2p-messaging --lib --locked -- --test-threads=1
cargo +1.100.0 test -p p2p-identity --test identity_flow --locked -- --test-threads=1
cargo +1.100.0 test -p p2p-desktop --features gui --locked -- --test-threads=1
```

These cover P5 fail-closed `TorRequired`, P6 delegation conflicts/expiry/wrong-role/redacted `Debug`, P7 outbound/inbound relay-policy symmetry and native-picker copy, P8 queue-full rejection before composing, the historical pre-v3 P9 classical-only OpenMLS and P10 clear-metadata evidence (superseded locally by the hybrid suite and v3 wire below), P11 independent devices plus portable bundle restore, and P13 oversized requests on every protocol. P12 uses the separate audit/deny/fuzz/SBOM commands in sections 5 and 6. The serialized workspace run is the authoritative aggregate gate; its post-v3 result is recorded in the final local gate table below.

### Q3/Q4 targeted adversarial gates (historical post-v3, local)

```bash
cargo +1.100.0 test -p p2p-messaging -p p2p-groups --offline -- --test-threads=1
cargo +1.100.0 test -p p2p-chat --lib --offline -- --test-threads=1
cargo +1.100.0 test -p p2p-chat --test controller --offline -- --test-threads=1
cargo +1.100.0 test -p p2p-desktop --features gui --offline -- --test-threads=1
```

Messaging (`v3` wire): `v3_wire_has_no_stable_sender_or_message_metadata`, `v3_mac_rejects_body_nonce_route_tag_and_version_tampering`, `v3_inner_frame_round_trips_and_rejects_tampering`, `every_v3_prefix_is_rejected_without_panics`, `v3_inner_replay_and_sequence_regression_are_rejected_after_decryption`, `v3_outgoing_sequence_is_consumed_only_after_a_successful_compose`. Groups: `pinned_openmls_advertises_the_enabled_hybrid_ciphersuite`, `hybrid_key_packages_and_welcomes_round_trip`, `v3_round_trip_hides_stable_metadata_from_third_parties`, `v3_rejects_tampering_wrong_route_legacy_wire_and_foreign_groups`, `v3_replay_and_sequence_regression_fail_after_decryption`, `v3_route_tag_and_exporter_keys_are_epoch_bound`. `signed_envelope_exposes_transferable_authorship_and_clear_metadata` is retained only as the historical v2 compatibility test; production rejects v1/v2 application envelopes. Chat/controller tests cover v3 queued frames/receipts and restore-sequence consistency; GUI tests cover 30 status rows and honest PQ/v3/deniability/proxy wording.

These historical Q3/Q4 gates exercised the EnvelopeV3 route tag, nonce, wrapped MLS body, and HMAC-SHA256 tag; stable metadata inside the MLS-protected inner frame; the additional XChaCha20-Poly1305 wrap under a purpose-separated exporter key; the then-current epoch-bound route tag `SHA-256(domain separator, group ID, epoch)` with fail-closed zero/ambiguous route and `BadRouteTag` on mismatch; and the then-current signed setup ciphersuite ID (bytes 6..8), transaction ID (bytes 8..24), and `/p2p-messenger/mls-setup/2`, rejecting legacy versions 1–3 and unknown suites. Q4 is bounded wire-level deniability, not delegated application keys: no third-party-verifiable long-term-key authorship proof, but group members with MLS state can still attribute. The Q3/Q4-era hybrid suite `0x004F`, setup v4, and the epoch-bound route tag are historical; current production uses v4 random tags and MAC-based route selection plus PQ setup v5 with `0x0051`, with current gates in section 17. `0x004D` is unsupported. No full-PQ or custom-primitive claim is made. Targeted results are recorded in `SECURITY_MILESTONE_REPORTS.md`; historical post-transport results are recorded in section 8, current gates in section 17, and older 385/0 workspace, 22/0 GUI, and seven 10,000-input fuzz-smoke results remain historical in section 9.

### PQ-layer targeted adversarial gates (local, uncommitted)

```bash
cargo test --offline -p p2p-identity -- --test-threads=1
cargo test --offline -p p2p-groups -- --test-threads=1
cargo test --offline -p p2p-files -- --test-threads=1
cargo test --offline -p p2p-network --test direct_connect -- --test-threads=1
cargo test --offline -p p2p-network --test pq_transport -- --test-threads=1
cargo test --offline -p p2p-chat --lib -- --test-threads=1
```

These cover the pinned ML-DSA-65 `PqIdentityProof` (fixed key/signature sizes, validity window, PeerId binding, root/device/role chain, wrong-role and tampered-proof rejection, legacy v1 bundle migration), MLS suite `0x0051` with ML-DSA-65 leaf signatures and certified Mls credentials, setup v5 and file v3 frames (PQ proof plus 3309-byte role signatures), direct QUIC `X25519MLKEM768` hybrid key exchange on loopback, and controller gates that reject legacy v4 setup / v2 file frames even though those codecs still decode and verify in adversarial tests. The transport PeerId remains classically authenticated and no full post-quantum protection claim follows. Network tests also cover bounded pre-admission observation gating: a legacy/no-PQ peer yields no application or identify observation, an identify observation is released only after admission, the relay-only regression still releases relay observations after admission, and the pending queue is peer-scoped with a 64-entry cap. The separate pinned-transport integration suite covers mutual pin success with application bytes, unpinned and wrong-pin rejection, classical-Noise downgrade rejection, and invalid configuration rejection. Exact historical post-transport counts are recorded in section 8; current gate counts are in section 17.

Fuzz targets:

```bash
cargo check --manifest-path fuzz/Cargo.toml
cargo clippy --manifest-path fuzz/Cargo.toml --all-targets -- -D warnings
cd fuzz
cargo fuzz build
for target in \
  fuzz_envelope fuzz_v3_envelope fuzz_v4_envelope fuzz_setup fuzz_file \
  fuzz_channel fuzz_identity_export fuzz_contact_uri fuzz_trust_contact \
  fuzz_vault_db; do
  cargo fuzz run "$target" -- -max_total_time=30 -max_len=8192 -timeout=5 -rss_limit_mb=2048
done
```

## 2. Test categories

| Category | Command / location | Properties covered |
|---|---|---|
| Unit security tests | `cargo test --locked --workspace -- --test-threads=1` | Bounded codecs, signatures, key derivation, redacted `Debug`, redacted local paths, static untrusted-field errors, scanner policy, privacy defaults |
| Envelope replay | `cargo test --locked -p p2p-messaging` | Duplicate IDs, sequence regression, conversation/epoch mismatch, tampered signature, deterministic bit-flip and truncation smoke tests |
| MLS group isolation | `cargo test --locked -p p2p-groups` | 1:1 and three-member setup, Add/Remove/Update, epoch exclusion, stale-epoch rejection |
| Channel-group primitive | `cargo test --locked -p p2p-groups --test channel_isolation` | Domain-separated ID derivation; excluded parent member cannot decrypt captured ciphertext; locally created same-ID group is not an oracle; channel update does not grant parent access |
| Bound channel lifecycle | `cargo test --locked -p p2p-groups --test channel_group_lifecycle` | Explicit parent/channel binding; wrong-parent and wrong-channel KeyPackage/Welcome rejection; Add/Update/Remove commits; wrong-sender commit rejection; parent ciphertext rejection |
| Setup/group control | `cargo test --locked -p p2p-chat` | Signed `MLS1` v5 frames with ML-DSA-65 proof/signature and `0x0051`, peer/sender binding, acknowledgement state, strict parsers, transaction/ciphersuite binding with legacy v1–v3 rejection and legacy v4 production-gate rejection, stale/cross-transaction rejection, bounded 512-entry digest cache, exact request/response replay suppression, durable control-log rejection of exact authenticated terminal replays after restart, idempotent request retry after restart (two controller restart regressions) |
| Channel policy and routing | `cargo test --locked -p p2p-chat` | Bounded `CHN1` frames, admin-only policy changes, revision checks, parent policy receipts, readiness-gated non-default text, derived-group ciphertext/receipts, exclusion of non-members, and rejection of misplaced frames |
| Direct network | `cargo test --locked -p p2p-network` | Zero-bootstrap loopback connect over TCP/Noise and direct QUIC `X25519MLKEM768`, PeerId authentication, duplicate dial rejection, public `dial` circuit rejection before queueing, direct-address validation ending in `/p2p/<peer-id>`, and opt-in pinned PQ transport connect/application traffic when `pq_transport` is configured |
| Network resilience | `cargo test --locked -p p2p-network` | Pre-authentication global and per-IP socket caps, stalled-socket and extra-per-IP rejection before Noise, established connection caps, aggregate and per-protocol request/byte budgets, denied-request non-charging, expired rate-limiter entry cleanup, malformed/oversized frame handling, peerless-failure state preservation |
| PQ admission observation gating | `cargo test --locked -p p2p-network` | Legacy/no-PQ peer produces no application or identify observation; identify observation is released only after admission; relay-only regression still releases gated relay events after admission; 64-entry pending queue is peer-scoped and drops closed peers/connections |
| Pinned PQ transport | `cargo test --offline --locked -p p2p-network` | Exact ML-DSA-65 `Application` pins keyed by the classically authenticated PeerId; signed ML-KEM-768 `ServerHello`/`ClientFinish` transcript; HKDF-derived directional AEAD keys; transcript- and sequence-bound AAD; unpinned/wrong-pin/classical-Noise downgrade rejection; malformed/tampered/replayed AEAD frame rejection; relay/QUIC/empty-pin configuration rejection; frame-length and zero-key pin validation |
| Relay policy | `cargo test --locked -p p2p-network` | Inbound relayed file requests emit only a policy failure, no pending response or `RequestReceived` |
| Privacy honesty | `cargo test --locked -p p2p-network` and `cargo test --locked -p p2p-desktop --features gui` | No fabricated AutoNAT confidence, cumulative observations labelled since startup, live relayed-connection count distinct |
| File security | `cargo test --locked -p p2p-files` | Fresh keys, AEAD chunks, manifest verification, quarantine ciphertext-only, cancellation/release gates, abort clears partial state and quarantine |
| File lifetime | `cargo test --locked -p p2p-chat --test controller` | Inactivity timeout, late-frame rejection, pending-request cleanup, terminal-state replacement transfer, cancellation only after verification |
| Scanner policy | `cargo test --locked -p p2p-security` | Exact status categories, no-scanner `Unavailable`, default deny, narrow format validation |
| Storage security | `cargo test --locked -p p2p-storage` | Wrong password, password change, DB/WAL/SHM plaintext scans, symlink refusal on Unix, schema v4 `control_log`/`control_state`, durable idempotent requests and non-repeatable terminal frames across reopen, chain/blind-index/anchor verification on unlock, older-DB-with-current-anchor rollback detection, anchor bit-flip detection, full-log fail-closed behavior, and dedicated/legacy MLS key-version handling |
| GUI model | `cargo test --locked -p p2p-desktop --features gui` | Honest status rows, address validation, no fake connection state |
| Diagnostic guard | `python3 scripts/check_diagnostics.py` | Unmarked raw output macros, derived `Debug` on protected types, secret-named types/fields, self-tests for fail-closed behavior |
| Fuzz smoke | `cargo fuzz run` in `fuzz/` and `cargo clippy --manifest-path fuzz/Cargo.toml` | Canonical legacy/v3 codec decoding, signature/MAC verification, redacted `Debug`, canonical re-encoding, hostile identity export and contact text |
| SBOM generation | `python3 scripts/generate_sbom.py` | Locked package graph, SPDX identifiers, license normalization, relative paths, dangling-relationship rejection, byte-identical regeneration |

## 3. Adversarial tests to preserve

When modifying a codec or state machine, add a test for each applicable case:

- wrong magic, unknown version, truncated field, trailing bytes, oversized field, invalid UTF-8, duplicate/empty member sets;
- tampered signature, wrong expected PeerId, wrong public key, cross-conversation substitution, stale epoch;
- captured restricted-channel ciphertext injected into an excluded parent member, a locally created group with the same derived channel ID, post-update channel ciphertext, an allowed controller whose receipt must use the derived group, and non-default text injected into the parent group;
- duplicate request with a different transaction ID, exact signed-frame replay, stale acknowledgement, out-of-order operations;
- durable control-log cases: an exact authenticated terminal frame must not be re-applied after restart, while an idempotent `KeyPackageRequest`/`GroupJoinRequest` retry must stay idempotent after restart;
- older database restored while keeping the current anchor and anchor bit flip must fail unlock (both tested); a missing anchor after a nonempty log and a broken chain (non-contiguous sequence or mismatched `chain_hash`, blind index, or record AEAD) must fail `verify_control_log` — these are source-backed fail-closed checks, but no dedicated missing-anchor or broken-chain test is recorded in the original 207-test run or its later reruns;
- replayed message after reload where a load path exists;
- file chunk tampering, missing manifest, oversized file, unsupported/mismatched format, scanner failure, no scanner;
- invalid bootstrap/relay address, `/p2p-circuit` in a direct address, missing `/p2p/<peer-id>` suffix;
- stalled raw socket before Noise, zero/oversized connection-limit configuration, and advisory peerless failures that must not erase live connections;
- local directory paths in `Debug`, unknown untrusted query fields reflected into errors, and any new stdout/stderr/diagnostic path that could print passwords, private keys, plaintext, or opaque frames; the diagnostic guard must reject unmarked raw output macros, derived `Debug` on protected types, and secret-named fields;
- a saturated protocol bucket that must not consume another protocol's reserved capacity, and a per-protocol denial that must not charge the aggregate request budget;
- saturated control/setup/file traffic that must not consume the message reservation, a per-protocol denial that must not charge the aggregate budget, and an aggregate ceiling that must still apply;
- relay observation injection that must not create a contact, verified peer, capability, receipt, or delivery claim;
- arbitrary bytes reaching the legacy envelope, then-production v3 outer/inner envelope, current v4 outer/inner envelope, setup, file, channel, identity-export, and contact/fingerprint parsers without panic, with successfully parsed frames re-encoding canonically;
- PQ proof version/scheme/key/signature-size tampering, substituted PeerId or role key, expired PQ certificates, legacy v1 identity migration, legacy v4 setup and v2 file frames that decode but fail the production PQ gates, and direct peer addresses lacking `/p2p/<peer-id>` or containing `/p2p-circuit`.
- Pinned PQ transport: unpinned peer, wrong pin bound to the expected PeerId, classical-Noise-only downgrade, malformed handshake frames, tampered/resigned transcript, failed decapsulation, replayed or reordered AEAD frames, oversized/truncated transport frames, empty pin tables, zero-length/all-zero pins, and any relay mode/relay-server/relay-only configuration while pinned mode is enabled.

## 4. Network privacy tests

Local tests cover codec bounds, configuration defaults, address validation, status snapshots, direct loopback transport, relay-only policy, MLS padding, and SOCKS5 route behavior. Q1 adds adversarial validation of relay-only conflicts, circuit address shape/destination, direct-dial rejection, queued relayed dials, and observed-path application gating; `crates/network/tests/relay_only.rs` starts a real local relay and proves circuit-only listeners, reservations, a relay-observed circuit, and relayed alice/bob connectivity. Q2 adds MLS padding boundary and hostile-padding tests. Q5 adds SOCKS5 target conversion, unsupported-target failure, no-listener/no-direct-dial proofs, and a fake-proxy test proving that `example.onion` reaches the proxy as a domain CONNECT target rather than through a local lookup.

The following require external hardware, a real proxy/Tor service, or a controlled volunteer relay and are therefore documented as pending, not claimed:

1. Two machines on the same LAN using manual addresses and optional mDNS.
2. Two machines behind separate NATs with a user-operated relay and optional AutoNAT/DCUtR.
3. A three-node relay harness that records raw relay-side bytes, searches for signed Offer/file-key sentinels, and attempts ciphertext tampering.
4. Packet capture proving no direct TCP fallback against a real proxy/Tor service; the local proof is a fake proxy plus source-level transport selection and no-listener tests.
5. DNS, IPv6, and relay-reservation leak tests with a real SOCKS5/Tor proxy; proxy identity and reachability remain unverified.

## 5. Fuzz smoke tests

`fuzz/` declares ten libFuzzer targets: legacy and v4 envelopes, historical v3 envelopes/inner frames, setup, file, channel, identity export, contact URI, trusted-contact records, and vault DB images. `scripts/list_fuzz_targets.py` fails closed if any required codec, trust/contact, or at-rest boundary target is missing. The security workflow pins `cargo-fuzz 0.13.2`, verifies its version, builds all declared targets, and runs each for a bounded 30 seconds. Historically, seven release binaries completed a longer plain-libFuzzer smoke campaign of 10,000 inputs each (exit 0, no artifacts); those runs were not coverage-instrumented, do not constitute a long coverage-guided campaign, and predate the current targets. On this host `cargo-fuzz` is not installed, so no fuzz build, corpus, or smoke campaign is claimed locally; fuzz check/clippy results for older trees are recorded in section 13; no current fuzz build or campaign is claimed.

A dependency-free deterministic smoke test still flips one bit at every offset of a signed legacy v2 `P2P1` envelope and asserts that any successfully parsed mutation fails signature verification; it also asserts that every truncated prefix is rejected. A v3-specific unit test rejects every truncated prefix of an `EnvelopeV3`, and the new `fuzz_v3_envelope` target parses arbitrary v3 outer and inner bytes and checks canonical re-encoding. These are regression/smoke guards, not proof of parser correctness.

Not covered by these targets: internal transport codec state machines, backup/vault import formats (no such formats exist yet), and a long sanitizer-enabled corpus-building campaign. Treat fuzzing as a bounded smoke control; historical CI was green for earlier baselines, but it is not evidence for this uncommitted work, and a longer coverage-guided campaign is still required before making a broader fuzzing claim.

## 6. Dependency and supply-chain checks

Install the tools outside the repository, then run:

```bash
cargo audit --file Cargo.lock
cargo deny --locked --manifest-path Cargo.toml check
cargo audit --file fuzz/Cargo.lock
cargo deny --locked --manifest-path fuzz/Cargo.toml check
```

`deny.toml` defines advisory, license, bans, and source policy. A `security.yml` workflow runs these gates on pushes and pull requests. Locally installed `cargo-audit 0.23.0` and `cargo-deny 0.22.1` execute the same checks. After aligning `deny.toml` with cargo-deny 0.22, declaring the fuzz workspace license, moving to libp2p 0.57.1/libp2p-request-response 0.30.0, moving to the OpenMLS 0.10.0-rc.1 provider stack, adding the pinned SOCKS5/tokio-util dependencies, and adding the pinned `ml-kem =0.3.4` transport dependency with refreshed root/fuzz lockfiles, an **earlier-tree baseline** had all four local commands pass: `cargo audit` reported zero vulnerabilities with five non-failing unmaintained warnings in the root graph and two in the fuzz graph, and `cargo deny` ended with `advisories ok, bans ok, licenses ok, sources ok` for both lockfiles. The unmaintained warnings were `paste`, `proc-macro-error2`, `zbus_names`, `zvariant`, and `zvariant_derive`. That baseline and the recorded GitHub Security gates run `45690333396` from 2026-11-25 are historical, not evidence for the current uncommitted source; current root audit and deny results fail as recorded in section 17.

### Workflow action pinning

All external GitHub Actions used by `ci.yml`, `build.yml`, and `security.yml` are pinned to 40-character commit SHAs resolved from GitHub API refs on 2026-11-25. The inline comment records the source tag or branch; `dtolnay/rust-toolchain` uses branch heads, so those pins freeze `stable` and `nightly` at the recorded commits.

| Action | Pinned commit | Source ref |
|---|---|---|
| `actions/checkout` | `11d5960a326750d5838078e36cf38b85af677262` | `v4` tag |
| `dtolnay/rust-toolchain` | `39008827e6b4319a349e9a42dfc90579dd25f1ca` | `stable` branch |
| `dtolnay/rust-toolchain` | `6a52aad76a94a5fbc50d567bb5be24419801c1fb` | `nightly` branch |
| `Swatinem/rust-cache` | `d1527c8f67ef9af357290475d4af4b0fab8f12e0` | annotated `v2` tag, dereferenced to commit |
| `actions/upload-artifact` | `ea165f8d65b6e75b540449e92b4886f43607fa02` | `v4` tag |
| `actions/download-artifact` | `d3f86a106a0bac45b974a628896c90dbdf5c8093` | `v4` tag |
| `softprops/action-gh-release` | `3bb12739c298aeb8a4eeaf626c5b8d85266b0e65` | `v2` tag |

A SHA pin freezes the action revision used by a run; it does not review the action code, verify signatures or provenance, or establish reproducible builds. The green audit/deny CI gate verifies the configured checks, not action-code trust.

SBOM generation and determinism:

```bash
python3 scripts/generate_sbom.py \
  --manifest-path Cargo.toml \
  --workspace-name root \
  --output /tmp/root.spdx.json

python3 scripts/generate_sbom.py \
  --manifest-path fuzz/Cargo.toml \
  --workspace-name fuzz \
  --output /tmp/fuzz.spdx.json
```

Run each command twice and compare outputs with `cmp`. The generator's fail-closed self-tests, relationship validation, absolute-path rejection, and license normalization run before Cargo is invoked. See `docs/SBOM.md` for scope limits.

Release verification:

```bash
cargo build --locked --release -p p2p-desktop --features native
bash packaging/linux/package.sh target/x86_64-unknown-linux-gnu/release/p2p-desktop 0.1.0 x86_64 dist
cd dist && sha256sum -c SHA256SUMS
```

Checksum sidecars use bare filenames; verification must run from `dist/`. Checksums prove artifact consistency with the release channel, not developer identity. The GitHub release job generates `sbom-root.spdx.json` and `sbom-fuzz.spdx.json` in `dist/` before building `SHA256SUMS`; the local `packaging/linux/package.sh` command above does not generate SBOMs by itself.

## 7. Commands that must not be represented as security evidence

- `cargo build` alone does not prove a security property.
- A passing unit test does not prove an end-to-end network, anonymity, or deployment property.
- A GUI status row derived from local configuration is not a connection, verification, delivery, or safety claim.
- Structural file validation is not malware detection.
- Absence of a plaintext sentinel in one database snapshot is not proof for every platform or future schema.
- Absence of local detection after restoring the entire vault directory including `control.anchor` is not evidence of rollback resistance; it only shows that no external anchor exists. An external anchor would be an optional, future, user-controlled design, not a current control.

## 8. Historical post-transport local gates (superseded by sections 12–13)

All commands below were run locally from the repository root with the installed default toolchain and `--offline`/`--locked` where shown, after the opt-in pinned PQ transport work (`/p2p-messenger/noise-pq/1`, ML-DSA-65 pin checks, ML-KEM-768 exchange, HKDF-derived AEAD stream, and config validation). These results superseded only the gates actually rerun at that time; the older 385/0 workspace, older pre-transport 22/0 GUI, and seven 10,000-input fuzz-smoke results in section 9 remain historical for the earlier tree. The older metadata/privacy workstream changed the default route, application wire, and at-rest KDF defaults after this table; section 12 records that older workstream and section 17 records the current gates. These are local-only results: no CI, release, commit, push, PR, review, merge, user/manual, external, two-machine, visual-GUI, or production-readiness claim follows.

| Gate | Command | Historical post-transport result |
|---|---|---|
| Formatting | `cargo fmt --all -- --check` | Passed. |
| Diff hygiene | `git diff --check` | Passed. |
| Diagnostics | `python3 scripts/check_diagnostics.py` | Passed; **70 Rust sources** checked. |
| Targeted network check | `cargo check --offline --locked -p p2p-network --all-targets` | Passed. |
| Targeted identity/network clippy | `cargo clippy --offline --locked -p p2p-identity -p p2p-network --all-targets -- -D warnings` | Passed. |
| Workspace check/clippy | `cargo check --offline --locked --workspace --all-targets`; `cargo clippy --offline --locked --workspace --all-targets -- -D warnings` | Passed. |
| Targeted identity signature gate | `cargo test --offline --locked -p p2p-identity --lib pq_signatures_are_role_bound -- --test-threads=1` | **1 passed, 0 failed**; verifies the new raw-key role-bound ML-DSA verifier used by transport pin checks. |
| Pinned PQ transport network suite | `cargo test --offline --locked -p p2p-network -- --test-threads=1` | **76 passed, 0 failed**: 56 library tests (including `pq_transport` pin/frame/replay/tamper unit tests), 3 direct-connect, 1 file-wire, 2 message-wire, 2 PQ-admission, 5 `pq_transport` integration tests, 1 relay-only, and 6 resilience tests. The integration tests cover mutual pin success plus application bytes, unpinned rejection, wrong-pin rejection, classical-Noise-only downgrade rejection, and invalid/relay configuration rejection. |
| Workspace aggregate | `cargo test --offline --locked --workspace -- --test-threads=1` | Exit 0 with **394 passed, 0 failed** across 28 binary suites and 11 doc-test suites with 0 doc-tests. Breakdown: chat 89 (69 unit + 20 controller), core 4 (2 unit + 2 protocol), crypto 8, desktop 19 (19 library + 0 binary), files 21, groups 27 (9 unit + 6 lifecycle + 3 isolation + 9 MLS integration), identity 64 (61 unit + 3 integration), messaging 26 (23 unit + 3 persistence), network 76 (56 library + 3 direct-connect + 1 file-wire + 2 message-wire + 2 PQ-admission + 5 pinned-transport + 1 relay-only + 6 resilience), security 11, and storage 49 (12 unit + 28 vault + 9 provider integration). The earlier **385 passed, 0 failed** result is preserved as historical in section 9. |
| GUI feature | `cargo check --offline --locked -p p2p-desktop --features gui --all-targets`, matching clippy, and `cargo test --offline --locked -p p2p-desktop --features gui -- --test-threads=1` | Passed; **22 tests, 0 failures** (plus 2 empty test binaries and 0 doc-tests). No visual GUI inspection is claimed. |
| Native feature | `cargo check --offline --locked -p p2p-desktop --features native --all-targets`, matching clippy, and `cargo build --offline --locked -p p2p-desktop --features native` | Passed; no release or visual-GUI claim. |
| Fuzz checks | `cargo clippy --manifest-path fuzz/Cargo.toml --all-targets -- -D warnings` | Passed. `cargo fuzz build` could not be rerun because `cargo-fuzz` is not installed on this host; the seven historical 10,000-input smoke runs are not current security-hardening evidence. |
| Root advisories | `cargo audit --no-fetch --stale --file Cargo.lock`; `cargo deny --locked --offline --manifest-path Cargo.toml check` | Zero vulnerabilities across 713 crates with five allowed unmaintained warnings; `advisories ok, bans ok, licenses ok, sources ok`. |
| Fuzz advisories | `cargo audit --no-fetch --stale --file fuzz/Cargo.lock`; `cargo deny --locked --offline --manifest-path fuzz/Cargo.toml check` | Zero vulnerabilities across 489 crates with two allowed unmaintained warnings; `advisories ok, bans ok, licenses ok, sources ok`. |
| SBOM | Two `python3 scripts/generate_sbom.py` runs per graph, compared with `cmp` | Root and fuzz documents regenerated byte-for-byte: root 489 packages/1642 relationships, lock SHA-256 `a5ad1b0f877afc7ae830ad987886e970d376a9f4adeba5ef2cbaff6156a6d913`; fuzz 489 packages/1614 relationships, lock SHA-256 `f4646264bebf9c0ce0b3137ae5603976baf2585320861478d3a745cec451b7f1`. |

The default boundary remains MLS `0x0051`, PQ setup v5, PQ file v3, v2 identity proofs, mandatory `/p2p-messenger/pq-auth/1` connection admission, direct QUIC `X25519MLKEM768` hybrid KEX, and classical TCP/SOCKS5 Noise. Opt-in pinned PQ transport adds a locally anchored ML-DSA-65/ML-KEM-768 layered upgrade over classical Noise; it is disabled by default, rejects relay and QUIC paths, and does not make the libp2p PeerId itself post-quantum. No result in this table establishes availability, anonymity, unconditional full-transport post-quantum protection, full rollback resistance, distributed-flood capacity, signed release identity, reproducibility, or production readiness.

## 9. Historical PQ connection-admission local gates (superseded by the current gates above)

All commands below were run locally from the repository root with the installed default toolchain and `--offline`/`--locked` where shown, after the PQ source changes that added mandatory `/p2p-messenger/pq-auth/1` connection admission, bounded pre-admission observation gating, and the corresponding lockfile graph edges. They supersede the earlier 377/0 and 383/0 PQ gates, but **not** the later pinned-transport changes. The fuzz lockfile was refreshed offline only to record already-pinned `ml-dsa`/`getrandom` edges; no new package version was introduced. These are local-only results: no CI, release, commit, push, PR, review, merge, user/manual, external, two-machine, visual-GUI, or production-readiness claim follows, and they do not establish full post-quantum protection.

| Gate | Command | Historical PQ-connection-admission result |
|---|---|---|
| Formatting | `cargo fmt --all -- --check`; `cargo fmt --manifest-path fuzz/Cargo.toml -- --check` | Passed. |
| Diff hygiene | `git diff --check` | Passed after the then-final documentation reconciliation. |
| Diagnostics | `python3 scripts/check_diagnostics.py` | Passed; **68 Rust sources** checked. |
| Workspace check | `cargo check --offline --locked --workspace --all-targets` | Passed. |
| Workspace clippy | `cargo clippy --offline --locked --workspace --all-targets -- -D warnings` | Passed; two pre-existing advisory manifest warnings remain non-fatal (`p2p-core` in `p2p-crypto`, `zeroize` in `p2p-security`). |
| Workspace tests | `cargo test --offline --locked --workspace -- --test-threads=1` | **385 passed, 0 failed** across 27 suites; 11 doc-test suites and 0 doc-tests. Breakdown: chat 89 (69 unit + 20 integration), core 4 (2 unit + 2 integration), crypto 8, desktop 19, files 21, groups 27 (9 unit + 6 lifecycle + 3 isolation + 9 MLS integration), identity 64 (61 unit + 3 integration), messaging 26 (23 unit + 3 integration), network 67 (52 unit + 3 direct-connect + 1 file-wire + 2 message-wire + 2 PQ-admission + 1 relay-only + 6 resilience), security 11, storage 49 (12 unit + 28 vault + 9 provider integration). |
| GUI feature | `cargo check --offline --locked -p p2p-desktop --features gui`, matching clippy, and `cargo test --offline --locked -p p2p-desktop --features gui -- --test-threads=1` | Passed; **22 tests, 0 failures**. No visual inspection is claimed. |
| Native feature | `cargo check --offline --locked -p p2p-desktop --features native`, matching clippy, and `cargo build --offline --locked -p p2p-desktop --features native` | Passed; no release or visual-GUI claim. |
| Fuzz locked build | `cargo check --offline --locked --manifest-path fuzz/Cargo.toml --all-targets`, matching clippy, and `cargo build --offline --locked --release --manifest-path fuzz/Cargo.toml --bins` | Passed. |
| Fuzz smoke | Seven release fuzz binaries, 10,000 plain-libFuzzer inputs each | `fuzz_envelope`, `fuzz_v3_envelope`, `fuzz_setup`, `fuzz_file`, `fuzz_channel`, `fuzz_identity_export`, and `fuzz_contact_uri` each completed `Done 10000 runs` with exit 0 and no artifacts; not coverage-instrumented and not a coverage-guided campaign. |
| Root advisories | `cargo audit --no-fetch --stale --file Cargo.lock`; `cargo deny --locked --offline --manifest-path Cargo.toml check` | Zero vulnerabilities across 713 crates with five allowed unmaintained warnings; `advisories ok, bans ok, licenses ok, sources ok`. |
| Fuzz advisories | `cargo audit --no-fetch --stale --file fuzz/Cargo.lock`; `cargo deny --locked --offline --manifest-path fuzz/Cargo.toml check` | Zero vulnerabilities across 489 crates with two allowed unmaintained warnings; `advisories ok, bans ok, licenses ok, sources ok`. |
| SBOM | Two `python3 scripts/generate_sbom.py` runs per graph, compared with `cmp` | Root and fuzz documents regenerated byte-for-byte: root 489 packages/1635 relationships, lock SHA-256 `c015fce5683b2d7f9531c0511ef3f763f1a4141b30e6d021068201d3c7e5792b`; fuzz 489 packages/1606 relationships, lock SHA-256 `e352bf960a8e97e9791591bc102535b9df9a69dc72a3c15ac063dd8ddea99a63`. The earlier 1634/1605 relationship and `b6ab31bf…`/`69e81ea…` values were superseded. |

The historical production boundary was MLS `0x0051`, PQ setup v5, PQ file v3, v2 identity proofs, mandatory `/p2p-messenger/pq-auth/1` connection admission with bounded pre-admission observation gating, and direct QUIC `X25519MLKEM768` hybrid KEX; TLS/libp2p PeerId authentication and TCP Noise remained classical. No result in this historical table establishes availability, anonymity, full transport post-quantum authentication, full rollback resistance, distributed-flood capacity, signed release identity, reproducibility, or production readiness.

## 10. Historical post-v3 local gates (superseded by the current gates above)

All commands below were run locally from the repository root with Rust 1.100.0 and `--offline` where supported. They are historical evidence for the then-final post-v3 uncommitted source state only; the later PQ changes superseded them. No CI, release, commit, push, PR, review, merge, user/manual, external, two-machine, visual-GUI, or production-readiness claim follows.

| Gate | Command | Final post-v3 result |
|---|---|---|
| Formatting | `cargo +1.100.0 fmt --all -- --check`; `cargo +1.100.0 fmt --manifest-path fuzz/Cargo.toml -- --check` | Passed. |
| Diff hygiene | `git diff --check` | Passed. |
| Diagnostics | `python3 scripts/check_diagnostics.py` | Passed; **65 Rust sources** checked, including the new v3 fuzz target. |
| Workspace check | `cargo +1.100.0 check --locked --offline --workspace --all-targets` | Passed. |
| Workspace clippy | `cargo +1.100.0 clippy --locked --offline --workspace --all-targets -- -D warnings` | Passed; two pre-existing advisory manifest warnings remain non-fatal (`p2p-core` in `p2p-crypto`, `zeroize` in `p2p-security`). |
| Workspace tests | `cargo +1.100.0 test --workspace --locked --offline -- --test-threads=1` | **369 passed, 0 failed** across 26 test suites; 11 doc-test suites and 0 doc-tests. Breakdown: chat 86 (66 unit + 20 integration), core 4, crypto 8, desktop 19, files 20, groups 27 (9 unit + 6 lifecycle + 3 isolation + 9 MLS integration), identity 61 (58 unit + 3 integration), messaging 26 (23 unit + 3 integration), network 58 (46 unit + 12 integration), security 11, storage 49 (12 unit + 28 vault + 9 provider integration). |
| GUI feature | `cargo +1.100.0 check --locked --offline -p p2p-desktop --features gui`, matching clippy, and `cargo +1.100.0 test --locked --offline -p p2p-desktop --features gui -- --test-threads=1` | Passed; **22 tests, 0 failures**. No visual inspection is claimed. |
| Native feature | `cargo +1.100.0 check --locked --offline -p p2p-desktop --features native`, matching clippy, and `cargo +1.100.0 build --locked --offline -p p2p-desktop --features native` | Passed; no visual inspection or release claim. |
| Fuzz locked build | `cargo +1.100.0 check/clippy --locked --offline --manifest-path fuzz/Cargo.toml --all-targets -- -D warnings` and `cargo +1.100.0 build --locked --offline --release --manifest-path fuzz/Cargo.toml --bins` | Passed. |
| Fuzz smoke | Seven release fuzz binaries, 1000 plain-libFuzzer inputs each | `fuzz_envelope`, `fuzz_v3_envelope`, `fuzz_setup`, `fuzz_file`, `fuzz_channel`, `fuzz_identity_export`, and `fuzz_contact_uri` each completed `Done 1000 runs` without crashes; not coverage-instrumented and not a long campaign. |
| Root advisories | `cargo audit --file Cargo.lock`; `cargo deny --locked --manifest-path Cargo.toml check` | Zero vulnerabilities across 713 crates with five allowed unmaintained warnings; `advisories ok, bans ok, licenses ok, sources ok`. |
| Fuzz advisories | `cargo audit --file fuzz/Cargo.lock`; `cargo deny --locked --manifest-path fuzz/Cargo.toml check` | Zero vulnerabilities across 489 crates with two allowed unmaintained warnings; `advisories ok, bans ok, licenses ok, sources ok`. |
| SBOM | Two `python3 scripts/generate_sbom.py` runs per graph, compared with `cmp` | Root and fuzz documents regenerated byte-for-byte: 489 packages/1633 relationships and 489 packages/1604 relationships. Root lock SHA-256 `fb658b439b66e58aa24a6c7a84dabc3aa635e7cae9c8880dabbbb2c29da1e353`; fuzz lock SHA-256 `a65a47cc41aa3ab99a28ae612ca03f26888f52e0c8954783d4efd39e3fca9c36`. |

Historical CI run IDs and 207/257/285/339/358-test workspace results remain historical baselines and are not evidence for this uncommitted workstream. No result in this table establishes availability, anonymity, full rollback resistance, distributed-flood capacity, signed release identity, reproducibility, or production readiness.

## 11. Historical pre-v3 recorded local gates (2026-11-27)

These are local-only, **historical pre-v3** results for the then-final uncommitted P0–P14 code state plus the Q1/Q2/Q5 privacy follow-up. They do not claim CI, release, commit, push, PR, review, merge, user/manual, external, two-machine, visual-GUI, or production verification. Historical 207/257/285/339-test results remain in `PROJECT_STATUS.md` and are not evidence for the SOCKS5, relay-only, or padding changes. Documentation-only reconciliation after those gates changed no Rust source or lockfile; `git diff --check` was re-run and passed, so the recorded code/build/test results remain valid for that code state. These counts are **not** the current results: the Q3/Q4 wire, hybrid ciphersuite, setup v4, and later PQ changes came afterwards. They are superseded by the historical post-v3 table and the historical PQ connection-admission table above, while historical post-transport results are recorded in section 8 and current gates in section 17; no CI, release, or external verification follows from any table.

| Gate | Command | Result |
|---|---|---|
| Format | `cargo +1.100.0 fmt --all -- --check` | Passed. |
| Diff hygiene | `git diff --check` | Passed. |
| Diagnostics | `python3 scripts/check_diagnostics.py` | Passed; 64 Rust sources checked. |
| Workspace check | `cargo +1.100.0 check --locked --workspace --all-targets` | Passed. |
| Workspace clippy | `cargo +1.100.0 clippy --locked --workspace --all-targets -- -D warnings` | Passed; two pre-existing advisory manifest warnings remain non-fatal (`p2p-core` in `p2p-crypto`, `zeroize` in `p2p-security`). |
| Workspace tests | `cargo +1.100.0 test --workspace --locked -- --test-threads=1` | Historical pre-v3: **358 passed, 0 failed** across 37 suites, 0 doc-tests: chat 86 (66 unit + 20 integration), core 4, crypto 8, desktop 19, files 20, groups 22 (4 unit + 6 lifecycle + 3 isolation + 9 MLS integration), identity 61 (58 unit + 3 integration), messaging 20 (17 unit + 3 integration), network 58 (46 unit + 12 integration), security 11, storage 49 (12 unit + 28 vault + 9 provider integration). |
| GUI feature | `cargo +1.100.0 check --locked -p p2p-desktop --features gui`, matching clippy, and `cargo +1.100.0 test -p p2p-desktop --features gui --locked -- --test-threads=1` | Historical pre-v3: passed; **22 tests, 0 failures**. |
| Native feature | `cargo +1.100.0 check --locked -p p2p-desktop --features native`, matching clippy, and `cargo +1.100.0 build --locked -p p2p-desktop --features native` | Passed; no visual inspection claimed. |
| Fuzz locked build | `cargo +1.100.0 check/clippy --locked --manifest-path fuzz/Cargo.toml --all-targets` and `cargo +1.100.0 build --release --locked --manifest-path fuzz/Cargo.toml --bins` | Passed. |
| Fuzz smoke | Six release fuzz binaries, 1000 plain-libFuzzer inputs each | All six completed without crashes; not coverage-instrumented and not a long campaign. |
| Root advisories | `cargo audit --file Cargo.lock`; `cargo deny --locked --manifest-path Cargo.toml check` | Zero vulnerabilities with five allowed unmaintained warnings; `advisories ok, bans ok, licenses ok, sources ok`. |
| Fuzz advisories | `cargo audit --file fuzz/Cargo.lock`; `cargo deny --locked --manifest-path fuzz/Cargo.toml check` | Zero vulnerabilities with two allowed unmaintained warnings; `advisories ok, bans ok, licenses ok, sources ok` after the SOCKS5 dependency and lock refresh. |
| SBOM | Two `python3 scripts/generate_sbom.py` runs per graph, compared with `cmp` | Root and fuzz documents regenerated byte-for-byte, 480 packages each; root lock SHA-256 `03e4451bab061e6c08950669c66a91ffbc0d368fb27691d10cc654132bf90ba0`, fuzz lock SHA-256 `fc1c7a4e7f644e06686cf6d0cff1437985219062034bc581aba71e5ccf3312fb`. |

The workspace and GUI test runs recorded in this section are historical pre-v3 results, authoritative only for that code state; targeted commands above are retained for diagnosis. Current aggregate results are recorded in section 17. No result in this document establishes availability, anonymity, full rollback resistance, distributed-flood capacity, signed release identity, reproducibility, or production readiness.

## 12. Historical metadata/privacy local gates (older tree)

These historical gates applied to an older uncommitted worktree based on `HEAD 34968e44869c58440ae9a30222c4b83e7cbd99ec`. They covered the then-current fail-closed `TorRequired` configuration with explicit `direct()` opt-in, production v4 (`P2P4`) application frames with fresh random route tags and MAC-based group selection, and at-rest KDF/zeroization/SQLite-permission hardening. Current source renamed the default to `ExternalSocks5` and keeps `TorRequired` only as a legacy alias. They were run locally from the repository root with the installed default toolchain and `--offline`/`--locked` where shown. They are **not** CI, release, commit, push, PR, review, merge, user/manual, two-machine, visual-GUI, external, or production verification.

| Gate | Command | Historical local result |
|---|---|---|
| Formatting | `cargo fmt --all -- --check` | Passed. |
| Diff hygiene | `git diff --check` | Passed. |
| Diagnostics | `python3 scripts/check_diagnostics.py` | Passed; **70 Rust source files** checked. |
| Workspace check | `cargo check --offline --locked --workspace --all-targets` | Passed. |
| Workspace clippy | `cargo clippy --offline --locked --workspace --all-targets -- -D warnings` | Passed. |
| v4 messaging | `cargo test --offline --locked -p p2p-groups v4_wire_tests` | Passed; **3 tests, 0 failures**. |
| Chat controller | `cargo test --offline --locked -p p2p-chat --lib` | Passed; **70 tests, 0 failures**, including rejection of legacy v3 application frames. |
| Weak-vault rewrap | `cargo test --offline --locked -p p2p-storage --test vault weak_kdf_vault_is_rewrapped_on_unlock` | Passed; **1 test, 0 failures**. |
| Corrected default-mode test | `cargo test --offline --locked -p p2p-network --lib privacy::tests::transport_mode_default_is_tor_required_and_direct_is_opt_in` | Passed; **1 test, 0 failures**. |
| Workspace tests | `cargo test --offline --locked --workspace -- --test-threads=1` | Passed; **404 tests, 0 failures** across 27 non-empty suites plus one empty `p2p_desktop` main binary; 0 doc-tests. Breakdown: chat 90 (70 unit + 20 integration), core 4, crypto 9, desktop 20, files 21, groups 30, identity 64, messaging 28, network 77, security 11, storage 50. |
| GUI feature | `cargo check --offline --locked -p p2p-desktop --features gui`, matching clippy, and `cargo test --offline --locked -p p2p-desktop --features gui` | Passed; **23 tests, 0 failures**, plus one empty main binary and 0 doc-tests. |
| Native feature | `cargo check --offline --locked -p p2p-desktop --features native`, matching clippy, and `cargo build --offline --locked -p p2p-desktop --features native` | Passed; no visual inspection claimed. |
| Fuzz check/clippy | `cargo check --offline --locked --manifest-path fuzz/Cargo.toml --all-targets` and matching `cargo clippy ... -- -D warnings` | Passed. `cargo-fuzz` is not installed on this host, so no current fuzz build or fuzz-smoke result is claimed. |
| Root advisories | `cargo audit --no-fetch --stale --file Cargo.lock` and `cargo deny --locked --offline --manifest-path Cargo.toml check` | Audit scanned 713 crate dependencies with **0 vulnerabilities** and 5 allowed unmaintained warnings (`paste`, `proc-macro-error2`, `zbus_names`, `zvariant`, `zvariant_derive`); deny ended `advisories ok, bans ok, licenses ok, sources ok`. |
| Fuzz advisories | `cargo audit --no-fetch --stale --file fuzz/Cargo.lock` and `cargo deny --locked --offline --manifest-path fuzz/Cargo.toml check` | Audit scanned 489 crate dependencies with **0 vulnerabilities** and 2 allowed unmaintained warnings (`paste`, `proc-macro-error2`); deny ended `advisories ok, bans ok, licenses ok, sources ok`. |
| SBOM | Two `python3 scripts/generate_sbom.py` runs per graph, compared with `cmp` | Passed. Root: 489 packages/1642 relationships, lock SHA-256 `a5ad1b0f877afc7ae830ad987886e970d376a9f4adeba5ef2cbaff6156a6d913`, SBOM SHA-256 `83d414956a99f825e8da71701d7a5ff85f5e48b8f67c5a69d41161108af11e07`. Fuzz: 489 packages/1614 relationships, lock SHA-256 `f4646264bebf9c0ce0b3137ae5603976baf2585320861478d3a745cec451b7f1`, SBOM SHA-256 `872f19d06547ab8f63cf42ce37953536c69f1e8107be4b231d3def2f53100f88`. These values came from deterministic regeneration into temporary paths; the ignored `sbom/` artifacts were not used as evidence and retain older lock digests. |

An initial workspace aggregate for this workstream exposed one stale test expectation: `privacy::tests::transport_mode_default_is_direct_without_an_anonymity_claim` still asserted the pre-change `Direct` default (56 passed, 1 failed in `p2p-network --lib`). It was corrected to assert `TorRequired` and renamed to `transport_mode_default_is_tor_required_and_direct_is_opt_in`; the targeted rerun and the final workspace aggregate above both passed. The earlier 394/0 workspace and 22/0 GUI results in section 8 remain historical and are not current evidence.

No gate here establishes verified Tor operation, proxy identity or reachability, DNS/IPv6 leak freedom, traffic-analysis defense, anonymity, unlinkability guarantees, a fully compromised-endpoint defense, or production readiness. Random v4 route tags remove link-by-tag only; relays/proxies and network observers can still see timing, size, direction, volume, coarse length, and the transport peer. `TorRequired` is a fail-closed configuration policy requiring a user-supplied SOCKS5 proxy, not an observed anonymity property. M13 capabilities remain off/empty by default, relayed file transfer remains disabled, and `NetworkConfig::pq_transport` remains `None` unless explicitly configured.

## 13. Historical security-hardening local gates (2026-11-28, uncommitted worktree)

These gates were authoritative for an earlier uncommitted work based on
`HEAD 522017f52bb0ce69e9f2b10fc1f208492fcd5570`. They cover the completed
phases 0–9 in `SECURITY_IMPLEMENTATION_ROADMAP.md`: persistent contact trust,
honest external-SOCKS5 routing, v4 wire hardening, bounded MLS refresh,
storage symlink hardening, verified-contact PQ pins, offline queue expiry and
receipt deletion, and expanded fuzz/SBOM coverage. Everything below was run
locally from the repository root with the installed default toolchain and
`--offline`/`--locked` where shown. No CI, release, commit, push, PR, review,
merge, user/manual, two-machine, packet-capture, visual-GUI, external, or
production-readiness claim follows from these results.

| Gate | Command | Current local result |
| --- | --- | --- |
| Formatting | `cargo fmt --all`, `cargo fmt --manifest-path fuzz/Cargo.toml`, followed by both `-- --check` variants | Passed. |
| Diff hygiene | `git diff --check` | Passed. |
| Diagnostics | `python3 scripts/check_diagnostics.py` | Passed; **75 Rust source files** checked. |
| Workspace check | `cargo check --offline --locked --workspace --all-targets` | Passed. |
| Workspace clippy | `cargo clippy --offline --locked --workspace --all-targets -- -D warnings` | Passed after fixing two advisory lints in the new/changed code. |
| Workspace tests | `cargo test --offline --locked --workspace -- --test-threads=1` | Passed; **442 passed, 0 failed** across **28 non-empty suites**, one empty `p2p_desktop` main binary, and 11 empty doc-test targets. Breakdown: chat 104 (82 lib + 2 trust integration + 20 controller integration), core 4, crypto 9, desktop 21, files 21, groups 30, identity 77 (74 lib + 3 integration), messaging 30 (27 lib + 3 integration), network 82 (62 lib + 20 integration), security 11, storage 53. |
| Identity library | `cargo test --offline --locked -p p2p-identity --lib -- --test-threads=1` | Passed; **74 passed, 0 failed**, including changed-pin, mutual SAS, redacted `Debug`, and strict public-record tests. |
| Network library | `cargo test --offline --locked -p p2p-network --lib -- --test-threads=1` | Passed; **62 passed, 0 failed**, including external-SOCKS5 fail-closed behavior, legacy alias behavior, and `ManagedTor` rejection. |
| Chat library | Final workspace aggregate (`cargo test --offline --locked --workspace -- --test-threads=1`), `p2p-chat --lib` suite | Passed; **82 passed, 0 failed**, including v4 wrong-MAC/cross-conversation/ambiguous-route tests, key-refresh tests, offline expiry/legacy/receipt tests, and verified-contact pin tests. No separate standalone chat-library rerun is claimed after the final GUI assertion fix. |
| Messaging library | `cargo test --offline --locked -p p2p-messaging --lib -- --test-threads=1` | Passed; **27 passed, 0 failed**, including bounded conversation state, receipt-sender binding, and envelope codec gates. |
| Trust integration | `cargo test --offline --locked -p p2p-chat --test contact_trust` | Passed; **2 passed, 0 failed**: wrong SAS blocks setup, correct mutual SAS promotes trust, and PQ pins fail closed without a verified contact store. |
| Storage symlink hardening | `cargo test --offline --locked -p p2p-storage --test vault` (targeted vault-symlink cases) | Passed; **2 passed, 0 failed** for symlinked vault directory and symlinked ancestor rejection. |
| Offline queue | Targeted offline-queue unit tests and `cargo test --offline --locked -p p2p-chat --test controller offline` | Passed; local-expiry, legacy-expiry, and verified-receipt deletion unit tests passed; offline integration **2 passed, 0 failed**. |
| v4 messaging | Targeted `cargo test --offline --locked -p p2p-messaging` v4 malformed-header case | Passed; **1 passed, 0 failed**. |
| Key refresh | `cargo test --offline --locked -p p2p-chat --lib key_refresh` | Passed; **2 passed, 0 failed** for bounded policy/explicit refresh and no forced pending or non-admin refresh. |
| Desktop GUI feature | `cargo test --offline --locked -p p2p-desktop --features gui -- --test-threads=1` | Passed; **24 passed, 0 failed**; no visual GUI inspection is claimed. |
| Desktop native feature | `cargo check`/`cargo clippy -- -D warnings`/`cargo build --offline --locked -p p2p-desktop --features native` | Passed; no installer run or visual inspection is claimed. |
| Fuzz workspace | `cargo check --offline --locked --manifest-path fuzz/Cargo.toml --all-targets` and matching `cargo clippy ... -- -D warnings` | Passed for all ten targets, including `fuzz_v4_envelope`, `fuzz_trust_contact`, and `fuzz_vault_db`. `cargo fuzz --version` reports `no such command: fuzz`, so no fuzz build, corpus, or campaign result is claimed. |
| Fuzz boundary coverage | `python3 scripts/list_fuzz_targets.py` | Passed; all ten declared targets were listed and the required codec, trust/contact, and at-rest boundaries were present with no duplicate names. |
| Workflow definition | YAML parse of `.github/workflows/security.yml` with `yaml.safe_load` | Passed. The workflow pins `cargo-audit 0.23.0`, `cargo-deny 0.22.1`, and `cargo-fuzz 0.13.2`, verifies their versions, compares committed SBOM baselines with fresh output, and derives its fuzz smoke from every declared target. No CI execution is claimed. |
| Root advisories | `cargo audit --no-fetch --stale --file Cargo.lock` and `cargo deny --locked --offline --manifest-path Cargo.toml check` | Audit scanned **713** crate dependencies with **0 vulnerabilities** and **5 allowed unmaintained warnings** (`paste`, `proc-macro-error2`, `zbus_names`, `zvariant`, `zvariant_derive`); deny ended `advisories ok, bans ok, licenses ok, sources ok`. |
| Fuzz advisories | `cargo audit --no-fetch --stale --file fuzz/Cargo.lock` and `cargo deny --locked --offline --manifest-path fuzz/Cargo.toml check` | Audit scanned **489** crate dependencies with **0 vulnerabilities** and **2 allowed unmaintained warnings** (`paste`, `proc-macro-error2`); deny ended `advisories ok, bans ok, licenses ok, sources ok`. |
| SBOM baselines and determinism | Fresh `python3 scripts/generate_sbom.py` output compared with committed `sbom/root.spdx.json` and `sbom/fuzz.spdx.json`, then a second regeneration compared with `cmp` | Passed. Root: 489 packages/1643 relationships, lock SHA-256 `e3d1117924e2183740d309a6f3f6a49ecd31b1c8b61ab01432de1594e15b5a11`, SBOM SHA-256 `8180257847b5ddb600ab43cef3879b4943998e0fa08e6b5e77a79dc350707090`. Fuzz: 489 packages/1616 relationships, lock SHA-256 `8857a0034651772d93b2d745f9351ae50d59e5aa5fea0baa53c1221d3757588f`, SBOM SHA-256 `cd22084c2b0a9971d43262d82c10e53702cd5fa37c9ff881ab8d778b7e00c502`. Both committed baselines byte-matched fresh generation and the second regeneration. |

An earlier workspace clippy run exposed two advisory lints in the new/changed
code (`u64::try_from` on an already-`u64` value in `KeyRefreshPolicy` and an
unnecessary `to_string` in the GUI trust-row view). Both were fixed, formatting
was rerun, and the final workspace check/clippy/test gates above passed on the
resulting tree. An earlier diagnostic run flagged derived `Debug` output for
verification nonces; those fields are now redacted by manual `Debug`
implementations, and the final guard passed with 75 sources checked. An earlier
full aggregate exposed one stale GUI assertion still expecting `Direct TCP +
Noise`; the default is `ExternalSocks5`, so the assertion was corrected, the
targeted test and GUI-feature suite were rerun (24 passed, 0 failed), and the
final workspace aggregate above passed on the corrected tree.

No gate in this section establishes verified Tor operation, proxy identity or
reachability, DNS/IPv6 leak freedom, traffic-analysis defense, anonymity,
unlinkability, complete metadata confidentiality, automatic post-compromise
recovery, full-vault rollback protection, long fuzz coverage, signed release
identity, build provenance, reproducibility, CI success, or production
readiness. The claim boundaries in `SECURITY_FINAL_REPORT.md` remain authoritative.

## 14. Historical embedded Arti managed Tor local gates (2026-11-29, uncommitted worktree)

Section 14 records the historical embedded-Arti baseline gate record for the
uncommitted work based on
`HEAD 10d788891560e0eaad85d2dbfcc344a3af3c9c31`. It adds embedded upstream
Arti `0.48.0` managed Tor, real Arti bootstrap/onion-service status, an
application-private persistent onion identity, strict mode validation, and an
ML-DSA-65 onion-binding gate. Section 17 is authoritative for the current tree;
earlier sections and `SECURITY_TESTS.md` section 13 are historical for older
trees. All results below are local-only;
no CI, release, commit, push, PR, review, merge, user/manual, two-machine,
packet-capture, visual-GUI, real-Tor-network, or external verification claim
follows from them.

| Gate | Command | Current local result |
| --- | --- | --- |
| Formatting | `cargo fmt --all` and `cargo fmt --all -- --check` | Passed. |
| Diff hygiene | `git diff --check` | Passed after the final source and documentation reconciliation. |
| Workspace check | `cargo check --workspace --all-targets` | Passed. |
| Workspace clippy | `cargo clippy --workspace --all-targets -- -D warnings` | Passed after fixing two advisory lints in the new Arti code (`io::Error::other` and a default-struct initializer in a test). |
| Network library | `cargo test -p p2p-network --lib` | Passed; **80 passed, 0 failed, 1 ignored**. The ignored case is `tor::runtime::tests::opt_in_real_arti_bootstrap_and_onion_publication`. |
| Desktop library | `cargo test -p p2p-desktop --lib` | Passed; **23 passed, 0 failed**, including Arti/onion status, non-anonymity, and route-aware discovery-control assertions. |
| Full workspace aggregate | `cargo test --workspace` | Passed; **466 passed, 0 failed, 1 ignored** across **28 non-empty suite binaries**, one empty `p2p_desktop` main binary, and 11 empty doc-test targets. This exact command was run after the final code fixes without `--locked` or `--test-threads=1`. Breakdown: chat 104 (82 lib + 2 trust integration + 20 controller integration), core 4, crypto 9, desktop 23, files 21, groups 30, identity 81 (78 lib + 3 integration, including four new onion-binding tests), messaging 30, network 100 (80 lib + 20 integration, with one ignored opt-in real-network test), security 11, storage 53. |
| Root SBOM determinism | `python3 scripts/generate_sbom.py --manifest-path Cargo.toml --workspace-name root --output sbom/root.spdx.json`, run twice and compared byte-for-byte | Passed; **747 packages, 3065 relationships**, `Cargo.lock` SHA-256 `832efe9a34611f2f341910866caf874f3ff3063642a5d2590da3b32078fc1fa8`, `sbom/root.spdx.json` SHA-256 `db019455c65682957125c4f8f98ff3d74b74211398982a275f24333bd90af18a`. The second generation was byte-identical. |

A read-only source review found that the pre-authentication wrapper dropped
inbound events without an IP component, which would have discarded every Arti
onion stream before libp2p upgrades. It now charges IP-less streams to one
bounded no-observed-IP bucket; two unit tests cover the shared budget and the
transport-level inbound event. The same review led to a bounded 60-second onion
binding deadline for managed Tor, disabling Kademlia along with the other
direct-discovery controls in privacy route modes, and failing startup closed
when no application-local data directory is available. These are source and
unit-test fixes only; no real Tor stream, bootstrap, or publication was tested.

An earlier full-workspace attempt for this tree exceeded its 900,000 ms timeout
without an observed failure and was superseded by the completed aggregate
above. The ignored Arti test requires a real network and is not part of any
passing count. The fuzz SBOM was not regenerated for this workstream.
`cargo-fuzz` is not installed locally, so no current fuzz build, corpus, or
smoke campaign is claimed. No current `cargo audit`, `cargo deny`, GUI-feature,
native-feature, or CI result is claimed for this Arti workstream; only the
exact gates in this section and in `docs/TOR_INTEGRATION.md` are current
evidence.

These unit and source-level gates establish parsing, status mapping, state
machine, validation, binding-verification, inbound-admission, and GUI-label
behavior only. They do
not establish real Tor bootstrap, onion descriptor publication, two-instance
onion reachability, DNS/IPv6 leak freedom, packet-level privacy, traffic
correlation resistance, anonymity, production-grade Arti onion-service
maturity, or production readiness. Tor use remains visible to the ISP/local
network, entry guards can observe the source IP, stable onion identities are
correlatable, Tor is not end-to-end encryption, and endpoint compromise plus
timing/volume analysis remain in scope. `ExternalSocks5` remains an unverified
user-supplied proxy route; reachability or an onion address never changes
contact trust. See `docs/TOR_INTEGRATION.md` for the integration boundary.

## 15. Managed Tor network privacy hardening and external observation (2026-11-29, uncommitted worktree)

Section 15 records the historical network-privacy hardening gate record.
Sections 14 and 16 remain historical for their workstreams, and section 17 is
authoritative for the current tree. All results below were executed on the
then-final uncommitted tree, after the diagnostic guard fixes. No CI, commit,
push, PR, review, merge, release, signed artifact,
real-Tor-network, two-instance, production privacy, or anonymity claim follows
from them.

| Gate | Command | Final local result |
| --- | --- | --- |
| Formatting | `cargo fmt --all` then `cargo fmt --all -- --check` | Passed. |
| Diff hygiene | `git diff --check` | Passed. |
| Workspace check | `cargo check --workspace --all-targets` | Passed. |
| Workspace clippy | `cargo clippy --workspace --all-targets -- -D warnings` | Passed. |
| Diagnostic guard | `python3 scripts/check_diagnostics.py` | Passed; **82 Rust source files checked**. |
| Network library | `cargo test -p p2p-network --lib` | Passed; **88 passed, 0 failed, 1 ignored**. The ignored case remains the opt-in real-network Arti test. |
| Desktop library | `cargo test -p p2p-desktop --lib` | Passed; **24 passed, 0 failed**. |
| Probe build | `cargo build -p p2p-network --example managed_tor_privacy_probe` | Passed. |
| External harness | `python3 scripts/network_privacy_harness.py --profile <profile> --cases startup direct-v4 direct-v6 dns relay onion --hold-ms <900|1200> --timeout 45` | Passed in **dual**, **ipv4-only**, **ipv6-only**, and **interface-flap**: **6/6 cases PASS** per profile, **0 FAIL**, **0 INCONCLUSIVE**. The positive detector self-test passed in every run. Evidence is under `/tmp/opencode/network-privacy-evidence/`. |
| Full workspace aggregate | `cargo test --workspace` | Passed; **475 passed, 0 failed, 1 ignored** across **28 non-empty suite binaries**, one empty `p2p_desktop` main binary, and 11 empty doc-test targets. Breakdown: chat 104, core 4, crypto 9, desktop 24, files 21, groups 30, identity 81, messaging 30, network 108 (88 lib + 20 integration, one ignored opt-in real-network test), security 11, storage 53. Log: `/tmp/opencode/final-network-privacy-workspace-tests.log`. |

New tests added for this workstream include:

- `managed_tor_traffic_requires_arti_bootstrap_readiness` — proves the helper
  gate withholds Managed Tor traffic until Arti reports bootstrap readiness and
  does not affect non-managed routes.
- `managed_tor_worker_guard_rejects_direct_and_mismatched_onion_dials` — proves
  the worker rejects direct addresses and onion/PeerId mismatches.
- `managed_tor_swarm_construction_fails_without_artis_handles` — proves managed
  Tor fails closed if Arti transport handles are missing.
- `managed_tor_public_dial_rejects_every_direct_shape` — proves IPv4, IPv6,
  QUIC, DNS, and circuit addresses never reach the worker command queue.
- `unimplemented_identity_lifecycles_fail_closed`,
  `disabled_onion_service_and_invalid_continuity_pin_fail_closed`, and
  `onion_continuity_pin_detects_a_replaced_keystore` — prove identity policy
  and continuity-pin fail-closed behavior.
- `tor_status_debug_redacts_public_onion_identity` — proves debug output does
  not expose the local onion address or raw HsID.
- `route_semantics_never_presents_socks5_as_tor` — proves GUI wording never
  presents external SOCKS5 as verified Tor or an anonymity guarantee.

The external harness is not a mock-transport assertion. It runs the real worker
probe in a Linux user/network/mount namespace with a minimal chroot for Arti's
strict directory checks, observes all packets with `tcpdump` and process syscalls
with `strace`, and fails on any packet or socket syscall involving the synthetic
peer/DNS endpoints or an explicit IPv4/IPv6 bind. Its positive control proves the
detector catches an intentional direct bind/connect. The Arti relay sockets seen
in `strace` are expected and are not treated as direct peer exposure.

These gates establish route isolation and absence of prohibited direct peer
endpoints in the tested isolated cases. They do **not** establish real Arti
bootstrap, onion descriptor publication, two-instance onion reachability, real
Internet DNS/IPv6 leak freedom, traffic-correlation resistance, anonymity,
Arti production maturity, or production readiness. The detailed audit,
invariants, roadmap, identity analysis, and revised assessment are in
`docs/NETWORK_PRIVACY_AUDIT.md`; the progress record is
`NETWORK_PRIVACY_PROGRESS.md`; the decision record is
`docs/DECISIONS/ADR-0017-managed-tor-network-privacy.md`.

## 16. Real-network Arti, bridge/PT, MLS scheduling, and CI wiring (2026-11-29, uncommitted worktree)

This section extends section 15 with the P0 anonymity-verification work, stable
bridge/PT configuration, library-owned MLS refresh scheduling, and harness CI
wiring. It is historical for the current tree; section 17 is authoritative. It
does not supersede section 15's isolated harness results. No CI run,
commit, push, PR, review, merge, release, real-Internet pcap, traffic-correlation
test, or anonymity claim follows from these results.

| Gate | Command | Local result |
| --- | --- | --- |
| Opt-in real Arti bootstrap + onion publication | `cargo test -p p2p-network --lib opt_in_real_arti -- --ignored --nocapture` | **PASS**: 1 passed, 0 failed, 88 filtered; finished in **27.30 s**. Status reached `bootstrap_ready=true`, `onion_published=true`, and a `.onion` address. The test now creates its private 0700 data dir under `$HOME` (not a world-writable temp parent) with a 600 s timeout and a diagnostic panic that reports the last bootstrap/onion state. Log: `/tmp/opencode/arti-optin-test.log`. |
| Two-instance real-network reachability probe | `cargo run -p p2p-network --example managed_tor_two_instance_probe` with two private HOME-based Arti dirs | **PASS**: two distinct Arti onion services published; A dialed B via `/onion3/<base32>:443/p2p/<peer-id>`; `a_sees_b=true`, `b_sees_a=true`; exit 0. Evidence: `/tmp/opencode/two-instance-1795967767/`. |
| Real-network syscall observation | `strace -f -qq -xx -s 256 -e trace=%network` around the two-instance probe | **Observed**: 17 connects, all to standard Tor relay ports (143/443/9001/9200/6881/10138/18360); 5 IPv6 connects all `ENETUNREACH` (no global IPv6 route); 0 `bind()`, 0 `listen()`, 0 port-53 syscalls; 494 `sendto` TLS writes on relay sockets. This is syscall-level evidence, **not** packet capture. Raw trace and decoded summary are in the evidence directory. |
| Real packet capture attempt | `tcpdump -i wlp3s0 'udp port 53'` | **Blocked**: `You don't have permission ... CAP_NET_RAW may be required`; passwordless `sudo` is unavailable, and `unshare -Ur` capabilities do not apply to host-owned interfaces. No real-Internet pcap result is claimed. |
| Bridge/PT validation tests | `cargo test -p p2p-network --lib bridge_mode` and `valid_pt_bridge` | **PASS**: both tests. Default is `TorBridgeMode::Disabled`; empty sets, direct (non-PT) bridge lines, missing PT binaries, and relative binary paths fail closed; a valid explicit obfs4-style configuration builds an Arti client config. |
| MLS refresh scheduler test | `cargo test -p p2p-chat --lib poll_throttles_automatic_refresh` | **PASS**: 1 passed, 0 failed; finished in 4.68 s. A `poll()` tick starts exactly one signed Update commit for an overdue group, an 8-tick event burst inside the throttle starts none, and an elapsed throttle permits exactly one more. |
| Diagnostic guard with new probe | `python3 scripts/check_diagnostics.py` | **PASS**: 83 Rust source files checked (up from 82; the new example is included). |
| Final static gates (after all edits) | `cargo fmt --all -- --check`, `git diff --check`, `cargo check --workspace --all-targets`, `cargo clippy --workspace --all-targets -- -D warnings` | **PASS**: all four. Clippy initially flagged an argument-less `format!` in the new bridge test; it was replaced with `.to_owned()` and the rerun passed. |
| Focused libraries (after all edits) | `cargo test -p p2p-network --lib`, `cargo test -p p2p-desktop --lib` | **PASS**: network **90 passed, 0 failed, 1 ignored** (the opt-in real-network test); desktop **24 passed, 0 failed**. |
| Final harness rerun | `scripts/network_privacy_harness.py --profile <dual\|ipv4-only\|ipv6-only\|interface-flap> --cases startup direct-v4 direct-v6 dns relay onion --hold-ms 900 --timeout 45` | **PASS**: 6/6 cases and a positive detector control in each profile. Evidence: `/tmp/opencode/network-privacy-evidence-final/`. |
| Locked probe build | `cargo check --locked -p p2p-network --example managed_tor_privacy_probe` | **PASS**: the updated `Cargo.lock` supports the CI job's `--locked` build. |

New/changed behavior covered here:

- `TorBridgeMode::{Disabled, Bridges}` and `ManagedPtTransport` add stable
  Arti `pt-client` support. `pt-client` implies `bridge-client` and is pinned at
  `0.48.0`; no experimental API, restricted discovery, or `__is_experimental`
  feature is enabled. `tor-ptmgr 0.48.0` is added to the lockfile.
- Bridge mode requires PT protocols for every bridge line, absolute literal
  executable PT binaries supplied by the operator, bounded lines/arguments,
  and no bridge-less fallback. Compiled-in direct fallback caches are cleared.
  Real obfs4/snowflake bootstrap is **not** verified: no PT binary or working
  bridge line was available locally.
- MLS key-age refresh is now library-owned in `MessengerController::poll()`,
  with a monotonic 2 s check throttle and at most one due Update commit per
  tick. The desktop no longer calls `refresh_one_due_key()` from its repaint
  path. Peer frames do not supply timing or start commits. This is bounded
  key-age scheduling, not full PCS or recovery from continuing compromise.
- `.github/workflows/security.yml` gains the
  `network-privacy-observation` job on pinned `ubuntu-24.04`. It installs
  `iproute2`, `tcpdump`, `strace`, preflights `sudo unshare -Urmn true`, builds
  the probe with `--locked`, runs the six harness cases in the `dual` profile,
  requires the positive detector self-test, has no `continue-on-error` or
  `--skip-self-test`, uploads evidence, and is restricted to same-repository
  events so fork PRs do not execute checkout code under `sudo`. No CI run is
  claimed for this uncommitted tree.

The opt-in and two-instance probes show that real Arti bootstrap, onion
publication, and mutually authenticated onion reachability work in this
environment. They do **not** establish real-Internet pcap-level DNS/IPv6 leak
freedom, anonymity, unlinkability, traffic-analysis resistance, bridge/PT
bootstrap, or production readiness. Detailed evidence and boundary notes are in
`/tmp/opencode/two-instance-1795967767/EVIDENCE.md`, `docs/TOR_INTEGRATION.md`,
`docs/CI_LIMITATIONS.md`, and `docs/NETWORK_PRIVACY_AUDIT.md`.

## 17. Current-tree gate record (2026-11-29, updated 2026-11-30, uncommitted worktree)

Section 17 is the authoritative local gate record for the current uncommitted
worktree based on `HEAD 17f927a46ff3fd75b47cf7e6eabc498a9a89e2dd`. It includes
the explicit opt-in signed onion routing-state layer, strict HSID parsing,
honest scanner/status rows, schema-v8 routing state, schema-V9 pairwise
credentials, Unix/Windows path guards, the `p2p-platform-acl` facade, and the
prepared Windows CI job. The current Phase 1 work adds HKDF-derived
per-relationship keys, encrypted pairwise records, and explicit controller
lifecycle APIs; it does not use those credentials in libp2p transport, MLS,
setup/file frames, PQ admission, onion binding, or trust decisions. Later
2026-11-30 additions are source-first owner decisions and narrow Phase 2
groundwork: a crate-private transport-key adapter, a signed pairwise route
record, schema-V10 encrypted route metadata, strict transport-to-logical
translation helpers, and internal owner-qualified request correlation keys with
a `Global` sentinel. No network worker consumes a pairwise key or signed route,
and public request IDs and single-swarm behavior are unchanged. Sections
14–16 are historical for their workstreams. Every result below was produced
locally on this Linux host; no clean-tree CI run, commit, push, PR, review,
merge, release, signed artifact, external audit, Windows execution, real-Internet
packet capture, traffic-correlation test, or production-readiness verification
is claimed.

### Static, feature, focused, and aggregate gates

| Gate | Exact command | Current result |
| --- | --- | --- |
| Formatting and diff hygiene | `cargo fmt --all -- --check`; `git diff --check` | Pass. Logs: `/tmp/opencode/phase2-multisvc-fmt-final.log`, `/tmp/opencode/phase2-multisvc-diffcheck-final.log`. |
| Locked workspace check | `cargo check --locked --workspace --all-targets` | Pass. Log: `/tmp/opencode/phase2-multisvc-workspace-check.log`. |
| Locked workspace clippy | `cargo clippy --locked --workspace --all-targets -- -D warnings` | Pass. Log: `/tmp/opencode/phase2-multisvc-clippy-ws.log`. |
| Diagnostic guard | `python3 scripts/check_diagnostics.py` | Pass; **89 Rust source files** checked. Log: `/tmp/opencode/phase2-multisvc-diagnostics.log`. |
| Desktop GUI features | `cargo check --locked -p p2p-desktop --features gui`; `cargo clippy --locked -p p2p-desktop --features gui --all-targets -- -D warnings`; `cargo build --locked -p p2p-desktop --features gui` | Pass. No visual GUI inspection is claimed. Log: `/tmp/opencode/phase1-final-focused.log`. |
| Desktop native features | `cargo check --locked -p p2p-desktop --features native`; `cargo clippy --locked -p p2p-desktop --features native --all-targets -- -D warnings`; `cargo build --locked -p p2p-desktop --features native` | Pass. Native dialog execution is not claimed. Log: `/tmp/opencode/phase1-final-focused.log`. |
| Identity library | `cargo test --locked -p p2p-identity --lib` | Pass; **95 passed, 0 failed, 0 ignored**. Includes pairwise derivation, cross-relationship separation, global-root exclusion, tampering, root-rotation, and rotation/revocation tests plus existing proof/route/trust tests. Log: `/tmp/opencode/phase1-final-focused.log`. |
| Vault integration | `cargo test --locked -p p2p-storage --test vault` | Pass; **36 passed, 0 failed, 0 ignored**. Includes schema-V9 encrypted pairwise round trip, restart, raw sentinel, 256-record cap, generation/state downgrade, and Unix symlink regressions. Windows reparse-point/ACL tests are compile-gated and not executed here. Log: `/tmp/opencode/phase1-final-focused.log`. |
| Pairwise controller lifecycle | `cargo test --locked -p p2p-chat --lib pairwise_identity_lifecycle_survives_restart_without_changing_trust` | Pass; **1 passed, 0 failed, 0 ignored**. Create/rotate/revoke/delete and restart leave `ContactTrustState::Unverified`; SAS, MLS, onion, and transport state are unchanged. Log: `/tmp/opencode/phase1-final-focused.log`. |
| Pairwise transport adapter groundwork | `cargo test --locked -p p2p-network --lib pairwise_transport` | Pass; **5 passed, 0 failed, 0 ignored**. Distinct relationship/rotation `PeerId`s, root/contact mismatch rejection, revoked/superseded rejection, future-dated/expired rejection, and redacted `Debug`. This imports a key only; no listener, dial, swarm, or Arti service is used. Log: `/tmp/opencode/phase2-groundwork-focused.log`. |
| Pairwise route identity record | `cargo test --locked -p p2p-identity --lib pairwise_route` | Pass; **5 passed, 0 failed, 0 ignored**. Wrong-credential, strict encode/decode, explicit revocation, future-date, and global-root exclusion checks. Metadata only; no Arti service. Log: `/tmp/opencode/phase2-route-identity-focused.log`. |
| Pairwise route encrypted storage | `cargo test --locked -p p2p-storage --test vault pairwise_route`; `cargo test --locked -p p2p-storage --test vault strict_pairwise_selection` | Pass; **3 + 1 passed, 0 failed, 0 ignored**. Encrypted round trip, restart, raw database sentinel scan, state/generation tamper and downgrade rejection, 256-record cap, ambiguous/future strict selection. Log: `/tmp/opencode/phase2-route-storage-focused.log`. |
| Pairwise route translation | `cargo test --locked -p p2p-chat --lib pairwise_route_translation` | Pass; **1 passed, 0 failed, 0 ignored**. Authenticated pairwise transport maps to the logical contact and active signed route; revoke removes translation while trust stays `Unverified`. Log: `/tmp/opencode/phase2-route-controller-focused.log`. |
| Request owner correlation groundwork | `cargo test --locked -p p2p-network --lib request_owner`; `cargo test --locked -p p2p-network --lib single_swarm_keeps_public_request_ids` | Pass; **1 + 1 passed, 0 failed, 0 ignored**. Owner keys do not collide across relationship or generation; the current global namespace preserves public `MessageRequestId` behavior. No second swarm exists. Log: `/tmp/opencode/phase2-owner-focused.log`. |
| Tor per-service config validation | `cargo test --locked -p p2p-network --lib additional_service_config_rejects_invalid_shape_and_multi_service_activation` | Pass; **1 passed, 0 failed, 0 ignored**. Duplicate nickname/port/pin, invalid pin, bounded count fail closed; non-empty additional services require explicit `allow_additional_services_groundwork=true`; opt-in config validates. Log: `/tmp/opencode/phase2-multisvc-net-lib.log`. |
| Tor tagged demux lookup | `cargo test --locked -p p2p-network --lib service_nickname_lookup_is_exact_and_fail_closed` | Pass; **1 passed, 0 failed, 0 ignored**. Unknown and ambiguous service mappings fail closed. Log: `/tmp/opencode/phase2-tor-demux-test.log`. |
| Tor per-service status snapshot | `cargo test --locked -p p2p-network --lib onion_status_updates_service_snapshot_and_mirrors_legacy_fields` | Pass; **1 passed, 0 failed, 0 ignored**. Primary legacy fields mirrored; per-service snapshot updated. Log: `/tmp/opencode/phase2-multisvc-net-lib.log`. |
| Tor non-primary status isolation | `cargo test --locked -p p2p-network --lib non_primary_onion_status_does_not_mirror_legacy_fields` | Pass; **1 passed, 0 failed, 0 ignored**. Non-primary service status updates per-service snapshot only; primary legacy fields unchanged. Log: `/tmp/opencode/phase2-multisvc-net-lib.log`. |
| Network pairwise owner routing fail-closed | `cargo test --locked -p p2p-network --lib pairwise_owner_commands_fail_closed_without_registered_worker` | Pass; **1 passed, 0 failed, 0 ignored**. Unregistered pairwise owner fails closed. Log: `/tmp/opencode/phase2-impl-net-lib.log`. |
| Network pairwise owner routing isolation | `cargo test --locked -p p2p-network --lib pairwise_owner_commands_route_to_registered_worker` | Pass; **1 passed, 0 failed, 0 ignored**. Registered pairwise owner routes only to its worker; global not polluted. Log: `/tmp/opencode/phase2-impl-net-lib.log`. |
| Strict HSID parser | `cargo test --locked -p p2p-network --lib hsid_helper_accepts_only_canonical_valid_onion_strings` | Pass; **1 passed, 0 failed, 0 ignored**. Only canonical lowercase 56-character v3 `.onion` strings accepted by `HsId`; no dial target is created. Log: `/tmp/opencode/phase1-final-focused.log`. |
| Rotation routing state only | `cargo test --locked -p p2p-chat --lib contact_onion_rotation_updates_only_routing_state` | Pass; **1 passed, 0 failed, 0 ignored**. Trust, SAS, and transport state are unchanged. Log: `/tmp/opencode/phase1-final-focused.log`. |
| Scanner status wording | `cargo test --locked -p p2p-desktop --lib scanner_rows_reflect_configuration_without_implying_a_clean_result` | Pass; **1 passed, 0 failed, 0 ignored**. Default `NoScanner` and empty release allowlist are reported without “safe”, “clean”, or “malware-free” claims. Log: `/tmp/opencode/phase1-final-focused.log`. |
| Rotation GUI wording | `cargo test --locked -p p2p-desktop --lib onion_rotation_rows_separate_route_state_from_trust` | Pass; **1 passed, 0 failed, 0 ignored**. Route state is separated from trust and Arti reachability. Log: `/tmp/opencode/phase1-final-focused.log`. |
| Full workspace aggregate | `cargo test --locked --workspace` | **PASS**: **531 passed, 0 failed, 1 ignored** across 28 non-empty suite binaries and 42 total suite result blocks; `EXIT_STATUS=0`. Log: `/tmp/opencode/phase2-impl-workspace-tests-rerun2.log`. Two prior full-workspace runs hit unrelated chat integration timeouts (`released_file_is_stored_encrypted_and_quarantine_deleted_only_on_request`, `stalled_transfer_times_out_and_terminal_state_allows_a_new_transfer`); both passed on isolated rerun (`/tmp/opencode/phase2-rerun-chat.log`, `/tmp/opencode/phase2-rerun-chat2.log`). |

The passed-test breakdown by crate was: chat 108, core 4, crypto 9, desktop 28,
files 21, groups 30, identity 103, messaging 30, network 124, platform-acl 0,
security 11, and storage 63. There were 42 suite result blocks: 28 non-empty and
14 empty. The 14 empty targets were the desktop main binary, the platform-acl
library on Linux (its DACL tests are Windows-gated), and 12 doc-test targets.
The single ignored test is the opt-in real Arti probe, which was run separately
and is not part of any passing aggregate count. The authoritative aggregate was
run on the current Phase 2 groundwork worktree. Documentation-only edits made
afterward do not change compilation or test behavior; `git diff --check` is
rerun after those edits.

### Real and synthetic network evidence

The observations in this table were produced before the Phase 1 identity-only
changes and are retained as earlier-tree network evidence. They were not rerun
on the final Phase 1 worktree, and they do not establish any pairwise-routing,
mailbox, mixnet, cover-traffic, or traffic-analysis property.

| Gate | Exact command / evidence | Earlier-tree result |
| --- | --- | --- |
| Synthetic network harness | `python3 scripts/network_privacy_harness.py --profile <dual\|ipv4-only\|ipv6-only\|interface-flap> --cases startup direct-v4 direct-v6 dns relay onion --hold-ms 900 --timeout 45`; logs `/tmp/opencode/final-harness.log`, evidence `/tmp/opencode/network-privacy-evidence-final/` | **PASS**: 6/6 cases and a positive detector control in each profile. This is isolated synthetic-network pcap/strace evidence only. |
| Opt-in real Arti bootstrap/publication | `cargo test -p p2p-network --lib opt_in_real_arti -- --ignored --nocapture`; log `/tmp/opencode/arti-optin-test.log` | **Earlier-tree PASS**: 1 passed; `bootstrap_ready=true`, `onion_published=true`, local `.onion` address. Not part of the normal aggregate and not rerun on the final tree. |
| Two-instance onion reachability | `cargo run -p p2p-network --example managed_tor_two_instance_probe`; evidence `/tmp/opencode/two-instance-1795967767/` | **Earlier-tree PASS**: two distinct local Arti services published and mutually authenticated onion reachability observed; not rerun on the final tree. |
| Real-network syscall observation | `strace -f -qq -xx -s 256 -e trace=%network` around the two-instance probe; evidence `/tmp/opencode/two-instance-1795967767/` | Earlier-tree observation: relay-port connects only; no `bind()`, `listen()`, or port-53 syscalls. This is syscall-level evidence, not packet capture. |
| Real-Internet pcap | `tcpdump` on a live host interface | **Blocked**: `CAP_NET_RAW` unavailable. No real-Internet DNS/IPv6 leak or traffic-correlation result is claimed. |

### Supply-chain and release gates

| Gate | Exact command | Current result |
| --- | --- | --- |
| Root SBOM determinism | `python3 scripts/generate_sbom.py --manifest-path Cargo.toml --workspace-name root --output sbom/root.spdx.json`, regenerated to a temporary file and compared byte-for-byte | **749 packages, 3094 relationships**; `Cargo.lock` SHA-256 `4868ea553a049bd9fbb6b58de2a2c74941d4d355162b4b9018bcc484f67e7950`; `sbom/root.spdx.json` SHA-256 `4e2bcc3fb770b0b91405fb2cc8c611f7f57d054b25409c6c1f7ea65575388bda`; second generation byte-identical. Log: `/tmp/opencode/phase1-sbom.log`. |
| Fuzz SBOM determinism | `python3 scripts/generate_sbom.py --manifest-path fuzz/Cargo.toml --workspace-name fuzz --output sbom/fuzz.spdx.json`, regenerated to a temporary file and compared byte-for-byte | **751 packages, 3070 relationships**; `fuzz/Cargo.lock` SHA-256 `45a89938eedf4c3c9a264c9b49fbb5a520c639a4f115d023d15acc0be64e4870`; `sbom/fuzz.spdx.json` SHA-256 `bc28d67785168f02698730780622183d4ca8d69b71e27864111b1698f5eeddc1`; second generation byte-identical. The stale fuzz lock was first refreshed with `cargo metadata --offline --format-version 1 --manifest-path fuzz/Cargo.toml`. Log: `/tmp/opencode/phase1-sbom.log`. |
| RustSec advisories | `cargo audit --no-fetch --stale --file Cargo.lock` | **FAIL**: 3 vulnerabilities — `crypto-bigint 0.5.5` (`RUSTSEC-2026-0387`), `libsqlite3-sys 0.38.2` (`RUSTSEC-2026-0459`), `rsa 0.9.10` (`RUSTSEC-2023-0071`); 8 unmaintained warnings. Log: `/tmp/opencode/phase1-audit.log`. |
| License/advisory policy | `cargo deny --frozen --manifest-path Cargo.toml check` | **FAIL**: advisories plus `CC0-1.0` (`notify 8.2.2`) and `BSL-1.0` (`xxhash-rust 0.8.21`) license policy; bans and sources pass. Log: `/tmp/opencode/phase1-deny.log`. |
| Fuzz campaign | `cargo fuzz`/nightly long campaign | **Not run**: `cargo-fuzz` and nightly are unavailable locally; no current fuzz build, corpus, or campaign evidence is claimed. |
| Clean-tree CI | Commit/push then GitHub Actions | **Not run**: commit/push is not authorized; dirty-tree local results are not CI evidence. |
| Windows ACL/reparse behavior | Windows job `windows-private-acl` in `.github/workflows/security.yml` | **Workflow/code prepared; not run**: no Windows host or target is available here. The `SE_DACL_PROTECTED` assertion cannot be executed locally. |
| External review/signing/provenance | Reviewer packet; release keys, OIDC, rebuild verification | **Not done**: ADR-0023/0024 record the packet and design only. |

### Local storage protection and dirty-worktree gates (not a release gate run)

| Gate | Exact command / evidence | Current result |
| --- | --- | --- |
| Formatting/check | `cargo fmt --all -- --check`; `cargo check --locked --workspace --all-targets` | **PASS** on current dirty worktree. |
| Clippy | `cargo clippy --locked --workspace --all-targets -- -D warnings`; `cargo clippy -p p2p-desktop --features gui --locked -- -D warnings`; `cargo clippy -p p2p-desktop --features native --locked -- -D warnings` | **PASS** on current dirty worktree. |
| Duress/auto-delete/wipe storage tests | `cargo test -p p2p-storage --locked --test vault -- duress_password_unlock_wipes_vault expired_vault_unlock_wipes_vault session_destroy_wipes_vault_best_effort vault_wipe_removes_local_data_best_effort duress_password_can_be_set_and_cleared auto_delete_expiry_can_be_updated` | **PASS (targeted)**: 6 passed, 0 failed. Verifies duress unlock wipes local vault, expired unlock wipes local vault, `Session::destroy()` and `Vault::wipe()` remove local vault data, duress set/clear, and expiry set/clear. |
| Full `p2p-storage` tests | `cargo test -p p2p-storage --locked` | **Running/incomplete in this session** (background log: `/tmp/opencode/p2p-storage-test.log`). Do not claim pass without final result. |
| Controller file-transfer regression tests | `cargo test -p p2p-chat --locked --test controller -- configured_scanner_releases_only_after_validation_and_approval encrypted_file_transfer_verifies_integrity_without_claiming_a_scan released_file_is_stored_encrypted_and_quarantine_deleted_only_on_request stalled_transfer_times_out_and_terminal_state_allows_a_new_transfer` | **Flaky/timing-sensitive in this environment**. First run: 1 passed, 3 failed with "setup joined was not met before the timeout". Rerun of 3: 2 passed (`configured_scanner...`, `released_file...`), 1 failed (`stalled_transfer_times_out_and_terminal_state_allows_a_new_transfer`) with "replacement transfer completes was not met before the timeout". Not a clean regression-pass claim. |
| Wipe semantics wording | Code/docs review: `crates/storage/src/lib.rs`, `docs/STORAGE.md` | Updated to **random+zero best-effort overwrite + crypto-erasure primary, not media-secure erasure**. Not a guarantee on SSD/NVMe, CoW/journaling, snapshots, backups, VMs, swap/page cache, or compromised endpoints. |
| Supply-chain gates | `cargo audit --no-fetch --stale --file Cargo.lock`; `cargo deny --frozen --manifest-path Cargo.toml check` | **FAIL**. Audit: 3 vulnerabilities (`crypto-bigint` RUSTSEC-2026-0387, `libsqlite3-sys` RUSTSEC-2026-0459, `rsa` RUSTSEC-2023-0071) + 8 warnings. Deny: advisories FAILED, licenses FAILED (`notify` CC0-1.0, `xxhash-rust` BSL-1.0). No policy weakened; owner decision/remediation required. |

### Claim boundary

These gates establish bounded local source, unit, integration, and earlier-tree
observation results. They do **not** establish verified Tor operation by an
external proxy, proxy identity, real-Internet DNS/IPv6 leak freedom,
packet-level fallback proof, traffic-analysis resistance, anonymity,
unlinkability, complete metadata confidentiality, Arti descriptor publication
from a rotated successor, a reachable successor route, automatic rotation, full
post-compromise recovery, whole-vault-plus-anchor rollback resistance, a
production scanner, Windows ACL behavior, passing advisory/license gates,
clean-tree CI, signed build identity, reproducible builds, external review, or
production readiness. Phase 1 only proves identity-local pairwise derivation and
encrypted storage; the global `PeerId` still appears in libp2p transport, MLS
credentials, setup/file frames, PQ admission, and onion binding, so no
wire-level or transport unlinkability claim follows. The Phase 2 groundwork
adapter only proves local pairwise-record validation and keypair import; no
network worker consumes it, and no per-contact route or swarm exists. Opt-in
signed rotation records encrypted routing state only; it does not select an
Arti keystore or service nickname, publish a descriptor, change `TorStatus`,
promote trust, or alter SAS semantics. Scanner status describes configuration, not a clean result.
The claim boundaries in `SECURITY_FINAL_REPORT.md`,
`docs/PSEUDONYMITY_ROADMAP.md`, `docs/PSEUDONYMITY_THREAT_MODEL.md`,
`docs/TOR_INTEGRATION.md`, `docs/RELEASE_GAP_REGISTER.md`, and `ADR-0018`
through `ADR-0025` remain authoritative for their subjects.
