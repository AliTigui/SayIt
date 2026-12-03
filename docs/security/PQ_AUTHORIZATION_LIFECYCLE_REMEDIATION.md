# PQ authorization lifecycle remediation — source candidate

**Status: IMPLEMENTED AT SOURCE LEVEL; RUST COMPILATION AND RUNTIME VALIDATION BLOCKED. Not production-ready.**

## Root cause

`complete_contact_verification` validated the SAS and persisted the verified contact, but `Network::start` captured a `BTreeSet` of peer IDs and `PqNoiseConfig::new` independently captured an immutable key map. A controller started with an empty vault could never dial a newly verified peer without rebuilding the network. Reset, compromise, and SAS/identity continuity failures likewise did not explicitly revoke existing network authorization.

## Implementation

- `PqPinRegistry` is shared between a network handle and its associated transport worker. Global and each relationship-specific worker have separate registries. Initial global pins still come only from verified vault records through the existing controller startup path. An empty registry remains valid and authorizes no peer.
- Successful local SAS confirmation validates the exact application pin, persists the verified record, then publishes that pin to the running global registry. No peer-supplied or caller-configured contact pin is substituted for the verified record.
- Reset, compromise, SAS mismatch and classified identity continuity failures remove runtime authorization, suppress redial, clear pending verification, and stop the contact's pairwise worker. These paths revoke before attempting the durable trust update; a storage error is propagated rather than silently swallowed.
- Each pin acquisition returns a revocable lease. Replacing/removing a pin invalidates all leases for that peer; restoring identical key bytes does not revive old leases. An identical update without an intervening revocation preserves active leases. The registry mutex is not held across asynchronous suspension points; revocation wakes tasks outside the registry mutex.
- Direct TCP, external SOCKS5 and managed Tor use the live registry for the existing mandatory pinned ML-DSA-65 handshake. Both directions verify against the key captured in a lease, check the lease at completion, and gate read/write/flush/close operations. The shaped transport checks both its outer buffered stream and the underlying PQ stream.
- The swarm tracks separate connection leases, closes revoked connections on registry notification, and checks leases before admission and application request/response handling. Queued dial and send commands carry a lease; received payloads carry the worker connection lease so old payloads cannot be made valid simply by re-verification. Peer-level state projections are additionally filtered against current pins.
- Pairwise worker shutdown invalidates its isolated registry; pairwise activation requires exactly one root-authenticated remote application pin in all modes. Relay mode is already rejected by `validate_config`; the dormant classical-only relay fallback for an empty initial pin table was removed. No relay support was added.
- No cryptographic algorithm, wire format, dependency manifest, lockfile, or database schema was changed. Existing proof continuity rules reject an unexpected change in a pinned PQ key. This patch does not introduce an automatic PQ key-rotation protocol.

## Trust transitions

| Event | Intended behavior |
|---|---|
| Imported/unverified | No transport authorization |
| Correct local SAS | Validate and persist the verified record, then authorize its certified key |
| Incorrect SAS | Revoke runtime lease(s); mark Changed; consume pending offer |
| Trust reset | Revoke runtime lease(s); mark Unverified |
| Compromise / classified continuity failure | Revoke runtime lease(s); mark Compromised or Changed |
| Re-verification | New lease generation; revoked leases remain invalid |
| Restart | Existing verified-contact-only pin derivation; committed revocation excludes the peer |

## Modified source

- `crates/chat/src/controller/impl_trust.rs`, `impl_pairwise.rs`
- `crates/chat/tests/contact_trust.rs`
- `crates/network/src/pq_transport.rs`, `tor/transport.rs`
- `crates/network/src/lib/part_1.rs` through `part_6.rs`, `tests_1.rs`, `tests_2.rs`

## Regression coverage added or extended (not executed here)

- `wrong_sas_blocks_setup_and_correct_mutual_sas_promotes_trust`: preserves empty-vault startup and pre-verification dial rejection; independently confirms both peers; rejects a consumed response; establishes the MLS conversation without restart; exercises mismatch on a verified live connection, reset, fresh verification, reconnection, compromise, and persisted compromise on restart.
- `registry_updates_are_shared_and_old_leases_never_reactivate`: shared publication, unrelated peer isolation, replacement and revocation, same-key restoration.
- `revoked_stream_rejects_io_even_after_same_key_is_reauthorized`: old raw stream rejects read, write and flush.
- `revoked_generation_cannot_release_buffered_protocol_payloads_or_dials`: buffered old payload and queued dial remain invalid after the same pin is reinstalled; fresh payload accepted.
- Existing wrong-key, unpinned-peer and classical downgrade tests remain in the suite. They have not been executed here.

## Actual validation

The execution environment has neither `cargo`, `rustc`, nor `rustfmt`, and DNS resolution for `static.rust-lang.org` failed. The supplied repository requests Rust 1.100.1. All seven Cargo commands were attempted and exited 127 (command not found); no Rust test, build, lint or advisory audit result is claimed. Logs are in `security-evidence/pq-authorization/`.

| Check | Actual result |
|---|---|
| Python script tests (`unittest discover`) | PASS, 86 tests |
| Diagnostic guard (`check_diagnostics.py`) | PASS, 172 Rust source files scanned |
| Static lock/SBOM inventory | FAIL, exit 1; existing root SBOM digest mismatch and fuzz lock exact-pin differences |
| Rust formatting, contact-trust integration, network tests, workspace check/tests, Clippy, cargo audit | BLOCKED, exit 127 each |

The input archive's root and fuzz lockfiles and manifests were preserved byte-for-byte. The static inventory identifies fuzz `arti-client` and several `tor-*` crates locked to 0.48.0 instead of manifest 0.49.0, and `rusqlite` 0.40.0 instead of 0.41.0. There are 94 shared-name version-set differences; not all are necessarily incompatible. The root SBOM does not match the root lockfile digest. These are existing dependency/supply-chain gates, not fixed by the authorization patch. Do not edit lockfiles manually to conceal them.

## Remaining risks and validation requirements

1. Compile and execute the new Rust tests on the user's build host. This is a source candidate, not a verified fix. Rust formatting and Clippy may still require correction. Existing workspace tests may expose additional compatibility or race defects.
2. Exercise managed Tor and external SOCKS5 with actual runtime prerequisites; no live Tor/relay behavior was measured. Relay remains disabled by design. Test pairwise route revocation and isolation end to end, not just registry-level behavior.
3. Stress concurrent handshakes, rapid revoke/reverify and automatic redial. Leases gate queued commands and payloads and request connection closure, but already emitted network bytes cannot be recalled. Peer-level connection-status events are not generation-stamped; transient stale status projections and exact teardown timing require testing. In-flight pre-Noise sockets may finish classical authentication before seeing current pins. No claim of race freedom is made.
4. Test failure injection for encrypted vault writes, runtime shutdown and pending requests. Runtime revocation precedes storage writes; a failed durable write can leave the prior verified record on disk. Such an error must be treated as an unresolved revocation before any restart; crash-consistent revocation under storage failure is not established. Pending protocol correlation cleanup, queued messages, MLS membership/epoch revocation and recovery require separate validation. This change does not remove a member from an MLS group or guarantee forward/post-compromise security.
5. The controller is the production owner of trust mutations. Independent calls to `Session::store_trusted_contact` by other code are not watched by the running controller. There is no contact deletion API in the supplied controller/storage path. A future deletion or external mutation path must participate in the same authorization lifecycle.
6. Existing `evaluate_contact_proof` rejects changed pinned PQ keys. Do not bypass that rule to implement rotation; an authorized PQ-key rotation protocol with continuity proofs is separate work. Independent cryptographic audit, fuzz campaigns, reproducible builds, release signing and remaining P0 gates remain open.

## Reproduction on a Rust-equipped build host

From the extracted `p2p-main` directory:

```bash
cargo fmt --all
cargo test -p p2p-chat --locked --test contact_trust -- --nocapture
cargo test -p p2p-network --locked
bash scripts/validate_pq_authorization.sh
```

The script executes each gate independently, records output and exit codes, and returns a nonzero exit code if any gate fails. It does not download tools or alter dependency locks. Resolve and re-run all failures; do not use a production vault or release the application until the runtime/security gates and independent review are complete.
