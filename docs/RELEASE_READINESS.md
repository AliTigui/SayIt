# Release readiness

This is an engineering assessment, not an independent security audit.
**Production release remains blocked.** Buildable software and passing tests do
not establish anonymity or cryptographic assurance.

## Changes in this repair

| Area | Repair |
|---|---|
| Chat UI | Four primary destinations; conversation search/switching; message bubbles; delivery labels; composer below history; Enter/Shift+Enter; chat-scoped drafts; smaller window support |
| Onboarding | Plain-language setup; destructive optional controls collapsed; real contact-link export/import |
| Contact verification | Wired request/response/code comparison to the existing verifier; selected-contact binding; explicit verification required by desktop controller |
| Channels/groups | Removed a nonfunctional selection button; wired real channel selection, administrator member actions and pending-operation retry |
| File workflow | Local-only ClamAV INSTREAM adapter; bounded asynchronous scans bound to a transfer; explicit format/policy-gated saving; cancellation and save-failure retry |
| Local privacy | Five-minute idle lock; zeroizing password handoff; clearing private UI state; encrypted network preferences; authenticated profile-name restoration |
| Diagnostics | Removed raw peer/message identifiers from key-refresh error logging |
| Onion lifecycle | Rejected scheduled rotation: accepting the enum did not implement rotation |
| Tests | Replaced obsolete QUIC-hybrid assertions with actual Noise/PQ transport expectations; corrected application-frame version; added GUI, draft isolation, route persistence and scanner regressions |

## Important remaining work

1. **Dependency policy:** both lockfiles contain `rsa 0.9.10` and
   `crypto-bigint 0.5.5` through Arti's dependencies. The repository's advisory
   floor check rejects them. Arti `0.49.0` was the latest available release during
   this work. No advisory exemption or unreviewed cryptographic fork was added.
2. **Independent protocol/security review:** no independent audit, live-Tor
   traffic-analysis evidence, or demonstrated post-compromise recovery guarantee
   is supplied. See `RESIDUAL_RISKS.md` and the audit directory.
3. **Identity unlinkability:** automatic bilateral pairwise provisioning,
   restoration and migration are not complete. A global identity and persistent
   onion address can correlate relationships. Scheduled rotation requires
   publication, authenticated contact migration, overlap and crash recovery.
4. **Product persistence/recovery:** decrypted message history and drafts are
   session-only. Durable offline ciphertext is not a readable chat archive.
   Contacts still exchange connection addresses manually. A production consumer
   messenger needs a deliberate encrypted-history/retention design, reconnect
   UX, backup/recovery and tested migration behavior.
5. **Platform/release validation:** native Linux compilation is only one part of
   release qualification. Windows/macOS execution, long-running multi-device
   tests, fuzz campaigns, real scanner/signature validation, signed artifacts,
   release-key distribution and hosted CI evidence remain necessary.
6. **Storage/endpoint limitations:** encrypted records do not hide all database
   size/access metadata; a compromised unlocked endpoint can read messages.
   Best-effort deletion cannot promise secure erasure on SSDs or snapshots.

The ClamAV adapter is optional and fail-closed. Its fixture tests validate the
protocol and failure handling, not the efficacy or configuration of an installed
scanner. Local worker scans may finish after locking; their results are discarded
using a session generation check.

## Reproduce verification

Observed during this repair on Linux:

| Check | Result |
|---|---|
| Locked native desktop build | Passed |
| Workspace/all-target Clippy with native desktop, warnings denied | Passed |
| Native desktop tests | 35 passed, including unlocked screens and real-session idle locking |
| Contact-name spoofing regression | Passed |
| Encrypted profile/settings round trip and plaintext-leak check | Passed |
| Python policy/tooling tests | 86 passed |
| Diagnostic redaction guard | Passed |
| Lock identities / exact pins / SBOM digests | Passed |
| Full workspace test run | In progress; no all-green claim yet |
| Cryptographic dependency floor policy | Failed: RSA and crypto-bigint versions listed above |

```sh
cargo fmt --all -- --check
cargo test --locked --workspace --no-fail-fast
cargo test --locked -p p2p-desktop --features gui
cargo clippy --locked -p p2p-desktop --features native --all-targets -- -D warnings
cargo build --locked -p p2p-desktop --features native
python3 -m unittest discover -s scripts -p 'test_*.py'
python3 scripts/check_diagnostics.py
python3 scripts/check_locked_graphs.py
python3 scripts/check_crypto_advisories.py
```

The final command is expected to remain failing until the upstream dependency
blockers are resolved. Do not weaken it to label a release production-ready.
