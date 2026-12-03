# P2P Messenger release notice

P2P Messenger is licensed under `MIT OR Apache-2.0`. Build and run instructions are in `docs/BUILDING.md`, with detailed platform packaging instructions in `packaging/README.md`.

This application has no mandatory server, account, bootstrap list, relay, telemetry, auto-updater, browser engine, webview, JavaScript runtime, or npm dependency. Release archives are only a distribution convenience: the application does not phone home, and building from source is always supported.

Local and CI test packages may be unsigned. The production tag workflow requires an authenticated release inventory, per-build provenance verification, Windows Authenticode, and macOS Developer ID signing and notarization. Verify the manifest signature with an independently authenticated release key and the expected tag and commit before installing. SHA256SUMS alone does not authenticate a publisher. No production signing secrets are included in this repository.

Published releases include `sbom-root.spdx.json` and `sbom-fuzz.spdx.json`, generated from the locked Cargo graphs. They are source/lockfile inventories for supply-chain review, not binary composition analysis, legal license review, build provenance, or vulnerability proof. See `docs/SBOM.md`.

Integrity verification of a package does not make a file transfer safe. The desktop application configures no malware scanner, no allowed extension list, and `Retain` quarantine deletion by default. Without an attached vault session, MLS group state, channels, decrypted messages, and the offline queue are memory-only and are lost on restart or lock. With a session, ADR-0014 Phase 4 restores joined groups, channel policy, bounded pending operations, receipt expectations, and queued ciphertext from authenticated encrypted records; decrypted messages, setup KeyPackages/Welcomes, and full crash recovery remain out of scope. Schema-v4 durable control-frame digests and the vault anchor preserve only idempotent request and terminal decision outcomes across restart; they do not restore MLS state, are not a backup, and cannot detect restoration of the entire vault including the anchor.
