# R11-02 — Persistent pairwise enrollment and explicit managed-Tor restoration

Status: IMPLEMENTED (partial, uncompiled candidate). Production remains BLOCKED. No Git commit or lockfile changes. Based on `p2p-remediation-r11-01.zip`.

## R11-02A — Separate enrollment and credential retention

V16 adds a mandatory, singleton AEAD-encrypted enrollment ledger. Its plaintext is a sorted set of distinct 32-byte HMAC blind indexes, with independent domain tags for logical peer enrollment and retired relationship identifiers. The encryption uses the existing identity-purpose key, with a distinct profile-bound AAD tag. It stores no plaintext peer identifiers, and caps the ledger at 8,192 markers (262,184 ciphertext bytes maximum). The number of markers is inferable from ciphertext length. A missing or corrupted ledger errors rather than authorizing global routing. Existing active, superseded and revoked records seed the ledger after successful password authentication and earlier integrity checks. The migration does not alter trust records, MLS credentials or the wire protocol.

Creating a credential and recording enrollment occur in the same SQLite transaction. Revoked credentials can now be logically deleted: retirement and sticky enrollment are recorded in the ledger and the corresponding route and remote-peer binding rows are removed atomically. Active or damaged credentials cannot be deleted through this API. The original relationship ID cannot be normally reimported after retirement, and existing credentials inconsistent with the ledger fail closed. The controller no longer retains revoked private credential rows just to remember policy. It stops a matching worker before deletion. A fresh relationship still requires explicit provisioning; deletion never authorizes global traffic. Existing credential state downgrade checks now also reject contact rebinding for the same relationship and reactivation of a revoked state. Unmarked lookups still inspect existing records to detect a ledger that omits a surviving credential.

This is logical database deletion, not physical secure erasure or root-compromise resistance. Derived keys may be reconstructed with root secrets and historical derivation context. Prior valid ledger replay together with deletion of all related rows, full database rollback, and already missing legacy records are not detected. The singleton is intentionally bounded; when exhausted, writes fail closed. No implicit enrollment reset or recovery mechanism is introduced. Older binaries cannot safely open V16; do not use on real vaults before testing.

## R11-02B — Restore an already provisioned managed-Tor route

Added controller API `restore_managed_pairwise_route(relationship_id, config)` for a caller supplying the original dedicated Arti state directory and service port. It verifies the stored signed route's onion string against the raw HSID and optional continuity pin, restores the saved nickname and onion address continuity requirement, replaces the worker PQ pin table with the single stored remote pin, and invokes the existing connect path (which checks the remote address PeerId). Activation also checks current verified contact trust, disallows switching a managed-Tor controller to direct transport and requires matching signed route settings for managed-Tor workers. Route use rechecks trust. These checks do not prove the historical offer remains bound to a subsequently reverified root key, or that a worker event originates from its declared owner.

This API does not create onion services from scratch, automatically negotiate bilateral enrollment, persist caller-specific state directory/port, automatically restore at startup, or enforce filesystem path disjointness. Caller must supply the correct dedicated path, distinct from global and other relationships. Worker startup or dial may fail and the caller must handle errors. Real publication, reconnect, expiration and retry behavior are untested. The new API is not wired into desktop or CLI onboarding.

## Verification

Three Python SQL fixtures execute the actual V16 schema and delete statements with synthetic BLOBs: bounded singleton constraints, migration rollback, atomic deletion rollback/commit. Rust tests added/extended for V15 migration after authenticated unlock, revoked deletion, retired re-import rejection, missing-ledger failure, and controller restart after deletion. No Rust tests executed. Prior dependency/advisory failures unchanged. See `security-evidence/remediation-r11-02/`.

## Remaining pairwise work

- Bilateral provisioning and activation acknowledgements, authenticated invitation UX, no premature enrollment, queued global request cancellation, contact-specific onion creation and bounded service lifecycle.
- Persist and verify per-relationship worker configuration; automatic restart/reconnect with backoff, event provenance and credential/pin lifecycle on contact trust changes.
- MLS/setup identity separation and migration; root-level identifiers and global bootstrap remain linkable.
- Stronger external rollback protection, secure deletion limits, real Arti and multi-device tests, compile and independently review all accumulated changes.

## Decisions

Use one authenticated ledger rather than independent unauthenticated rows, so missing singleton fails closed and normal credential deletion cannot erase enrollment. Reject active deletion; require explicit revocation first. Require explicit existing service configuration for restore rather than guessing a directory or generating a fresh service that would invalidate continuity. Keep all P0 gates intact and avoid adding dependencies while toolchain is unavailable. These are engineering choices, not user-approved acceptance of residual risk.
