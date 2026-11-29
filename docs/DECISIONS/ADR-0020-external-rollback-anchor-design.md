# ADR-0020: Whole-vault rollback protection requires an external anchor (design only)

Status: **design only; not implemented**. Date: 2026-11-29.

## Problem

The vault stores an encrypted `control.anchor` and a bounded control digest log.
These detect database-only rollback and local anchor tamper: a restored database
without the matching anchor is rejected, and a lagging anchor beyond one crash
window is rejected. A restore of the **entire vault directory**, including the
anchor, is self-consistent and accepted.

This cannot be fixed with state stored inside the replaceable vault directory.
Any counter, digest, key, or timestamp stored there is restored with the vault.
Local clocks, profile salts, AEAD tags, SQLite chains, and vault-owned keys are
not trusted monotonic state against an attacker who can replace the directory.

## Required external trust model

Whole-vault rollback resistance requires a monotonic state root outside every
file the attacker can restore. Acceptable anchors:

1. External counter service with authenticated challenge/response and a
   server-side monotonic counter per vault/device identity.
2. OS-protected keystore or TPM-backed monotonic counter with platform-enforced
   rollback resistance.
3. User-managed anchor directory outside the vault, with a separately protected
   trust root that is not included in vault backups or synchronisation.

Option 3 is usable only if the operator actually protects the external root;
it is not a local-only substitute and must be documented as weaker than 1 or 2.

## Protocol sketch

- Anchor record: `key_id`, monotonic generation `g`, vault/profile binding, and
  a keyed digest of the authenticated vault state. No plaintext messages,
  contact names, or onion addresses leave the device.
- Before accepting a new committed state, the client requests a fresh challenge
  from the external anchor, proves possession of the anchor key, and advances
  `g` atomically with the vault commit.
- On startup, the client reads the external generation and rejects any vault
  whose stored generation is less than the external generation, or whose digest
  does not bind to the observed authenticated state.
- Crash safety: staged commit with idempotent advance. A crash between vault
  write and anchor advance fails closed and requires a recovery transaction;
  a crash after anchor advance with an older vault must never be accepted.
- Offline behavior: either fail closed or enter an explicitly labelled
  degraded mode that makes no freshness claim. No silent acceptance based on a
  cached anchor value alone.
- Recovery: explicit operator ceremony with a new anchor key and visible loss of
  freshness history. Never auto-rollback to the highest local vault state.

## Privacy and operational requirements

- Anchor service sees only a pseudonymous key id, counters, and keyed digests;
  it must not learn contacts, messages, files, routes, or onion addresses.
- Compromise of the anchor service must not reveal vault plaintext; compromise
  of the vault alone must not advance or reset the external counter.
- Backup/restore procedures must state that the anchor is deliberately outside
  vault backups and must be migrated separately.
- Tests must cover full-directory restore, database-only restore, anchor
  deletion, stale challenge, counter rollback, offline startup, crash windows,
  and recovery ceremony.

## Current decision

No external anchor exists. Whole-vault rollback protection remains an accepted
residual limitation documented in ADR-0013 and ADR-0014. Do not implement a
local-only detection path and present it as rollback protection. This ADR does
not change runtime behavior.
