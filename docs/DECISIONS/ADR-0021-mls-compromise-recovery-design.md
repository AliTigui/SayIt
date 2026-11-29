# ADR-0021: MLS recovery after device or key compromise (design only)

Status: **design only; not implemented**. Date: 2026-11-29.

## Problem

The current controller refreshes overdue MLS groups from a library-owned,
throttled tick. That bounds how long an already-acknowledged key age can persist,
but it is not post-compromise security: an attacker who holds current member
secrets can keep participating in commits that include their contribution, and a
stolen vault can be used until the legitimate members explicitly exclude or
rekey the group.

ADR-0014 restores encrypted MLS and application state from the vault with
fail-closed validation. Restoration is not recovery: it reconstructs exactly the
state that was persisted, including a state captured after compromise. The local
anchor detects database-only rollback, not whole-vault restore (ADR-0020).

## Current boundary

- MLS group secrets and application policy are encrypted at rest and restored
  only after group load and authenticated-record validation succeed.
- `MessengerController::poll()` performs at most one due key-age Update commit
  per throttle tick. Peers do not supply refresh timing, and the GUI does not
  start commits from its repaint loop.
- No compromised-device ceremony, member exclusion workflow, KeyPackage
  revocation, resumption-secret policy, or verified-recovery proof exists.
- No claim is made that current refresh gives forward secrecy beyond the MLS
  ratchet already provides or post-compromise security against a continuously
  present attacker.

## Required design

1. **Explicit incident state.** A local operator action marks a device or
   member as suspected compromised. This is a local security decision; it must
   not be inferred from a network event, a failed message, a route change, or a
   peer claim. The GUI must label it as unverified suspicion until the group
   completes a recovery transaction.
2. **Authenticated recovery transaction.** The admin proposes a bounded
   `Recover` operation binding conversation id, epoch, target member(s),
   replacement KeyPackage hashes, and a fresh nonce. Every member verifies the
   proposal against the current MLS group state and the durable control log
   before accepting any commit or Welcome.
3. **Remove before rekey.** Excluded members must be removed in a commit that
   the remaining members can verify, followed by a fresh Update/Commit from
   each surviving member. Until every survivor has contributed, the UI says
   `recovery pending` and continues to refuse the claim `recovered`.
4. **KeyPackage hygiene.** Consumed KeyPackages are deleted transactionally
   with the corresponding state (ADR-0014). Recovery requires fresh, locally
   generated KeyPackages; stale or peer-supplied KeyPackages cannot satisfy a
   recovery proposal. A compromised device's outstanding KeyPackages must be
   treated as unusable only after the authenticated exclusion commit.
5. **Restart safety.** A staged recovery is persisted only inside the
   authenticated application/pending-operation record. Old Welcomes and commits
   are never replayed from storage. A crash before the group commit completes
   leaves the operation pending; a crash after commit must not allow another
   member to restart from the pre-recovery epoch, and whole-vault rollback
   remains a separate ADR-0020 limitation.
6. **Honest UI.** Recovery status is separate from contact trust, route status,
   delivery status, and SAS verification. A successful recovery says only that
   the current MLS group excluded the target and that surviving members
   contributed fresh key material. It does not say the device is clean, the
   attacker is gone, Tor is verified, or future messages are anonymous.
7. **Failure behavior.** Any missing provider entry, epoch mismatch, unknown
   member, malformed proposal, replayed transaction, or unverifiable Welcome
   fails closed. No partial recovery state is shown as complete.

## Required tests before implementation

- Excluded member cannot decrypt post-recovery ciphertext or validate a
  recovery-scope proof.
- Exact recovery proposal replay and stale-epoch recovery fail closed.
- Peer-supplied timing or KeyPackage material cannot start a recovery.
- Restart, interrupted commit, consumed-KeyPackage deletion, and pending
  operation restore all follow ADR-0014 validation.
- GUI tests reject wording that claims clean device, verified route, anonymity,
  or completed recovery while the transaction is pending.
- Full-vault restore is reported as an ADR-0020 residual limitation, not a
  recovery success.

## Decision

Do not implement an automatic compromise response. Continue the bounded key-age
refresh and encrypted restore work already covered by ADR-0014, and treat
post-compromise recovery as a future explicit, authenticated, operator-driven
transaction with the boundaries above. This ADR changes no runtime behavior.
