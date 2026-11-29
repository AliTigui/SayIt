# ADR-0025: File scanner adapter policy

Status: **fail-closed default implemented; independent adapter policy recorded;
no production scanner enabled**. Date: 2026-11-29.

## Current behavior

`SecurityConfig::default()` has no scanner and an empty release allowlist. With
no adapter, `SecurityConfig::scan` returns `ScanStatus::Unavailable` after
structural format validation; `ReleasePolicy::default()` denies every release.
`ScanStatus::Unavailable`, `Failed`, `UnsupportedFormat`, and file
`TransferStatus::IntegrityVerified` are never treated as a clean scan.

The GUI status view now reflects the controller's real configuration: it says
`No scanner configured` by default and only says an adapter is configured when
one is actually present. It never turns configuration into a per-transfer
result, and it does not use the words `safe`, `clean`, or `malware-free` for
unscanned files.

## Adapter contract

An independent scanner adapter must:

1. Be supplied explicitly by the operator or application integrator. No
   built-in, implicit, downloaded, or auto-updating scanner is enabled.
2. Receive a bounded `ScanRequest` containing the claimed name, declared format,
   and bytes for one already-validated transfer. It must not receive vault
   passwords, private keys, MLS secrets, contact lists, onion routes, or PeerId
   private material.
3. Return only `CleanNoThreatDetected`, `ThreatDetected`, `Failed`, or
   `Unavailable`. `CleanNoThreatDetected` is the only result that permits a
   release, and it means exactly "this adapter explicitly reported no threat for
   these bytes at this time".
4. Be versioned and identifiable in local diagnostics by a static engine/name
   string and signature-database age. Those fields are operational metadata,
   not a trust or safety guarantee.
5. Fail closed on timeout, crash, malformed response, unknown verdict, engine
   error, or stale/missing signature data. Retries must not downgrade the
   verdict to `Unavailable`-permitting-release.
6. Keep all scan data local unless the operator separately documents and
   authorizes an external scanning service. Sending file bytes to a remote
   service is a privacy decision and is not part of this adapter contract.
7. Be isolated from release packaging. A format validator, integrity hash, SAS
   verification, or Tor status is not a scanner and cannot satisfy the scan
   requirement.

## Release policy

A release requires all of: explicit no-threat scan result, safe file name,
bounded size and chunk count, explicitly allowed extension, and validated
content format. The default empty allowlist keeps release unavailable until an
operator deliberately configures it. Configuring one condition does not relax
the others.

## Claim boundaries

Permitted: `scanner adapter configured`, `no threat detected by <engine>` for a
specific scan, `format validated`, `integrity verified`, `release denied`.

Not permitted: `safe`, `clean` as a general property, `malware-free`, `verified
Tor`, `anonymous`, `risks eliminated`, or any implication that a scanner result
protects against endpoint compromise, protocol attacks, or metadata analysis.

## Decision

Keep `NoScanner` and the empty allowlist as defaults. Do not add a built-in
scanner, enable a remote scanner, or weaken `ReleasePolicy::evaluate`. A future
adapter requires its own verification, privacy review, and explicit operator
configuration; this ADR does not enable one.
