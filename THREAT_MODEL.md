# Threat model — baseline draft

Scope: device-scoped desktop messenger, root/fuzz dependencies, encrypted local vault, MLS content, managed Arti onion transport, optional explicit direct/SOCKS routes, release artifacts. The source snapshot is the basis; no empirical guarantees are established.

| Adversary | Assets / target | Intended boundary | Current residual risk |
|---|---|---|---|
| Local passive ISP/network observer | IP, activity, timing, volume | Managed Tor onion routing, MLS, transport encryption | Tor visibility, session timing/volume; app padding is not packet-rate control |
| Multi-vantage/global observer | correlation, social graph | Onion routing plus future shaping | No global correlation guarantee; offline/reconnect signals remain |
| Malicious authenticated contact | identity, content from other groups, resource usage | SAS/trust, MLS membership, per-peer caps | Contact learns own messages and stable global identifiers by default; DoS and unlinkability unvalidated |
| Active network adversary | impersonation, replay, downgrade | Noise + pinned PQ admission/transport, MLS, trust reset | Composition, first contact and transcript binding need external review |
| Stolen locked database | plaintext, keys, metadata | Argon2id KEK, AEAD, separated subkeys | Guessable passwords, visible metadata, WAL and backups |
| Compromised unlocked endpoint | keys, plaintext | key lifecycle / zeroization | Cannot guarantee secrecy during endpoint compromise; recovery only after attacker loses access and proper fresh updates |
| Malicious dependency/release distributor | code execution, artifact authenticity | lockfiles, CI, hashes | Known affected dependencies; unsigned release and missing provenance |
| Future quantum adversary | stored classical traffic and key material | ML-KEM/ML-DSA and pinned MLS suite | Pre-release PQ implementation and composition unvalidated; Tor network itself not proven PQ secure |

Assumptions: honest OS/runtime while unlocked, strong passwords, authentic out-of-band SAS comparison, competent upstream primitives, correctly configured transport, and authenticated source distribution. Trust boundary changes on direct mode: IP exposure is expected. No mandatory account server is not a claim of no metadata. Onion routing cannot protect against the recipient sharing content; denial of service and traffic observation are not eliminated. No unconditional anonymity, coercion resistance, deletion or formal PCS claim.

Required validation: prove scope of each statement via explicit adversary, observable data, target/feature configuration, controlled test, and residual-risk record. Audit client network egress including DNS, bridge configuration, updates, error logs, and host-dependent storage artifacts. Distinguish security properties of primitives from the protocol composition and deployment.


## Phase 3 update

Phase 3 candidate addresses message-dependent activity on established authenticated streams only. Excludes compromised endpoints, offline periods, handshake timing, topology/connection lifetimes and global correlation. Congestion and physical packet patterns may leak. Claims require lab validation.

Phase 4: sticky enrollment mitigates accidental global application-route fallback, not peer collusion, global observer correlation, whole-vault rollback, endpoint compromise or exposure through existing global bootstrap/MLS identity.

Phase 5: distinguish passive captured historical leaf state from ongoing endpoint or signing-key compromise and delivery suppression. A fresh administrator leaf cannot in general heal another compromised leaf. Full vault snapshots and remote offline keys extend exposure; no anti-rollback anchor or guaranteed secure erasure.

Phase 6: distinguish passive locked-vault acquisition from active database modification and live endpoint compromise. V14 protects two exact insertion times only; stable blind indexes, row structure, counts, metadata fields and filesystem patterns remain exposed. Legacy snapshots and active expiry alteration remain risks.


## Phase 7 update

Phase 7 trust boundaries: release administrators, protected tag/workflow policy, GitHub-hosted runner, OIDC/Sigstore trust, signing certificate authorities and independently distributed Ed25519 public key. Compromised maintainer/runner/key or stale trusted release can still defeat authenticity/freshness expectations. No protection claimed against full trusted build compromise.

Phase 9: review the exact candidate and target configurations, distinguish passive versus active local storage access and historical versus ongoing compromise, and explicitly model authorized peers colluding or observing bootstrap identifiers. No unconditional deniability, global anonymity, rollback or secure-erasure claim. See `audit/CLAIM_MATRIX.md` and `audit/AUDITOR_RFP.md` for evidence requirements and review scope.
