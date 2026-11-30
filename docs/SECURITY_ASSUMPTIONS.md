# Security assumptions for the pairwise identity layer

Date: 2026-11-29. These assumptions bound the claims in
`docs/PSEUDONYMITY_ROADMAP.md` and `docs/PSEUDONYMITY_THREAT_MODEL.md`. An
assumption is not a verified property of a deployed system.

## Cryptographic assumptions

- Ed25519, ML-DSA-65, HKDF-SHA256, HMAC-SHA256, XChaCha20-Poly1305, and
  Argon2id provide their standard security properties at the pinned dependency
  versions.
- The OS CSPRNG supplies independent, unpredictable bytes for relationship ids,
  salts, nonces, and freshly generated keys.
- Length-prefixed, versioned HKDF contexts prevent cross-protocol reuse between
  the global identity and pairwise role derivations.
- The pairwise binding signature on a record is valid only if the signer holds
  the derived `Application` private key and the exact signed bytes are used.
- Certificate validity windows are checked against caller-supplied time where
  the API accepts it and against local wall-clock time in storage/controller
  paths. A host with an incorrect clock can reject valid records or accept
  records inside the wrong window; no trusted time source exists.

## Endpoint assumptions

- The application process is not compromised at the moment a root secret or
  pairwise bundle is used. A compromised endpoint can read all private keys and
  plaintext from memory.
- The vault password is supplied by the user and is not recorded by logs, GUI
  views, diagnostics, or tests.
- The encrypted vault directory and its anchor are private and not replaced as
  a whole by an attacker. Partial database-only rollback is detected; whole
  vault rollback is not.
- The local filesystem provides the expected Unix permission/Windows ACL
  behavior. Windows ACL behavior is prepared but not locally executed.

## Protocol assumptions

- A pairwise record is private credential material. It is stored in the
  encrypted vault and is not a public contact payload or authentication frame.
- Creating or rotating a pairwise identity is explicit. No network event,
  retry, reconnect, restart, bootstrap failure, configuration change, or
  transport construction failure creates or rotates one implicitly.
- Contact trust and SAS verification remain the only path to `Verified` trust.
  Pairwise operations never promote trust and never alter SAS semantics.
- Existing MLS groups are authenticated with global `PeerId` credentials. No
  pairwise MLS group, credential migration, or retroactive pseudonymity is
  assumed.
- libp2p 0.57 provides one authenticated transport keypair per swarm. The
  current single-swarm architecture therefore exposes one global `PeerId`;
  per-contact transport identities require a later architectural change.
- Managed Tor routing policy is only followed when the pinned Arti integration
  bootstraps successfully. Failure is fail-closed, not a fallback to direct
  routing. An external SOCKS5 proxy is never represented as verified Tor.

## Evidence assumptions

- Passing tests establish only the behavior they exercise. Local tests are not
  clean-tree CI, production monitoring, external audit, or real-Internet
  evidence.
- SBOM generation describes the locked Cargo graph, not compiled binaries or
  runtime behavior.
- No comparative Session score is asserted because the implemented phases do
  not yet cover transport pseudonymity, mailboxes, mixnet, cover traffic, or
  governance.
