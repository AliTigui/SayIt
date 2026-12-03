//! Local cryptographic identity for the P2P messenger.
//!
//! One account owns independent Ed25519 keys for the account root, device,
//! libp2p transport, MLS signing, application envelopes/setup, and file frames.
//! Root and device keys certify the purpose-specific keys. Nothing in this crate
//! contacts a server, reads hardware identifiers, or derives a key from a
//! password. Private keys are never formatted for display or logs.

#![forbid(unsafe_code)]

mod bundle;

mod certificate;

mod contact;

mod delegation;

mod envelope;

mod fingerprint;

mod onion;

mod pairwise;

mod pairwise_route;

mod pq;

mod proof;

mod roles;

mod rotation;

mod route;

mod trust;

include!("lib/part_1.rs");
include!("lib/part_2.rs");
