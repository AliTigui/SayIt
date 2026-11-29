//! Strict onion-only address handling.
//!
//! Managed Tor accepts exactly one address shape:
//! `/onion3/<56-char v3 address>:<port>/p2p/<peer-id>`. Every IP, TCP, QUIC,
//! DNS, relay, circuit, or discovery form is rejected before any dial is made.
//! The raw 32-byte hidden-service identity is validated through Arti's `HsId`
//! parser (checksum and version), then retained for the signed onion binding.

use std::str::FromStr;

use data_encoding::BASE32_NOPAD;
use libp2p::{Multiaddr, PeerId};
use tor_hscrypto::pk::HsId;

use crate::NetworkError;

/// A validated onion-service peer address.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct OnionPeerAddress {
    /// Raw v3 hidden-service identity (the decoded 32-byte public key).
    pub(crate) hsid: [u8; 32],
    /// Onion-service virtual port.
    pub(crate) port: u16,
    /// Authenticated libp2p identity expected at the other end of the stream.
    pub(crate) peer: PeerId,
    /// Canonical `${base32}.onion` form used with Arti.
    pub(crate) onion: String,
}

impl OnionPeerAddress {
    /// Host/port pair passed to `TorClient::connect_with_prefs`.
    pub(crate) fn target(&self) -> (String, u16) {
        (self.onion.clone(), self.port)
    }
}

/// Parse a user-supplied onion multiaddr string, rejecting everything else.
pub(crate) fn parse_onion_peer_address(input: &str) -> Result<OnionPeerAddress, NetworkError> {
    let address = Multiaddr::from_str(input.trim())
        .map_err(|error| NetworkError::InvalidAddress(error.to_string()))?;
    parse_onion_peer_multiaddr(&address)
}

/// Parse a libp2p multiaddr into a validated onion target.
pub(crate) fn parse_onion_peer_multiaddr(
    address: &Multiaddr,
) -> Result<OnionPeerAddress, NetworkError> {
    let invalid = || {
        NetworkError::InvalidAddress(
            "managed Tor requires /onion3/<v3-address>:<port>/p2p/<peer-id> only".to_owned(),
        )
    };
    let mut protocols = address.iter();
    // libp2p encodes the v3 address and its virtual port in one `onion3`
    // protocol component; there is no separate `/tcp` component.
    let onion3 = match protocols.next() {
        Some(libp2p::multiaddr::Protocol::Onion3(onion3)) => onion3.acquire(),
        _ => return Err(invalid()),
    };
    let hash = onion3.hash();
    let port = onion3.port();
    let peer = match protocols.next() {
        Some(libp2p::multiaddr::Protocol::P2p(peer)) => peer,
        _ => return Err(invalid()),
    };
    if protocols.next().is_some() || port == 0 {
        return Err(invalid());
    }

    // The multiaddr parser stores the 35-byte v3 identity blob but does not
    // validate its checksum. `HsId::from_str` does, so reconstruct the canonical
    // `.onion` string and parse it before accepting the address.
    let base32 = BASE32_NOPAD.encode(hash).to_ascii_lowercase();
    let onion = format!("{base32}.onion");
    HsId::from_str(&onion).map_err(|error| {
        NetworkError::InvalidAddress(format!("invalid v3 onion address: {error}"))
    })?;
    let decoded = BASE32_NOPAD
        .decode(base32.to_ascii_uppercase().as_bytes())
        .map_err(|error| {
            NetworkError::InvalidAddress(format!("invalid v3 onion address encoding: {error}"))
        })?;
    let hsid: [u8; 32] = decoded
        .get(..32)
        .and_then(|bytes| bytes.try_into().ok())
        .ok_or_else(|| NetworkError::InvalidAddress("invalid v3 onion identity".to_owned()))?;
    Ok(OnionPeerAddress {
        hsid,
        port,
        peer,
        onion,
    })
}

/// Build the libp2p listener address for a local Arti onion service.
pub(crate) fn local_onion_listen_address(
    onion_address: &str,
    port: u16,
    peer: PeerId,
) -> Result<Multiaddr, NetworkError> {
    let base32 = onion_address
        .strip_suffix(".onion")
        .or_else(|| onion_address.strip_suffix(".ONION"))
        .ok_or_else(|| {
            NetworkError::InvalidConfig("local onion address has no .onion suffix".to_owned())
        })?;
    if base32.len() != 56 {
        return Err(NetworkError::InvalidConfig(
            "local onion address has the wrong length".to_owned(),
        ));
    }
    let text = format!("/onion3/{base32}:{port}/p2p/{peer}");
    let address = Multiaddr::from_str(&text)
        .map_err(|error| NetworkError::InvalidAddress(error.to_string()))?;
    parse_onion_peer_multiaddr(&address)?;
    Ok(address)
}

/// Raw 32-byte hidden-service identity from Arti's user-facing onion string.
///
/// This accepts only the canonical lowercase 56-character v3 form validated by
/// Arti's `HsId` parser, including its checksum. It never resolves a name or
/// creates a dial target; callers use the raw identity only in signed routing
/// proofs.
pub fn hsid_from_onion_address(onion_address: &str) -> Result<[u8; 32], NetworkError> {
    let base32 = onion_address
        .strip_suffix(".onion")
        .ok_or_else(|| NetworkError::InvalidConfig("invalid local onion address".to_owned()))?;
    if base32.len() != 56
        || !base32
            .bytes()
            .all(|byte| byte.is_ascii_lowercase() || (b'2'..=b'7').contains(&byte))
    {
        return Err(NetworkError::InvalidConfig(
            "invalid local onion address form".to_owned(),
        ));
    }
    HsId::from_str(onion_address).map_err(|error| {
        NetworkError::InvalidConfig(format!("invalid local onion address: {error}"))
    })?;
    let decoded = BASE32_NOPAD
        .decode(base32.to_ascii_uppercase().as_bytes())
        .map_err(|error| {
            NetworkError::InvalidConfig(format!("invalid local onion address encoding: {error}"))
        })?;
    decoded
        .get(..32)
        .and_then(|bytes| bytes.try_into().ok())
        .ok_or_else(|| NetworkError::InvalidConfig("invalid local onion identity".to_owned()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use libp2p::identity::Keypair;

    fn onion_peer() -> (String, PeerId) {
        // C Tor's `test_build_address` v3 vector, as used by tor-hscrypto.
        let onion = "25njqamcweflpvkl73j4szahhihoc4xt3ktcgjnpaingr5yhkenl5sid.onion".to_owned();
        let peer = Keypair::generate_ed25519().public().to_peer_id();
        (onion, peer)
    }

    #[test]
    fn accepts_only_valid_onion3_peer_addresses() {
        let (onion, peer) = onion_peer();
        let base32 = onion.strip_suffix(".onion").unwrap();
        let text = format!("/onion3/{base32}:443/p2p/{peer}");
        let parsed = parse_onion_peer_address(&text).expect("onion address");
        assert_eq!(parsed.onion, onion);
        assert_eq!(parsed.port, 443);
        assert_eq!(parsed.peer, peer);
        assert_eq!(parsed.target().0, onion);
    }

    #[test]
    fn rejects_direct_dns_and_relay_forms() {
        let (onion, peer) = onion_peer();
        let base32 = onion.strip_suffix(".onion").unwrap();
        for bad in [
            format!("/ip4/127.0.0.1/tcp/1234/p2p/{peer}"),
            format!("/ip6/::1/tcp/1234/p2p/{peer}"),
            format!("/ip4/127.0.0.1/udp/1234/quic-v1/p2p/{peer}"),
            format!("/dns4/{onion}/tcp/443/p2p/{peer}"),
            format!("/dns6/example.invalid/tcp/443/p2p/{peer}"),
            format!("/onion3/{base32}:443"),
            format!("/onion3/{base32}:443/tcp/443/p2p/{peer}"),
            format!("/onion3/{base32}:443/p2p/{peer}/p2p-circuit"),
            format!("/onion3/{base32}:0/p2p/{peer}"),
        ] {
            assert!(parse_onion_peer_address(&bad).is_err(), "accepted {bad}");
        }
    }

    #[test]
    fn rejects_invalid_onion_checksum() {
        let (onion, peer) = onion_peer();
        let mut bad = onion.strip_suffix(".onion").unwrap().to_ascii_lowercase();
        bad.replace_range(53..54, "X");
        let text = format!("/onion3/{bad}:443/p2p/{peer}");
        assert!(parse_onion_peer_address(&text).is_err());
    }

    #[test]
    fn hsid_helper_accepts_only_canonical_valid_onion_strings() {
        let (onion, _) = onion_peer();
        let hsid = hsid_from_onion_address(&onion).expect("valid onion identity");
        assert_eq!(hsid.len(), 32);
        assert!(hsid.iter().any(|byte| *byte != 0));

        let mut bad_checksum = onion.clone();
        bad_checksum.replace_range(53..54, "X");
        assert!(hsid_from_onion_address(&bad_checksum).is_err());
        assert!(hsid_from_onion_address(&onion.to_ascii_uppercase()).is_err());
        assert!(hsid_from_onion_address("example.onion").is_err());
        assert!(hsid_from_onion_address(&format!("{onion}.extra")).is_err());
    }
}
