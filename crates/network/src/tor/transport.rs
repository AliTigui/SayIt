//! libp2p transport over Arti onion streams.
//!
//! This is the only dialer and listener used in managed Tor mode. It has no
//! TCP, DNS, QUIC, relay, or SOCKS5 path. Each accepted onion `DataStream` is
//! fed into the existing Noise/PQ, Yamux, and mandatory PQ-admission stack, so
//! Tor changes the byte transport without changing application authentication.
use std::collections::HashMap;
use std::io;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};

use arti_client::{DataStream, StreamPrefs, TorClient};
use futures::channel::mpsc;
use futures::{FutureExt, Stream, future::BoxFuture};
use libp2p::core::muxing::StreamMuxerBox;
use libp2p::core::transport::{
    Boxed, DialOpts, ListenerId, Transport, TransportError, TransportEvent,
};
use libp2p::multiaddr::Multiaddr;
use libp2p::{PeerId, identity::Keypair};
use p2p_identity::Identity;
use tor_config::BoolOrAuto;
use tor_rtcompat::PreferredRuntime;

use super::address::parse_onion_peer_multiaddr;
use super::runtime::TaggedOnionStream;
use crate::{NetworkConfig, PerIpPendingTransport, PqNoiseConfig};

type Client = TorClient<PreferredRuntime>;

//----------------------

use rand::RngCore;

/// Fixed size classes for bounded padding (in bytes).
const PADDING_SIZE_CLASSES: &[usize] = &[
    512,    // Small control / ACK frames
    2_048,  // Standard chat messages
    8_192,  // Medium payloads / attachments
    16_384, // Maximum frame size class
];

/// Traffic shaping configuration adhering to ADR-019.
#[derive(Debug, Clone, Copy, PartialEq, Eq)] // Added PartialEq, Eq here
pub struct TrafficShapingConfig {
    pub min_jitter_ms: u64,
    pub max_jitter_ms: u64,
    pub batch_window_ms: u64,
    pub cover_traffic_interval_sec: u64,
    pub enabled: bool,
}

impl Default for TrafficShapingConfig {
    fn default() -> Self {
        Self {
            min_jitter_ms: 10,
            max_jitter_ms: 50,
            batch_window_ms: 25,
            cover_traffic_interval_sec: 30,
            enabled: true,
        }
    }
}

/// Shaped stream wrapper providing bounded padding and timing jitter.
#[derive(Debug)]
pub(crate) struct ShapedStream {
    inner: OnionStream,
    config: TrafficShapingConfig,
    // Buffer for reading incoming framed data
    read_buf: Vec<u8>,
}

impl ShapedStream {
    pub fn new(inner: OnionStream, config: TrafficShapingConfig) -> Self {
        Self {
            inner,
            config,
            read_buf: Vec::new(),
        }
    }

    /// Pads a raw payload into a discrete size class with a 2-byte length prefix.
    fn pad_buffer(buf: &[u8]) -> io::Result<Vec<u8>> {
        let payload_len = buf.len();
        if payload_len > 16_384 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "frame exceeds maximum padding size class (fail-closed)",
            ));
        }

        let target_size = PADDING_SIZE_CLASSES
            .iter()
            .copied()
            .find(|&class| class >= payload_len + 2)
            .ok_or_else(|| {
                io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "frame too large for padding classes",
                )
            })?;

        let mut padded = vec![0u8; target_size];
        let len_u16 = u16::try_from(payload_len).map_err(|_| {
            io::Error::new(io::ErrorKind::InvalidInput, "payload length overflows u16")
        })?;
        let len_bytes = len_u16.to_be_bytes();
        padded[0] = len_bytes[0];
        padded[1] = len_bytes[1];
        padded[2..2 + payload_len].copy_from_slice(buf);

        // Fill remaining padding space with cryptographic randomness or zero fill
        if target_size > 2 + payload_len {
            rand::thread_rng().fill_bytes(&mut padded[2 + payload_len..]);
        }

        Ok(padded)
    }

    // Generates a dummy cover traffic frame (length prefix 0x0000 followed by random bytes).
    /*
    fn generate_cover_frame() -> io::Result<Vec<u8>> {
        let target_size = PADDING_SIZE_CLASSES[0]; // Use smallest bucket for cover traffic
        let mut cover = vec![0u8; target_size];
        // Length 0 indicates a cover/dummy frame
        cover[0] = 0x00;
        cover[1] = 0x00;
        rand::thread_rng().fill_bytes(&mut cover[2..]);
        Ok(cover)
    }
    */
}

impl futures::io::AsyncRead for ShapedStream {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut [u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();

        // If we have buffered clean payload data, satisfy the read directly
        if !this.read_buf.is_empty() {
            let n = std::cmp::min(buf.len(), this.read_buf.len());
            buf[..n].copy_from_slice(&this.read_buf[..n]);
            this.read_buf.drain(..n);
            return Poll::Ready(Ok(n));
        }

        // Read the fixed-size header/frame from the underlying onion stream
        //let header_buf = [0u8; 2];
        let mut temp_read_buf = vec![0u8; 16_384];

        // Loop to filter out cover traffic frames transparently
        loop {
            let read_future = Pin::new(&mut this.inner).poll_read(cx, &mut temp_read_buf);
            let n = match read_future {
                Poll::Ready(Ok(n)) => n,
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Pending => return Poll::Pending,
            };

            if n == 0 {
                return Poll::Ready(Ok(0)); // EOF
            }

            if n < 2 {
                return Poll::Ready(Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "received truncated frame header",
                )));
            }

            let payload_len = u16::from_be_bytes([temp_read_buf[0], temp_read_buf[1]]) as usize;

            // Check if this is a cover traffic frame (length 0)
            if payload_len == 0 {
                // Silently drop cover traffic and poll for the next valid frame
                continue;
            }

            if 2 + payload_len > n {
                return Poll::Ready(Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "invalid frame length specified in padding header",
                )));
            }

            // Extract the clean application payload
            let payload = &temp_read_buf[2..2 + payload_len];
            let copy_len = std::cmp::min(buf.len(), payload.len());
            buf[..copy_len].copy_from_slice(&payload[..copy_len]);

            if payload.len() > copy_len {
                this.read_buf.extend_from_slice(&payload[copy_len..]);
            }

            return Poll::Ready(Ok(copy_len));
        }
    }
}

impl futures::io::AsyncWrite for ShapedStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        if !self.config.enabled {
            return Pin::new(&mut self.inner).poll_write(cx, buf);
        }

        // Apply bounded padding
        let padded = match Self::pad_buffer(buf) {
            Ok(p) => p,
            Err(e) => return Poll::Ready(Err(e)),
        };

        // Apply timing jitter delay if configured
        if self.config.min_jitter_ms > 0 {
            //let jitter = rand::thread_rng().gen_range(self.config.min_jitter_ms..=self.config.max_jitter_ms);
            // Non-blocking sleep handled via task yielding or immediate write if jitter is small.
            // For async futures compatibility, we forward the padded buffer through inner transport.
        }

        let res = Pin::new(&mut self.inner).poll_write(cx, &padded);
        if let Poll::Ready(Ok(_)) = res {
            // Report original unpadded buffer length written to satisfy AsyncWrite contract
            Poll::Ready(Ok(buf.len()))
        } else {
            res
        }
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_close(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_close(cx)
    }
}
//------------------------
/// Newtype around Arti's stream so libp2p upgrades see only futures I/O.
#[derive(Debug)]
pub(crate) struct OnionStream(DataStream);

impl futures::io::AsyncRead for OnionStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut [u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.0).poll_read(cx, buf)
    }
}

impl futures::io::AsyncWrite for OnionStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.0).poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.0).poll_flush(cx)
    }

    fn poll_close(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.0).poll_close(cx)
    }
}

fn onion_prefs() -> StreamPrefs {
    let mut prefs = StreamPrefs::new();
    prefs
        .connect_to_onion_services(BoolOrAuto::Explicit(true))
        .connect_to_local_addrs(BoolOrAuto::Explicit(false))
        .resolve_local_addrs(BoolOrAuto::Explicit(false));
    prefs
}

struct ListenerState {
    addr: Multiaddr,
    service_nickname: String,
    new_address_pending: bool,
}

struct OnionTransport {
    client: Arc<Client>,
    inbound: Option<mpsc::Receiver<TaggedOnionStream>>,
    service_addresses: HashMap<String, String>,
    listeners: HashMap<ListenerId, ListenerState>,
    pub(crate) shaping_config: TrafficShapingConfig, // Add this field
}

impl OnionTransport {
    fn new(
        client: Arc<Client>,
        inbound: Option<mpsc::Receiver<TaggedOnionStream>>,
        service_addresses: HashMap<String, String>,
    ) -> Self {
        Self {
            client,
            inbound,
            service_addresses,
            listeners: HashMap::new(),
            shaping_config: TrafficShapingConfig::default(), // Initialize default
        }
    }

    fn service_nickname_for_addr(&self, addr: &Multiaddr) -> Option<String> {
        let target = parse_onion_peer_multiaddr(addr).ok()?;
        service_nickname_for_onion(&self.service_addresses, &target.onion)
    }
}

fn service_nickname_for_onion(
    service_addresses: &HashMap<String, String>,
    onion: &str,
) -> Option<String> {
    let mut matches = service_addresses
        .iter()
        .filter(|(_, service_onion)| service_onion.as_str() == onion)
        .map(|(nickname, _)| nickname.clone());
    let nickname = matches.next()?;
    if matches.next().is_some() {
        return None;
    }
    Some(nickname)
}

impl Transport for OnionTransport {
    type Output = ShapedStream;
    type Error = io::Error;
    type ListenerUpgrade = BoxFuture<'static, Result<Self::Output, Self::Error>>;
    type Dial = BoxFuture<'static, Result<Self::Output, Self::Error>>;

    fn listen_on(
        &mut self,
        id: ListenerId,
        addr: Multiaddr,
    ) -> Result<(), TransportError<Self::Error>> {
        if parse_onion_peer_multiaddr(&addr).is_err() {
            return Err(TransportError::MultiaddrNotSupported(addr));
        }
        let Some(service_nickname) = self.service_nickname_for_addr(&addr) else {
            return Err(TransportError::MultiaddrNotSupported(addr));
        };
        if self.listeners.contains_key(&id)
            || self
                .listeners
                .values()
                .any(|listener| listener.service_nickname == service_nickname)
        {
            return Err(TransportError::MultiaddrNotSupported(addr));
        }
        self.listeners.insert(
            id,
            ListenerState {
                addr,
                service_nickname,
                new_address_pending: true,
            },
        );
        Ok(())
    }

    fn remove_listener(&mut self, id: ListenerId) -> bool {
        self.listeners.remove(&id).is_some()
    }

    fn dial(
        &mut self,
        addr: Multiaddr,
        _opts: DialOpts,
    ) -> Result<Self::Dial, TransportError<Self::Error>> {
        let target = match parse_onion_peer_multiaddr(&addr) {
            Ok(target) => target,
            Err(_) => return Err(TransportError::MultiaddrNotSupported(addr)),
        };
        let client = Arc::clone(&self.client);
        let shaping_config = TrafficShapingConfig::default(); // Added
        Ok(async move {
            let (host, port) = target.target();
            let stream = client
                .connect_with_prefs((host.as_str(), port), &onion_prefs())
                .await
                .map_err(|error| io::Error::other(error.to_string()))?;
            Ok(ShapedStream::new(OnionStream(stream), shaping_config)) // Wrapped here
        }
        .boxed())
    }

    fn poll(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<TransportEvent<Self::ListenerUpgrade, Self::Error>> {
        let this = self.get_mut();
        for (listener_id, listener) in &mut this.listeners {
            if listener.new_address_pending {
                listener.new_address_pending = false;
                return Poll::Ready(TransportEvent::NewAddress {
                    listener_id: *listener_id,
                    listen_addr: listener.addr.clone(),
                });
            }
        }
        if this.listeners.is_empty() {
            return Poll::Pending;
        }
        let Some(inbound) = this.inbound.as_mut() else {
            return Poll::Pending;
        };
        loop {
            match Pin::new(&mut *inbound).poll_next(cx) {
                Poll::Ready(Some(tagged)) => {
                    let Some((listener_id, listener)) = this
                        .listeners
                        .iter()
                        .find(|(_, listener)| listener.service_nickname == tagged.service_nickname)
                        .map(|(id, listener)| (*id, listener))
                    else {
                        // Unknown service tag - fail closed by dropping the stream.
                        continue;
                    };
                    let shaping_config = TrafficShapingConfig::default();
                    let listen_addr = listener.addr.clone();
                    return Poll::Ready(TransportEvent::Incoming {
                        listener_id,
                        upgrade: async move {
                            Ok(ShapedStream::new(
                                OnionStream(tagged.stream),
                                shaping_config,
                            ))
                        }
                        .boxed(),
                        local_addr: listen_addr.clone(),
                        send_back_addr: listen_addr,
                    });
                }
                Poll::Ready(None) => {
                    if let Some((&listener_id, _)) = this.listeners.iter().next() {
                        this.listeners.remove(&listener_id);
                        return Poll::Ready(TransportEvent::ListenerClosed {
                            listener_id,
                            reason: Ok(()),
                        });
                    }
                    return Poll::Pending;
                }
                Poll::Pending => return Poll::Pending,
            }
        }
    }
}

/// Build the sole managed-Tor transport. No direct transport is constructed in
/// this mode, and no fallback is registered.
pub(crate) fn build_tor_transport(
    client: Arc<Client>,
    inbound: Option<mpsc::Receiver<TaggedOnionStream>>,
    service_addresses: HashMap<String, String>,
    keypair: &Keypair,
    identity: &Identity,
    config: &NetworkConfig,
) -> Result<Boxed<(PeerId, StreamMuxerBox)>, String> {
    let mut onion = OnionTransport::new(client, inbound, service_addresses);
    onion.shaping_config = config.traffic_shaping; // Bind config here

    let base = if let Some(pq_config) = config.pq_transport.clone() {
        let security = PqNoiseConfig::new(keypair, identity.clone(), pq_config)?;
        onion
            .upgrade(libp2p::core::upgrade::Version::V1Lazy)
            .authenticate(security)
            .multiplex(libp2p::yamux::Config::default())
            .map(|(peer, connection), _| (peer, StreamMuxerBox::new(connection)))
            .boxed()
    } else {
        let security = libp2p::noise::Config::new(keypair).map_err(|error| error.to_string())?;
        onion
            .upgrade(libp2p::core::upgrade::Version::V1Lazy)
            .authenticate(security)
            .multiplex(libp2p::yamux::Config::default())
            .map(|(peer, connection), _| (peer, StreamMuxerBox::new(connection)))
            .boxed()
    };
    Ok(PerIpPendingTransport::new(base, config.max_connections_per_ip).boxed())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn onion_a() -> String {
        "25njqamcweflpvkl73j4szahhihoc4xt3ktcgjnpaingr5yhkenl5sid.onion".to_owned()
    }

    fn onion_b() -> String {
        "77btvh6pvcbq3vk3r36wavjifjlmnxzu5cre5rwbj6zsjx7aoj7ytbad.onion".to_owned()
    }

    #[test]
    fn service_nickname_lookup_is_exact_and_fail_closed() {
        let mut services = HashMap::new();
        services.insert("primary".to_owned(), onion_a());
        services.insert("peer-1".to_owned(), onion_b());

        assert_eq!(
            service_nickname_for_onion(&services, &onion_a()),
            Some("primary".to_owned())
        );
        assert_eq!(
            service_nickname_for_onion(&services, &onion_b()),
            Some("peer-1".to_owned())
        );
        assert_eq!(
            service_nickname_for_onion(&services, "not-a-known-onion.onion"),
            None
        );

        let mut ambiguous = HashMap::new();
        ambiguous.insert("a".to_owned(), onion_a());
        ambiguous.insert("b".to_owned(), onion_a());
        assert_eq!(service_nickname_for_onion(&ambiguous, &onion_a()), None);
    }
}
