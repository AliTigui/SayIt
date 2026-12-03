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
use futures::io::AsyncWrite;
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
use std::time::{Duration, Instant};
use tokio::time::Sleep;

/// Fixed size classes for bounded padding (in bytes).
const PADDING_SIZE_CLASSES: &[usize] = &[
    512,    // Small control / ACK frames
    2_048,  // Standard chat messages
    8_192,  // Medium payloads / attachments
    16_384, // Maximum frame size class
];

/// Traffic shaping configuration adhering to ADR-019.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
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

/// Shaped stream wrapper providing bounded padding, jitter, and cover-traffic
/// frame support. It fails closed on malformed/oversized frames.
///
/// The inner stream is generic so the framing state machine can be exercised
/// without constructing a live Arti stream. Real transports use the default
/// [`OnionStream`] parameter.
#[derive(Debug)]
pub(crate) struct ShapedStream<S = OnionStream> {
    inner: S,
    config: TrafficShapingConfig,
    /// Buffered decrypted application payload bytes already extracted from frames.
    app_read_buf: Vec<u8>,
    /// Raw bytes read from the underlying stream, not yet parsed into a frame.
    raw_read_buf: Vec<u8>,
    /// Pending padded frame bytes not yet fully written.
    write_buf: Vec<u8>,
    write_offset: usize,
    /// Pending jitter delay before writing the next frame.
    jitter_sleep: Option<Pin<Box<Sleep>>>,
    /// Last time a real or cover frame was written.
    last_cover_sent: Instant,
}

impl<S> ShapedStream<S> {
    pub fn new(inner: S, config: TrafficShapingConfig) -> Self {
        Self {
            inner,
            config,
            app_read_buf: Vec::new(),
            raw_read_buf: Vec::with_capacity(16_384),
            write_buf: Vec::new(),
            write_offset: 0,
            jitter_sleep: None,
            last_cover_sent: Instant::now(),
        }
    }

    /// Pads a raw payload into a discrete size class with a 2-byte length prefix.
    fn pad_buffer(buf: &[u8]) -> io::Result<Vec<u8>> {
        let payload_len = buf.len();
        let max_payload = 16_384usize.saturating_sub(2);
        if payload_len > max_payload {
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
        padded[0..2].copy_from_slice(&len_u16.to_be_bytes());
        padded[2..2 + payload_len].copy_from_slice(buf);
        if target_size > 2 + payload_len {
            rand::thread_rng().fill_bytes(&mut padded[2 + payload_len..]);
        }
        Ok(padded)
    }

    /// Generates a dummy cover traffic frame (length prefix 0x0000).
    fn generate_cover_frame() -> io::Result<Vec<u8>> {
        let target_size = PADDING_SIZE_CLASSES[0];
        let mut cover = vec![0u8; target_size];
        cover[0] = 0x00;
        cover[1] = 0x00;
        rand::thread_rng().fill_bytes(&mut cover[2..]);
        Ok(cover)
    }

    fn frame_target_size(payload_len: usize) -> Option<usize> {
        PADDING_SIZE_CLASSES
            .iter()
            .copied()
            .find(|&class| class >= payload_len + 2)
    }

    fn poll_flush_write_buf(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>>
    where
        S: AsyncWrite + Unpin,
    {
        while self.write_offset < self.write_buf.len() {
            match Pin::new(&mut self.inner).poll_write(cx, &self.write_buf[self.write_offset..]) {
                Poll::Ready(Ok(0)) => {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::WriteZero,
                        "failed to write padded frame",
                    )));
                }
                Poll::Ready(Ok(n)) => {
                    self.write_offset += n;
                }
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Pending => return Poll::Pending,
            }
        }
        self.write_buf.clear();
        self.write_offset = 0;
        Poll::Ready(Ok(()))
    }

    fn poll_jitter(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        if let Some(sleep) = &mut self.jitter_sleep {
            match sleep.as_mut().poll(cx) {
                Poll::Ready(()) => {
                    self.jitter_sleep = None;
                    Poll::Ready(Ok(()))
                }
                Poll::Pending => Poll::Pending,
            }
        } else {
            Poll::Ready(Ok(()))
        }
    }

    fn maybe_schedule_jitter(&mut self) {
        if !self.config.enabled || self.jitter_sleep.is_some() {
            return;
        }
        let min = self.config.min_jitter_ms;
        let max = self.config.max_jitter_ms.max(min);
        if max == 0 {
            return;
        }
        let jitter = if min == max {
            min
        } else {
            let span = max - min + 1;
            (rand::random::<u64>() % span) + min
        };
        self.jitter_sleep = Some(Box::pin(tokio::time::sleep(Duration::from_millis(jitter))));
    }

    fn cover_due(&self) -> bool {
        self.config.enabled
            && self.config.cover_traffic_interval_sec > 0
            && self.last_cover_sent.elapsed()
                >= Duration::from_secs(self.config.cover_traffic_interval_sec)
    }
}

impl<S> futures::io::AsyncRead for ShapedStream<S>
where
    S: futures::io::AsyncRead + Unpin,
{
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut [u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();

        // With shaping disabled the peer also writes raw bytes, so the read
        // side must not attempt to parse padding frames.
        if !this.config.enabled {
            return Pin::new(&mut this.inner).poll_read(cx, buf);
        }

        if !this.app_read_buf.is_empty() {
            let n = std::cmp::min(buf.len(), this.app_read_buf.len());
            buf[..n].copy_from_slice(&this.app_read_buf[..n]);
            this.app_read_buf.drain(..n);
            return Poll::Ready(Ok(n));
        }

        loop {
            if this.raw_read_buf.len() >= 2 {
                let payload_len =
                    u16::from_be_bytes([this.raw_read_buf[0], this.raw_read_buf[1]]) as usize;
                let max_payload = 16_384usize.saturating_sub(2);
                if payload_len > max_payload {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "invalid padded frame length",
                    )));
                }
                let target_size = match Self::frame_target_size(payload_len) {
                    Some(size) => size,
                    None => {
                        return Poll::Ready(Err(io::Error::new(
                            io::ErrorKind::InvalidData,
                            "frame too large for padding classes",
                        )));
                    }
                };

                if this.raw_read_buf.len() >= target_size {
                    let frame: Vec<u8> = this.raw_read_buf.drain(..target_size).collect();
                    if payload_len == 0 {
                        // Cover traffic frame - drop and continue parsing.
                        continue;
                    }
                    let payload = &frame[2..2 + payload_len];
                    let copy_len = std::cmp::min(buf.len(), payload.len());
                    buf[..copy_len].copy_from_slice(&payload[..copy_len]);
                    if payload.len() > copy_len {
                        this.app_read_buf.extend_from_slice(&payload[copy_len..]);
                    }
                    return Poll::Ready(Ok(copy_len));
                }
            }

            let mut temp = [0u8; 4096];
            match Pin::new(&mut this.inner).poll_read(cx, &mut temp) {
                Poll::Ready(Ok(0)) => {
                    if this.raw_read_buf.is_empty() {
                        return Poll::Ready(Ok(0));
                    }
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::UnexpectedEof,
                        "truncated padded frame",
                    )));
                }
                Poll::Ready(Ok(n)) => {
                    this.raw_read_buf.extend_from_slice(&temp[..n]);
                    if this.raw_read_buf.len() > 16_384 * 2 {
                        return Poll::Ready(Err(io::Error::new(
                            io::ErrorKind::InvalidData,
                            "padded read buffer exceeded bound",
                        )));
                    }
                }
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Pending => return Poll::Pending,
            }
        }
    }
}

impl<S> futures::io::AsyncWrite for ShapedStream<S>
where
    S: futures::io::AsyncWrite + Unpin,
{
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        // An empty write must stay a no-op; padding it would emit a cover
        // frame while reporting that zero bytes were consumed.
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }

        if !self.config.enabled {
            return Pin::new(&mut self.inner).poll_write(cx, buf);
        }

        if self.write_offset < self.write_buf.len() {
            match self.as_mut().get_mut().poll_flush_write_buf(cx) {
                Poll::Ready(Ok(())) => {}
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Pending => return Poll::Pending,
            }
        }

        match self.as_mut().get_mut().poll_jitter(cx) {
            Poll::Ready(Ok(())) => {}
            Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
            Poll::Pending => return Poll::Pending,
        }

        let this = self.as_mut().get_mut();

        // Opportunistic cover traffic when interval elapsed and no pending data.
        if this.write_buf.is_empty() && this.cover_due() {
            let cover = match Self::generate_cover_frame() {
                Ok(f) => f,
                Err(e) => return Poll::Ready(Err(e)),
            };
            this.write_buf = cover;
            this.write_offset = 0;
            this.last_cover_sent = Instant::now();
            match this.poll_flush_write_buf(cx) {
                Poll::Ready(Ok(())) => {}
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Pending => return Poll::Pending,
            }
        }

        let padded = match Self::pad_buffer(buf) {
            Ok(p) => p,
            Err(e) => return Poll::Ready(Err(e)),
        };

        this.write_buf = padded;
        this.write_offset = 0;
        this.last_cover_sent = Instant::now();
        this.maybe_schedule_jitter();

        match this.poll_flush_write_buf(cx) {
            Poll::Ready(Ok(())) => Poll::Ready(Ok(buf.len())),
            Poll::Ready(Err(e)) => Poll::Ready(Err(e)),
            Poll::Pending => {
                // We accepted the buffer; report full write to avoid caller retrying with same bytes.
                // The remaining bytes are in write_buf and will be flushed on next write/flush.
                Poll::Ready(Ok(buf.len()))
            }
        }
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        if self.write_offset < self.write_buf.len() {
            match self.as_mut().get_mut().poll_flush_write_buf(cx) {
                Poll::Ready(Ok(())) => {}
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Pending => return Poll::Pending,
            }
        }
        match self.as_mut().get_mut().poll_jitter(cx) {
            Poll::Ready(Ok(())) => {}
            Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
            Poll::Pending => return Poll::Pending,
        }
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_close(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        if self.write_offset < self.write_buf.len() {
            match self.as_mut().get_mut().poll_flush_write_buf(cx) {
                Poll::Ready(Ok(())) => {}
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Pending => return Poll::Pending,
            }
        }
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
        let shaping_config = self.shaping_config;
        Ok(async move {
            let (host, port) = target.target();
            let stream = client
                .connect_with_prefs((host.as_str(), port), &onion_prefs())
                .await
                .map_err(|error| io::Error::other(error.to_string()))?;
            Ok(ShapedStream::new(OnionStream(stream), shaping_config))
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
                    let shaping_config = this.shaping_config;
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

    let security = PqNoiseConfig::new(keypair, identity.clone(), config.pq_transport.clone())?;
    let base = onion
        .upgrade(libp2p::core::upgrade::Version::V1Lazy)
        .authenticate(security)
        .multiplex(libp2p::yamux::Config::default())
        .map(|(peer, connection), _| (peer, StreamMuxerBox::new(connection)))
        .boxed();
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

    /// In-memory loopback stream: bytes written are available to subsequent
    /// reads. Used to exercise framing without a live Arti connection.
    #[derive(Debug, Default)]
    struct MemIo {
        written: Vec<u8>,
        read_pos: usize,
    }

    impl futures::io::AsyncRead for MemIo {
        fn poll_read(
            self: Pin<&mut Self>,
            _cx: &mut Context<'_>,
            buf: &mut [u8],
        ) -> Poll<io::Result<usize>> {
            let this = self.get_mut();
            let available = this.written.len().saturating_sub(this.read_pos);
            let n = available.min(buf.len());
            if n == 0 {
                return Poll::Ready(Ok(0));
            }
            let start = this.read_pos;
            buf[..n].copy_from_slice(&this.written[start..start + n]);
            this.read_pos += n;
            Poll::Ready(Ok(n))
        }
    }

    impl futures::io::AsyncWrite for MemIo {
        fn poll_write(
            self: Pin<&mut Self>,
            _cx: &mut Context<'_>,
            buf: &[u8],
        ) -> Poll<io::Result<usize>> {
            self.get_mut().written.extend_from_slice(buf);
            Poll::Ready(Ok(buf.len()))
        }

        fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }

        fn poll_close(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }
    }

    fn test_config(enabled: bool) -> TrafficShapingConfig {
        TrafficShapingConfig {
            min_jitter_ms: 0,
            max_jitter_ms: 0,
            batch_window_ms: 0,
            cover_traffic_interval_sec: 0,
            enabled,
        }
    }

    #[test]
    fn disabled_shaping_passes_raw_bytes_through_both_directions() {
        use futures::io::{AsyncReadExt, AsyncWriteExt};

        let mut stream = ShapedStream::new(MemIo::default(), test_config(false));
        futures::executor::block_on(async {
            stream.write_all(b"raw payload").await.expect("raw write");
            stream.flush().await.expect("flush");
            let mut out = [0u8; 32];
            let n = stream.read(&mut out).await.expect("raw read");
            assert_eq!(&out[..n], b"raw payload");
        });
    }

    #[test]
    fn enabled_shaping_round_trips_multiple_frames() {
        use futures::io::{AsyncReadExt, AsyncWriteExt};

        let mut stream = ShapedStream::new(MemIo::default(), test_config(true));
        futures::executor::block_on(async {
            stream.write_all(b"first").await.expect("first write");
            stream
                .write_all(b"second message")
                .await
                .expect("second write");
            stream.flush().await.expect("flush");

            // One poll_read yields at most one frame's payload, so read the
            // full expected message across frame boundaries.
            let expected = b"firstsecond message";
            let mut out = [0u8; 64];
            stream
                .read_exact(&mut out[..expected.len()])
                .await
                .expect("read both frames");
            assert_eq!(&out[..expected.len()], expected);
        });
    }

    #[test]
    fn enabled_shaping_rejects_oversized_frames() {
        use futures::io::AsyncWriteExt;

        let mut stream = ShapedStream::new(MemIo::default(), test_config(true));
        let oversized = vec![0u8; 16_384];
        let result = futures::executor::block_on(stream.write_all(&oversized));
        assert!(
            result.is_err(),
            "frames above the max class must fail closed"
        );
    }

    #[test]
    fn truncated_padded_frame_is_rejected() {
        use futures::io::AsyncReadExt;

        // Preload a frame header claiming 8 payload bytes, then close early.
        let mut inner = MemIo::default();
        inner.written.extend_from_slice(&8u16.to_be_bytes());
        inner.written.extend_from_slice(b"short");

        let mut stream = ShapedStream::new(inner, test_config(true));
        let mut out = [0u8; 16];
        let result = futures::executor::block_on(stream.read(&mut out));
        assert!(matches!(
            result,
            Err(error) if error.kind() == io::ErrorKind::UnexpectedEof
        ));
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
