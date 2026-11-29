//! libp2p transport over Arti onion streams.
//!
//! This is the only dialer and listener used in managed Tor mode. It has no
//! TCP, DNS, QUIC, relay, or SOCKS5 path. Each accepted onion `DataStream` is
//! fed into the existing Noise/PQ, Yamux, and mandatory PQ-admission stack, so
//! Tor changes the byte transport without changing application authentication.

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
use crate::{NetworkConfig, PerIpPendingTransport, PqNoiseConfig};

type Client = TorClient<PreferredRuntime>;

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

struct OnionTransport {
    client: Arc<Client>,
    inbound: Option<mpsc::Receiver<DataStream>>,
    listener: Option<(ListenerId, Multiaddr)>,
    new_address_pending: bool,
}

impl OnionTransport {
    fn new(client: Arc<Client>, inbound: Option<mpsc::Receiver<DataStream>>) -> Self {
        Self {
            client,
            inbound,
            listener: None,
            new_address_pending: false,
        }
    }
}

impl Transport for OnionTransport {
    type Output = OnionStream;
    type Error = io::Error;
    type ListenerUpgrade = BoxFuture<'static, Result<Self::Output, Self::Error>>;
    type Dial = BoxFuture<'static, Result<Self::Output, Self::Error>>;

    fn listen_on(
        &mut self,
        id: ListenerId,
        addr: Multiaddr,
    ) -> Result<(), TransportError<Self::Error>> {
        if parse_onion_peer_multiaddr(&addr).is_err() || self.listener.is_some() {
            return Err(TransportError::MultiaddrNotSupported(addr));
        }
        self.listener = Some((id, addr));
        self.new_address_pending = true;
        Ok(())
    }

    fn remove_listener(&mut self, id: ListenerId) -> bool {
        if self
            .listener
            .as_ref()
            .is_some_and(|(current, _)| *current == id)
        {
            self.listener = None;
            true
        } else {
            false
        }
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
        Ok(async move {
            let (host, port) = target.target();
            let stream = client
                .connect_with_prefs((host.as_str(), port), &onion_prefs())
                .await
                .map_err(|error| io::Error::other(error.to_string()))?;
            Ok(OnionStream(stream))
        }
        .boxed())
    }

    fn poll(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<TransportEvent<Self::ListenerUpgrade, Self::Error>> {
        let this = self.get_mut();
        if this.new_address_pending
            && let Some((listener_id, listen_addr)) = this.listener.clone()
        {
            this.new_address_pending = false;
            return Poll::Ready(TransportEvent::NewAddress {
                listener_id,
                listen_addr,
            });
        }
        let Some((listener_id, listen_addr)) = this.listener.clone() else {
            return Poll::Pending;
        };
        let Some(inbound) = this.inbound.as_mut() else {
            return Poll::Pending;
        };
        match Pin::new(inbound).poll_next(cx) {
            Poll::Ready(Some(stream)) => Poll::Ready(TransportEvent::Incoming {
                listener_id,
                upgrade: async move { Ok(OnionStream(stream)) }.boxed(),
                local_addr: listen_addr.clone(),
                send_back_addr: listen_addr,
            }),
            Poll::Ready(None) => Poll::Ready(TransportEvent::ListenerClosed {
                listener_id,
                reason: Ok(()),
            }),
            Poll::Pending => Poll::Pending,
        }
    }
}

/// Build the sole managed-Tor transport. No direct transport is constructed in
/// this mode, and no fallback is registered.
pub(crate) fn build_tor_transport(
    client: Arc<Client>,
    inbound: Option<mpsc::Receiver<DataStream>>,
    keypair: &Keypair,
    identity: &Identity,
    config: &NetworkConfig,
) -> Result<Boxed<(PeerId, StreamMuxerBox)>, String> {
    let onion = OnionTransport::new(client, inbound);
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
