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
    type Output = OnionStream;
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
                    let listen_addr = listener.addr.clone();
                    return Poll::Ready(TransportEvent::Incoming {
                        listener_id,
                        upgrade: async move { Ok(OnionStream(tagged.stream)) }.boxed(),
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
    let onion = OnionTransport::new(client, inbound, service_addresses);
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
