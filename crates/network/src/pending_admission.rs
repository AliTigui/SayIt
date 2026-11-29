//! Bounded pre-authentication admission for inbound libp2p connections.
//!
//! libp2p's connection-limits behaviour sees a connection only after the
//! transport emits an inbound connection. This wrapper filters the earlier
//! [`TransportEvent::Incoming`], before Noise authentication, so many stalled
//! sockets from one source IP cannot consume the global pending socket budget.
//! Onion streams do not expose a source IP, so they share one bounded
//! no-observed-IP bucket; this limits pending streams without claiming to
//! identify their origin.
//!
//! The counter is held by the listener-upgrade future and is released when the
//! upgrade succeeds, fails, or is dropped. Established connections remain
//! governed by the existing post-authentication per-IP limit.

use std::collections::HashMap;
use std::net::IpAddr;
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};

use libp2p::core::transport::{DialOpts, ListenerId, Transport, TransportError, TransportEvent};
use libp2p::futures::FutureExt;
use libp2p::futures::future::BoxFuture;
use libp2p::multiaddr::{Multiaddr, Protocol};

#[derive(Debug)]
struct PendingState {
    limit: usize,
    counts: HashMap<AdmissionKey, usize>,
}

impl PendingState {
    fn new(limit: usize) -> Self {
        Self {
            limit: limit.max(1),
            counts: HashMap::new(),
        }
    }

    fn admit(&mut self, key: AdmissionKey) -> bool {
        let count = self.counts.entry(key).or_insert(0);
        if *count >= self.limit {
            return false;
        }
        *count += 1;
        true
    }

    fn release(&mut self, key: AdmissionKey) {
        let remove = match self.counts.get_mut(&key) {
            Some(count) => {
                *count = count.saturating_sub(1);
                *count == 0
            }
            None => false,
        };
        if remove {
            self.counts.remove(&key);
        }
    }

    #[cfg(test)]
    fn count(&self, key: AdmissionKey) -> usize {
        self.counts.get(&key).copied().unwrap_or(0)
    }
}

/// One admitted pre-authentication socket. The slot is returned when this
/// guard is dropped, including when a stalled upgrade is cancelled at shutdown.
struct PendingGuard {
    state: Arc<Mutex<PendingState>>,
    key: AdmissionKey,
}

impl Drop for PendingGuard {
    fn drop(&mut self) {
        let mut state = self
            .state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        state.release(self.key);
    }
}

/// Budget key for an inbound stream before authentication.
///
/// Direct sockets are charged to their observed source IP. Tor onion streams
/// have no source IP by design; all such streams share one bounded bucket. That
/// is a pending-stream cap, not an attribution of multiple peers to one IP.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
enum AdmissionKey {
    Ip(IpAddr),
    NoObservedIp,
}

/// Wraps an upgraded transport and admits at most `limit` concurrent
/// unauthenticated sockets per observed IP, or per listener when no source IP
/// is exposed by the transport.
pub(super) struct PerIpPendingTransport<T> {
    inner: T,
    state: Arc<Mutex<PendingState>>,
}

impl<T> PerIpPendingTransport<T> {
    pub(super) fn new(inner: T, limit: usize) -> Self {
        Self {
            inner,
            state: Arc::new(Mutex::new(PendingState::new(limit))),
        }
    }
}

fn admission_key_from_send_back(addr: &Multiaddr) -> AdmissionKey {
    addr.iter()
        .find_map(|protocol| match protocol {
            Protocol::Ip4(ip) => Some(AdmissionKey::Ip(IpAddr::V4(ip))),
            Protocol::Ip6(ip) => Some(AdmissionKey::Ip(IpAddr::V6(ip))),
            _ => None,
        })
        .unwrap_or(AdmissionKey::NoObservedIp)
}

impl<T> Transport for PerIpPendingTransport<T>
where
    T: Transport + Unpin + Send + 'static,
    T::Output: 'static,
    T::Error: 'static,
    T::Dial: Send,
    T::ListenerUpgrade: Send + 'static,
{
    type Output = T::Output;
    type Error = T::Error;
    type Dial = T::Dial;
    type ListenerUpgrade = BoxFuture<'static, Result<Self::Output, Self::Error>>;

    fn listen_on(
        &mut self,
        id: ListenerId,
        addr: Multiaddr,
    ) -> Result<(), TransportError<Self::Error>> {
        self.inner.listen_on(id, addr)
    }

    fn remove_listener(&mut self, id: ListenerId) -> bool {
        self.inner.remove_listener(id)
    }

    fn dial(
        &mut self,
        addr: Multiaddr,
        opts: DialOpts,
    ) -> Result<Self::Dial, TransportError<Self::Error>> {
        self.inner.dial(addr, opts)
    }

    fn poll(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<TransportEvent<Self::ListenerUpgrade, Self::Error>> {
        let this = self.get_mut();
        match Pin::new(&mut this.inner).poll(cx) {
            Poll::Pending => Poll::Pending,
            Poll::Ready(TransportEvent::Incoming {
                listener_id,
                upgrade,
                local_addr,
                send_back_addr,
            }) => {
                let key = admission_key_from_send_back(&send_back_addr);

                let guard = {
                    let mut state = this
                        .state
                        .lock()
                        .unwrap_or_else(|poisoned| poisoned.into_inner());
                    if state.admit(key) {
                        Some(PendingGuard {
                            state: Arc::clone(&this.state),
                            key,
                        })
                    } else {
                        None
                    }
                };

                let Some(guard) = guard else {
                    // Dropping `upgrade` closes the raw socket before any
                    // Noise negotiation. Wake once so the next buffered
                    // inbound event is processed without a busy loop here.
                    cx.waker().wake_by_ref();
                    return Poll::Pending;
                };

                let upgrade = async move {
                    let result = upgrade.await;
                    drop(guard);
                    result
                }
                .boxed();

                Poll::Ready(TransportEvent::Incoming {
                    listener_id,
                    upgrade,
                    local_addr,
                    send_back_addr,
                })
            }
            Poll::Ready(TransportEvent::NewAddress {
                listener_id,
                listen_addr,
            }) => Poll::Ready(TransportEvent::NewAddress {
                listener_id,
                listen_addr,
            }),
            Poll::Ready(TransportEvent::AddressExpired {
                listener_id,
                listen_addr,
            }) => Poll::Ready(TransportEvent::AddressExpired {
                listener_id,
                listen_addr,
            }),
            Poll::Ready(TransportEvent::ListenerError { listener_id, error }) => {
                Poll::Ready(TransportEvent::ListenerError { listener_id, error })
            }
            Poll::Ready(TransportEvent::ListenerClosed {
                listener_id,
                reason,
            }) => Poll::Ready(TransportEvent::ListenerClosed {
                listener_id,
                reason,
            }),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use futures::task::noop_waker;
    use std::io;
    use std::net::{Ipv4Addr, Ipv6Addr};
    use std::str::FromStr;

    fn guard_for(state: &Arc<Mutex<PendingState>>, key: AdmissionKey) -> Option<PendingGuard> {
        let mut inner = state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if inner.admit(key) {
            Some(PendingGuard {
                state: Arc::clone(state),
                key,
            })
        } else {
            None
        }
    }

    #[test]
    fn admits_up_to_the_limit_and_releases_on_drop() {
        let state = Arc::new(Mutex::new(PendingState::new(2)));
        let key = AdmissionKey::Ip(IpAddr::V4(Ipv4Addr::LOCALHOST));

        let first = guard_for(&state, key).expect("first socket admitted");
        let second = guard_for(&state, key).expect("second socket admitted");
        assert!(
            guard_for(&state, key).is_none(),
            "third socket must be denied"
        );
        assert_eq!(state.lock().unwrap().count(key), 2);

        drop(first);
        assert_eq!(state.lock().unwrap().count(key), 1);
        let replacement = guard_for(&state, key).expect("released slot is reusable");
        drop(second);
        drop(replacement);
        assert_eq!(state.lock().unwrap().count(key), 0);
    }

    #[test]
    fn different_source_addresses_have_independent_budgets() {
        let state = Arc::new(Mutex::new(PendingState::new(1)));
        let v4 = AdmissionKey::Ip(IpAddr::V4(Ipv4Addr::LOCALHOST));
        let v6 = AdmissionKey::Ip(IpAddr::V6(Ipv6Addr::LOCALHOST));

        let first = guard_for(&state, v4).expect("IPv4 socket admitted");
        let second = guard_for(&state, v6).expect("IPv6 socket admitted");
        assert!(guard_for(&state, v4).is_none(), "IPv4 budget is full");
        drop(first);
        drop(second);
    }

    #[test]
    fn non_ip_sources_share_one_bounded_budget() {
        let state = Arc::new(Mutex::new(PendingState::new(1)));
        let key = AdmissionKey::NoObservedIp;

        let first = guard_for(&state, key).expect("first onion stream admitted");
        assert!(
            guard_for(&state, key).is_none(),
            "no-IP streams must share the bounded budget"
        );
        drop(first);
        assert!(
            guard_for(&state, key).is_some(),
            "released no-IP slot is reusable"
        );
    }

    #[test]
    fn send_back_parser_distinguishes_ip_from_unobserved_sources() {
        let ip4 = Multiaddr::from_str("/ip4/127.0.0.1/tcp/4001").expect("valid multiaddr");
        let ip6 = Multiaddr::from_str("/ip6/::1/tcp/4001").expect("valid multiaddr");
        let dns = Multiaddr::from_str("/dns4/example.invalid/tcp/4001").expect("valid multiaddr");
        let circuit = Multiaddr::from_str("/p2p-circuit").expect("valid multiaddr");

        assert_eq!(
            admission_key_from_send_back(&ip4),
            AdmissionKey::Ip(IpAddr::V4(Ipv4Addr::LOCALHOST))
        );
        assert_eq!(
            admission_key_from_send_back(&ip6),
            AdmissionKey::Ip(IpAddr::V6(Ipv6Addr::LOCALHOST))
        );
        assert_eq!(
            admission_key_from_send_back(&dns),
            AdmissionKey::NoObservedIp
        );
        assert_eq!(
            admission_key_from_send_back(&circuit),
            AdmissionKey::NoObservedIp
        );
    }

    struct FakeIncomingTransport {
        event: Option<TransportEvent<BoxFuture<'static, Result<(), io::Error>>, io::Error>>,
    }

    impl FakeIncomingTransport {
        fn onion_incoming(send_back_addr: Multiaddr) -> Self {
            Self {
                event: Some(TransportEvent::Incoming {
                    listener_id: ListenerId::next(),
                    upgrade: async { Ok(()) }.boxed(),
                    local_addr: send_back_addr.clone(),
                    send_back_addr,
                }),
            }
        }
    }

    impl Transport for FakeIncomingTransport {
        type Output = ();
        type Error = io::Error;
        type ListenerUpgrade = BoxFuture<'static, Result<(), io::Error>>;
        type Dial = BoxFuture<'static, Result<(), io::Error>>;

        fn listen_on(
            &mut self,
            _id: ListenerId,
            _addr: Multiaddr,
        ) -> Result<(), TransportError<Self::Error>> {
            Ok(())
        }

        fn remove_listener(&mut self, _id: ListenerId) -> bool {
            false
        }

        fn dial(
            &mut self,
            addr: Multiaddr,
            _opts: DialOpts,
        ) -> Result<Self::Dial, TransportError<Self::Error>> {
            Err(TransportError::MultiaddrNotSupported(addr))
        }

        fn poll(
            self: Pin<&mut Self>,
            _cx: &mut Context<'_>,
        ) -> Poll<TransportEvent<Self::ListenerUpgrade, Self::Error>> {
            self.get_mut()
                .event
                .take()
                .map(Poll::Ready)
                .unwrap_or(Poll::Pending)
        }
    }

    #[test]
    fn onion_inbound_without_an_ip_is_not_dropped() {
        let peer = libp2p::identity::Keypair::generate_ed25519()
            .public()
            .to_peer_id();
        let send_back = Multiaddr::from_str(&format!(
            "/onion3/25njqamcweflpvkl73j4szahhihoc4xt3ktcgjnpaingr5yhkenl5sid:443/p2p/{peer}"
        ))
        .expect("valid onion multiaddr");
        let mut transport =
            PerIpPendingTransport::new(FakeIncomingTransport::onion_incoming(send_back.clone()), 1);
        let waker = noop_waker();
        let mut cx = Context::from_waker(&waker);

        match Pin::new(&mut transport).poll(&mut cx) {
            Poll::Ready(TransportEvent::Incoming { send_back_addr, .. }) => {
                assert_eq!(send_back_addr, send_back);
            }
            _ => panic!("onion inbound without an IP was not admitted"),
        }
    }
}
