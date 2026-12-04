//! Mandatory pinned post-quantum transport security over libp2p Noise.
//!
//! This is the only transport upgrade this build constructs. It first runs
//! ordinary Noise to learn the classically authenticated PeerId, then requires
//! that PeerId to have a locally pinned ML-DSA-65 `Application` verifying key.
//! Both endpoints authenticate a fresh ML-KEM-768 exchange with those pinned
//! keys, and all subsequent bytes are additionally encrypted with keys derived
//! from the ML-KEM shared secret. A quantum attacker who can forge the
//! classical transport signature still cannot pass this layer without the
//! pinned PQ key.
//!
//! The pin table may be empty before the first contact is verified. An empty
//! table authorizes no peer: the upgrade fails closed for every unpinned peer.
//! This is not a vendored Noise handshake: the classical and PQ layers are
//! composed, not mixed into one Noise KDF. The QUIC path is disabled so every
//! accepted connection uses the pinned upgrade.

use std::collections::BTreeMap;
use std::future::Future;
use std::io::{self, ErrorKind};
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, Weak};
use std::task::{Context, Poll};

use futures::task::AtomicWaker;

use hkdf::Hkdf;
use libp2p::PeerId;
use libp2p::core::upgrade::{InboundConnectionUpgrade, OutboundConnectionUpgrade, UpgradeInfo};
use libp2p::futures::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use libp2p::identity::Keypair;
use libp2p::noise::Output as NoiseOutput;
use ml_kem::MlKem768;
use ml_kem::kem::{Decapsulate, Encapsulate, Kem, KeyExport};
use p2p_crypto::{KEY_LEN, decrypt_bytes, encrypt_bytes};
use p2p_identity::{
    Identity, IdentityError, IdentityRole, PQ_PUBLIC_KEY_BYTES, PQ_SIGNATURE_BYTES,
    verify_pq_role_signature_with_key,
};
use sha2::{Digest, Sha256};
use thiserror::Error;
use zeroize::Zeroizing;

use crate::traffic_shaping::{RECORD_BYTES, ScheduledStream, TrafficShapingConfig};

const PQ_NOISE_PROTOCOL: &str = "/p2p-messenger/noise-pq/1";
const SHAPED_PQ_PROTOCOL: &str = "/p2p-messenger/noise-pq/tor-shaped/2";
const PQ_TRANSPORT_DOMAIN: &[u8] = b"p2p-messenger/pq-transport/challenge/v1";
const EK_BYTES: usize = 1184;
const CIPHERTEXT_BYTES: usize = 1088;
const NONCE_BYTES: usize = 32;
const MIN_FRAME_BYTES: usize = 24 + 16;
const MAX_FRAME_BYTES: usize = 32 * 1024 + MIN_FRAME_BYTES;
const MAX_HANDSHAKE_BYTES: usize = 8 * 1024;
const TAG_SERVER_HELLO: u8 = 1;
const TAG_CLIENT_FINISH: u8 = 2;

/// Locally pinned ML-DSA-65 `Application` verifying keys, keyed by the
/// classically authenticated libp2p PeerId. These pins are the trust anchor;
/// self-contained PQ proofs presented by the peer are not accepted here.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct PqTransportConfig {
    pub application_keys: BTreeMap<PeerId, [u8; PQ_PUBLIC_KEY_BYTES]>,
}

impl PqTransportConfig {
    /// Pin one exact ML-DSA-65 `Application` key for a PeerId.
    pub fn insert(&mut self, peer: PeerId, public_key: &[u8]) -> Result<(), String> {
        let key: [u8; PQ_PUBLIC_KEY_BYTES] = public_key
            .try_into()
            .map_err(|_| "unexpected ML-DSA public key length".to_owned())?;
        if key.iter().all(|byte| *byte == 0) {
            return Err("all-zero ML-DSA public key".to_owned());
        }
        self.application_keys.insert(peer, key);
        Ok(())
    }
}

// The registry is shared only by the controller and one transport worker.
// Every successful handshake holds a distinct revocable lease. Replacing or
// removing a key invalidates old leases even if the same key is later restored.
#[derive(Clone)]
pub(crate) struct PqPinRegistry(
    Arc<Mutex<BTreeMap<PeerId, PinEntry>>>,
    tokio::sync::watch::Sender<()>,
);

impl Default for PqPinRegistry {
    fn default() -> Self {
        Self(
            Arc::new(Mutex::new(BTreeMap::new())),
            tokio::sync::watch::channel(()).0,
        )
    }
}

struct PinEntry {
    key: [u8; PQ_PUBLIC_KEY_BYTES],
    leases: Vec<Weak<PinLease>>,
}

pub(crate) struct PinLease {
    key: [u8; PQ_PUBLIC_KEY_BYTES],
    valid: AtomicBool,
    read: AtomicWaker,
    write: AtomicWaker,
    outer: AtomicWaker,
}

impl PinLease {
    pub(crate) fn check(&self) -> io::Result<()> {
        if self.valid.load(Ordering::Acquire) {
            Ok(())
        } else {
            Err(io::Error::new(
                ErrorKind::PermissionDenied,
                "PQ authorization revoked",
            ))
        }
    }

    fn poll_check(&self, waker: &AtomicWaker, cx: &Context<'_>) -> io::Result<()> {
        waker.register(cx.waker());
        self.check()
    }
}

impl PqPinRegistry {
    pub(crate) fn new(config: &PqTransportConfig) -> Self {
        let registry = Self::default();
        for (peer, key) in &config.application_keys {
            registry.set(*peer, Some(*key));
        }
        registry
    }

    pub(crate) fn contains(&self, peer: &PeerId) -> bool {
        self.0.lock().expect("PQ pin registry").contains_key(peer)
    }

    pub(crate) fn set(&self, peer: PeerId, key: Option<[u8; PQ_PUBLIC_KEY_BYTES]>) {
        let revoked = {
            let mut entries = self.0.lock().expect("PQ pin registry");
            if entries.get(&peer).map(|entry| entry.key) == key {
                return;
            }
            let revoked = entries
                .remove(&peer)
                .map(|entry| entry.leases)
                .unwrap_or_default()
                .into_iter()
                .filter_map(|lease| lease.upgrade())
                .collect::<Vec<_>>();
            for lease in &revoked {
                lease.valid.store(false, Ordering::Release);
            }
            if let Some(key) = key {
                entries.insert(
                    peer,
                    PinEntry {
                        key,
                        leases: Vec::new(),
                    },
                );
            }
            revoked
        };
        // Also wake the swarm to close revoked idle/admitted connections.
        self.1.send_replace(());
        // Never wake another task while holding the registry mutex.
        for lease in revoked {
            lease.read.wake();
            lease.write.wake();
            lease.outer.wake();
        }
    }

    pub(crate) fn subscribe(&self) -> tokio::sync::watch::Receiver<()> {
        self.1.subscribe()
    }

    pub(crate) fn clear(&self) {
        let peers = self
            .0
            .lock()
            .expect("PQ pin registry")
            .keys()
            .copied()
            .collect::<Vec<_>>();
        for peer in peers {
            self.set(peer, None);
        }
    }

    pub(crate) fn acquire(&self, peer: &PeerId) -> Result<Arc<PinLease>, PqTransportError> {
        let mut entries = self.0.lock().expect("PQ pin registry");
        let entry = entries
            .get_mut(peer)
            .ok_or_else(|| PqTransportError::UnpinnedPeer(peer.to_string()))?;
        entry.leases.retain(|lease| lease.strong_count() != 0);
        let lease = Arc::new(PinLease {
            key: entry.key,
            valid: AtomicBool::new(true),
            read: AtomicWaker::new(),
            write: AtomicWaker::new(),
            outer: AtomicWaker::new(),
        });
        entry.leases.push(Arc::downgrade(&lease));
        Ok(lease)
    }
}

#[derive(Debug, Error)]
pub(crate) enum PqTransportError {
    #[error("pinned PQ transport I/O failed: {0}")]
    Io(String),
    #[error("classical Noise upgrade failed: {0}")]
    Noise(String),
    #[error("peer {0} has no pinned ML-DSA-65 application key")]
    UnpinnedPeer(String),
    #[error("invalid PQ transport message: {0}")]
    InvalidMessage(String),
    #[error("PQ authentication failed: {0}")]
    Authentication(String),
}

impl From<io::Error> for PqTransportError {
    fn from(error: io::Error) -> Self {
        Self::Io(error.to_string())
    }
}

impl From<IdentityError> for PqTransportError {
    fn from(error: IdentityError) -> Self {
        Self::Authentication(error.to_string())
    }
}

fn io_error(message: impl Into<String>) -> io::Error {
    io::Error::new(ErrorKind::InvalidData, message.into())
}

fn update_transcript(hash: &mut Sha256, label: &[u8], value: &[u8]) {
    hash.update((label.len() as u64).to_be_bytes());
    hash.update(label);
    hash.update((value.len() as u64).to_be_bytes());
    hash.update(value);
}

fn responder_transcript(
    initiator: &PeerId,
    responder: &PeerId,
    ek: &[u8],
    nonce_r: &[u8; NONCE_BYTES],
) -> [u8; 32] {
    let mut hash = Sha256::new();
    hash.update(PQ_TRANSPORT_DOMAIN);
    update_transcript(&mut hash, b"initiator", &initiator.to_bytes());
    update_transcript(&mut hash, b"responder", &responder.to_bytes());
    update_transcript(&mut hash, b"ek", ek);
    update_transcript(&mut hash, b"nonce_r", nonce_r);
    hash.finalize().into()
}

fn full_transcript(
    initiator: &PeerId,
    responder: &PeerId,
    ek: &[u8],
    nonce_r: &[u8; NONCE_BYTES],
    nonce_i: &[u8; NONCE_BYTES],
    ciphertext: &[u8],
) -> [u8; 32] {
    let mut hash = Sha256::new();
    hash.update(PQ_TRANSPORT_DOMAIN);
    update_transcript(&mut hash, b"initiator", &initiator.to_bytes());
    update_transcript(&mut hash, b"responder", &responder.to_bytes());
    update_transcript(&mut hash, b"ek", ek);
    update_transcript(&mut hash, b"nonce_r", nonce_r);
    update_transcript(&mut hash, b"nonce_i", nonce_i);
    update_transcript(&mut hash, b"ciphertext", ciphertext);
    hash.finalize().into()
}

fn derive_keys(
    shared: &[u8],
    transcript: &[u8; 32],
) -> Result<([u8; KEY_LEN], [u8; KEY_LEN]), PqTransportError> {
    let hkdf = Hkdf::<Sha256>::new(Some(transcript), shared);
    let mut client = [0u8; KEY_LEN];
    let mut server = [0u8; KEY_LEN];
    hkdf.expand(b"p2p-messenger/pq-transport/client/key", &mut client)
        .map_err(|error| PqTransportError::Authentication(error.to_string()))?;
    hkdf.expand(b"p2p-messenger/pq-transport/server/key", &mut server)
        .map_err(|error| PqTransportError::Authentication(error.to_string()))?;
    Ok((client, server))
}

async fn write_message<T: AsyncWrite + Unpin>(
    io: &mut T,
    tag: u8,
    payload: &[u8],
) -> Result<(), PqTransportError> {
    if payload.len() > MAX_HANDSHAKE_BYTES {
        return Err(PqTransportError::InvalidMessage(
            "oversized handshake frame".to_owned(),
        ));
    }
    let mut frame = Vec::with_capacity(5 + payload.len());
    frame.push(tag);
    frame.extend_from_slice(&(payload.len() as u32).to_be_bytes());
    frame.extend_from_slice(payload);
    io.write_all(&frame).await?;
    // libp2p Noise buffers encrypted writes until an explicit flush, so a
    // handshake message is not observable by the peer until this completes.
    io.flush().await?;
    Ok(())
}

async fn read_message<T: AsyncRead + Unpin>(io: &mut T) -> Result<(u8, Vec<u8>), PqTransportError> {
    let mut header = [0u8; 5];
    io.read_exact(&mut header).await?;
    let tag = header[0];
    let length = u32::from_be_bytes([header[1], header[2], header[3], header[4]]) as usize;
    if length > MAX_HANDSHAKE_BYTES {
        return Err(PqTransportError::InvalidMessage(
            "oversized handshake frame".to_owned(),
        ));
    }
    let mut payload = vec![0u8; length];
    io.read_exact(&mut payload).await?;
    Ok((tag, payload))
}

#[derive(Clone)]
pub(crate) struct PqNoiseConfig {
    noise: libp2p::noise::Config,
    identity: Identity,
    pins: PqPinRegistry,
    shaping: Option<TrafficShapingConfig>,
}

impl PqNoiseConfig {
    pub(crate) fn new(
        keypair: &Keypair,
        identity: Identity,
        pins: PqPinRegistry,
    ) -> Result<Self, String> {
        let noise = libp2p::noise::Config::new(keypair).map_err(|error| error.to_string())?;
        Ok(Self {
            noise,
            identity,
            pins,
            shaping: None,
        })
    }

    pub(crate) fn with_traffic_shaping(mut self, profile: TrafficShapingConfig) -> Self {
        self.shaping = Some(profile);
        self
    }

    fn finish<T: AsyncRead + AsyncWrite + Unpin + Send + 'static>(
        &self,
        mut stream: PqStream<T>,
        lease: Arc<PinLease>,
    ) -> Result<PqConnection<T>, PqTransportError> {
        lease.check()?;
        stream.lease = Some(Arc::clone(&lease));
        match self.shaping {
            Some(profile) => {
                stream.fixed_records = true;
                Ok(PqConnection::Shaped(
                    Box::new(ScheduledStream::new(stream, profile)?),
                    lease,
                ))
            }
            None => Ok(PqConnection::Raw(Box::new(stream), lease)),
        }
    }

    fn sign(&self, transcript: &[u8]) -> Result<Vec<u8>, PqTransportError> {
        Ok(self
            .identity
            .pq_sign_with_role(IdentityRole::Application, transcript)?)
    }

    fn verify(
        &self,
        lease: &PinLease,
        transcript: &[u8],
        signature: &[u8],
    ) -> Result<(), PqTransportError> {
        lease.check()?;
        verify_pq_role_signature_with_key(
            IdentityRole::Application,
            &lease.key,
            transcript,
            signature,
        )?;
        Ok(())
    }

    async fn inbound<T: AsyncRead + AsyncWrite + Unpin + Send + 'static>(
        self,
        socket: T,
    ) -> Result<(PeerId, PqConnection<NoiseOutput<T>>), PqTransportError> {
        let noise = self.noise.clone();
        let (remote, mut io) = noise
            .upgrade_inbound(socket, "/noise")
            .await
            .map_err(|error| PqTransportError::Noise(error.to_string()))?;
        let lease = self.pins.acquire(&remote)?;

        let (decapsulation_key, encapsulation_key) = MlKem768::generate_keypair();
        let ek = encapsulation_key.to_bytes();
        let ek_bytes: [u8; EK_BYTES] = (*ek.as_slice()).try_into().map_err(|_| {
            PqTransportError::InvalidMessage("unexpected ML-KEM key size".to_owned())
        })?;
        let mut nonce_r = [0u8; NONCE_BYTES];
        getrandom::fill(&mut nonce_r)
            .map_err(|_| PqTransportError::Authentication("randomness unavailable".to_owned()))?;
        let local = self.identity.peer_id();
        let responder_transcript = responder_transcript(&remote, &local, &ek_bytes, &nonce_r);
        let signature_r = self.sign(&responder_transcript)?;

        let mut hello = Vec::with_capacity(EK_BYTES + NONCE_BYTES + PQ_SIGNATURE_BYTES);
        hello.extend_from_slice(&ek_bytes);
        hello.extend_from_slice(&nonce_r);
        hello.extend_from_slice(&signature_r);
        write_message(&mut io, TAG_SERVER_HELLO, &hello).await?;

        let (tag, finish) = read_message(&mut io).await?;
        if tag != TAG_CLIENT_FINISH
            || finish.len() != NONCE_BYTES + CIPHERTEXT_BYTES + PQ_SIGNATURE_BYTES
        {
            return Err(PqTransportError::InvalidMessage(
                "unexpected client finish".to_owned(),
            ));
        }
        let mut nonce_i = [0u8; NONCE_BYTES];
        nonce_i.copy_from_slice(&finish[..NONCE_BYTES]);
        let mut ciphertext = [0u8; CIPHERTEXT_BYTES];
        ciphertext.copy_from_slice(&finish[NONCE_BYTES..NONCE_BYTES + CIPHERTEXT_BYTES]);
        let signature_i = &finish[NONCE_BYTES + CIPHERTEXT_BYTES..];
        let transcript =
            full_transcript(&remote, &local, &ek_bytes, &nonce_r, &nonce_i, &ciphertext);
        self.verify(&lease, &transcript, signature_i)?;
        let shared = decapsulation_key
            .decapsulate_slice(&ciphertext)
            .map_err(|_| {
                PqTransportError::Authentication("ML-KEM decapsulation failed".to_owned())
            })?;
        let (client_key, server_key) = derive_keys(shared.as_slice(), &transcript)?;
        Ok((
            remote,
            self.finish(PqStream::new(io, server_key, client_key, transcript), lease)?,
        ))
    }

    async fn outbound<T: AsyncRead + AsyncWrite + Unpin + Send + 'static>(
        self,
        socket: T,
    ) -> Result<(PeerId, PqConnection<NoiseOutput<T>>), PqTransportError> {
        let noise = self.noise.clone();
        let (remote, mut io) = noise
            .upgrade_outbound(socket, "/noise")
            .await
            .map_err(|error| PqTransportError::Noise(error.to_string()))?;
        let lease = self.pins.acquire(&remote)?;

        let (tag, hello) = read_message(&mut io).await?;
        if tag != TAG_SERVER_HELLO || hello.len() != EK_BYTES + NONCE_BYTES + PQ_SIGNATURE_BYTES {
            return Err(PqTransportError::InvalidMessage(
                "unexpected server hello".to_owned(),
            ));
        }
        let mut ek_bytes = [0u8; EK_BYTES];
        ek_bytes.copy_from_slice(&hello[..EK_BYTES]);
        let mut nonce_r = [0u8; NONCE_BYTES];
        nonce_r.copy_from_slice(&hello[EK_BYTES..EK_BYTES + NONCE_BYTES]);
        let signature_r = &hello[EK_BYTES + NONCE_BYTES..];
        let local = self.identity.peer_id();
        let responder_transcript = responder_transcript(&local, &remote, &ek_bytes, &nonce_r);
        self.verify(&lease, &responder_transcript, signature_r)?;

        let encoded_key =
            <ml_kem::Key<ml_kem::EncapsulationKey<MlKem768>> as TryFrom<&[u8]>>::try_from(
                ek_bytes.as_slice(),
            )
            .map_err(|_| PqTransportError::InvalidMessage("invalid ML-KEM key".to_owned()))?;
        let encapsulation_key = ml_kem::EncapsulationKey::<MlKem768>::new(&encoded_key)
            .map_err(|_| PqTransportError::InvalidMessage("invalid ML-KEM key".to_owned()))?;
        let (ciphertext, shared) = encapsulation_key.encapsulate();
        let ct_bytes: [u8; CIPHERTEXT_BYTES] =
            (*ciphertext.as_slice()).try_into().map_err(|_| {
                PqTransportError::InvalidMessage("unexpected ML-KEM ciphertext size".to_owned())
            })?;
        let mut nonce_i = [0u8; NONCE_BYTES];
        getrandom::fill(&mut nonce_i)
            .map_err(|_| PqTransportError::Authentication("randomness unavailable".to_owned()))?;
        let transcript = full_transcript(&local, &remote, &ek_bytes, &nonce_r, &nonce_i, &ct_bytes);
        let signature_i = self.sign(&transcript)?;

        let mut finish = Vec::with_capacity(NONCE_BYTES + CIPHERTEXT_BYTES + PQ_SIGNATURE_BYTES);
        finish.extend_from_slice(&nonce_i);
        finish.extend_from_slice(&ct_bytes);
        finish.extend_from_slice(&signature_i);
        write_message(&mut io, TAG_CLIENT_FINISH, &finish).await?;
        let (client_key, server_key) = derive_keys(shared.as_slice(), &transcript)?;
        Ok((
            remote,
            self.finish(PqStream::new(io, client_key, server_key, transcript), lease)?,
        ))
    }
}

impl UpgradeInfo for PqNoiseConfig {
    type Info = &'static str;
    type InfoIter = std::iter::Once<Self::Info>;

    fn protocol_info(&self) -> Self::InfoIter {
        std::iter::once(if self.shaping.is_some() {
            SHAPED_PQ_PROTOCOL
        } else {
            PQ_NOISE_PROTOCOL
        })
    }
}

impl<T> InboundConnectionUpgrade<T> for PqNoiseConfig
where
    T: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    type Output = (PeerId, PqConnection<NoiseOutput<T>>);
    type Error = PqTransportError;
    type Future = Pin<Box<dyn Future<Output = Result<Self::Output, Self::Error>> + Send>>;

    fn upgrade_inbound(self, socket: T, _: Self::Info) -> Self::Future {
        Box::pin(self.inbound(socket))
    }
}

impl<T> OutboundConnectionUpgrade<T> for PqNoiseConfig
where
    T: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    type Output = (PeerId, PqConnection<NoiseOutput<T>>);
    type Error = PqTransportError;
    type Future = Pin<Box<dyn Future<Output = Result<Self::Output, Self::Error>> + Send>>;

    fn upgrade_outbound(self, socket: T, _: Self::Info) -> Self::Future {
        Box::pin(self.outbound(socket))
    }
}

/// Keep the direct v1 transport unchanged. Managed Tor negotiates only v2.
pub(crate) enum PqConnection<T> {
    Raw(Box<PqStream<T>>, Arc<PinLease>),
    Shaped(Box<ScheduledStream<PqStream<T>>>, Arc<PinLease>),
}

impl<T: AsyncRead + AsyncWrite + Unpin> AsyncRead for PqConnection<T> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut [u8],
    ) -> Poll<io::Result<usize>> {
        match self.get_mut() {
            Self::Raw(io, lease) => {
                if let Err(error) = lease.poll_check(&lease.outer, cx) {
                    return Poll::Ready(Err(error));
                }
                Pin::new(io.as_mut()).poll_read(cx, buf)
            }
            Self::Shaped(io, lease) => {
                if let Err(error) = lease.poll_check(&lease.outer, cx) {
                    return Poll::Ready(Err(error));
                }
                Pin::new(io.as_mut()).poll_read(cx, buf)
            }
        }
    }
}

impl<T: AsyncRead + AsyncWrite + Unpin> AsyncWrite for PqConnection<T> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        match self.get_mut() {
            Self::Raw(io, lease) => {
                if let Err(error) = lease.poll_check(&lease.outer, cx) {
                    return Poll::Ready(Err(error));
                }
                Pin::new(io.as_mut()).poll_write(cx, buf)
            }
            Self::Shaped(io, lease) => {
                if let Err(error) = lease.poll_check(&lease.outer, cx) {
                    return Poll::Ready(Err(error));
                }
                Pin::new(io.as_mut()).poll_write(cx, buf)
            }
        }
    }
    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match self.get_mut() {
            Self::Raw(io, lease) => {
                if let Err(error) = lease.poll_check(&lease.outer, cx) {
                    return Poll::Ready(Err(error));
                }
                Pin::new(io.as_mut()).poll_flush(cx)
            }
            Self::Shaped(io, lease) => {
                if let Err(error) = lease.poll_check(&lease.outer, cx) {
                    return Poll::Ready(Err(error));
                }
                Pin::new(io.as_mut()).poll_flush(cx)
            }
        }
    }
    fn poll_close(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match self.get_mut() {
            Self::Raw(io, lease) => {
                if let Err(error) = lease.poll_check(&lease.outer, cx) {
                    return Poll::Ready(Err(error));
                }
                Pin::new(io.as_mut()).poll_close(cx)
            }
            Self::Shaped(io, lease) => {
                if let Err(error) = lease.poll_check(&lease.outer, cx) {
                    return Poll::Ready(Err(error));
                }
                Pin::new(io.as_mut()).poll_close(cx)
            }
        }
    }
}

/// A Noise stream with an additional ML-KEM-derived AEAD layer. Frames are
/// `u32_be length || nonce || ciphertext || tag`. Sequence numbers and the
/// handshake transcript are included in AAD, so replay and reorder are rejected.
pub(crate) struct PqStream<T> {
    inner: T,
    write_key: Zeroizing<[u8; KEY_LEN]>,
    read_key: Zeroizing<[u8; KEY_LEN]>,
    transcript: [u8; 32],
    write_seq: u64,
    read_seq: u64,
    write_buf: Vec<u8>,
    write_pos: usize,
    read_len: [u8; 4],
    read_len_pos: usize,
    read_frame: Vec<u8>,
    read_frame_pos: usize,
    read_plain: Zeroizing<Vec<u8>>,
    read_plain_pos: usize,
    fixed_records: bool,
    lease: Option<Arc<PinLease>>,
}

impl<T> PqStream<T> {
    fn new(
        inner: T,
        write_key: [u8; KEY_LEN],
        read_key: [u8; KEY_LEN],
        transcript: [u8; 32],
    ) -> Self {
        Self {
            inner,
            write_key: Zeroizing::new(write_key),
            read_key: Zeroizing::new(read_key),
            transcript,
            write_seq: 0,
            read_seq: 0,
            write_buf: Vec::new(),
            write_pos: 0,
            read_len: [0u8; 4],
            read_len_pos: 0,
            read_frame: Vec::new(),
            read_frame_pos: 0,
            read_plain: Zeroizing::new(Vec::new()),
            read_plain_pos: 0,
            fixed_records: false,
            lease: None,
        }
    }

    fn aad(&self, sequence: u64) -> Vec<u8> {
        let mut aad = Vec::with_capacity(PQ_TRANSPORT_DOMAIN.len() + 8 + 32);
        aad.extend_from_slice(PQ_TRANSPORT_DOMAIN);
        aad.extend_from_slice(&sequence.to_be_bytes());
        aad.extend_from_slice(&self.transcript);
        if self.fixed_records {
            aad.extend_from_slice(SHAPED_PQ_PROTOCOL.as_bytes());
        }
        aad
    }
}

impl<T: AsyncWrite + Unpin> PqStream<T> {
    fn flush_pending(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        while self.write_pos < self.write_buf.len() {
            let inner = Pin::new(&mut self.inner);
            match inner.poll_write(cx, &self.write_buf[self.write_pos..]) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Ok(0)) => {
                    return Poll::Ready(Err(io_error("PQ transport write returned zero bytes")));
                }
                Poll::Ready(Ok(written)) => self.write_pos += written,
                Poll::Ready(Err(error)) => return Poll::Ready(Err(error)),
            }
        }
        self.write_buf.clear();
        self.write_pos = 0;
        // libp2p Noise buffers writes internally and only sends on flush.
        // Flush here so the AEAD frame actually reaches the peer even if the
        // caller never calls `poll_flush` on this stream.
        Pin::new(&mut self.inner).poll_flush(cx)
    }
}

impl<T: AsyncRead + AsyncWrite + Unpin> AsyncWrite for PqStream<T> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        if let Some(lease) = &this.lease
            && let Err(error) = lease.poll_check(&lease.write, cx)
        {
            return Poll::Ready(Err(error));
        }
        match this.flush_pending(cx) {
            Poll::Pending => return Poll::Pending,
            Poll::Ready(Err(error)) => return Poll::Ready(Err(error)),
            Poll::Ready(Ok(())) => {}
        }
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }
        if this.fixed_records && buf.len() != RECORD_BYTES {
            return Poll::Ready(Err(io_error("invalid fixed PQ record length")));
        }
        if buf.len() + MIN_FRAME_BYTES > MAX_FRAME_BYTES {
            return Poll::Ready(Err(io_error("PQ transport frame is too large")));
        }
        let aad = this.aad(this.write_seq);
        let framed = match encrypt_bytes(&this.write_key, buf, &aad) {
            Ok(framed) => framed,
            Err(error) => return Poll::Ready(Err(io_error(error.to_string()))),
        };
        this.write_seq = match this.write_seq.checked_add(1) {
            Some(sequence) => sequence,
            None => return Poll::Ready(Err(io_error("PQ transport sequence exhausted"))),
        };
        this.write_buf.extend_from_slice(
            &u32::try_from(framed.len())
                .expect("bounded frame")
                .to_be_bytes(),
        );
        this.write_buf.extend_from_slice(&framed);
        // The bytes are now owned by this stream's buffer. Returning Pending
        // here would let callers retry the same bytes and duplicate the frame;
        // report acceptance instead and let `poll_flush` finish the write.
        match this.flush_pending(cx) {
            Poll::Pending | Poll::Ready(Ok(())) => Poll::Ready(Ok(buf.len())),
            Poll::Ready(Err(error)) => Poll::Ready(Err(error)),
        }
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if let Some(lease) = &this.lease
            && let Err(error) = lease.poll_check(&lease.write, cx)
        {
            return Poll::Ready(Err(error));
        }
        match this.flush_pending(cx) {
            Poll::Pending => return Poll::Pending,
            Poll::Ready(Err(error)) => return Poll::Ready(Err(error)),
            Poll::Ready(Ok(())) => {}
        }
        Pin::new(&mut this.inner).poll_flush(cx)
    }

    fn poll_close(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if let Some(lease) = &this.lease
            && let Err(error) = lease.poll_check(&lease.write, cx)
        {
            return Poll::Ready(Err(error));
        }
        match this.flush_pending(cx) {
            Poll::Pending => return Poll::Pending,
            Poll::Ready(Err(error)) => return Poll::Ready(Err(error)),
            Poll::Ready(Ok(())) => {}
        }
        Pin::new(&mut this.inner).poll_close(cx)
    }
}

impl<T: AsyncRead + AsyncWrite + Unpin> AsyncRead for PqStream<T> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut [u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        if let Some(lease) = &this.lease
            && let Err(error) = lease.poll_check(&lease.read, cx)
        {
            return Poll::Ready(Err(error));
        }
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }
        loop {
            if this.read_plain_pos < this.read_plain.len() {
                let remaining = this.read_plain.len() - this.read_plain_pos;
                let take = remaining.min(buf.len());
                buf[..take].copy_from_slice(
                    &this.read_plain[this.read_plain_pos..this.read_plain_pos + take],
                );
                this.read_plain_pos += take;
                return Poll::Ready(Ok(take));
            }
            if this.read_len_pos < 4 {
                let inner = &mut this.inner;
                match Pin::new(inner).poll_read(cx, &mut this.read_len[this.read_len_pos..]) {
                    Poll::Pending => return Poll::Pending,
                    Poll::Ready(Err(error)) => return Poll::Ready(Err(error)),
                    Poll::Ready(Ok(0)) if this.read_len_pos == 0 => return Poll::Ready(Ok(0)),
                    Poll::Ready(Ok(0)) => {
                        return Poll::Ready(Err(io_error("truncated PQ transport frame length")));
                    }
                    Poll::Ready(Ok(count)) => this.read_len_pos += count,
                }
                continue;
            }
            let length = u32::from_be_bytes(this.read_len) as usize;
            if this.fixed_records && length != RECORD_BYTES + MIN_FRAME_BYTES {
                return Poll::Ready(Err(io_error("invalid fixed PQ ciphertext length")));
            }
            if !(MIN_FRAME_BYTES..=MAX_FRAME_BYTES).contains(&length) {
                return Poll::Ready(Err(io_error("invalid PQ transport frame length")));
            }
            if this.read_frame.len() != length {
                this.read_frame = vec![0u8; length];
                this.read_frame_pos = 0;
            }
            while this.read_frame_pos < length {
                let inner = &mut this.inner;
                match Pin::new(inner).poll_read(cx, &mut this.read_frame[this.read_frame_pos..]) {
                    Poll::Pending => return Poll::Pending,
                    Poll::Ready(Err(error)) => return Poll::Ready(Err(error)),
                    Poll::Ready(Ok(0)) => {
                        return Poll::Ready(Err(io_error("truncated PQ transport frame")));
                    }
                    Poll::Ready(Ok(count)) => this.read_frame_pos += count,
                }
            }
            let aad = this.aad(this.read_seq);
            let plaintext = match decrypt_bytes(&this.read_key, &this.read_frame, &aad) {
                Ok(plaintext) => plaintext,
                Err(error) => return Poll::Ready(Err(io_error(error.to_string()))),
            };
            this.read_seq = match this.read_seq.checked_add(1) {
                Some(sequence) => sequence,
                None => return Poll::Ready(Err(io_error("PQ transport sequence exhausted"))),
            };
            this.read_plain = plaintext;
            this.read_plain_pos = 0;
            this.read_frame.clear();
            this.read_frame_pos = 0;
            this.read_len_pos = 0;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use libp2p::futures::executor::block_on;
    use libp2p::futures::io::Cursor;

    fn peer() -> PeerId {
        let keypair = libp2p::identity::Keypair::generate_ed25519();
        keypair.public().to_peer_id()
    }

    fn key(byte: u8) -> [u8; KEY_LEN] {
        [byte; KEY_LEN]
    }

    fn transcript(byte: u8) -> [u8; 32] {
        [byte; 32]
    }

    fn frame(key: [u8; KEY_LEN], transcript: [u8; 32], plaintext: &[u8]) -> Vec<u8> {
        block_on(async {
            let mut stream =
                PqStream::new(Cursor::new(Vec::new()), key, [0u8; KEY_LEN], transcript);
            stream.write_all(plaintext).await.expect("frame write");
            stream.flush().await.expect("frame flush");
            stream.inner.into_inner()
        })
    }

    #[test]
    fn registry_updates_are_shared_and_old_leases_never_reactivate() {
        let registry = PqPinRegistry::default();
        let transport = registry.clone();
        let remote = peer();
        let unrelated = peer();
        let first_key = [1u8; PQ_PUBLIC_KEY_BYTES];
        let second_key = [2u8; PQ_PUBLIC_KEY_BYTES];
        assert!(transport.acquire(&remote).is_err());
        registry.set(remote, Some(first_key));
        registry.set(unrelated, Some(second_key));
        let old = transport.acquire(&remote).expect("new pin visible");
        let other = transport.acquire(&unrelated).expect("unrelated pin");
        assert_eq!(old.key, first_key);
        registry.set(remote, Some(first_key));
        assert!(old.check().is_ok(), "idempotent update preserves lease");
        registry.set(remote, Some(second_key));
        assert!(old.check().is_err(), "replacement invalidates old lease");
        let replacement = transport.acquire(&remote).expect("replacement pin");
        assert_eq!(replacement.key, second_key);
        registry.set(remote, None);
        assert!(transport.acquire(&remote).is_err());
        assert!(replacement.check().is_err());
        registry.set(remote, Some(first_key));
        assert!(
            old.check().is_err(),
            "re-import must not resurrect old lease"
        );
        assert!(replacement.check().is_err());
        assert!(transport.acquire(&remote).is_ok());
        assert!(other.check().is_ok(), "unrelated contact is unaffected");
    }

    #[test]
    fn revoked_stream_rejects_io_even_after_same_key_is_reauthorized() {
        block_on(async {
            let registry = PqPinRegistry::default();
            let remote = peer();
            let pin = [1u8; PQ_PUBLIC_KEY_BYTES];
            registry.set(remote, Some(pin));
            let lease = registry.acquire(&remote).expect("lease");
            let mut stream = PqStream::new(Cursor::new(Vec::new()), key(7), key(8), transcript(9));
            stream.lease = Some(Arc::clone(&lease));
            let mut connection = PqConnection::Raw(Box::new(stream), lease);
            connection
                .write_all(b"before revocation")
                .await
                .expect("write");
            registry.set(remote, None);
            registry.set(remote, Some(pin));
            assert_eq!(
                connection
                    .write_all(b"after revocation")
                    .await
                    .unwrap_err()
                    .kind(),
                ErrorKind::PermissionDenied
            );
            assert_eq!(
                connection.flush().await.unwrap_err().kind(),
                ErrorKind::PermissionDenied
            );
            assert_eq!(
                connection.read(&mut [0u8; 1]).await.unwrap_err().kind(),
                ErrorKind::PermissionDenied
            );
        });
    }

    #[test]
    fn pinning_rejects_wrong_length_and_zero_keys() {
        let mut config = PqTransportConfig::default();
        assert!(config.insert(peer(), b"short").is_err());
        assert!(config.insert(peer(), &[0u8; PQ_PUBLIC_KEY_BYTES]).is_err());
    }

    #[test]
    fn pq_stream_round_trips_aead_frames() {
        let plaintext = b"pinned transport payload";
        let bytes = frame(key(7), transcript(9), plaintext);
        let mut decoded = vec![0u8; plaintext.len()];
        block_on(async {
            let mut stream =
                PqStream::new(Cursor::new(bytes), [0u8; KEY_LEN], key(7), transcript(9));
            stream
                .read_exact(&mut decoded)
                .await
                .expect("frame decrypt");
        });
        assert_eq!(decoded, plaintext);
    }

    #[test]
    fn pq_stream_rejects_tampered_frames() {
        let mut bytes = frame(key(7), transcript(9), b"tamper me");
        let last = bytes.last_mut().expect("nonempty frame");
        *last ^= 0x01;
        let mut decoded = vec![0u8; 9];
        let error = block_on(async {
            let mut stream =
                PqStream::new(Cursor::new(bytes), [0u8; KEY_LEN], key(7), transcript(9));
            stream.read_exact(&mut decoded).await.err()
        });
        assert!(error.is_some(), "tampered frame was accepted");
    }

    #[test]
    fn pq_stream_rejects_replayed_frames() {
        let plaintext = b"replay me";
        let original = frame(key(7), transcript(9), plaintext);
        let mut bytes = original.clone();
        bytes.extend_from_slice(&original);
        let result = block_on(async {
            let mut stream =
                PqStream::new(Cursor::new(bytes), [0u8; KEY_LEN], key(7), transcript(9));
            let mut first = vec![0u8; plaintext.len()];
            stream.read_exact(&mut first).await.expect("first frame");
            let mut second = vec![0u8; first.len()];
            stream.read_exact(&mut second).await.map(|_| second)
        });
        assert!(result.is_err(), "replayed frame was accepted");
    }

    #[tokio::test(start_paused = true)]
    async fn shaped_records_traverse_real_pq_aead() {
        use tokio_util::compat::TokioAsyncReadCompatExt;
        let (a, b) = tokio::io::duplex(16 * RECORD_BYTES);
        let mut alice = PqStream::new(a.compat(), key(7), key(8), transcript(9));
        let mut bob = PqStream::new(b.compat(), key(8), key(7), transcript(9));
        alice.fixed_records = true;
        bob.fixed_records = true;
        let mut alice = ScheduledStream::new(alice, TrafficShapingConfig::MaximumPrivacy).unwrap();
        let mut bob = ScheduledStream::new(bob, TrafficShapingConfig::MaximumPrivacy).unwrap();
        tokio::time::sleep(std::time::Duration::from_millis(120)).await;
        let input = vec![13; 3 * RECORD_BYTES];
        let mut output = vec![0; input.len()];
        let (sent, received) = tokio::time::timeout(std::time::Duration::from_secs(5), async {
            tokio::join!(
                async {
                    alice.write_all(&input).await?;
                    alice.flush().await
                },
                bob.read_exact(&mut output)
            )
        })
        .await
        .expect("shaped PQ round trip deadline");
        sent.unwrap();
        received.unwrap();
        assert_eq!(input, output);
    }

    #[test]
    fn fixed_pq_records_reject_v1_and_wrong_sizes() {
        let legacy = frame(key(7), transcript(9), &[0; RECORD_BYTES]);
        block_on(async {
            let mut stream = PqStream::new(Cursor::new(Vec::new()), key(7), key(8), transcript(9));
            stream.fixed_records = true;
            assert!(stream.write_all(b"short").await.is_err());
            // Same length, but legacy AAD must not authenticate under v2.
            let mut receiver = PqStream::new(Cursor::new(legacy), key(8), key(7), transcript(9));
            receiver.fixed_records = true;
            assert!(receiver.read_exact(&mut [0; RECORD_BYTES]).await.is_err());
        });
    }

    #[test]
    fn shaped_real_and_dummy_have_equal_ciphertext_lengths_and_tampering_fails() {
        block_on(async {
            let mut stream = PqStream::new(Cursor::new(Vec::new()), key(7), key(8), transcript(9));
            stream.fixed_records = true;
            let dummy = [0; RECORD_BYTES];
            let mut real = [0; RECORD_BYTES];
            real[1] = 1;
            real[2] = 7;
            stream.write_all(&dummy).await.unwrap();
            stream.write_all(&real).await.unwrap();
            stream.flush().await.unwrap();
            let mut wire = stream.inner.into_inner();
            let size = 4 + MIN_FRAME_BYTES + RECORD_BYTES;
            assert_eq!(wire.len(), size * 2);
            assert_eq!(&wire[..4], &wire[size..size + 4]);
            assert_ne!(&wire[4..size], &wire[size + 4..]);
            wire[size - 1] ^= 1;
            let mut receiver = PqStream::new(Cursor::new(wire), key(8), key(7), transcript(9));
            receiver.fixed_records = true;
            assert!(receiver.read_exact(&mut [0; RECORD_BYTES]).await.is_err());
        });
    }
}
