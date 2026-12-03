//! Timer-driven authenticated-record shaping for established managed-Tor connections.
//! This stream must wrap the PQ AEAD stream, never raw onion I/O.
use std::io;
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};
use std::time::Duration;

use futures::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadHalf};
use futures::task::AtomicWaker;
use rand::Rng;
use tokio::task::JoinHandle;
use tokio::time::{Instant, sleep_until, timeout};
use zeroize::{Zeroize, Zeroizing};

pub(crate) const RECORD_BYTES: usize = 1024;
const PAYLOAD_BYTES: usize = RECORD_BYTES - 2;
const QUEUE_BYTES: usize = 8 * PAYLOAD_BYTES;
const WRITE_TIMEOUT: Duration = Duration::from_secs(10);

/// All managed-Tor profiles emit one fixed-size record per scheduled slot,
/// including during idle periods. These provisional rates require benchmarking.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum TrafficShapingConfig {
    #[default]
    Balanced,
    HighPrivacy,
    MaximumPrivacy,
}

impl TrafficShapingConfig {
    fn delay(self) -> Duration {
        let ms = match self {
            Self::Balanced => rand::thread_rng().gen_range(200..=300),
            Self::HighPrivacy => rand::thread_rng().gen_range(90..=110),
            Self::MaximumPrivacy => 50,
        };
        Duration::from_millis(ms)
    }
}

// A zero length is an authenticated dummy. All other lengths carry ordered
// stream bytes. Zero padding is safe inside the existing randomized AEAD.
fn record(payload: &[u8]) -> Zeroizing<[u8; RECORD_BYTES]> {
    debug_assert!(payload.len() <= PAYLOAD_BYTES);
    let mut result = Zeroizing::new([0; RECORD_BYTES]);
    result[..2].copy_from_slice(&(payload.len() as u16).to_be_bytes());
    result[2..2 + payload.len()].copy_from_slice(payload);
    result
}

fn payload_len(frame: &[u8; RECORD_BYTES]) -> io::Result<usize> {
    let len = u16::from_be_bytes([frame[0], frame[1]]) as usize;
    if len > PAYLOAD_BYTES || frame[2 + len..].iter().any(|&b| b != 0) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "invalid shaped record",
        ));
    }
    Ok(len)
}

struct Queue {
    bytes: Zeroizing<Vec<u8>>,
    real_in_flight: bool,
    closing: bool,
    finished: bool,
    failed: bool,
}

impl Default for Queue {
    fn default() -> Self {
        Self {
            bytes: Zeroizing::new(Vec::with_capacity(QUEUE_BYTES)),
            real_in_flight: false,
            closing: false,
            finished: false,
            failed: false,
        }
    }
}

#[derive(Default)]
struct Shared {
    queue: Mutex<Queue>,
    writer: AtomicWaker,
    reader: AtomicWaker,
}

impl Shared {
    fn fail(&self) {
        self.queue.lock().expect("shaping queue").failed = true;
        self.writer.wake();
        self.reader.wake();
    }
}

// Cancellation or unexpected task exit must wake blocked callers.
struct WorkerGuard(Arc<Shared>);
impl Drop for WorkerGuard {
    fn drop(&mut self) {
        let finished = self.0.queue.lock().expect("shaping queue").finished;
        if !finished {
            self.0.fail();
        }
    }
}

fn next_slot(previous: Instant, now: Instant, delay: Duration) -> Instant {
    let next = previous + delay;
    if next <= now { now + delay } else { next }
}

async fn run_writer<W: AsyncWrite + Unpin>(
    mut io: W,
    shared: Arc<Shared>,
    profile: TrafficShapingConfig,
) -> io::Result<()> {
    let _guard = WorkerGuard(Arc::clone(&shared));
    let mut slot = Instant::now() + profile.delay();
    loop {
        sleep_until(slot).await;
        let frame = {
            let mut q = shared.queue.lock().expect("shaping queue");
            if q.failed {
                return Err(io::Error::other("shaped stream failed"));
            }
            if q.closing && q.bytes.is_empty() {
                None
            } else {
                let take = q.bytes.len().min(PAYLOAD_BYTES);
                let result = record(&q.bytes[..take]);
                let remaining = q.bytes.len() - take;
                q.bytes.copy_within(take.., 0);
                q.bytes[remaining..].zeroize();
                q.bytes.truncate(remaining);
                // Flush acknowledges application bytes only, not idle cover records.
                q.real_in_flight = take != 0;
                Some(result)
            }
        };
        shared.writer.wake();
        let Some(frame) = frame else {
            timeout(WRITE_TIMEOUT, io.close())
                .await
                .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "shaped close timeout"))??;
            shared.queue.lock().expect("shaping queue").finished = true;
            shared.writer.wake();
            return Ok(());
        };
        let submitted = Instant::now();
        timeout(WRITE_TIMEOUT, async {
            io.write_all(&frame[..]).await?;
            io.flush().await
        })
        .await
        .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "shaped write timeout"))??;
        shared.queue.lock().expect("shaping queue").real_in_flight = false;
        shared.writer.wake();
        // Never send a burst to catch up missed slots. Congestion is observable.
        slot = next_slot(submitted, Instant::now(), profile.delay());
    }
}

/// A bounded byte-stream adapter. Its writer task is owned by the connection;
/// writes/flushes only enqueue or await completion, never trigger extra slots.
pub(crate) struct ScheduledStream<T> {
    reader: ReadHalf<T>,
    shared: Arc<Shared>,
    worker: JoinHandle<io::Result<()>>,
    frame: Zeroizing<[u8; RECORD_BYTES]>,
    filled: usize,
    start: usize,
    end: usize,
    eof: bool,
}

impl<T: AsyncRead + AsyncWrite + Unpin + Send + 'static> ScheduledStream<T> {
    pub(crate) fn new(io: T, profile: TrafficShapingConfig) -> io::Result<Self> {
        let runtime = tokio::runtime::Handle::try_current().map_err(io::Error::other)?;
        let (reader, writer) = io.split();
        let shared = Arc::new(Shared::default());
        let worker = runtime.spawn(run_writer(writer, Arc::clone(&shared), profile));
        Ok(Self {
            reader,
            shared,
            worker,
            frame: Zeroizing::new([0; RECORD_BYTES]),
            filled: 0,
            start: 0,
            end: 0,
            eof: false,
        })
    }
}

impl<T> Drop for ScheduledStream<T> {
    fn drop(&mut self) {
        self.worker.abort();
    }
}

impl<T: AsyncRead + AsyncWrite + Unpin> AsyncWrite for ScheduledStream<T> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }
        this.shared.writer.register(cx.waker());
        let mut q = this.shared.queue.lock().expect("shaping queue");
        if q.failed || q.closing || q.finished {
            return Poll::Ready(Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "shaped stream closed",
            )));
        }
        let take = buf.len().min(QUEUE_BYTES - q.bytes.len());
        if take == 0 {
            return Poll::Pending;
        }
        q.bytes.extend_from_slice(&buf[..take]);
        Poll::Ready(Ok(take))
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        this.shared.writer.register(cx.waker());
        let q = this.shared.queue.lock().expect("shaping queue");
        if q.failed {
            return Poll::Ready(Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "shaped write failed",
            )));
        }
        if q.bytes.is_empty() && !q.real_in_flight {
            Poll::Ready(Ok(()))
        } else {
            Poll::Pending
        }
    }

    fn poll_close(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        this.shared.writer.register(cx.waker());
        let mut q = this.shared.queue.lock().expect("shaping queue");
        q.closing = true;
        if q.failed {
            return Poll::Ready(Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "shaped close failed",
            )));
        }
        if q.finished {
            Poll::Ready(Ok(()))
        } else {
            Poll::Pending
        }
    }
}

impl<T: AsyncRead + AsyncWrite + Unpin> AsyncRead for ScheduledStream<T> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut [u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        if buf.is_empty() || this.eof {
            return Poll::Ready(Ok(0));
        }
        this.shared.reader.register(cx.waker());
        if this.shared.queue.lock().expect("shaping queue").failed {
            return Poll::Ready(Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "shaped stream failed",
            )));
        }
        // Limit dummy processing per poll so an authenticated malicious peer
        // cannot indefinitely monopolize the executor with ready records.
        for _ in 0..8 {
            if this.start < this.end {
                let n = buf.len().min(this.end - this.start);
                buf[..n].copy_from_slice(&this.frame[this.start..this.start + n]);
                this.frame[this.start..this.start + n].zeroize();
                this.start += n;
                return Poll::Ready(Ok(n));
            }
            while this.filled < RECORD_BYTES {
                match Pin::new(&mut this.reader).poll_read(cx, &mut this.frame[this.filled..]) {
                    Poll::Pending => return Poll::Pending,
                    Poll::Ready(Err(e)) => {
                        this.shared.fail();
                        this.worker.abort();
                        return Poll::Ready(Err(e));
                    }
                    Poll::Ready(Ok(0)) => {
                        this.eof = true;
                        this.worker.abort();
                        this.shared.fail();
                        return if this.filled == 0 {
                            Poll::Ready(Ok(0))
                        } else {
                            Poll::Ready(Err(io::Error::new(
                                io::ErrorKind::UnexpectedEof,
                                "truncated shaped record",
                            )))
                        };
                    }
                    Poll::Ready(Ok(n)) => this.filled += n,
                }
            }
            let len = match payload_len(&this.frame) {
                Ok(len) => len,
                Err(e) => {
                    this.shared.fail();
                    this.worker.abort();
                    return Poll::Ready(Err(e));
                }
            };
            this.filled = 0;
            this.start = 2;
            this.end = 2 + len;
        }
        cx.waker().wake_by_ref();
        Poll::Pending
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio_util::compat::TokioAsyncReadCompatExt;

    #[test]
    fn record_format_and_bounds() {
        assert_eq!(payload_len(&record(b"")).unwrap(), 0);
        let mut data = record(&[7; PAYLOAD_BYTES]);
        assert_eq!(payload_len(&data).unwrap(), PAYLOAD_BYTES);
        data[..2].copy_from_slice(&u16::MAX.to_be_bytes());
        assert!(payload_len(&data).is_err());
        let mut dummy = record(b"");
        dummy[3] = 1;
        assert!(payload_len(&dummy).is_err());
    }

    #[test]
    fn every_record_length_and_padding_boundary() {
        for len in 0..=u16::MAX {
            let mut frame = [0u8; RECORD_BYTES];
            frame[..2].copy_from_slice(&len.to_be_bytes());
            let decoded = payload_len(&frame);
            if usize::from(len) <= PAYLOAD_BYTES {
                assert_eq!(decoded.unwrap(), usize::from(len));
            } else {
                assert!(decoded.is_err());
            }
        }
        for len in 0..=PAYLOAD_BYTES {
            let data = vec![0xA5; len];
            let mut frame = record(&data);
            assert_eq!(payload_len(&frame).unwrap(), len);
            assert_eq!(&frame[2..2 + len], data.as_slice());
            if len < PAYLOAD_BYTES {
                frame[2 + len] = 1;
                assert!(payload_len(&frame).is_err());
            }
        }
    }

    #[tokio::test(start_paused = true)]
    async fn fragmented_record_then_truncated_record_fails_closed() {
        let (a, b) = tokio::io::duplex(QUEUE_BYTES * 2);
        let mut receiver =
            ScheduledStream::new(a.compat(), TrafficShapingConfig::MaximumPrivacy).unwrap();
        let mut wire = b.compat();
        let valid = record(b"abc");
        let (written, read) = timeout(Duration::from_secs(2), async {
            tokio::join!(
                async {
                    for chunk in valid.chunks(37) {
                        wire.write_all(chunk).await?;
                        tokio::task::yield_now().await;
                    }
                    wire.write_all(&valid[..17]).await?;
                    wire.close().await
                },
                async {
                    let mut out = [0; 3];
                    receiver.read_exact(&mut out).await?;
                    assert_eq!(&out, b"abc");
                    let err = receiver
                        .read(&mut out)
                        .await
                        .expect_err("truncated record must fail");
                    assert_eq!(err.kind(), io::ErrorKind::UnexpectedEof);
                    Ok::<(), io::Error>(())
                }
            )
        })
        .await
        .expect("bounded test");
        written.unwrap();
        read.unwrap();
    }

    #[tokio::test(start_paused = true)]
    async fn timer_emits_idle_and_batches_before_flush() {
        let (a, b) = tokio::io::duplex(QUEUE_BYTES * 2);
        let mut stream =
            ScheduledStream::new(a.compat(), TrafficShapingConfig::MaximumPrivacy).unwrap();
        let mut wire = b.compat();
        let mut frame = [0; RECORD_BYTES];
        let start = Instant::now();
        wire.read_exact(&mut frame).await.unwrap();
        assert_eq!(Instant::now() - start, Duration::from_millis(50));
        assert_eq!(payload_len(&frame).unwrap(), 0);
        stream.write_all(b"first").await.unwrap();
        stream.write_all(b"second").await.unwrap();
        let start = Instant::now();
        stream.flush().await.unwrap();
        wire.read_exact(&mut frame).await.unwrap();
        assert_eq!(Instant::now() - start, Duration::from_millis(50));
        assert_eq!(&frame[2..2 + payload_len(&frame).unwrap()], b"firstsecond");
    }

    #[tokio::test(start_paused = true)]
    async fn cover_is_discarded_and_data_order_preserved() {
        let (a, b) = tokio::io::duplex(QUEUE_BYTES * 2);
        let mut left =
            ScheduledStream::new(a.compat(), TrafficShapingConfig::MaximumPrivacy).unwrap();
        let mut right =
            ScheduledStream::new(b.compat(), TrafficShapingConfig::MaximumPrivacy).unwrap();
        tokio::time::sleep(Duration::from_millis(120)).await;
        let input = vec![42; PAYLOAD_BYTES * 2 + 3];
        let mut output = vec![0; input.len()];
        let (sent, received) = timeout(Duration::from_secs(5), async {
            tokio::join!(
                async {
                    left.write_all(&input).await?;
                    left.flush().await
                },
                right.read_exact(&mut output)
            )
        })
        .await
        .expect("shaped round trip deadline");
        sent.unwrap();
        received.unwrap();
        assert_eq!(input, output);
    }

    #[tokio::test(start_paused = true)]
    async fn dropping_connection_stops_cover() {
        let (a, b) = tokio::io::duplex(QUEUE_BYTES * 2);
        let stream =
            ScheduledStream::new(a.compat(), TrafficShapingConfig::MaximumPrivacy).unwrap();
        let mut wire = b.compat();
        let mut frame = [0; RECORD_BYTES];
        wire.read_exact(&mut frame).await.unwrap();
        drop(stream);
        let mut byte = [0; 1];
        assert_eq!(wire.read(&mut byte).await.unwrap(), 0);
    }

    #[tokio::test(start_paused = true)]
    async fn saturated_queue_does_not_burst() {
        let (a, b) = tokio::io::duplex(QUEUE_BYTES * 2);
        let mut stream =
            ScheduledStream::new(a.compat(), TrafficShapingConfig::MaximumPrivacy).unwrap();
        let mut wire = b.compat();
        assert_eq!(
            stream.write(&vec![1; QUEUE_BYTES + 1]).await.unwrap(),
            QUEUE_BYTES
        );
        let start = Instant::now();
        assert_eq!(stream.write(&[2]).await.unwrap(), 1);
        assert_eq!(Instant::now() - start, Duration::from_millis(50));
        let mut frame = [0; RECORD_BYTES];
        wire.read_exact(&mut frame).await.unwrap();
        assert_eq!(payload_len(&frame).unwrap(), PAYLOAD_BYTES);
    }

    #[tokio::test(start_paused = true)]
    async fn graceful_close_drains_pending_data() {
        let (a, b) = tokio::io::duplex(QUEUE_BYTES * 2);
        let mut stream =
            ScheduledStream::new(a.compat(), TrafficShapingConfig::MaximumPrivacy).unwrap();
        let mut wire = b.compat();
        stream.write_all(b"last").await.unwrap();
        stream.close().await.unwrap();
        let mut frame = [0; RECORD_BYTES];
        wire.read_exact(&mut frame).await.unwrap();
        assert_eq!(&frame[2..2 + payload_len(&frame).unwrap()], b"last");
        assert_eq!(wire.read(&mut [0; 1]).await.unwrap(), 0);
    }

    #[tokio::test(start_paused = true)]
    async fn jitter_precedes_submission() {
        let (a, b) = tokio::io::duplex(QUEUE_BYTES * 2);
        let mut stream = ScheduledStream::new(a.compat(), TrafficShapingConfig::Balanced).unwrap();
        let mut wire = b.compat();
        let start = Instant::now();
        stream.write_all(b"delayed").await.unwrap();
        stream.flush().await.unwrap();
        let elapsed = Instant::now() - start;
        assert!((Duration::from_millis(200)..=Duration::from_millis(300)).contains(&elapsed));
        let mut frame = [0; RECORD_BYTES];
        wire.read_exact(&mut frame).await.unwrap();
        assert_eq!(&frame[2..2 + payload_len(&frame).unwrap()], b"delayed");
    }

    #[tokio::test(start_paused = true)]
    async fn idle_cover_does_not_block_application_flush() {
        let (a, _b) = tokio::io::duplex(1);
        let mut stream =
            ScheduledStream::new(a.compat(), TrafficShapingConfig::MaximumPrivacy).unwrap();
        // The first cover record stalls on the one-byte transport buffer.
        tokio::time::sleep(Duration::from_millis(100)).await;
        timeout(Duration::from_millis(1), stream.flush())
            .await
            .unwrap()
            .unwrap();
        // A real write queued behind the stalled cover must still wait.
        stream.write_all(b"real").await.unwrap();
        assert!(
            timeout(Duration::from_millis(1), stream.flush())
                .await
                .is_err()
        );
        assert!(stream.flush().await.is_err());
    }

    #[tokio::test(start_paused = true)]
    async fn stalled_transport_fails_closed() {
        let (a, _b) = tokio::io::duplex(1);
        let mut stream =
            ScheduledStream::new(a.compat(), TrafficShapingConfig::MaximumPrivacy).unwrap();
        stream.write_all(b"blocked").await.unwrap();
        assert!(stream.flush().await.is_err());
        assert!(stream.write_all(b"retry").await.is_err());
    }

    #[test]
    fn missed_slots_do_not_catch_up() {
        let start = Instant::now();
        let delay = Duration::from_millis(50);
        assert_eq!(
            next_slot(start, start + delay * 3, delay),
            start + delay * 4
        );
    }
}
