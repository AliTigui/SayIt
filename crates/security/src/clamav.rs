//! Local-only ClamAV INSTREAM adapter. No shell, filenames or remote service.
use std::io::{Read, Write};
use std::net::{Ipv4Addr, SocketAddr, TcpStream};
use std::time::{Duration, Instant};

use crate::{FileScanner, MAX_RELEASE_BYTES, ScanRequest, ScanResult};

#[derive(Debug, Clone)]
pub struct ClamAvScanner {
    port: u16,
    timeout: Duration,
}

impl Default for ClamAvScanner {
    fn default() -> Self {
        Self {
            port: 3310,
            timeout: Duration::from_secs(15),
        }
    }
}

impl ClamAvScanner {
    fn scan_stream(&self, bytes: &[u8]) -> std::io::Result<ScanResult> {
        let deadline = Instant::now() + self.timeout;
        let address = SocketAddr::from((Ipv4Addr::LOCALHOST, self.port));
        let mut stream = TcpStream::connect_timeout(&address, self.timeout)?;
        let remaining = || {
            deadline
                .checked_duration_since(Instant::now())
                .filter(|duration| !duration.is_zero())
                .ok_or_else(|| std::io::Error::from(std::io::ErrorKind::TimedOut))
        };
        let write = |stream: &mut TcpStream, mut data: &[u8]| -> std::io::Result<()> {
            while !data.is_empty() {
                stream.set_write_timeout(Some(remaining()?))?;
                let written = stream.write(data)?;
                if written == 0 {
                    return Err(std::io::ErrorKind::WriteZero.into());
                }
                data = &data[written..];
            }
            Ok(())
        };
        write(&mut stream, b"zINSTREAM\0")?;
        for chunk in bytes.chunks(64 * 1024) {
            write(&mut stream, &(chunk.len() as u32).to_be_bytes())?;
            write(&mut stream, chunk)?;
        }
        write(&mut stream, &0u32.to_be_bytes())?;
        let mut response = Vec::new();
        // Bound both response length and total time, including slow byte streams.
        for _ in 0..1024 {
            stream.set_read_timeout(Some(remaining()?))?;
            let mut byte = [0];
            stream.read_exact(&mut byte)?;
            if byte[0] == 0 {
                return Ok(if response == b"stream: OK" {
                    ScanResult::CleanNoThreatDetected
                } else if response.starts_with(b"stream: ") && response.ends_with(b" FOUND") {
                    ScanResult::ThreatDetected
                } else {
                    ScanResult::Failed
                });
            }
            response.push(byte[0]);
        }
        Ok(ScanResult::Failed)
    }
}

impl FileScanner for ClamAvScanner {
    fn scan(&self, request: &ScanRequest<'_>) -> ScanResult {
        if request.bytes.is_empty() || request.bytes.len() as u64 > MAX_RELEASE_BYTES {
            return ScanResult::Failed;
        }
        match self.scan_stream(request.bytes) {
            Ok(result) => result,
            Err(error) if error.kind() == std::io::ErrorKind::ConnectionRefused => {
                ScanResult::Unavailable
            }
            Err(_) => ScanResult::Failed,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::TcpListener;

    #[test]
    fn streams_exact_bytes_and_accepts_only_an_explicit_clean_response() {
        for (response, expected) in [
            (&b"stream: OK\0"[..], ScanResult::CleanNoThreatDetected),
            (
                &b"stream: Test.Signature FOUND\0"[..],
                ScanResult::ThreatDetected,
            ),
            (&b"stream: scanner ERROR\0"[..], ScanResult::Failed),
            (&b"OK\0"[..], ScanResult::Failed),
            (&b"stream: OK"[..], ScanResult::Failed),
        ] {
            let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
            let port = listener.local_addr().unwrap().port();
            let worker = std::thread::spawn(move || {
                let (mut stream, _) = listener.accept().unwrap();
                stream
                    .set_read_timeout(Some(Duration::from_secs(5)))
                    .unwrap();
                let mut command = [0; 10];
                stream.read_exact(&mut command).unwrap();
                assert_eq!(&command, b"zINSTREAM\0");
                let mut received = Vec::new();
                loop {
                    let mut size = [0; 4];
                    stream.read_exact(&mut size).unwrap();
                    let size = u32::from_be_bytes(size) as usize;
                    if size == 0 {
                        break;
                    }
                    assert!(size <= 64 * 1024);
                    let mut chunk = vec![0; size];
                    stream.read_exact(&mut chunk).unwrap();
                    received.extend(chunk);
                }
                assert_eq!(received, vec![7; 70_000]);
                stream.write_all(response).unwrap();
            });
            let scanner = ClamAvScanner {
                port,
                timeout: Duration::from_secs(5),
            };
            assert_eq!(
                scanner.scan(&ScanRequest {
                    name: "not-sent.txt",
                    bytes: &vec![7; 70_000]
                }),
                expected
            );
            worker.join().unwrap();
        }
    }

    #[test]
    fn stalled_scanner_fails_with_a_bounded_deadline() {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let scanner = ClamAvScanner {
            port: listener.local_addr().unwrap().port(),
            timeout: Duration::from_millis(20),
        };
        let start = Instant::now();
        assert_eq!(
            scanner.scan(&ScanRequest {
                name: "sample.txt",
                bytes: b"hello"
            }),
            ScanResult::Failed
        );
        assert!(start.elapsed() < Duration::from_secs(2));
    }
}
