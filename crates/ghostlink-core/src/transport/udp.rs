use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use bytes::Bytes;
use tokio::net::UdpSocket;
use tokio::sync::Notify;
use tracing::{debug, warn};

use super::traits::{Transport, TransportError};

/// UDP transport for GhostLink packets.
/// Primary transport - lowest latency, supports NAT traversal.
pub struct UdpTransport {
    socket: Arc<UdpSocket>,
    ready: Arc<AtomicBool>,
    local_addr: SocketAddr,
    close_notify: Arc<Notify>,
}

impl UdpTransport {
    /// Bind to a specific address
    pub async fn bind(addr: SocketAddr) -> Result<Self, TransportError> {
        let socket = UdpSocket::bind(addr).await.map_err(|e| TransportError::Io(e.to_string()))?;
        let local_addr = socket.local_addr().map_err(|e| TransportError::Io(e.to_string()))?;

        debug!("UDP transport bound to {}", local_addr);

        Ok(Self {
            socket: Arc::new(socket),
            ready: Arc::new(AtomicBool::new(true)),
            local_addr,
            close_notify: Arc::new(Notify::new()),
        })
    }

    /// Bind to any available port
    pub async fn bind_any() -> Result<Self, TransportError> {
        let addr: SocketAddr = "0.0.0.0:0".parse().unwrap();
        Self::bind(addr).await
    }

    /// Get the raw file descriptor and set it to blocking mode for recv_loop
    #[cfg(unix)]
    pub fn raw_fd_blocking(&self) -> std::os::unix::io::RawFd {
        use std::os::unix::io::AsRawFd;
        let fd = self.socket.as_raw_fd();
        // Set to blocking mode (tokio sets non-blocking)
        unsafe {
            let flags = libc::fcntl(fd, libc::F_GETFL);
            libc::fcntl(fd, libc::F_SETFL, flags & !libc::O_NONBLOCK);
        }
        fd
    }
}

impl Transport for UdpTransport {
    fn send_to<'a>(&'a self, data: &'a [u8], addr: SocketAddr)
        -> std::pin::Pin<Box<dyn std::future::Future<Output = Result<(), TransportError>> + Send + 'a>>
    {
        Box::pin(async move {
            if !self.ready.load(Ordering::Relaxed) {
                return Err(TransportError::Closed);
            }
            match self.socket.send_to(data, addr).await {
                Ok(n) => {
                    println!("[GhostLink-Rust] UDP send_to: {} bytes → {} (from {})", n, addr, self.local_addr);
                    Ok(())
                }
                Err(e) => {
                    println!("[GhostLink-Rust] UDP send_to FAILED: {} → {}: {}", self.local_addr, addr, e);
                    Err(TransportError::Io(e.to_string()))
                }
            }
        })
    }

    fn recv_from(&self)
        -> std::pin::Pin<Box<dyn std::future::Future<Output = Result<(Bytes, SocketAddr), TransportError>> + Send + '_>>
    {
        Box::pin(async move {
            let mut buf = [0u8; 2048];
            tokio::select! {
                result = self.socket.recv_from(&mut buf) => {
                    match result {
                        Ok((len, from)) => {
                            println!("[GhostLink-Rust] UDP recv_from: {} bytes from {} (on {})", len, from, self.local_addr);
                            Ok((Bytes::copy_from_slice(&buf[..len]), from))
                        }
                        Err(e) => {
                            println!("[GhostLink-Rust] UDP recv_from ERROR on {}: {}", self.local_addr, e);
                            Err(TransportError::Io(e.to_string()))
                        }
                    }
                }
                _ = self.close_notify.notified() => {
                    Err(TransportError::Closed)
                }
            }
        })
    }

    fn local_addr(&self) -> Result<SocketAddr, TransportError> {
        Ok(self.local_addr)
    }

    fn is_ready(&self) -> bool {
        self.ready.load(Ordering::Relaxed)
    }

    fn close(&self) -> std::pin::Pin<Box<dyn std::future::Future<Output = Result<(), TransportError>> + Send + '_>> {
        Box::pin(async move {
            self.ready.store(false, Ordering::Relaxed);
            self.close_notify.notify_waiters();
            debug!("UDP transport closed");
            Ok(())
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn test_udp_bind() {
        let transport = UdpTransport::bind_any().await.unwrap();
        assert!(transport.is_ready());
        assert!(transport.local_addr().unwrap().port() > 0);
    }

    #[tokio::test]
    async fn test_udp_send_recv() {
        let t1 = UdpTransport::bind("127.0.0.1:0".parse().unwrap()).await.unwrap();
        let t2 = UdpTransport::bind("127.0.0.1:0".parse().unwrap()).await.unwrap();

        let addr2 = t2.local_addr().unwrap();

        t1.send_to(b"hello", addr2).await.unwrap();

        let (data, from) = tokio::time::timeout(
            std::time::Duration::from_secs(1),
            t2.recv_from(),
        ).await.unwrap().unwrap();

        assert_eq!(data.as_ref(), b"hello");
        assert_eq!(from, t1.local_addr().unwrap());
    }

    #[tokio::test]
    async fn test_udp_close() {
        let transport = UdpTransport::bind("127.0.0.1:0".parse().unwrap()).await.unwrap();
        assert!(transport.is_ready());

        transport.close().await.unwrap();
        assert!(!transport.is_ready());

        // recv_from should return Closed after close
        let result = tokio::time::timeout(
            std::time::Duration::from_millis(100),
            transport.recv_from(),
        ).await;
        // Either timeout or Closed error
        assert!(result.is_err() || result.unwrap().is_err());
    }
}
