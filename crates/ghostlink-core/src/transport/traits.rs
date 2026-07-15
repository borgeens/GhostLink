use std::net::SocketAddr;
use thiserror::Error;
use bytes::Bytes;

#[derive(Debug, Error, Clone)]
pub enum TransportError {
    #[error("io error: {0}")]
    Io(String),
    #[error("connection closed")]
    Closed,
    #[error("timeout")]
    Timeout,
    #[error("address not reachable: {0}")]
    Unreachable(SocketAddr),
}

impl From<std::io::Error> for TransportError {
    fn from(e: std::io::Error) -> Self {
        TransportError::Io(e.to_string())
    }
}

/// Events from the transport layer
#[derive(Debug, Clone)]
pub enum TransportEvent {
    /// Received data from a remote address
    Data {
        data: Bytes,
        from: SocketAddr,
    },
    /// Transport is ready to send
    Ready,
    /// Error occurred
    Error(TransportError),
}

/// Trait for network transports (UDP, TCP, WebSocket)
///
/// Uses function-pointer based dispatch for dyn compatibility.
pub trait Transport: Send + Sync {
    /// Send data to a specific address
    fn send_to<'a>(&'a self, data: &'a [u8], addr: SocketAddr)
        -> std::pin::Pin<Box<dyn std::future::Future<Output = Result<(), TransportError>> + Send + 'a>>;

    /// Receive data (blocks until data is available)
    fn recv_from(&self) -> std::pin::Pin<Box<dyn std::future::Future<Output = Result<(Bytes, SocketAddr), TransportError>> + Send + '_>>;

    /// Get the local address this transport is bound to
    fn local_addr(&self) -> Result<SocketAddr, TransportError>;

    /// Check if the transport is ready
    fn is_ready(&self) -> bool;

    /// Close the transport
    fn close(&self) -> std::pin::Pin<Box<dyn std::future::Future<Output = Result<(), TransportError>> + Send + '_>>;
}
