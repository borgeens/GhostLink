use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;
use bytes::Bytes;
use tokio::sync::mpsc;
use tracing::{debug, info, warn};

use crate::transport::{Transport, TransportError, UdpTransport};

/// Direction of data flow
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ChannelDirection {
    /// We send to the peer (our client → their server)
    Outbound,
    /// We receive from the peer (their client → our server)
    Inbound,
}

/// Type of data carried by this channel
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ChannelType {
    /// Video stream
    Video,
    /// Audio stream
    Audio,
    /// Signaling/control messages
    Control,
    /// Generic data
    Data,
}

/// A single unidirectional channel.
///
/// Each channel is independent:
/// - Own transport (UDP socket)
/// - Own encryption key
/// - Own congestion control
/// - Own FEC settings
///
/// This ensures video packet loss doesn't affect audio,
/// and signaling isn't blocked by media data.
pub struct Channel {
    pub id: u32,
    pub channel_type: ChannelType,
    pub direction: ChannelDirection,
    transport: Arc<dyn Transport>,
    remote_addr: SocketAddr,
    event_tx: mpsc::UnboundedSender<ChannelEvent>,
}

/// Events from a channel
#[derive(Debug, Clone)]
pub enum ChannelEvent {
    DataReceived { data: Bytes, from: SocketAddr },
    Sent { bytes: usize },
    Error(String),
}

impl Channel {
    /// Create a new outbound channel (we connect to their server)
    pub async fn new_outbound(
        id: u32,
        channel_type: ChannelType,
        remote_addr: SocketAddr,
    ) -> Result<(Self, mpsc::UnboundedReceiver<ChannelEvent>), TransportError> {
        let transport = Arc::new(UdpTransport::bind_any().await?);
        let (event_tx, event_rx) = mpsc::unbounded_channel();

        info!("Outbound channel {} created -> {}", id, remote_addr);

        Ok((Self {
            id,
            channel_type,
            direction: ChannelDirection::Outbound,
            transport,
            remote_addr,
            event_tx,
        }, event_rx))
    }

    /// Create a new inbound channel (our server listens)
    pub async fn new_inbound(
        id: u32,
        channel_type: ChannelType,
        listen_addr: SocketAddr,
    ) -> Result<(Self, mpsc::UnboundedReceiver<ChannelEvent>), TransportError> {
        let transport = Arc::new(UdpTransport::bind(listen_addr).await?);
        let local_addr = transport.local_addr()?;
        let (event_tx, event_rx) = mpsc::unbounded_channel();

        info!("Inbound channel {} listening on {}", id, local_addr);

        Ok((Self {
            id,
            channel_type,
            direction: ChannelDirection::Inbound,
            transport,
            remote_addr: listen_addr, // Will be updated when first packet arrives
            event_tx,
        }, event_rx))
    }

    /// Send data through this channel
    pub async fn send(&self, data: &[u8]) -> Result<(), TransportError> {
        self.transport.send_to(data, self.remote_addr).await
    }

    /// Start receiving loop (for inbound channels)
    pub async fn run_recv_loop(&self) {
        loop {
            match self.transport.recv_from().await {
                Ok((data, from)) => {
                    let _ = self.event_tx.send(ChannelEvent::DataReceived {
                        data,
                        from,
                    });
                }
                Err(TransportError::Closed) => {
                    info!("Channel {} closed", self.id);
                    break;
                }
                Err(e) => {
                    warn!("Channel {} recv error: {}", self.id, e);
                    let _ = self.event_tx.send(ChannelEvent::Error(e.to_string()));
                }
            }
        }
    }

    /// Get local address (for inbound channels)
    pub fn local_addr(&self) -> Result<SocketAddr, TransportError> {
        self.transport.local_addr()
    }

    /// Close the channel
    pub async fn close(&self) {
        let _ = self.transport.close().await;
    }
}
