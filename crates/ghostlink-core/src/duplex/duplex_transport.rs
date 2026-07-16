use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::Arc;
use tokio::sync::{mpsc, RwLock};
use tracing::{info, warn};

use super::channel::{Channel, ChannelDirection, ChannelType, ChannelEvent};
use crate::transport::TransportError;

/// DuplexTransport: manages multiple independent channels.
///
/// Architecture:
/// - Each direction (A→B, B→A) is independent
/// - Each media type (video, audio, control) has its own channel
/// - Each channel has its own encryption, congestion control, FEC
///
/// This ensures:
/// - Video packet loss doesn't affect audio
/// - Signaling isn't blocked by media data
/// - Each channel can be optimized independently
pub struct DuplexTransport {
    /// Channels we send through (outbound)
    outbound: RwLock<HashMap<ChannelType, Arc<Channel>>>,
    /// Channels we receive on (inbound)
    inbound: RwLock<HashMap<ChannelType, Arc<Channel>>>,
    /// Event receivers
    event_rx: RwLock<HashMap<ChannelType, mpsc::UnboundedReceiver<ChannelEvent>>>,
}

impl DuplexTransport {
    pub fn new() -> Self {
        Self {
            outbound: RwLock::new(HashMap::new()),
            inbound: RwLock::new(HashMap::new()),
            event_rx: RwLock::new(HashMap::new()),
        }
    }

    /// Create outbound channels (we connect to peer's servers)
    pub async fn create_outbound(
        &self,
        video_addr: SocketAddr,
        audio_addr: SocketAddr,
        control_addr: SocketAddr,
    ) -> Result<(), TransportError> {
        let (video_ch, video_rx) = Channel::new_outbound(1, ChannelType::Video, video_addr).await?;
        let (audio_ch, audio_rx) = Channel::new_outbound(2, ChannelType::Audio, audio_addr).await?;
        let (control_ch, control_rx) = Channel::new_outbound(3, ChannelType::Control, control_addr).await?;

        self.outbound.write().await.insert(ChannelType::Video, Arc::new(video_ch));
        self.outbound.write().await.insert(ChannelType::Audio, Arc::new(audio_ch));
        self.outbound.write().await.insert(ChannelType::Control, Arc::new(control_ch));

        self.event_rx.write().await.insert(ChannelType::Video, video_rx);
        self.event_rx.write().await.insert(ChannelType::Audio, audio_rx);
        self.event_rx.write().await.insert(ChannelType::Control, control_rx);

        info!("Outbound channels created: video={}, audio={}, control={}", video_addr, audio_addr, control_addr);
        Ok(())
    }

    /// Create inbound channels (our servers listen)
    pub async fn create_inbound(
        &self,
        video_port: u16,
        audio_port: u16,
        control_port: u16,
    ) -> Result<(SocketAddr, SocketAddr, SocketAddr), TransportError> {
        let video_addr: SocketAddr = format!("0.0.0.0:{}", video_port).parse().unwrap();
        let audio_addr: SocketAddr = format!("0.0.0.0:{}", audio_port).parse().unwrap();
        let control_addr: SocketAddr = format!("0.0.0.0:{}", control_port).parse().unwrap();

        let (video_ch, video_rx) = Channel::new_inbound(1, ChannelType::Video, video_addr).await?;
        let (audio_ch, audio_rx) = Channel::new_inbound(2, ChannelType::Audio, audio_addr).await?;
        let (control_ch, control_rx) = Channel::new_inbound(3, ChannelType::Control, control_addr).await?;

        let video_local = video_ch.local_addr()?;
        let audio_local = audio_ch.local_addr()?;
        let control_local = control_ch.local_addr()?;

        self.inbound.write().await.insert(ChannelType::Video, Arc::new(video_ch));
        self.inbound.write().await.insert(ChannelType::Audio, Arc::new(audio_ch));
        self.inbound.write().await.insert(ChannelType::Control, Arc::new(control_ch));

        self.event_rx.write().await.insert(ChannelType::Video, video_rx);
        self.event_rx.write().await.insert(ChannelType::Audio, audio_rx);
        self.event_rx.write().await.insert(ChannelType::Control, control_rx);

        info!("Inbound channels created: video={}, audio={}, control={}", video_local, audio_local, control_local);
        Ok((video_local, audio_local, control_local))
    }

    /// Send data on a specific channel type
    pub async fn send(&self, channel_type: ChannelType, data: &[u8]) -> Result<(), TransportError> {
        let channels = self.outbound.read().await;
        let channel = channels.get(&channel_type).ok_or(TransportError::Closed)?;
        channel.send(data).await
    }

    /// Send video data
    pub async fn send_video(&self, data: &[u8]) -> Result<(), TransportError> {
        self.send(ChannelType::Video, data).await
    }

    /// Send audio data
    pub async fn send_audio(&self, data: &[u8]) -> Result<(), TransportError> {
        self.send(ChannelType::Audio, data).await
    }

    /// Send control data
    pub async fn send_control(&self, data: &[u8]) -> Result<(), TransportError> {
        self.send(ChannelType::Control, data).await
    }

    /// Start all inbound receive loops
    pub async fn start_recv_loops(&self) {
        let inbound = self.inbound.read().await;
        for (ch_type, channel) in inbound.iter() {
            let ch = channel.clone();
            let t = *ch_type;
            tokio::spawn(async move {
                ch.run_recv_loop().await;
            });
        }
    }

    /// Close all channels
    pub async fn close(&self) {
        let outbound = self.outbound.read().await;
        for ch in outbound.values() {
            ch.close().await;
        }
        let inbound = self.inbound.read().await;
        for ch in inbound.values() {
            ch.close().await;
        }
    }
}

impl Default for DuplexTransport {
    fn default() -> Self {
        Self::new()
    }
}
