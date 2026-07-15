use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::sync::{mpsc, RwLock};
use tracing::info;

use crate::crypto::{GhostAddress, Cipher};
use crate::packet::{DnaPacket, PacketType, PacketPriority};
use crate::transport::{Transport, UdpTransport};
use crate::multipath::MultiPathManager;
use super::connection_token::ConnectionToken;

/// Call type
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CallType {
    Voice,
    Video,
}

/// Call state machine
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CallState {
    Initializing,
    Ringing,
    Connecting,
    Connected,
    Ended,
}

/// Events emitted by a call session
#[derive(Debug, Clone)]
pub enum CallEvent {
    StateChanged(CallState),
    PathEstablished { rtt: Duration },
    MediaReceived { data: Vec<u8> },
    CallEnded { reason: String },
    Error(String),
}

/// A call session orchestrating all GhostLink components.
pub struct CallSession {
    pub call_id: String,
    pub call_type: CallType,
    pub state: RwLock<CallState>,
    pub local_ghost: GhostAddress,
    pub remote_ghost: GhostAddress,
    cipher: Cipher,
    transport: Arc<UdpTransport>,
    path_manager: MultiPathManager,
    event_tx: mpsc::UnboundedSender<CallEvent>,
    started_at: Instant,
}

impl CallSession {
    /// Create a new outgoing call session
    pub async fn create_call(
        call_id: String,
        call_type: CallType,
        local_ghost: GhostAddress,
        remote_ghost: GhostAddress,
        encryption_key: [u8; 32],
        transport: Arc<UdpTransport>,
    ) -> (Self, mpsc::UnboundedReceiver<CallEvent>) {
        let (event_tx, event_rx) = mpsc::unbounded_channel();

        let session = Self {
            call_id,
            call_type,
            state: RwLock::new(CallState::Initializing),
            local_ghost,
            remote_ghost,
            cipher: Cipher::new(&encryption_key),
            transport,
            path_manager: MultiPathManager::new(),
            event_tx,
            started_at: Instant::now(),
        };

        (session, event_rx)
    }

    /// Generate a ConnectionToken to send to the remote peer.
    /// Uses the session's existing encryption key (not a new one).
    pub fn generate_token(&self) -> ConnectionToken {
        let mut token = ConnectionToken::new(
            self.call_id.clone(),
            self.local_ghost,
            self.remote_ghost,
            self.cipher.key_bytes().to_vec(),
        );

        if let Ok(addr) = self.transport.local_addr() {
            token.add_endpoint(addr, "host", crate::packet::endpoint::NatType::Host);
        }

        token
    }

    /// Accept an incoming call with a received ConnectionToken.
    /// Returns error if the token contains an invalid key.
    pub async fn accept_call(
        call_id: String,
        call_type: CallType,
        local_ghost: GhostAddress,
        remote_ghost: GhostAddress,
        token: &ConnectionToken,
        transport: Arc<UdpTransport>,
    ) -> Result<(Self, mpsc::UnboundedReceiver<CallEvent>), String> {
        let (event_tx, event_rx) = mpsc::unbounded_channel();

        let key_bytes = base64_decode(&token.encryption_key);
        if key_bytes.len() < 32 {
            return Err(format!(
                "Invalid encryption key length: expected 32, got {}",
                key_bytes.len()
            ));
        }
        let mut key = [0u8; 32];
        key.copy_from_slice(&key_bytes[..32]);

        let session = Self {
            call_id,
            call_type,
            state: RwLock::new(CallState::Connecting),
            local_ghost,
            remote_ghost,
            cipher: Cipher::new(&key),
            transport,
            path_manager: MultiPathManager::new(),
            event_tx,
            started_at: Instant::now(),
        };

        Ok((session, event_rx))
    }

    /// Set the call state
    pub async fn set_state(&self, state: CallState) {
        *self.state.write().await = state;
        let _ = self.event_tx.send(CallEvent::StateChanged(state));
    }

    /// Get the current call state
    pub async fn state(&self) -> CallState {
        *self.state.read().await
    }

    /// Add a P2P path (after EchoPath probing succeeds)
    pub fn add_path(&self, remote_addr: std::net::SocketAddr) {
        let transport = self.transport.clone();
        self.path_manager.add_path(remote_addr, transport as Arc<dyn Transport>);
    }

    /// Send media data
    pub async fn send_media(&self, data: &[u8]) -> Result<(), String> {
        let state = self.state.read().await;
        if *state != CallState::Connected {
            return Err(format!("Cannot send in state {:?}", *state));
        }
        drop(state);

        let encrypted = self.cipher.encrypt(data).map_err(|e| e.to_string())?;

        let packet = DnaPacket::new(
            PacketType::Data,
            PacketPriority::Video,
            rand::random::<u64>(),
            0,
            self.local_ghost,
            self.remote_ghost,
            bytes::Bytes::from(encrypted),
        );

        self.path_manager.send(&packet).await.map_err(|e| e.to_string())
    }

    /// Handle received media data
    pub async fn on_media_received(&self, packet: &DnaPacket) -> Result<(), String> {
        let decrypted = self.cipher.decrypt(&packet.payload).map_err(|e| e.to_string())?;
        let _ = self.event_tx.send(CallEvent::MediaReceived { data: decrypted });
        Ok(())
    }

    /// End the call
    pub async fn hangup(&self, reason: &str) {
        self.set_state(CallState::Ended).await;
        let _ = self.event_tx.send(CallEvent::CallEnded {
            reason: reason.to_string(),
        });
        info!("Call {} ended: {}", self.call_id, reason);
    }

    /// Get call duration
    pub fn duration(&self) -> Duration {
        self.started_at.elapsed()
    }
}

/// Standard base64 decode
fn base64_decode(s: &str) -> Vec<u8> {
    const TABLE: [u8; 128] = [
        255,255,255,255,255,255,255,255,255,255,255,255,255,255,255,255,
        255,255,255,255,255,255,255,255,255,255,255,255,255,255,255,255,
        255,255,255,255,255,255,255,255,255,255,255, 62,255,255,255, 63,
         52, 53, 54, 55, 56, 57, 58, 59, 60, 61,255,255,255,  0,255,255,
        255,  0,  1,  2,  3,  4,  5,  6,  7,  8,  9, 10, 11, 12, 13, 14,
         15, 16, 17, 18, 19, 20, 21, 22, 23, 24, 25,255,255,255,255,255,
        255, 26, 27, 28, 29, 30, 31, 32, 33, 34, 35, 36, 37, 38, 39, 40,
         41, 42, 43, 44, 45, 46, 47, 48, 49, 50, 51,255,255,255,255,255,
    ];

    let bytes = s.as_bytes();
    let mut result = Vec::with_capacity(bytes.len() * 3 / 4);
    let mut buf = 0u32;
    let mut bits = 0;

    for &b in bytes {
        if b == b'=' {
            break;
        }
        let val = if (b as usize) < 128 { TABLE[b as usize] } else { 255 };
        if val == 255 {
            continue; // skip invalid characters
        }
        buf = (buf << 6) | val as u32;
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            result.push((buf >> bits) as u8);
            buf &= (1 << bits) - 1;
        }
    }

    result
}
