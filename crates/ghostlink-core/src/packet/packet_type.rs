use serde::{Deserialize, Serialize};

/// GhostLink packet types
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[repr(u8)]
pub enum PacketType {
    /// Audio/video data
    Data = 0x0,
    /// Signaling messages (call, accept, decline, hangup)
    Signaling = 0x1,
    /// Heartbeat for tunnel maintenance
    Heartbeat = 0x2,
    /// Path probe for EchoPath
    Probe = 0x3,
    /// Acknowledgment
    Ack = 0x4,
    /// Pure FEC recovery packet
    Fec = 0x5,
    /// Latency measurement request
    Ping = 0x6,
    /// Latency measurement response
    Pong = 0x7,
}

impl PacketType {
    pub fn from_u8(v: u8) -> Option<Self> {
        match v {
            0x0 => Some(Self::Data),
            0x1 => Some(Self::Signaling),
            0x2 => Some(Self::Heartbeat),
            0x3 => Some(Self::Probe),
            0x4 => Some(Self::Ack),
            0x5 => Some(Self::Fec),
            0x6 => Some(Self::Ping),
            0x7 => Some(Self::Pong),
            _ => None,
        }
    }
}
