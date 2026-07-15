use serde::{Deserialize, Serialize};

/// Semantic priority levels for congestion management.
/// Lower value = higher priority.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[repr(u8)]
pub enum PacketPriority {
    /// Voice frames - highest priority, latency < 20ms
    Critical = 0x00,
    /// Video I-frames - keyframes
    Keyframe = 0x01,
    /// Video P/B-frames
    Video = 0x02,
    /// Signaling messages
    Signaling = 0x03,
    /// Preview / thumbnails
    Preview = 0x04,
    /// Pure FEC packets - can be dropped
    Fec = 0x05,
}

impl PacketPriority {
    pub fn from_u8(v: u8) -> Option<Self> {
        match v {
            0x00 => Some(Self::Critical),
            0x01 => Some(Self::Keyframe),
            0x02 => Some(Self::Video),
            0x03 => Some(Self::Signaling),
            0x04 => Some(Self::Preview),
            0x05 => Some(Self::Fec),
            _ => None,
        }
    }
}
