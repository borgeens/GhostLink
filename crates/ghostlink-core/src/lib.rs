//! # GhostLink Core
//!
//! A lightweight P2P protocol for real-time audio/video communication.
//!
//! ## Architecture
//!
//! ```text
//! ┌─────────────────────────────────────────┐
//! │              Application                 │
//! │    Opus audio | H.264 video | Signaling  │
//! ├─────────────────────────────────────────┤
//! │           GhostLink Session             │
//! │   CallSession | ConnectionToken          │
//! ├─────────────────────────────────────────┤
//! │           Multi-path Transport           │
//! │   PathManager | PathScorer | Reassembler │
//! ├─────────────────────────────────────────┤
//! │            Tunnel Layer                  │
//! │   QuantumTunnel | EchoPath | NAT Detect  │
//! ├─────────────────────────────────────────┤
//! │           DNA Packet Layer               │
//! │   DnaPacket | CompressedHeader | FEC     │
//! ├─────────────────────────────────────────┤
//! │           Crypto Layer                   │
//! │   ChaCha20 | X25519 | Ed25519           │
//! ├─────────────────────────────────────────┤
//! │           Transport Layer                │
//! │   UDP (primary) | TCP | WebSocket        │
//! └─────────────────────────────────────────┘
//! ```
//!
//! ## Quick Start
//!
//! ```rust,no_run
//! use ghostlink_core::crypto::GhostAddress;
//! use ghostlink_core::packet::{DnaPacket, PacketType, PacketPriority};
//! use bytes::Bytes;
//!
//! let sender = GhostAddress::random();
//! let receiver = GhostAddress::random();
//!
//! let packet = DnaPacket::new(
//!     PacketType::Data,
//!     PacketPriority::Critical,
//!     1,
//!     0x1234,
//!     sender,
//!     receiver,
//!     Bytes::from_static(b"hello"),
//! );
//!
//! let encoded = packet.encode();
//! let decoded = DnaPacket::decode(&encoded).unwrap();
//! assert_eq!(decoded.payload.as_ref(), b"hello");
//! ```

pub mod packet;
pub mod crypto;
pub mod transport;
pub mod echopath;
pub mod tunnel;
pub mod multipath;
pub mod fec;
pub mod session;
pub mod ffi;

/// GhostLink protocol version
pub const PROTOCOL_VERSION: u8 = 1;

/// Maximum packet size (bytes)
pub const MAX_PACKET_SIZE: usize = 1500;

/// MTU for data packets
pub const MTU: usize = 1200;

/// Default heartbeat interval (seconds)
pub const DEFAULT_HEARTBEAT_INTERVAL_SECS: u64 = 5;

/// Default probe timeout (milliseconds)
pub const DEFAULT_PROBE_TIMEOUT_MS: u64 = 500;

/// Default tunnel stale timeout (seconds)
pub const DEFAULT_TUNNEL_STALE_SECS: u64 = 30;
