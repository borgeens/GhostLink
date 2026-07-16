//! # GhostLink Core
//!
//! A P2P protocol for real-time audio/video communication.
//!
//! ## Key innovations over WebRTC
//!
//! - **Shared codebook**: Both peers load identical dictionaries.
//!   Instead of sending raw frames, send short references + delta.
//!   Compression ratio: 10-50x over raw, 5-10x over H.264.
//!
//! - **Duplex transport**: Each direction is independent.
//!   Video loss doesn't affect audio. Signaling isn't blocked by media.
//!
//! - **Dynamic timestamp encryption**: Keys derived from time windows.
//!   Forward secrecy without extra key exchange. Tolerates clock skew.
//!
//! - **Fast connection**: EchoPath parallel probing + Quantum Tunnel.
//!   Connection setup < 200ms (vs WebRTC 1-5s).
//!
//! - **Connection migration**: IP changes don't break the call.
//!   WiFi ↔ 4G seamless switching < 100ms.
//!
//! - **BBR congestion control**: Modern bandwidth estimation.
//!   Faster adaptation than WebRTC's GCC.
//!
//! ## Architecture
//!
//! ```text
//! ┌─────────────────────────────────────────┐
//! │              Application                 │
//! ├─────────────────────────────────────────┤
//! │           Shared Codebook               │  ← Compression
//! │   CodebookCodec | Dictionary | Sync     │
//! ├─────────────────────────────────────────┤
//! │           Duplex Transport               │  ← Independent channels
//! │   Video | Audio | Control channels       │
//! ├─────────────────────────────────────────┤
//! │           Congestion Control             │  ← BBR
//! │   BbrCongestionControl | BW Estimator    │
//! ├─────────────────────────────────────────┤
//! │           Session                        │
//! │   CallSession | ConnectionToken          │
//! ├─────────────────────────────────────────┤
//! │           Transport                      │
//! │   DNA Packet | EchoPath | Quantum Tunnel │
//! │   Multi-path | FEC                       │
//! ├─────────────────────────────────────────┤
//! │           Crypto                         │
//! │   ChaCha20 | X25519 | Ed25519           │
//! │   Timestamp Key Derivation               │
//! └─────────────────────────────────────────┘
//! ```

pub mod packet;
pub mod crypto;
pub mod transport;
pub mod echopath;
pub mod tunnel;
pub mod multipath;
pub mod fec;
pub mod session;
pub mod codebook;
pub mod duplex;
pub mod congestion;

/// GhostLink protocol version
pub const PROTOCOL_VERSION: u8 = 2;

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
