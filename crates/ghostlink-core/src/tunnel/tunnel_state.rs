use std::net::SocketAddr;
use std::time::{Duration, Instant};
use serde::{Deserialize, Serialize};

/// Tunnel lifecycle states
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum TunnelState {
    /// Actively probing for path
    Probing,
    /// Path available, latency < 100ms
    Active,
    /// Path available but quality degraded
    Degraded,
    /// Path unavailable
    Dead,
}

/// Information about a pre-built tunnel
#[derive(Debug, Clone)]
pub struct TunnelInfo {
    /// Target device ghost address
    pub target: crate::crypto::GhostAddress,
    /// Remote endpoint
    pub remote_addr: SocketAddr,
    /// Current state
    pub state: TunnelState,
    /// Measured RTT
    pub rtt: Duration,
    /// Packet loss rate
    pub loss_rate: f64,
    /// When the tunnel was created
    pub created_at: Instant,
    /// Last successful communication
    pub last_active: Instant,
    /// Number of consecutive failures
    pub failures: u32,
}

impl TunnelInfo {
    pub fn new(target: crate::crypto::GhostAddress, remote_addr: SocketAddr) -> Self {
        let now = Instant::now();
        Self {
            target,
            remote_addr,
            state: TunnelState::Probing,
            rtt: Duration::from_millis(500),
            loss_rate: 0.0,
            created_at: now,
            last_active: now,
            failures: 0,
        }
    }

    /// Check if tunnel is usable for a call
    pub fn is_usable(&self) -> bool {
        matches!(self.state, TunnelState::Active | TunnelState::Degraded)
    }

    /// Update state based on a successful response
    pub fn on_success(&mut self, rtt: Duration) {
        self.rtt = rtt;
        self.last_active = Instant::now();
        self.failures = 0;
        self.loss_rate = 0.0;
        self.state = if rtt < Duration::from_millis(100) {
            TunnelState::Active
        } else {
            TunnelState::Degraded
        };
    }

    /// Update state based on a failure
    pub fn on_failure(&mut self) {
        self.failures += 1;
        self.loss_rate = (self.loss_rate * 0.7) + 0.3;
        if self.failures >= 5 {
            self.state = TunnelState::Dead;
        } else if self.failures >= 2 {
            self.state = TunnelState::Degraded;
        }
    }

    /// Check if tunnel has timed out (no activity for 30 seconds)
    pub fn is_stale(&self) -> bool {
        self.last_active.elapsed() > Duration::from_secs(30)
    }
}
