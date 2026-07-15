use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;
use dashmap::DashMap;
use tokio::sync::RwLock;
use tracing::{debug, info};

use crate::crypto::GhostAddress;
use crate::packet::{DnaPacket, PacketType, PacketPriority};
use crate::transport::{Transport, UdpTransport};
use super::tunnel_state::{TunnelInfo, TunnelState};

/// Quantum Tunnel: pre-built tunnels for zero-latency connection.
///
/// Maintains background tunnels to known devices (friends, group members).
/// When a call starts, the tunnel is already active → <10ms connection time.
pub struct QuantumTunnel {
    local_ghost: GhostAddress,
    tunnels: DashMap<GhostAddress, RwLock<TunnelInfo>>,
    transport: Arc<UdpTransport>,
    heartbeat_interval: Duration,
}

impl QuantumTunnel {
    pub fn new(local_ghost: GhostAddress, transport: Arc<UdpTransport>) -> Self {
        Self {
            local_ghost,
            tunnels: DashMap::new(),
            transport,
            heartbeat_interval: Duration::from_secs(5),
        }
    }

    /// Add a tunnel target (start probing)
    pub fn add_target(&self, target: GhostAddress, addr: SocketAddr) {
        let info = TunnelInfo::new(target, addr);
        self.tunnels.insert(target, RwLock::new(info));
        info!("Tunnel target added: {} -> {}", target, addr);
    }

    /// Remove a tunnel target
    pub fn remove_target(&self, target: &GhostAddress) {
        self.tunnels.remove(target);
        info!("Tunnel target removed: {}", target);
    }

    /// Find an active tunnel to a target
    pub async fn find_tunnel(&self, target: &GhostAddress) -> Option<SocketAddr> {
        if let Some(entry) = self.tunnels.get(target) {
            let info = entry.read().await;
            if info.is_usable() {
                return Some(info.remote_addr);
            }
        }
        None
    }

    /// Process a received heartbeat/pong from a target
    pub async fn on_pong(&self, from: GhostAddress, rtt: Duration) {
        if let Some(entry) = self.tunnels.get(&from) {
            let mut info = entry.write().await;
            info.on_success(rtt);
            debug!("Tunnel to {} active, RTT {:?}", from, rtt);
        }
    }

    /// Send heartbeats to all tunnel targets
    pub async fn send_heartbeats(&self) {
        for entry in self.tunnels.iter() {
            let target = *entry.key();
            let info = entry.value().read().await;

            if info.state == TunnelState::Dead {
                continue;
            }

            let ping = DnaPacket::new(
                PacketType::Ping,
                PacketPriority::Critical,
                rand::random::<u64>(),
                0,
                self.local_ghost,
                target,
                bytes::Bytes::new(),
            );

            let encoded = ping.encode();
            if let Err(e) = self.transport.send_to(&encoded, info.remote_addr).await {
                drop(info);
                let mut info = entry.value().write().await;
                info.on_failure();
                debug!("Heartbeat to {} failed: {}", target, e);
            }
        }
    }

    /// Run the background heartbeat loop
    pub async fn run_heartbeat_loop(&self) {
        let interval = self.heartbeat_interval;
        loop {
            tokio::time::sleep(interval).await;
            self.send_heartbeats().await;
            self.cleanup_stale();
        }
    }

    /// Remove stale tunnels
    fn cleanup_stale(&self) {
        self.tunnels.retain(|_, entry| {
            // Can't await in sync context, check via try_read
            if let Ok(info) = entry.try_read() {
                !info.is_stale()
            } else {
                true // Keep if locked
            }
        });
    }

    /// Get tunnel count by state
    pub fn stats(&self) -> (usize, usize, usize, usize) {
        let (mut probing, mut active, mut degraded, mut dead) = (0, 0, 0, 0);
        for entry in self.tunnels.iter() {
            if let Ok(info) = entry.value().try_read() {
                match info.state {
                    TunnelState::Probing => probing += 1,
                    TunnelState::Active => active += 1,
                    TunnelState::Degraded => degraded += 1,
                    TunnelState::Dead => dead += 1,
                }
            }
        }
        (probing, active, degraded, dead)
    }
}
