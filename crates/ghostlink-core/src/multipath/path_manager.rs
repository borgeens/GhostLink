use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;
use dashmap::DashMap;
use tokio::sync::RwLock;
use tracing::{info, warn};

use crate::packet::{DnaPacket, PacketPriority};
use crate::transport::{Transport, TransportError};
use super::path_scorer::{PathMetrics, PathScorer};

/// A single transport path with quality tracking
pub struct TransportPath {
    pub id: u64,
    pub remote_addr: SocketAddr,
    pub transport: Arc<dyn Transport>,
    pub metrics: RwLock<PathMetrics>,
    pub weight: RwLock<f64>,
    pub is_active: RwLock<bool>,
}

impl TransportPath {
    pub fn new(id: u64, remote_addr: SocketAddr, transport: Arc<dyn Transport>) -> Self {
        Self {
            id,
            remote_addr,
            transport,
            metrics: RwLock::new(PathMetrics::default()),
            weight: RwLock::new(1.0),
            is_active: RwLock::new(true),
        }
    }

    /// Record a successful send (no RTT measurement)
    pub async fn record_send_success(&self) {
        let mut m = self.metrics.write().await;
        m.consecutive_failures = 0;
        m.loss_rate = (m.loss_rate * 0.9).max(0.0); // Decay loss rate
    }

    /// Record a successful round-trip with measured RTT
    pub async fn record_success(&self, rtt: Duration) {
        let mut m = self.metrics.write().await;
        let alpha = 0.3;
        m.rtt = Duration::from_secs_f64(
            alpha * rtt.as_secs_f64() + (1.0 - alpha) * m.rtt.as_secs_f64(),
        );
        m.consecutive_failures = 0;
        m.loss_rate = (m.loss_rate * 0.9).max(0.0);
    }

    /// Record a failure (timeout or error)
    pub async fn record_failure(&self) {
        let mut m = self.metrics.write().await;
        m.consecutive_failures += 1;
        m.loss_rate = 0.3 * 1.0 + 0.7 * m.loss_rate;
    }
}

/// Multi-path manager: manages multiple transport paths and selects
/// the best one for each packet based on priority and quality.
pub struct MultiPathManager {
    paths: DashMap<u64, Arc<TransportPath>>,
    scorer: PathScorer,
    next_id: std::sync::atomic::AtomicU64,
}

impl MultiPathManager {
    pub fn new() -> Self {
        Self {
            paths: DashMap::new(),
            scorer: PathScorer::default(),
            next_id: std::sync::atomic::AtomicU64::new(1),
        }
    }

    /// Add a new path
    pub fn add_path(&self, remote_addr: SocketAddr, transport: Arc<dyn Transport>) -> u64 {
        let id = self.next_id.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let path = Arc::new(TransportPath::new(id, remote_addr, transport));
        self.paths.insert(id, path);
        info!("Added path {} -> {}", id, remote_addr);
        id
    }

    /// Remove a path
    pub fn remove_path(&self, id: u64) {
        self.paths.remove(&id);
        info!("Removed path {}", id);
    }

    /// Select paths for a packet based on priority.
    pub async fn select_paths(
        &self,
        priority: PacketPriority,
    ) -> Vec<(Arc<TransportPath>, bool)> {
        let mut scored: Vec<(f64, Arc<TransportPath>)> = Vec::new();

        for entry in self.paths.iter() {
            let path = entry.value();
            let is_active = *path.is_active.read().await;
            if !is_active {
                continue;
            }

            let metrics = path.metrics.read().await;
            let score = self.scorer.score(&metrics);

            if !self.scorer.is_dead(&metrics) {
                scored.push((score, path.clone()));
            }
        }

        scored.sort_by(|a, b| b.0.partial_cmp(&a.0).unwrap_or(std::cmp::Ordering::Equal));

        match priority {
            PacketPriority::Critical => {
                scored.into_iter().take(1).map(|(_, p)| (p, false)).collect()
            }
            PacketPriority::Keyframe => {
                scored.into_iter().take(2).map(|(_, p)| (p, true)).collect()
            }
            _ => {
                scored.into_iter().take(1).map(|(_, p)| (p, false)).collect()
            }
        }
    }

    /// Send a packet via the best path(s)
    pub async fn send(&self, packet: &DnaPacket) -> Result<(), TransportError> {
        let encoded = packet.encode();
        let paths = self.select_paths(packet.priority).await;

        if paths.is_empty() {
            return Err(TransportError::Closed);
        }

        for (path, _) in &paths {
            match path.transport.send_to(&encoded, path.remote_addr).await {
                Ok(()) => {
                    path.record_send_success().await;
                }
                Err(e) => {
                    path.record_failure().await;
                    warn!("Send failed on path {}: {}", path.id, e);
                }
            }
        }

        Ok(())
    }

    /// Get all active path IDs
    pub async fn active_paths(&self) -> Vec<u64> {
        let mut ids = Vec::new();
        for entry in self.paths.iter() {
            if *entry.value().is_active.read().await {
                ids.push(*entry.key());
            }
        }
        ids
    }

    /// Update path weight based on current metrics
    pub async fn update_weights(&self) {
        for entry in self.paths.iter() {
            let path = entry.value();
            let metrics = path.metrics.read().await;
            let score = self.scorer.score(&metrics);
            *path.weight.write().await = score;
        }
    }
}

impl Default for MultiPathManager {
    fn default() -> Self {
        Self::new()
    }
}
