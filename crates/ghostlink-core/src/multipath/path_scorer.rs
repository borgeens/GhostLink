use std::time::Duration;
use serde::{Deserialize, Serialize};

/// Real-time quality metrics for a transport path
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PathMetrics {
    /// Round-trip time
    pub rtt: Duration,
    /// Packet loss rate (0.0 - 1.0)
    pub loss_rate: f64,
    /// Jitter (variation in latency)
    pub jitter: Duration,
    /// Estimated bandwidth in bytes/sec
    pub bandwidth: u64,
    /// Number of consecutive failures
    pub consecutive_failures: u32,
}

impl Default for PathMetrics {
    fn default() -> Self {
        Self {
            rtt: Duration::from_millis(500),
            loss_rate: 0.0,
            jitter: Duration::from_millis(10),
            bandwidth: 1_000_000,
            consecutive_failures: 0,
        }
    }
}

/// Weighted scoring for path selection.
pub struct PathScorer {
    pub w_rtt: f64,
    pub w_loss: f64,
    pub w_jitter: f64,
    pub w_bandwidth: f64,
}

impl Default for PathScorer {
    fn default() -> Self {
        Self {
            w_rtt: 0.4,
            w_loss: 0.3,
            w_jitter: 0.2,
            w_bandwidth: 0.1,
        }
    }
}

impl PathScorer {
    /// Calculate score from 0 to 100
    pub fn score(&self, metrics: &PathMetrics) -> f64 {
        let rtt_ms = metrics.rtt.as_secs_f64() * 1000.0;
        let rtt_score = (1.0 - (rtt_ms / 500.0).min(1.0)) * 100.0;

        let loss_score = (1.0 - (metrics.loss_rate / 0.2).min(1.0)) * 100.0;

        let jitter_ms = metrics.jitter.as_secs_f64() * 1000.0;
        let jitter_score = (1.0 - (jitter_ms / 100.0).min(1.0)) * 100.0;

        let bw_score = ((metrics.bandwidth as f64) / 5_000_000.0).min(1.0) * 100.0;

        self.w_rtt * rtt_score
            + self.w_loss * loss_score
            + self.w_jitter * jitter_score
            + self.w_bandwidth * bw_score
    }

    /// Determine if path is dead
    pub fn is_dead(&self, metrics: &PathMetrics) -> bool {
        metrics.consecutive_failures >= 5
            || metrics.rtt > Duration::from_secs(2)
            || metrics.loss_rate > 0.5
    }

    /// Determine if path is degraded
    pub fn is_degraded(&self, metrics: &PathMetrics) -> bool {
        metrics.consecutive_failures >= 2
            || metrics.rtt > Duration::from_millis(500)
            || metrics.loss_rate > 0.1
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_perfect_path() {
        let scorer = PathScorer::default();
        let metrics = PathMetrics {
            rtt: Duration::from_millis(10),
            loss_rate: 0.0,
            jitter: Duration::from_millis(2),
            bandwidth: 10_000_000,
            consecutive_failures: 0,
        };
        let score = scorer.score(&metrics);
        assert!(score > 90.0);
    }

    #[test]
    fn test_dead_path() {
        let scorer = PathScorer::default();
        let metrics = PathMetrics {
            consecutive_failures: 5,
            ..Default::default()
        };
        assert!(scorer.is_dead(&metrics));
    }
}
