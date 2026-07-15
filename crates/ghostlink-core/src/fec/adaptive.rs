use super::reed_solomon::FecCodec;
use crate::multipath::path_scorer::PathMetrics;

/// Adaptive FEC that adjusts redundancy based on network quality.
///
/// Uses EWMA smoothing to avoid oscillation.
/// Network good (loss < 1%):   5% FEC overhead
/// Network fair (loss 1-5%):   10% FEC overhead
/// Network poor (loss 5-10%):  20% FEC overhead
/// Network bad (loss > 10%):   30% FEC overhead
pub struct AdaptiveFec {
    current_data_shards: usize,
    current_parity_shards: usize,
    min_parity: usize,
    max_parity: usize,
    smoothed_loss: f64,
}

impl AdaptiveFec {
    pub fn new(data_shards: usize) -> Self {
        Self {
            current_data_shards: data_shards,
            current_parity_shards: 2,
            min_parity: 1,
            max_parity: data_shards,
            smoothed_loss: 0.0,
        }
    }

    /// Create a FEC codec with current settings
    pub fn codec(&self) -> FecCodec {
        FecCodec::new(self.current_data_shards, self.current_parity_shards)
            .expect("invalid FEC config")
    }

    /// Update FEC settings based on current network metrics.
    /// Uses EWMA smoothing to avoid rapid oscillation.
    pub fn update(&mut self, metrics: &PathMetrics) {
        // EWMA smoothing (alpha = 0.2 for slow adaptation)
        self.smoothed_loss = 0.2 * metrics.loss_rate + 0.8 * self.smoothed_loss;

        let new_parity = if self.smoothed_loss < 0.01 {
            (self.current_data_shards as f64 * 0.05).max(1.0) as usize
        } else if self.smoothed_loss < 0.05 {
            (self.current_data_shards as f64 * 0.10).max(2.0) as usize
        } else if self.smoothed_loss < 0.10 {
            (self.current_data_shards as f64 * 0.20).max(3.0) as usize
        } else {
            (self.current_data_shards as f64 * 0.30).max(5.0) as usize
        };

        self.current_parity_shards = new_parity.clamp(self.min_parity, self.max_parity);
    }

    /// Get current redundancy ratio
    pub fn redundancy_ratio(&self) -> f64 {
        if self.current_data_shards == 0 {
            return 0.0;
        }
        self.current_parity_shards as f64 / self.current_data_shards as f64
    }

    /// Get current config
    pub fn config(&self) -> (usize, usize) {
        (self.current_data_shards, self.current_parity_shards)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    #[test]
    fn test_good_network() {
        let mut fec = AdaptiveFec::new(20);
        let metrics = PathMetrics {
            rtt: Duration::from_millis(30),
            loss_rate: 0.005,
            jitter: Duration::from_millis(5),
            bandwidth: 5_000_000,
            consecutive_failures: 0,
        };
        // Multiple updates to converge
        for _ in 0..20 {
            fec.update(&metrics);
        }
        let (data, parity) = fec.config();
        assert_eq!(data, 20);
        assert!(parity <= 3);
    }

    #[test]
    fn test_bad_network() {
        let mut fec = AdaptiveFec::new(20);
        let metrics = PathMetrics {
            rtt: Duration::from_millis(300),
            loss_rate: 0.15,
            jitter: Duration::from_millis(50),
            bandwidth: 200_000,
            consecutive_failures: 2,
        };
        // Multiple updates to converge
        for _ in 0..20 {
            fec.update(&metrics);
        }
        let (data, parity) = fec.config();
        assert_eq!(data, 20);
        assert!(parity >= 4);
    }

    #[test]
    fn test_adaptive_transitions() {
        let mut fec = AdaptiveFec::new(10);

        let good = PathMetrics {
            loss_rate: 0.001,
            ..Default::default()
        };
        for _ in 0..20 {
            fec.update(&good);
        }
        let (_, parity_good) = fec.config();

        let bad = PathMetrics {
            loss_rate: 0.2,
            ..Default::default()
        };
        for _ in 0..20 {
            fec.update(&bad);
        }
        let (_, parity_bad) = fec.config();

        assert!(parity_bad > parity_good);
    }

    #[test]
    fn test_zero_data_shards() {
        let fec = AdaptiveFec::new(0);
        assert_eq!(fec.redundancy_ratio(), 0.0);
    }
}
