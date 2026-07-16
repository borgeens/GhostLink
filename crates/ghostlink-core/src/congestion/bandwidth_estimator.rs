use std::collections::VecDeque;
use std::time::{Duration, Instant};

/// Bandwidth estimation using a sliding window of delivery rate samples.
///
/// Estimates available bandwidth by tracking:
/// - Bytes delivered per time window
/// - RTT samples
/// - Loss events
pub struct BandwidthEstimator {
    /// Delivery rate samples (bytes, timestamp)
    samples: VecDeque<(usize, Instant)>,
    /// Window duration
    window: Duration,
    /// Current estimate in bytes/sec
    current_estimate: u64,
    /// Peak bandwidth observed
    peak_bandwidth: u64,
    /// Minimum RTT observed
    min_rtt: Duration,
    /// RTT samples for smoothing
    rtt_samples: VecDeque<Duration>,
}

impl BandwidthEstimator {
    pub fn new() -> Self {
        Self {
            samples: VecDeque::new(),
            window: Duration::from_secs(1),
            current_estimate: 0,
            peak_bandwidth: 0,
            min_rtt: Duration::from_millis(100),
            rtt_samples: VecDeque::new(),
        }
    }

    /// Record bytes delivered at this instant
    pub fn record_delivery(&mut self, bytes: usize, now: Instant) {
        self.samples.push_back((bytes, now));
        self.cleanup(now);
        self.update_estimate(now);
    }

    /// Record an RTT sample
    pub fn record_rtt(&mut self, rtt: Duration) {
        self.rtt_samples.push_back(rtt);
        if self.rtt_samples.len() > 100 {
            self.rtt_samples.pop_front();
        }
        // Update min_rtt (use 10th percentile)
        let mut sorted: Vec<Duration> = self.rtt_samples.iter().copied().collect();
        sorted.sort();
        if !sorted.is_empty() {
            let idx = sorted.len() / 10;
            self.min_rtt = sorted[idx];
        }
    }

    /// Get current bandwidth estimate in bytes/sec
    pub fn estimate(&self) -> u64 {
        self.current_estimate
    }

    /// Get peak bandwidth observed
    pub fn peak(&self) -> u64 {
        self.peak_bandwidth
    }

    /// Get minimum RTT
    pub fn min_rtt(&self) -> Duration {
        self.min_rtt
    }

    fn cleanup(&mut self, now: Instant) {
        while let Some(&(_, ts)) = self.samples.front() {
            if now.duration_since(ts) > self.window {
                self.samples.pop_front();
            } else {
                break;
            }
        }
    }

    fn update_estimate(&mut self, now: Instant) {
        if self.samples.is_empty() {
            return;
        }

        let total_bytes: usize = self.samples.iter().map(|(b, _)| b).sum();
        let elapsed = now.duration_since(self.samples.front().unwrap().1);
        let elapsed_secs = elapsed.as_secs_f64();

        if elapsed_secs > 0.0 {
            self.current_estimate = (total_bytes as f64 / elapsed_secs) as u64;
            if self.current_estimate > self.peak_bandwidth {
                self.peak_bandwidth = self.current_estimate;
            }
        }
    }
}

impl Default for BandwidthEstimator {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_bandwidth_estimation() {
        let mut est = BandwidthEstimator::new();
        let now = Instant::now();

        // Simulate 1 Mbps delivery
        for i in 0..10 {
            est.record_delivery(12500, now + Duration::from_millis(i * 100));
        }

        let bw = est.estimate();
        assert!(bw > 100_000); // Should be around 125,000 bytes/sec
    }

    #[test]
    fn test_rtt_tracking() {
        let mut est = BandwidthEstimator::new();

        for i in 0..20 {
            est.record_rtt(Duration::from_millis(10 + i));
        }

        assert!(est.min_rtt() < Duration::from_millis(20));
    }
}
