use std::time::{Duration, Instant};
use super::bandwidth_estimator::BandwidthEstimator;

/// BBR (Bottleneck Bandwidth and Round-trip propagation time) congestion control.
///
/// Simplified BBR implementation that:
/// 1. Estimates bottleneck bandwidth
/// 2. Estimates minimum RTT
/// 3. Sets pacing rate = bandwidth * gain
/// 4. Sets cwnd = bandwidth * min_rtt * gain
///
/// Phases:
/// - Startup: exponential ramp-up (gain = 2.89)
/// - Drain: reduce in-flight after startup
/// - ProbeBW: steady-state, cycle gains [1.25, 0.75, 1, 1, 1, 1, 1, 1]
/// - ProbeRTT: periodically reduce cwnd to measure min_rtt
pub struct BbrCongestionControl {
    /// Current phase
    phase: BbrPhase,
    /// Bandwidth estimator
    bw_estimator: BandwidthEstimator,
    /// Current pacing rate (bytes/sec)
    pacing_rate: u64,
    /// Current congestion window (bytes)
    cwnd: u64,
    /// Gain multiplier (fixed point, 1.0 = 100)
    gain: u32,
    /// Round trip counter
    round_count: u64,
    /// Last round trip time
    last_rtt: Duration,
    /// Target max bytes in flight
    target_cwnd: u64,
    /// Packet conservation: bytes delivered this round
    bytes_delivered: u64,
    /// Cycle index for ProbeBW phase
    cycle_index: usize,
}

#[derive(Debug, Clone, Copy, PartialEq)]
enum BbrPhase {
    Startup,
    Drain,
    ProbeBw,
    ProbeRtt,
}

/// Pacing gain cycle for ProbeBW phase
const PROBE_BW_GAINS: [u32; 8] = [125, 75, 100, 100, 100, 100, 100, 100]; // ×100

/// Startup gain
const STARTUP_GAIN: u32 = 289; // 2.89 × 100

/// Drain gain
const DRAIN_GAIN: u32 = 75; // 0.75 × 100

/// ProbeRTT duration
const PROBE_RTT_DURATION: Duration = Duration::from_millis(200);

/// Minimum cwnd (packets)
const MIN_CWND: u64 = 4;

impl BbrCongestionControl {
    pub fn new() -> Self {
        Self {
            phase: BbrPhase::Startup,
            bw_estimator: BandwidthEstimator::new(),
            pacing_rate: 0,
            cwnd: 64 * 1460, // Initial cwnd: 64 packets
            gain: STARTUP_GAIN,
            round_count: 0,
            last_rtt: Duration::from_millis(100),
            target_cwnd: 0,
            bytes_delivered: 0,
            cycle_index: 0,
        }
    }

    /// Called when a packet is acknowledged.
    /// `bytes` = size of the acknowledged packet
    /// `rtt` = measured round-trip time
    pub fn on_ack(&mut self, bytes: usize, rtt: Duration) {
        let now = Instant::now();
        self.bw_estimator.record_delivery(bytes, now);
        self.bw_estimator.record_rtt(rtt);
        self.last_rtt = rtt;
        self.bytes_delivered += bytes as u64;

        self.update_phase();
        self.update_pacing_rate();
        self.update_cwnd();
    }

    /// Called when packet loss is detected
    pub fn on_loss(&mut self) {
        // BBR doesn't react sharply to loss
        // Only reduce cwnd if loss rate is very high
        self.cwnd = (self.cwnd * 9) / 10; // Reduce by 10%
        self.cwnd = self.cwnd.max(MIN_CWND * 1460);
    }

    /// Get the current pacing rate (bytes/sec)
    pub fn pacing_rate(&self) -> u64 {
        self.pacing_rate
    }

    /// Get the current congestion window (bytes)
    pub fn cwnd(&self) -> u64 {
        self.cwnd
    }

    /// Get the current phase
    pub fn phase(&self) -> &str {
        match self.phase {
            BbrPhase::Startup => "startup",
            BbrPhase::Drain => "drain",
            BbrPhase::ProbeBw => "probe_bw",
            BbrPhase::ProbeRtt => "probe_rtt",
        }
    }

    /// Get estimated bandwidth (bytes/sec)
    pub fn bandwidth(&self) -> u64 {
        self.bw_estimator.estimate()
    }

    /// Get minimum RTT
    pub fn min_rtt(&self) -> Duration {
        self.bw_estimator.min_rtt()
    }

    fn update_phase(&mut self) {
        let bw = self.bw_estimator.estimate();
        let min_rtt = self.bw_estimator.min_rtt();

        match self.phase {
            BbrPhase::Startup => {
                // Exit startup when bandwidth stops growing
                if bw > 0 && self.last_rtt > min_rtt * 2 {
                    self.phase = BbrPhase::Drain;
                    self.gain = DRAIN_GAIN;
                }
            }
            BbrPhase::Drain => {
                // Exit drain when in-flight <= target
                if self.bytes_delivered <= self.target_cwnd {
                    self.phase = BbrPhase::ProbeBw;
                    self.gain = PROBE_BW_GAINS[0];
                    self.cycle_index = 0;
                }
            }
            BbrPhase::ProbeBw => {
                // Cycle through gains every RTT
                if self.bytes_delivered >= self.target_cwnd {
                    self.cycle_index = (self.cycle_index + 1) % PROBE_BW_GAINS.len();
                    self.gain = PROBE_BW_GAINS[self.cycle_index];
                    self.bytes_delivered = 0;
                }

                // Periodically probe RTT
                if self.round_count % 100 == 0 {
                    self.phase = BbrPhase::ProbeRtt;
                    self.gain = 50; // 0.5 × 100
                }
            }
            BbrPhase::ProbeRtt => {
                if self.last_rtt <= min_rtt * 2 {
                    self.phase = BbrPhase::ProbeBw;
                    self.gain = PROBE_BW_GAINS[0];
                }
            }
        }
    }

    fn update_pacing_rate(&mut self) {
        let bw = self.bw_estimator.estimate();
        if bw > 0 {
            self.pacing_rate = bw * self.gain as u64 / 100;
        }
    }

    fn update_cwnd(&mut self) {
        let bw = self.bw_estimator.estimate();
        let min_rtt = self.bw_estimator.min_rtt();

        if bw > 0 && min_rtt.as_micros() > 0 {
            // cwnd = bandwidth * min_rtt * gain
            let bdp = bw * min_rtt.as_micros() as u64 / 1_000_000;
            self.target_cwnd = bdp * self.gain as u64 / 100;
            self.cwnd = self.target_cwnd.max(MIN_CWND * 1460);
        }
    }
}

impl Default for BbrCongestionControl {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_bbr_startup() {
        let mut bbr = BbrCongestionControl::new();
        assert_eq!(bbr.phase(), "startup");

        // Simulate good network
        for i in 0..10 {
            bbr.on_ack(1460, Duration::from_millis(20));
        }

        assert!(bbr.bandwidth() > 0);
        assert!(bbr.pacing_rate() > 0);
    }

    #[test]
    fn test_bbr_loss_reaction() {
        let mut bbr = BbrCongestionControl::new();
        let initial_cwnd = bbr.cwnd();

        bbr.on_loss();

        // Should reduce by 10%
        assert!(bbr.cwnd() < initial_cwnd);
    }

    #[test]
    fn test_bbr_bandwidth_estimation() {
        let mut bbr = BbrCongestionControl::new();

        // Simulate 1 Mbps link
        for _ in 0..100 {
            bbr.on_ack(1460, Duration::from_millis(20));
        }

        let bw = bbr.bandwidth();
        assert!(bw > 100_000); // Should be reasonable
    }
}
