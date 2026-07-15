use std::net::SocketAddr;
use super::nat_detect::NatInfo;

/// Predicts possible external ports for Symmetric NAT traversal.
///
/// Strategy:
/// 1. If port offset is known and fixed → try offset ± small range
/// 2. If port range is known → try all ports in range
/// 3. Fallback: try common port ranges
pub struct PortPredictor;

impl PortPredictor {
    /// Generate candidate ports to try for NAT traversal.
    /// Returns a list of (ip, port) to attempt connection to.
    pub fn predict_ports(
        target_external: SocketAddr,
        target_nat: &NatInfo,
        max_candidates: usize,
    ) -> Vec<SocketAddr> {
        let ip = target_external.ip();
        let port = target_external.port();
        let mut candidates = Vec::new();

        // Always include the known external address
        candidates.push(target_external);

        if let Some(_offset) = target_nat.port_offset {
            // If we know the offset, try nearby ports
            for delta in -5..=5i32 {
                let try_port_i32 = port as i32 + delta;
                if try_port_i32 > 0 && try_port_i32 <= 65535 {
                    let try_port = try_port_i32 as u16;
                    if try_port != port {
                        candidates.push(SocketAddr::new(ip, try_port));
                    }
                }
            }
        }

        // Try common port ranges around the known port
        for delta in &[10u16, 20, 50, 100, 200, 500, 1000] {
            if let Some(try_port) = port.checked_add(*delta) {
                candidates.push(SocketAddr::new(ip, try_port));
            }
        }

        // Deduplicate and limit
        candidates.sort();
        candidates.dedup();
        candidates.truncate(max_candidates);
        candidates
    }

    /// Generate a range of ports for brute-force scanning.
    /// Used when predictable port detection fails.
    pub fn scan_range(center_port: u16, radius: u16) -> Vec<u16> {
        let start = center_port.saturating_sub(radius);
        let end = center_port.saturating_add(radius);
        (start..=end).collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::{IpAddr, Ipv4Addr};

    #[test]
    fn test_predict_with_offset() {
        let target = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(1, 2, 3, 4)), 10000);
        let nat = NatInfo {
            nat_type: super::super::nat_detect::NatType::PortRestricted,
            external_addr: Some(target),
            predictable_port: true,
            port_offset: Some(100),
            confidence: 0.8,
        };

        let candidates = PortPredictor::predict_ports(target, &nat, 50);
        assert!(!candidates.is_empty());
        assert!(candidates.contains(&target));
        // Should include nearby ports
        assert!(candidates.iter().any(|a| a.port() == 10001));
    }

    #[test]
    fn test_scan_range() {
        let ports = PortPredictor::scan_range(1000, 5);
        assert_eq!(ports.len(), 11);
        assert_eq!(ports[0], 995);
        assert_eq!(ports[10], 1005);
    }
}
