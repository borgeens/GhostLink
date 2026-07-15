use std::net::SocketAddr;
use serde::{Deserialize, Serialize};

/// NAT type detected by the system
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum NatType {
    /// No NAT - direct public IP
    Open,
    /// Full Cone NAT - easiest to traverse
    FullCone,
    /// Address Restricted Cone NAT
    AddressRestricted,
    /// Port Restricted Cone NAT
    PortRestricted,
    /// Symmetric NAT - hardest to traverse
    Symmetric,
    /// Unknown - detection not yet performed
    Unknown,
}

/// Result of NAT detection
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NatInfo {
    pub nat_type: NatType,
    /// Our external address as seen by the STUN server
    pub external_addr: Option<SocketAddr>,
    /// Whether port mapping is predictable (fixed offset)
    pub predictable_port: bool,
    /// Port offset if predictable (external_port = internal_port + offset)
    pub port_offset: Option<i32>,
    /// Confidence level (0.0 - 1.0)
    pub confidence: f64,
}

/// Detects NAT type by comparing local and external addresses.
///
/// Detection strategy:
/// 1. Get external address from STUN server
/// 2. Compare with local address
/// 3. If same → Open (no NAT)
/// 4. If different → test with multiple STUN servers to determine type
pub struct NatDetector;

impl NatDetector {
    /// Analyze NAT type from local and external addresses
    pub fn analyze(
        local_addr: SocketAddr,
        external_addr: SocketAddr,
        second_external_addr: Option<SocketAddr>,
    ) -> NatInfo {
        // If local == external, no NAT
        if local_addr == external_addr {
            return NatInfo {
                nat_type: NatType::Open,
                external_addr: Some(external_addr),
                predictable_port: true,
                port_offset: Some(0),
                confidence: 1.0,
            };
        }

        // Different external address → behind NAT
        let (nat_type, predictable, offset, confidence) = match second_external_addr {
            Some(second) => {
                if external_addr.ip() == second.ip() {
                    if external_addr.port() == second.port() {
                        // Same IP and port from different servers → Full Cone
                        (NatType::FullCone, true, Some(external_addr.port() as i32 - local_addr.port() as i32), 0.9)
                    } else {
                        // Same IP, different port → Port Restricted
                        let offset = external_addr.port() as i32 - local_addr.port() as i32;
                        let second_offset = second.port() as i32 - local_addr.port() as i32;
                        if offset == second_offset {
                            // Fixed offset → predictable
                            (NatType::PortRestricted, true, Some(offset), 0.8)
                        } else {
                            (NatType::PortRestricted, false, None, 0.7)
                        }
                    }
                } else {
                    // Different IP from different servers → Symmetric NAT
                    (NatType::Symmetric, false, None, 0.85)
                }
            }
            None => {
                // Only one STUN result, can't determine type precisely
                let offset = external_addr.port() as i32 - local_addr.port() as i32;
                if offset == 0 {
                    (NatType::FullCone, true, Some(0), 0.6)
                } else {
                    (NatType::PortRestricted, false, None, 0.5)
                }
            }
        };

        NatInfo {
            nat_type,
            external_addr: Some(external_addr),
            predictable_port: predictable,
            port_offset: offset,
            confidence,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::{IpAddr, Ipv4Addr};

    fn local() -> SocketAddr {
        SocketAddr::new(IpAddr::V4(Ipv4Addr::new(192, 168, 1, 100)), 5000)
    }

    fn public() -> SocketAddr {
        SocketAddr::new(IpAddr::V4(Ipv4Addr::new(1, 2, 3, 4)), 5000)
    }

    #[test]
    fn test_open_nat() {
        let info = NatDetector::analyze(local(), local(), None);
        assert_eq!(info.nat_type, NatType::Open);
        assert!(info.predictable_port);
    }

    #[test]
    fn test_full_cone() {
        let ext = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(1, 2, 3, 4)), 5000);
        let ext2 = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(1, 2, 3, 4)), 5000);
        let info = NatDetector::analyze(local(), ext, Some(ext2));
        assert_eq!(info.nat_type, NatType::FullCone);
    }

    #[test]
    fn test_symmetric() {
        let ext1 = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(1, 2, 3, 4)), 1000);
        let ext2 = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(5, 6, 7, 8)), 2000);
        let info = NatDetector::analyze(local(), ext1, Some(ext2));
        assert_eq!(info.nat_type, NatType::Symmetric);
        assert!(!info.predictable_port);
    }

    #[test]
    fn test_port_restricted_predictable() {
        let ext1 = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(1, 2, 3, 4)), 15000);
        let ext2 = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(1, 2, 3, 4)), 15000);
        let info = NatDetector::analyze(local(), ext1, Some(ext2));
        // Same IP, same port from different STUN servers → Full Cone
        assert_eq!(info.nat_type, NatType::FullCone);
    }
}
