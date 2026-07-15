use std::fmt;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use serde::{Deserialize, Serialize};

/// NAT type hint for the endpoint
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[repr(u8)]
pub enum NatType {
    /// Direct connection, no NAT
    Host = 0,
    /// Full Cone NAT
    FullCone = 1,
    /// Restricted Cone NAT
    Restricted = 2,
    /// Port Restricted Cone NAT
    PortRestricted = 3,
    /// Symmetric NAT - hardest to traverse
    Symmetric = 4,
}

impl NatType {
    pub fn from_u8(v: u8) -> Option<Self> {
        match v {
            0 => Some(Self::Host),
            1 => Some(Self::FullCone),
            2 => Some(Self::Restricted),
            3 => Some(Self::PortRestricted),
            4 => Some(Self::Symmetric),
            _ => None,
        }
    }
}

/// A network endpoint with NAT type information
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct Endpoint {
    pub addr: SocketAddr,
    pub nat_type: NatType,
}

impl Endpoint {
    pub fn new(addr: SocketAddr, nat_type: NatType) -> Self {
        Self { addr, nat_type }
    }

    pub fn host(addr: SocketAddr) -> Self {
        Self { addr, nat_type: NatType::Host }
    }

    /// Encode endpoint into bytes (5-19 bytes depending on IP version)
    pub fn encode(&self, buf: &mut Vec<u8>) {
        match self.addr {
            SocketAddr::V4(v4) => {
                buf.push(0x04); // IPv4 marker
                buf.extend_from_slice(&v4.ip().octets());
                buf.extend_from_slice(&v4.port().to_be_bytes());
            }
            SocketAddr::V6(v6) => {
                buf.push(0x06); // IPv6 marker
                buf.extend_from_slice(&v6.ip().octets());
                buf.extend_from_slice(&v6.port().to_be_bytes());
            }
        }
        buf.push(self.nat_type as u8);
    }

    /// Decode endpoint from bytes, returning (endpoint, bytes_consumed)
    pub fn decode(buf: &[u8]) -> Option<(Self, usize)> {
        if buf.is_empty() {
            return None;
        }

        let (addr, consumed) = match buf[0] {
            0x04 => {
                if buf.len() < 7 {
                    return None;
                }
                let ip = Ipv4Addr::new(buf[1], buf[2], buf[3], buf[4]);
                let port = u16::from_be_bytes([buf[5], buf[6]]);
                (SocketAddr::new(IpAddr::V4(ip), port), 7)
            }
            0x06 => {
                if buf.len() < 19 {
                    return None;
                }
                let ip = Ipv6Addr::from(<[u8; 16]>::try_from(&buf[1..17]).unwrap());
                let port = u16::from_be_bytes([buf[17], buf[18]]);
                (SocketAddr::new(IpAddr::V6(ip), port), 19)
            }
            _ => return None,
        };

        if buf.len() < consumed + 1 {
            return None;
        }

        let nat_type = NatType::from_u8(buf[consumed])?;
        Some((Self { addr, nat_type }, consumed + 1))
    }
}

impl fmt::Display for Endpoint {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}({:?})", self.addr, self.nat_type)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_endpoint_encode_decode_ipv4() {
        let ep = Endpoint::new(
            SocketAddr::new(IpAddr::V4(Ipv4Addr::new(192, 168, 1, 100)), 5000),
            NatType::FullCone,
        );
        let mut buf = Vec::new();
        ep.encode(&mut buf);
        let (decoded, consumed) = Endpoint::decode(&buf).unwrap();
        assert_eq!(ep, decoded);
        assert_eq!(consumed, buf.len());
    }

    #[test]
    fn test_endpoint_encode_decode_ipv6() {
        let ep = Endpoint::new(
            SocketAddr::new(
                IpAddr::V6(Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0, 1)),
                8080,
            ),
            NatType::Symmetric,
        );
        let mut buf = Vec::new();
        ep.encode(&mut buf);
        let (decoded, consumed) = Endpoint::decode(&buf).unwrap();
        assert_eq!(ep, decoded);
        assert_eq!(consumed, buf.len());
    }
}
