use std::net::SocketAddr;
use serde::{Deserialize, Serialize};
use crate::crypto::{GhostAddress, SignerKeypair, Signature};
use crate::packet::endpoint::NatType;

/// ConnectionToken: one-time exchange containing all info needed to establish P2P.
///
/// Sent via signaling server (e.g., WuKongIM message).
/// The receiver uses this to immediately start EchoPath probing.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ConnectionToken {
    /// Unique call ID
    pub call_id: String,
    /// Sender's ghost address
    pub sender_ghost: GhostAddress,
    /// Receiver's ghost address
    pub receiver_ghost: GhostAddress,
    /// Sender's possible endpoints
    pub sender_endpoints: Vec<EndpointInfo>,
    /// Encryption key for this session (base64)
    pub encryption_key: String,
    /// Creation timestamp (milliseconds since epoch)
    pub timestamp: u64,
    /// Token TTL in milliseconds
    pub ttl_ms: u64,
    /// HMAC signature
    pub signature: Vec<u8>,
}

/// Simplified endpoint info for the token (JSON serializable)
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EndpointInfo {
    pub ip: String,
    pub port: u16,
    pub ep_type: String, // "host", "srflx", "relay"
    pub nat_type: String, // "open", "full_cone", "restricted", "port_restricted", "symmetric"
}

impl ConnectionToken {
    /// Create a new connection token
    pub fn new(
        call_id: String,
        sender_ghost: GhostAddress,
        receiver_ghost: GhostAddress,
        encryption_key: Vec<u8>,
    ) -> Self {
        Self {
            call_id,
            sender_ghost,
            receiver_ghost,
            sender_endpoints: Vec::new(),
            encryption_key: base64_encode(&encryption_key),
            timestamp: now_ms(),
            ttl_ms: 30_000, // 30 seconds
            signature: Vec::new(),
        }
    }

    /// Add an endpoint
    pub fn add_endpoint(&mut self, addr: SocketAddr, ep_type: &str, nat_type: NatType) {
        self.sender_endpoints.push(EndpointInfo {
            ip: addr.ip().to_string(),
            port: addr.port(),
            ep_type: ep_type.to_string(),
            nat_type: format!("{:?}", nat_type).to_lowercase(),
        });
    }

    /// Check if the token has expired
    pub fn is_expired(&self) -> bool {
        now_ms() >= self.timestamp + self.ttl_ms
    }

    /// Serialize to JSON
    pub fn to_json(&self) -> String {
        serde_json::to_string(self).unwrap_or_default()
    }

    /// Deserialize from JSON
    pub fn from_json(json: &str) -> Option<Self> {
        serde_json::from_str(json).ok()
    }

    /// Get the data that should be signed (everything except signature)
    fn signable_data(&self) -> Vec<u8> {
        // Create a copy without signature for signing
        let mut token = self.clone();
        token.signature = Vec::new();
        serde_json::to_vec(&token).unwrap_or_default()
    }

    /// Sign the token with a signing keypair
    pub fn sign(&mut self, keypair: &SignerKeypair) {
        let data = self.signable_data();
        let sig = keypair.sign(&data);
        self.signature = sig.bytes.to_vec();
    }

    /// Verify the token signature
    pub fn verify(&self, public_key: &[u8; 32]) -> bool {
        if self.signature.len() != 64 {
            return false;
        }
        let data = self.signable_data();
        let mut sig_bytes = [0u8; 64];
        sig_bytes.copy_from_slice(&self.signature);
        let sig = Signature { bytes: sig_bytes };
        SignerKeypair::verify(public_key, &data, &sig).is_ok()
    }

    /// Check if the token has a valid signature
    pub fn is_signed(&self) -> bool {
        self.signature.len() == 64
    }

    /// Get all socket addresses from endpoints
    pub fn sender_addrs(&self) -> Vec<SocketAddr> {
        self.sender_endpoints
            .iter()
            .filter_map(|ep| {
                let ip: std::net::IpAddr = ep.ip.parse().ok()?;
                Some(SocketAddr::new(ip, ep.port))
            })
            .collect()
    }
}

fn now_ms() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as u64
}

fn base64_encode(data: &[u8]) -> String {
    const CHARS: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut result = String::new();
    for chunk in data.chunks(3) {
        let b0 = chunk[0] as u32;
        let b1 = chunk.get(1).map_or(0, |&b| b as u32);
        let b2 = chunk.get(2).map_or(0, |&b| b as u32);
        let triple = (b0 << 16) | (b1 << 8) | b2;
        result.push(CHARS[((triple >> 18) & 0x3F) as usize] as char);
        result.push(CHARS[((triple >> 12) & 0x3F) as usize] as char);
        if chunk.len() > 1 {
            result.push(CHARS[((triple >> 6) & 0x3F) as usize] as char);
        } else {
            result.push('=');
        }
        if chunk.len() > 2 {
            result.push(CHARS[(triple & 0x3F) as usize] as char);
        } else {
            result.push('=');
        }
    }
    result
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::{IpAddr, Ipv4Addr};

    #[test]
    fn test_token_json_roundtrip() {
        let sender = GhostAddress::random();
        let receiver = GhostAddress::random();

        let mut token = ConnectionToken::new(
            "call-123".to_string(),
            sender,
            receiver,
            vec![1, 2, 3, 4],
        );

        token.add_endpoint(
            SocketAddr::new(IpAddr::V4(Ipv4Addr::new(192, 168, 1, 100)), 5000),
            "host",
            NatType::Host,
        );

        let json = token.to_json();
        let restored = ConnectionToken::from_json(&json).unwrap();

        assert_eq!(restored.call_id, "call-123");
        assert_eq!(restored.sender_ghost, sender);
        assert_eq!(restored.receiver_ghost, receiver);
        assert_eq!(restored.sender_endpoints.len(), 1);
    }

    #[test]
    fn test_token_expiry() {
        let mut token = ConnectionToken::new(
            "test".to_string(),
            GhostAddress::random(),
            GhostAddress::random(),
            vec![],
        );
        token.ttl_ms = 0; // Expire immediately
        // Small delay to ensure timestamp difference
        std::thread::sleep(std::time::Duration::from_millis(1));
        assert!(token.is_expired());
    }

    #[test]
    fn test_sender_addrs() {
        let mut token = ConnectionToken::new(
            "test".to_string(),
            GhostAddress::random(),
            GhostAddress::random(),
            vec![],
        );
        token.add_endpoint(
            SocketAddr::new(IpAddr::V4(Ipv4Addr::new(1, 2, 3, 4)), 8080),
            "srflx",
            NatType::FullCone,
        );
        let addrs = token.sender_addrs();
        assert_eq!(addrs.len(), 1);
        assert_eq!(addrs[0].port(), 8080);
    }
}
