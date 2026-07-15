use std::fmt;
use serde::{Deserialize, Serialize};
use rand::Rng;

/// A 128-bit ghost address that uniquely identifies a device.
/// Unlike IP addresses, ghost addresses are stable across network changes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct GhostAddress(pub [u8; 16]);

impl GhostAddress {
    /// Generate a random ghost address
    pub fn random() -> Self {
        let mut rng = rand::thread_rng();
        let mut bytes = [0u8; 16];
        rng.fill(&mut bytes);
        // Set version 4 UUID bits
        bytes[6] = (bytes[6] & 0x0F) | 0x40; // version 4
        bytes[8] = (bytes[8] & 0x3F) | 0x80; // variant 1
        Self(bytes)
    }

    /// Create from raw bytes
    pub fn from_bytes(bytes: [u8; 16]) -> Self {
        Self(bytes)
    }

    /// Convert to bytes
    pub fn to_bytes(&self) -> [u8; 16] {
        self.0
    }

    /// Format as UUID string
    pub fn to_uuid_string(&self) -> String {
        let b = &self.0;
        format!(
            "{:02x}{:02x}{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}",
            b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7],
            b[8], b[9], b[10], b[11], b[12], b[13], b[14], b[15]
        )
    }

    /// Parse from UUID string
    pub fn from_uuid_string(s: &str) -> Option<Self> {
        let clean: String = s.chars().filter(|&c| c != '-').collect();
        if clean.len() != 32 {
            return None;
        }
        let mut bytes = [0u8; 16];
        for i in 0..16 {
            bytes[i] = u8::from_str_radix(&clean[i * 2..i * 2 + 1], 16).ok()? << 4
                | u8::from_str_radix(&clean[i * 2 + 1..i * 2 + 2], 16).ok()?;
        }
        Some(Self(bytes))
    }

    /// Check if this is a null/zero address
    pub fn is_null(&self) -> bool {
        self.0 == [0u8; 16]
    }
}

impl fmt::Display for GhostAddress {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.to_uuid_string())
    }
}

impl AsRef<[u8]> for GhostAddress {
    fn as_ref(&self) -> &[u8] {
        &self.0
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_random_unique() {
        let a = GhostAddress::random();
        let b = GhostAddress::random();
        assert_ne!(a, b);
    }

    #[test]
    fn test_uuid_roundtrip() {
        let addr = GhostAddress::random();
        let s = addr.to_uuid_string();
        let parsed = GhostAddress::from_uuid_string(&s).unwrap();
        assert_eq!(addr, parsed);
    }

    #[test]
    fn test_bytes_roundtrip() {
        let addr = GhostAddress::random();
        let bytes = addr.to_bytes();
        let restored = GhostAddress::from_bytes(bytes);
        assert_eq!(addr, restored);
    }

    #[test]
    fn test_null() {
        let null = GhostAddress::from_bytes([0u8; 16]);
        assert!(null.is_null());
        assert!(!GhostAddress::random().is_null());
    }
}
