use bytes::{Buf, BufMut, Bytes, BytesMut};

/// Compressed header for audio packets.
/// Standard header: ~120 bytes. Compressed: 24 bytes.
///
/// Format:
/// ```text
///  0                   1                   2                   3
///  0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1
/// +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
/// |      Magic (0x4743)           | ConnID (8B hash)              |
/// +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
/// |                       Packet ID (32-bit)                      |
/// +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
/// |                   Timestamp Delta (16-bit μs)                 |
/// +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
/// |T|P| FEC cnt   |   Auth Tag (4 bytes)                         |
/// +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
/// |                   Payload (variable)                          |
/// +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
/// ```
const COMPRESSED_MAGIC: u16 = 0x4743; // "GC"
pub const COMPRESSED_HEADER_SIZE: usize = 21;

#[derive(Debug, Clone)]
pub struct CompressedHeader {
    /// Truncated connection ID (8 bytes, from hash of full 16-byte ID)
    pub connection_id_hash: u64,
    /// 32-bit packet ID (enough for audio at 50 pps for 24 hours)
    pub packet_id: u32,
    /// Delta from base timestamp (microseconds)
    pub timestamp_delta_us: u16,
    /// Packet type (1 bit: 0=data, 1=signaling)
    pub is_signaling: bool,
    /// Priority (1 bit: 0=critical, 1=normal)
    pub priority_high: bool,
    /// FEC count (6 bits)
    pub fec_count: u8,
    /// Truncated auth tag (4 bytes)
    pub auth_tag: [u8; 4],
    /// Payload
    pub payload: Bytes,
}

impl CompressedHeader {
    pub fn new(
        connection_id_hash: u64,
        packet_id: u32,
        timestamp_delta_us: u16,
        is_signaling: bool,
        priority_high: bool,
        fec_count: u8,
        auth_tag: [u8; 4],
        payload: Bytes,
    ) -> Self {
        Self {
            connection_id_hash,
            packet_id,
            timestamp_delta_us,
            is_signaling,
            priority_high,
            fec_count: fec_count & 0x3F, // 6 bits max
            auth_tag,
            payload,
        }
    }

    pub fn encode(&self) -> BytesMut {
        let mut buf = BytesMut::with_capacity(COMPRESSED_HEADER_SIZE + self.payload.len());

        // Magic (2 bytes)
        buf.put_u16(COMPRESSED_MAGIC);

        // Connection ID hash (8 bytes)
        buf.put_u64(self.connection_id_hash);

        // Packet ID (4 bytes)
        buf.put_u32(self.packet_id);

        // Timestamp delta (2 bytes)
        buf.put_u16(self.timestamp_delta_us);

        // Flags byte: signaling(1) | priority(1) | fec_count(6)
        let flags = ((self.is_signaling as u8) << 7)
            | ((self.priority_high as u8) << 6)
            | (self.fec_count & 0x3F);
        buf.put_u8(flags);

        // Auth tag (4 bytes)
        buf.put_slice(&self.auth_tag);

        // Payload
        buf.put_slice(&self.payload);

        buf
    }

    pub fn decode(data: &[u8]) -> Option<Self> {
        if data.len() < COMPRESSED_HEADER_SIZE {
            return None;
        }

        let mut cursor = &data[..];

        // Magic
        let magic = cursor.get_u16();
        if magic != COMPRESSED_MAGIC {
            return None;
        }

        // Connection ID hash
        let connection_id_hash = cursor.get_u64();

        // Packet ID
        let packet_id = cursor.get_u32();

        // Timestamp delta
        let timestamp_delta_us = cursor.get_u16();

        // Flags
        let flags = cursor.get_u8();
        let is_signaling = (flags & 0x80) != 0;
        let priority_high = (flags & 0x40) != 0;
        let fec_count = flags & 0x3F;

        // Auth tag
        let mut auth_tag = [0u8; 4];
        cursor.copy_to_slice(&mut auth_tag);

        // Payload
        let payload = Bytes::copy_from_slice(cursor);

        Some(Self {
            connection_id_hash,
            packet_id,
            timestamp_delta_us,
            is_signaling,
            priority_high,
            fec_count,
            auth_tag,
            payload,
        })
    }
}

/// Compute a connection ID hash (8 bytes) from full 128-bit connection ID
pub fn hash_connection_id(connection_id: u128) -> u64 {
    let bytes = connection_id.to_le_bytes();
    // Simple FNV-1a hash
    let mut hash: u64 = 0xcbf29ce484222325;
    for &b in &bytes {
        hash ^= b as u64;
        hash = hash.wrapping_mul(0x100000001b3);
    }
    hash
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_compressed_encode_decode() {
        let hdr = CompressedHeader::new(
            0x1234567890abcdef,
            1000,
            500,
            false,
            true,
            3,
            [0xAA, 0xBB, 0xCC, 0xDD],
            Bytes::from_static(b"audio frame"),
        );

        let encoded = hdr.encode();
        assert_eq!(encoded.len(), COMPRESSED_HEADER_SIZE + 11); // 21 header + 11 payload

        let decoded = CompressedHeader::decode(&encoded).unwrap();
        assert_eq!(decoded.connection_id_hash, 0x1234567890abcdef);
        assert_eq!(decoded.packet_id, 1000);
        assert_eq!(decoded.timestamp_delta_us, 500);
        assert!(!decoded.is_signaling);
        assert!(decoded.priority_high);
        assert_eq!(decoded.fec_count, 3);
        assert_eq!(decoded.auth_tag, [0xAA, 0xBB, 0xCC, 0xDD]);
        assert_eq!(decoded.payload.as_ref(), b"audio frame");
    }

    #[test]
    fn test_compressed_header_size() {
        let hdr = CompressedHeader::new(0, 0, 0, false, false, 0, [0; 4], Bytes::new());
        let encoded = hdr.encode();
        assert_eq!(encoded.len(), COMPRESSED_HEADER_SIZE); // 21 bytes header + 0 payload
    }

    #[test]
    fn test_hash_connection_id() {
        let hash1 = hash_connection_id(0x1234567890abcdef1234567890abcdef);
        let hash2 = hash_connection_id(0x1234567890abcdef1234567890abcdef);
        let hash3 = hash_connection_id(0);
        assert_eq!(hash1, hash2);
        assert_ne!(hash1, hash3);
    }
}
