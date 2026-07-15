use bytes::{Buf, BufMut, Bytes, BytesMut};
use thiserror::Error;

use super::endpoint::Endpoint;
use super::packet_type::PacketType;
use super::priority::PacketPriority;
use crate::crypto::GhostAddress;

/// Magic bytes: "GL" = 0x474C
const MAGIC: u16 = 0x474C;
const VERSION: u8 = 1;
/// Fixed header size (before variable endpoint lists)
/// 2(Magic) + 1(Ver+Type) + 1(Priority) + 8(PacketID) + 16(ConnID) + 16(Sender) + 16(Receiver) + 8(Timestamp) + 1(TTL) + 1(HopCount) = 70
const FIXED_HEADER_SIZE: usize = 70;
pub const MAX_PACKET_SIZE: usize = 1500;
pub const MTU: usize = 1200;

#[derive(Debug, Error)]
pub enum PacketError {
    #[error("invalid magic bytes: expected 0x474C, got 0x{0:X}")]
    InvalidMagic(u16),
    #[error("unsupported version: {0}")]
    UnsupportedVersion(u8),
    #[error("buffer too short: need {needed}, have {have}")]
    BufferTooShort { needed: usize, have: usize },
    #[error("invalid packet type: {0}")]
    InvalidType(u8),
    #[error("invalid priority: {0}")]
    InvalidPriority(u8),
    #[error("invalid endpoint data")]
    InvalidEndpoint,
}

/// A GhostLink DNA packet - self-contained, self-routing, self-encrypting.
#[derive(Debug, Clone)]
pub struct DnaPacket {
    pub packet_type: PacketType,
    pub priority: PacketPriority,
    pub packet_id: u64,
    pub connection_id: u128,
    pub sender: GhostAddress,
    pub receiver: GhostAddress,
    pub timestamp_us: u64,
    pub ttl: u8,
    pub hop_count: u8,
    pub sender_endpoints: Vec<Endpoint>,
    pub receiver_endpoints: Vec<Endpoint>,
    pub auth_tag: [u8; 16],
    pub payload: Bytes,
}

impl DnaPacket {
    /// Create a new packet with current timestamp
    pub fn new(
        packet_type: PacketType,
        priority: PacketPriority,
        packet_id: u64,
        connection_id: u128,
        sender: GhostAddress,
        receiver: GhostAddress,
        payload: Bytes,
    ) -> Self {
        Self {
            packet_type,
            priority,
            packet_id,
            connection_id,
            sender,
            receiver,
            timestamp_us: now_micros(),
            ttl: 5,
            hop_count: 0,
            sender_endpoints: Vec::new(),
            receiver_endpoints: Vec::new(),
            auth_tag: [0u8; 16],
            payload,
        }
    }

    /// Encode packet to bytes
    pub fn encode(&self) -> BytesMut {
        let total_size = self.encoded_size();
        let mut buf = BytesMut::with_capacity(total_size);

        // Fixed header (72 bytes)
        buf.put_u16(MAGIC);
        buf.put_u8((VERSION << 4) | (self.packet_type as u8));
        buf.put_u8(self.priority as u8);
        buf.put_u64(self.packet_id);
        buf.put_u128(self.connection_id);
        buf.put_slice(&self.sender.to_bytes());
        buf.put_slice(&self.receiver.to_bytes());
        buf.put_u64(self.timestamp_us);
        buf.put_u8(self.ttl);
        buf.put_u8(self.hop_count);

        // Sender endpoints
        buf.put_u16(self.sender_endpoints.len() as u16);
        for ep in &self.sender_endpoints {
            ep.encode_to_buf(&mut buf);
        }

        // Receiver endpoints
        buf.put_u16(self.receiver_endpoints.len() as u16);
        for ep in &self.receiver_endpoints {
            ep.encode_to_buf(&mut buf);
        }

        // Auth tag (16 bytes)
        buf.put_slice(&self.auth_tag);

        // Payload
        buf.put_slice(&self.payload);

        buf
    }

    /// Decode packet from bytes
    pub fn decode(data: &[u8]) -> Result<Self, PacketError> {
        if data.len() < FIXED_HEADER_SIZE {
            return Err(PacketError::BufferTooShort {
                needed: FIXED_HEADER_SIZE,
                have: data.len(),
            });
        }

        let mut cursor = &data[..];

        // Magic
        let magic = cursor.get_u16();
        if magic != MAGIC {
            return Err(PacketError::InvalidMagic(magic));
        }

        // Version + Type
        let version_type = cursor.get_u8();
        let version = (version_type >> 4) & 0x0F;
        if version != VERSION {
            return Err(PacketError::UnsupportedVersion(version));
        }
        let ptype = version_type & 0x0F;
        let packet_type = PacketType::from_u8(ptype).ok_or(PacketError::InvalidType(ptype))?;

        // Priority
        let priority_byte = cursor.get_u8();
        let priority = PacketPriority::from_u8(priority_byte).ok_or(PacketError::InvalidPriority(priority_byte))?;

        // Packet ID
        let packet_id = cursor.get_u64();

        // Connection ID
        let connection_id = cursor.get_u128();

        // Sender Ghost Address
        let mut sender_bytes = [0u8; 16];
        cursor.copy_to_slice(&mut sender_bytes);
        let sender = GhostAddress::from_bytes(sender_bytes);

        // Receiver Ghost Address
        let mut receiver_bytes = [0u8; 16];
        cursor.copy_to_slice(&mut receiver_bytes);
        let receiver = GhostAddress::from_bytes(receiver_bytes);

        // Timestamp
        let timestamp_us = cursor.get_u64();

        // TTL + Hop Count
        let ttl = cursor.get_u8();
        let hop_count = cursor.get_u8();

        // Sender endpoints
        let sender_ep_count = cursor.get_u16() as usize;
        let mut sender_endpoints = Vec::with_capacity(sender_ep_count);
        for _ in 0..sender_ep_count {
            let (ep, consumed) = Endpoint::decode(cursor).ok_or(PacketError::InvalidEndpoint)?;
            sender_endpoints.push(ep);
            cursor.advance(consumed);
        }

        // Receiver endpoints
        let receiver_ep_count = cursor.get_u16() as usize;
        let mut receiver_endpoints = Vec::with_capacity(receiver_ep_count);
        for _ in 0..receiver_ep_count {
            let (ep, consumed) = Endpoint::decode(cursor).ok_or(PacketError::InvalidEndpoint)?;
            receiver_endpoints.push(ep);
            cursor.advance(consumed);
        }

        // Auth tag (16 bytes)
        if cursor.remaining() < 16 {
            return Err(PacketError::BufferTooShort {
                needed: cursor.len() + 16,
                have: data.len(),
            });
        }
        let mut auth_tag = [0u8; 16];
        cursor.copy_to_slice(&mut auth_tag);

        // Payload (rest)
        let payload = Bytes::copy_from_slice(cursor);

        Ok(Self {
            packet_type,
            priority,
            packet_id,
            connection_id,
            sender,
            receiver,
            timestamp_us,
            ttl,
            hop_count,
            sender_endpoints,
            receiver_endpoints,
            auth_tag,
            payload,
        })
    }

    /// Total encoded size
    pub fn encoded_size(&self) -> usize {
        FIXED_HEADER_SIZE
            + 2 // sender ep count
            + self.sender_endpoints.iter().map(|e| e.encoded_size()).sum::<usize>()
            + 2 // receiver ep count
            + self.receiver_endpoints.iter().map(|e| e.encoded_size()).sum::<usize>()
            + 16 // auth tag
            + self.payload.len()
    }

    /// Increment hop count (for relay).
    /// Returns true if the packet should be forwarded, false if TTL exceeded.
    pub fn increment_hop(&mut self) -> bool {
        if self.hop_count >= self.ttl {
            return false;
        }
        self.hop_count += 1;
        true
    }
}

impl Endpoint {
    pub(crate) fn encoded_size(&self) -> usize {
        match self.addr {
            std::net::SocketAddr::V4(_) => 8,  // 1 + 4 + 2 + 1
            std::net::SocketAddr::V6(_) => 20, // 1 + 16 + 2 + 1
        }
    }

    fn encode_to_buf(&self, buf: &mut BytesMut) {
        match self.addr {
            std::net::SocketAddr::V4(v4) => {
                buf.put_u8(0x04);
                buf.put_slice(&v4.ip().octets());
                buf.put_u16(v4.port());
            }
            std::net::SocketAddr::V6(v6) => {
                buf.put_u8(0x06);
                buf.put_slice(&v6.ip().octets());
                buf.put_u16(v6.port());
            }
        }
        buf.put_u8(self.nat_type as u8);
    }
}

/// Get current time in microseconds since epoch
pub fn now_micros() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_micros() as u64
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::{IpAddr, Ipv4Addr, SocketAddr};

    #[test]
    fn test_packet_encode_decode_roundtrip() {
        let sender = GhostAddress::random();
        let receiver = GhostAddress::random();
        let connection_id = 0x1234_5678_9abc_def0_1234_5678_9abc_def0;

        let mut pkt = DnaPacket::new(
            PacketType::Data,
            PacketPriority::Critical,
            42,
            connection_id,
            sender,
            receiver,
            Bytes::from_static(b"hello ghostlink"),
        );
        pkt.ttl = 3;
        pkt.hop_count = 1;
        pkt.sender_endpoints = vec![Endpoint::host(SocketAddr::new(
            IpAddr::V4(Ipv4Addr::new(192, 168, 1, 100)),
            5000,
        ))];

        let encoded = pkt.encode();
        let decoded = DnaPacket::decode(&encoded).unwrap();

        assert_eq!(decoded.packet_type, PacketType::Data);
        assert_eq!(decoded.priority, PacketPriority::Critical);
        assert_eq!(decoded.packet_id, 42);
        assert_eq!(decoded.connection_id, connection_id);
        assert_eq!(decoded.sender, sender);
        assert_eq!(decoded.receiver, receiver);
        assert_eq!(decoded.ttl, 3);
        assert_eq!(decoded.hop_count, 1);
        assert_eq!(decoded.payload.as_ref(), b"hello ghostlink");
        assert_eq!(decoded.sender_endpoints.len(), 1);
    }

    #[test]
    fn test_packet_no_endpoints() {
        let sender = GhostAddress::random();
        let receiver = GhostAddress::random();

        let pkt = DnaPacket::new(
            PacketType::Heartbeat,
            PacketPriority::Fec,
            1,
            0,
            sender,
            receiver,
            Bytes::new(),
        );

        let encoded = pkt.encode();
        let decoded = DnaPacket::decode(&encoded).unwrap();

        assert_eq!(decoded.packet_type, PacketType::Heartbeat);
        assert!(decoded.sender_endpoints.is_empty());
        assert!(decoded.receiver_endpoints.is_empty());
        assert!(decoded.payload.is_empty());
    }

    #[test]
    fn test_invalid_magic() {
        let mut data = vec![0x00, 0x00];
        data.extend_from_slice(&[0u8; 100]);
        assert!(DnaPacket::decode(&data).is_err());
    }

    #[test]
    fn test_buffer_too_short() {
        let data = vec![0u8; 10];
        assert!(DnaPacket::decode(&data).is_err());
    }
}
