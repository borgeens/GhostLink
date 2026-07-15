use std::collections::{BTreeMap, HashSet};
use bytes::Bytes;

/// Reassembles packets from multiple paths, handling deduplication and reordering.
///
/// Uses a HashSet for duplicate detection and a BTreeMap for reordering.
pub struct PacketReassembler {
    /// Set of seen packet IDs (recent window)
    seen: HashSet<u64>,
    /// Reorder buffer: packet_id -> payload
    buffer: BTreeMap<u64, Bytes>,
    /// Next expected packet ID
    next_id: u64,
    /// Reorder window size (in packets)
    window_size: u64,
    /// Stats
    pub total_received: u64,
    pub total_duplicates: u64,
    pub total_reordered: u64,
}

impl PacketReassembler {
    pub fn new(window_size: u64) -> Self {
        Self {
            seen: HashSet::new(),
            buffer: BTreeMap::new(),
            next_id: 0,
            window_size,
            total_received: 0,
            total_duplicates: 0,
            total_reordered: 0,
        }
    }

    /// Feed a packet and return all in-order packets ready for delivery.
    pub fn feed(&mut self, packet_id: u64, payload: Bytes) -> Vec<Bytes> {
        self.total_received += 1;

        // Duplicate check
        if self.seen.contains(&packet_id) || packet_id < self.next_id {
            self.total_duplicates += 1;
            return Vec::new();
        }
        self.seen.insert(packet_id);

        // Drop packets too old (behind window)
        if packet_id < self.next_id.saturating_sub(self.window_size) {
            return Vec::new();
        }

        // Drop packets too far ahead (beyond window)
        if packet_id >= self.next_id + self.window_size {
            return Vec::new();
        }

        // Insert into reorder buffer
        if packet_id >= self.next_id {
            self.buffer.insert(packet_id, payload);
        }

        // Extract all consecutive packets starting from next_id
        let mut ready = Vec::new();
        while let Some(payload) = self.buffer.remove(&self.next_id) {
            ready.push(payload);
            self.next_id += 1;
        }

        // Evict old entries from seen set
        if self.seen.len() > self.window_size as usize * 2 {
            let cutoff = self.next_id.saturating_sub(self.window_size);
            self.seen.retain(|&id| id >= cutoff);
        }

        if ready.len() > 1 {
            self.total_reordered += (ready.len() - 1) as u64;
        }

        ready
    }

    /// Get the next expected packet ID
    pub fn next_expected_id(&self) -> u64 {
        self.next_id
    }

    /// Get the number of packets waiting in the reorder buffer
    pub fn pending_count(&self) -> usize {
        self.buffer.len()
    }

    /// Reset the reassembler
    pub fn reset(&mut self) {
        self.seen.clear();
        self.buffer.clear();
        self.next_id = 0;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_in_order() {
        let mut r = PacketReassembler::new(1000);
        let out = r.feed(0, Bytes::from_static(b"a"));
        assert_eq!(out.len(), 1);
        assert_eq!(out[0].as_ref(), b"a");

        let out = r.feed(1, Bytes::from_static(b"b"));
        assert_eq!(out.len(), 1);
        assert_eq!(out[0].as_ref(), b"b");
    }

    #[test]
    fn test_reorder() {
        let mut r = PacketReassembler::new(1000);

        let out = r.feed(2, Bytes::from_static(b"c"));
        assert!(out.is_empty());

        let out = r.feed(0, Bytes::from_static(b"a"));
        assert_eq!(out.len(), 1);

        let out = r.feed(1, Bytes::from_static(b"b"));
        assert_eq!(out.len(), 2);
        assert_eq!(out[0].as_ref(), b"b");
        assert_eq!(out[1].as_ref(), b"c");
    }

    #[test]
    fn test_duplicate() {
        let mut r = PacketReassembler::new(1000);
        r.feed(0, Bytes::from_static(b"a"));
        let out = r.feed(0, Bytes::from_static(b"a"));
        assert!(out.is_empty());
        assert_eq!(r.total_duplicates, 1);
    }
}
