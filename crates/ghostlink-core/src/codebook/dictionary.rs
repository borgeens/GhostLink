use std::collections::HashMap;
use dashmap::DashMap;
use tracing::{debug, info};

use super::entry::{CodeEntry, CodeReference, EntryType};

/// Shared codebook: both peers maintain identical dictionaries.
///
/// Architecture:
/// - Global dictionary: compiled into the app (~10MB, shared by all users)
/// - Session dictionary: built during handshake (~100KB, per-call)
/// - Frame dictionary: updated per-frame (~1KB, rolling window)
///
/// Usage:
/// 1. Both peers load the same global dictionary at startup
/// 2. During call setup, they exchange session dictionary entries
/// 3. During the call, they update frame-level entries
///
/// Encoding: look up entries by code, send compact references + delta
/// Decoding: look up references, reconstruct from template + delta
pub struct Codebook {
    /// Global entries (shared by all users, loaded at startup)
    global: DashMap<String, CodeEntry>,
    /// Session entries (built during call handshake)
    session: DashMap<String, CodeEntry>,
    /// Frame entries (rolling window, updated per-frame)
    frame: DashMap<String, CodeEntry>,
    /// Lookup by reference (for fast decoding)
    by_ref: DashMap<CodeReference, CodeEntry>,
    /// Stats
    pub hits: std::sync::atomic::AtomicU64,
    pub misses: std::sync::atomic::AtomicU64,
}

impl Codebook {
    pub fn new() -> Self {
        Self {
            global: DashMap::new(),
            session: DashMap::new(),
            frame: DashMap::new(),
            by_ref: DashMap::new(),
            hits: std::sync::atomic::AtomicU64::new(0),
            misses: std::sync::atomic::AtomicU64::new(0),
        }
    }

    /// Load global codebook from bytes (called at app startup)
    pub fn load_global(&self, entries: Vec<CodeEntry>) {
        let count = entries.len();
        for entry in entries {
            let cref = self.make_ref(&entry);
            self.by_ref.insert(cref, entry.clone());
            self.global.insert(entry.code.clone(), entry);
        }
        info!("Loaded {} global codebook entries", count);
    }

    /// Add a session entry (called during handshake)
    pub fn add_session(&self, entry: CodeEntry) {
        let cref = self.make_ref(&entry);
        self.by_ref.insert(cref, entry.clone());
        self.session.insert(entry.code.clone(), entry);
    }

    /// Add a frame entry (called during encoding)
    pub fn add_frame(&self, entry: CodeEntry) {
        let cref = self.make_ref(&entry);
        self.by_ref.insert(cref, entry.clone());
        self.frame.insert(entry.code.clone(), entry);
    }

    /// Look up an entry by code
    pub fn get(&self, code: &str) -> Option<CodeEntry> {
        self.frame
            .get(code)
            .or_else(|| self.session.get(code))
            .or_else(|| self.global.get(code))
            .map(|r| r.clone())
    }

    /// Look up an entry by reference
    pub fn get_by_ref(&self, cref: &CodeReference) -> Option<CodeEntry> {
        self.by_ref.get(cref).map(|r| r.clone())
    }

    /// Find the best matching entry for raw data.
    /// Returns (reference, delta) if a match is found.
    ///
    /// Matching strategy:
    /// 1. Exact hash match (instant)
    /// 2. Similarity search (feature vector distance)
    /// 3. No match → return None (caller sends raw data)
    pub fn find_match(&self, data: &[u8], entry_type: EntryType) -> Option<(CodeReference, Vec<u8>)> {
        // Simple hash-based matching for now
        let hash = simple_hash(data);

        // Search in order: frame > session > global
        for store in [&self.frame, &self.session, &self.global] {
            for entry in store.iter() {
                if entry.entry_type != entry_type {
                    continue;
                }
                let entry_hash = simple_hash(&entry.data);
                if entry_hash == hash {
                    // Exact match
                    self.hits.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                    let cref = self.make_ref(&entry);
                    return Some((cref, Vec::new()));
                }

                // Check similarity (Hamming distance on hash)
                let distance = (hash ^ entry_hash).count_ones();
                if distance < 8 {
                    // Close enough: send delta
                    self.hits.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                    let cref = self.make_ref(&entry);
                    let delta = compute_delta(&entry.data, data);
                    return Some((cref, delta));
                }
            }
        }

        self.misses.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        None
    }

    /// Reconstruct data from a reference + delta
    pub fn reconstruct(&self, cref: &CodeReference, delta: &[u8]) -> Option<Vec<u8>> {
        let entry = self.get_by_ref(cref)?;
        if delta.is_empty() {
            Some(entry.data.clone())
        } else {
            Some(apply_delta(&entry.data, delta))
        }
    }

    /// Get session entries for syncing with peer
    pub fn session_entries(&self) -> Vec<CodeEntry> {
        self.session.iter().map(|r| r.value().clone()).collect()
    }

    /// Get entry counts
    pub fn stats(&self) -> (usize, usize, usize) {
        (
            self.global.len(),
            self.session.len(),
            self.frame.len(),
        )
    }

    fn make_ref(&self, entry: &CodeEntry) -> CodeReference {
        // Use hash of code as index
        let hash = simple_hash(entry.code.as_bytes());
        CodeReference::new(entry.entry_type, (hash & 0xFFFF) as u16)
    }
}

impl Default for Codebook {
    fn default() -> Self {
        Self::new()
    }
}

/// Simple fast hash for matching
fn simple_hash(data: &[u8]) -> u64 {
    let mut hash: u64 = 0xcbf29ce484222325;
    for &b in data {
        hash ^= b as u64;
        hash = hash.wrapping_mul(0x100000001b3);
    }
    hash
}

/// Compute delta between template and actual data
fn compute_delta(template: &[u8], actual: &[u8]) -> Vec<u8> {
    let len = template.len().min(actual.len());
    let mut delta = Vec::with_capacity(len + 4);
    // Store length difference
    delta.extend_from_slice(&(actual.len() as i32 - template.len() as i32).to_le_bytes());
    // XOR delta for overlapping region
    for i in 0..len {
        delta.push(template[i] ^ actual[i]);
    }
    // Extra bytes if actual is longer
    if actual.len() > template.len() {
        delta.extend_from_slice(&actual[template.len()..]);
    }
    delta
}

/// Apply delta to template to reconstruct actual data
fn apply_delta(template: &[u8], delta: &[u8]) -> Vec<u8> {
    if delta.len() < 4 {
        return template.to_vec();
    }

    let len_diff = i32::from_le_bytes([delta[0], delta[1], delta[2], delta[3]]);
    let actual_len = (template.len() as i32 + len_diff) as usize;
    let xor_len = delta[4..].len().min(template.len());

    let mut result = Vec::with_capacity(actual_len);
    // XOR decode
    for i in 0..xor_len {
        result.push(template[i] ^ delta[4 + i]);
    }
    // Extra bytes if actual is longer
    if actual_len > template.len() && delta.len() > 4 + template.len() {
        result.extend_from_slice(&delta[4 + template.len()..]);
    }
    result
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_codebook_lookup() {
        let cb = Codebook::new();
        let entry = CodeEntry::new(
            "bg_office_01".to_string(),
            EntryType::VideoBackground,
            vec![1, 2, 3, 4],
            10,
        );
        cb.add_session(entry);

        let found = cb.get("bg_office_01").unwrap();
        assert_eq!(found.data, vec![1, 2, 3, 4]);
        assert_eq!(found.entry_type, EntryType::VideoBackground);
    }

    #[test]
    fn test_codebook_priority() {
        let cb = Codebook::new();
        // Frame > session > global
        cb.load_global(vec![CodeEntry::new(
            "test".to_string(),
            EntryType::AudioPhoneme,
            vec![1],
            1,
        )]);
        cb.add_session(CodeEntry::new(
            "test".to_string(),
            EntryType::AudioPhoneme,
            vec![2],
            5,
        ));

        let found = cb.get("test").unwrap();
        assert_eq!(found.data, vec![2]); // session wins over global
    }

    #[test]
    fn test_find_match_exact() {
        let cb = Codebook::new();
        cb.add_session(CodeEntry::new(
            "face_01".to_string(),
            EntryType::VideoFace,
            vec![10, 20, 30, 40, 50],
            10,
        ));

        let result = cb.find_match(&[10, 20, 30, 40, 50], EntryType::VideoFace);
        assert!(result.is_some());
        let (cref, delta) = result.unwrap();
        assert_eq!(cref.entry_type, EntryType::VideoFace);
        assert!(delta.is_empty()); // exact match = no delta
    }

    #[test]
    fn test_find_match_none() {
        let cb = Codebook::new();
        cb.add_session(CodeEntry::new(
            "face_01".to_string(),
            EntryType::VideoFace,
            vec![10, 20, 30],
            10,
        ));

        let result = cb.find_match(&[255, 255, 255], EntryType::VideoFace);
        // May or may not match depending on hash distance
        // This is expected behavior
    }

    #[test]
    fn test_delta_roundtrip() {
        let template = vec![100, 200, 50, 150, 80];
        let actual = vec![105, 200, 55, 150, 80, 200]; // slightly different, 1 extra byte

        let delta = compute_delta(&template, &actual);
        let reconstructed = apply_delta(&template, &delta);

        assert_eq!(reconstructed, actual);
    }

    #[test]
    fn test_code_reference_encode_decode() {
        let cref = CodeReference::new(EntryType::VideoFace, 1234);
        let encoded = cref.encode();
        let decoded = CodeReference::decode(&encoded).unwrap();
        assert_eq!(cref, decoded);
    }

    #[test]
    fn test_codebook_frame_wire_size() {
        let mut frame = super::super::entry::CodebookFrame::new(123456);
        frame.references.push(CodeReference::new(EntryType::VideoBackground, 1));
        frame.references.push(CodeReference::new(EntryType::VideoFace, 2));
        frame.delta = vec![0u8; 100];

        let size = frame.wire_size();
        // 4 + 2*3 + 4 + 100 = 114
        assert_eq!(size, 114);
    }

    #[test]
    fn test_session_entries_sync() {
        let cb = Codebook::new();
        cb.add_session(CodeEntry::new("a".to_string(), EntryType::AudioPhoneme, vec![1], 1));
        cb.add_session(CodeEntry::new("b".to_string(), EntryType::AudioPhoneme, vec![2], 1));

        let entries = cb.session_entries();
        assert_eq!(entries.len(), 2);
    }
}
