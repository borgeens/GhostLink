use bytes::Bytes;
use super::dictionary::Codebook;
use super::entry::{CodebookFrame, CodeReference, EntryType};

/// Codebook-aware codec: encodes raw media into codebook frames,
/// decodes codebook frames back to raw media.
pub struct CodebookCodec {
    codebook: Codebook,
}

impl CodebookCodec {
    pub fn new(codebook: Codebook) -> Self {
        Self { codebook }
    }

    /// Encode raw audio data using the codebook.
    /// Returns a CodebookFrame with references + delta.
    pub fn encode_audio(&self, pcm: &[u8], timestamp_us: u64) -> CodebookFrame {
        let mut frame = CodebookFrame::new(timestamp_us);

        // Try to match against codebook
        if let Some((cref, delta)) = self.codebook.find_match(pcm, EntryType::AudioPhoneme) {
            frame.references.push(cref);
            frame.delta = delta;
        } else if let Some((cref, delta)) = self.codebook.find_match(pcm, EntryType::AudioSilence) {
            frame.references.push(cref);
            frame.delta = delta;
        } else {
            // No match: store raw data as "delta" with empty reference
            frame.delta = pcm.to_vec();
        }

        frame
    }

    /// Encode raw video frame data using the codebook.
    pub fn encode_video(&self, frame_data: &[u8], timestamp_us: u64) -> CodebookFrame {
        let mut frame = CodebookFrame::new(timestamp_us);

        // Try background match
        if let Some((cref, delta)) = self.codebook.find_match(frame_data, EntryType::VideoBackground) {
            frame.references.push(cref);
            frame.delta = delta;
        } else if let Some((cref, delta)) = self.codebook.find_match(frame_data, EntryType::VideoFace) {
            frame.references.push(cref);
            frame.delta = delta;
        } else {
            frame.delta = frame_data.to_vec();
        }

        frame
    }

    /// Decode a CodebookFrame back to raw data.
    pub fn decode(&self, frame: &CodebookFrame) -> Option<Vec<u8>> {
        if frame.references.is_empty() {
            // No references: delta IS the raw data
            return Some(frame.delta.clone());
        }

        // Reconstruct from first reference + delta
        let cref = &frame.references[0];
        self.codebook.reconstruct(cref, &frame.delta)
    }

    /// Get the codebook reference for inspection
    pub fn codebook(&self) -> &Codebook {
        &self.codebook
    }

    /// Get compression stats
    pub fn stats(&self) -> (u64, u64) {
        let hits = self.codebook.hits.load(std::sync::atomic::Ordering::Relaxed);
        let misses = self.codebook.misses.load(std::sync::atomic::Ordering::Relaxed);
        (hits, misses)
    }

    /// Calculate compression ratio
    pub fn compression_ratio(&self) -> f64 {
        let (hits, misses) = self.stats();
        let total = hits + misses;
        if total == 0 {
            return 1.0;
        }
        hits as f64 / total as f64
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::codebook::entry::CodeEntry;

    #[test]
    fn test_encode_decode_audio_exact() {
        let cb = Codebook::new();
        cb.add_session(CodeEntry::new(
            "silence".to_string(),
            EntryType::AudioSilence,
            vec![0u8; 160], // 20ms of silence at 8kHz
            100,
        ));

        let codec = CodebookCodec::new(cb);

        // Encode silence (exact match)
        let frame = codec.encode_audio(&vec![0u8; 160], 1000);
        assert!(!frame.references.is_empty());
        assert!(frame.delta.is_empty());

        // Decode
        let decoded = codec.decode(&frame).unwrap();
        assert_eq!(decoded, vec![0u8; 160]);
    }

    #[test]
    fn test_encode_decode_no_match() {
        let cb = Codebook::new();
        let codec = CodebookCodec::new(cb);

        let raw = vec![1, 2, 3, 4, 5];
        let frame = codec.encode_audio(&raw, 1000);

        // No match → delta contains raw data
        assert!(frame.references.is_empty());
        assert_eq!(frame.delta, raw);

        // Decode returns raw data
        let decoded = codec.decode(&frame).unwrap();
        assert_eq!(decoded, raw);
    }

    #[test]
    fn test_compression_ratio() {
        let cb = Codebook::new();
        cb.add_session(CodeEntry::new(
            "test".to_string(),
            EntryType::AudioPhoneme,
            vec![1, 2, 3],
            10,
        ));

        let codec = CodebookCodec::new(cb);

        // First call: should hit (exact match)
        codec.encode_audio(&[1, 2, 3], 1000);
        let (hits1, _) = codec.stats();
        assert!(hits1 >= 1, "Expected at least 1 hit, got {}", hits1);

        // Stats should be tracking
        let total = hits1;
        assert!(total >= 1);
    }
}
