use std::sync::Arc;
use std::time::Duration;
use bytes::{Buf, BufMut, BytesMut};
use tokio::sync::{mpsc, RwLock};

use crate::codebook::{Codebook, CodebookCodec, CodebookSync, CodeEntry};
use crate::codebook::entry::CodebookFrame;
use crate::congestion::BbrCongestionControl;
use crate::crypto::{Cipher, TimestampKey};
use crate::duplex::{DuplexTransport, ChannelType};
use crate::transport::Transport;

/// Media pipeline: integrates codebook, duplex, BBR, and timestamp encryption
/// into a single cohesive system for real-time audio/video transmission.
///
/// Data flow:
///   Capture → Codebook Encode → Encrypt → BBR Pace → Duplex Send
///   Duplex Recv → Decrypt → Codebook Decode → Render
pub struct MediaPipeline {
    /// Shared codebook for compression
    codebook_codec: CodebookCodec,
    /// Duplex transport for independent channels
    duplex: DuplexTransport,
    /// BBR congestion control
    bbr: Arc<RwLock<BbrCongestionControl>>,
    /// Timestamp-based dynamic encryption
    timestamp_key: TimestampKey,
    /// Media data callback
    media_tx: mpsc::UnboundedSender<MediaFrame>,
    /// Stats
    stats: Arc<RwLock<PipelineStats>>,
}

/// A decoded media frame
#[derive(Debug, Clone)]
pub struct MediaFrame {
    pub frame_type: FrameType,
    pub data: Vec<u8>,
    pub timestamp_us: u64,
}

#[derive(Debug, Clone, Copy, PartialEq)]
pub enum FrameType {
    Audio,
    Video,
}

/// Pipeline statistics
#[derive(Debug, Clone, Default)]
pub struct PipelineStats {
    pub frames_sent: u64,
    pub frames_received: u64,
    pub bytes_sent: u64,
    pub bytes_received: u64,
    pub codebook_hits: u64,
    pub codebook_misses: u64,
    pub avg_frame_size: f64,
    pub current_bandwidth: u64,
    pub current_cwnd: u64,
}

impl MediaPipeline {
    /// Create a new media pipeline
    pub fn new(
        base_key: [u8; 32],
        duplex: DuplexTransport,
    ) -> (Self, mpsc::UnboundedReceiver<MediaFrame>) {
        let (media_tx, media_rx) = mpsc::unbounded_channel();
        let codebook = Codebook::new();
        let codebook_codec = CodebookCodec::new(codebook);
        let timestamp_key = TimestampKey::new(base_key);

        let pipeline = Self {
            codebook_codec,
            duplex,
            bbr: Arc::new(RwLock::new(BbrCongestionControl::new())),
            timestamp_key,
            media_tx,
            stats: Arc::new(RwLock::new(PipelineStats::default())),
        };

        (pipeline, media_rx)
    }

    /// Load shared codebook entries (called at startup)
    pub fn load_codebook(&self, entries: Vec<CodeEntry>) {
        self.codebook_codec.codebook().load_global(entries);
    }

    /// Sync session codebook with peer
    pub fn sync_codebook(&self, remote_entries: Vec<CodeEntry>) {
        CodebookSync::apply_remote_entries(self.codebook_codec.codebook(), remote_entries);
    }

    /// Get local session codebook entries for syncing
    pub fn local_codebook_entries(&self) -> Vec<CodeEntry> {
        self.codebook_codec.codebook().session_entries()
    }

    /// Encode and send an audio frame
    pub async fn send_audio(&self, pcm: &[u8], timestamp_us: u64) -> Result<(), String> {
        // 1. Codebook encode
        let frame = self.codebook_codec.encode_audio(pcm, timestamp_us);

        // 2. Serialize frame
        let serialized = serialize_codebook_frame(&frame);

        // 3. Encrypt with timestamp key
        let key = self.timestamp_key.current_key();
        let cipher = Cipher::new(&key);
        let encrypted = cipher.encrypt(&serialized).map_err(|e| e.to_string())?;

        // 4. BBR pacing check
        let bbr = self.bbr.read().await;
        let _pacing_rate = bbr.pacing_rate();
        drop(bbr);

        // 5. Send via duplex audio channel
        self.duplex.send_audio(&encrypted).await.map_err(|e| e.to_string())?;

        // 6. Update stats
        let mut stats = self.stats.write().await;
        stats.frames_sent += 1;
        stats.bytes_sent += encrypted.len() as u64;

        Ok(())
    }

    /// Encode and send a video frame
    pub async fn send_video(&self, frame_data: &[u8], timestamp_us: u64) -> Result<(), String> {
        // 1. Codebook encode
        let frame = self.codebook_codec.encode_video(frame_data, timestamp_us);

        // 2. Serialize frame
        let serialized = serialize_codebook_frame(&frame);

        // 3. Encrypt with timestamp key
        let key = self.timestamp_key.current_key();
        let cipher = Cipher::new(&key);
        let encrypted = cipher.encrypt(&serialized).map_err(|e| e.to_string())?;

        // 4. Send via duplex video channel
        self.duplex.send_video(&encrypted).await.map_err(|e| e.to_string())?;

        // 5. Update stats
        let mut stats = self.stats.write().await;
        stats.frames_sent += 1;
        stats.bytes_sent += encrypted.len() as u64;

        Ok(())
    }

    /// Process a received encrypted frame
    pub async fn on_receive(&self, channel_type: ChannelType, encrypted: &[u8]) -> Result<(), String> {
        // 1. Decrypt with timestamp key (tries multiple time windows)
        let result = self.timestamp_key.try_decrypt(encrypted, |key, ct| {
            let cipher = Cipher::new(key);
            cipher.decrypt(ct).ok()
        });

        let (_window, decrypted) = match result {
            Some(r) => r,
            None => return Err("Failed to decrypt with any time window".to_string()),
        };

        // 2. Deserialize codebook frame
        let frame = match deserialize_codebook_frame(&decrypted) {
            Some(f) => f,
            None => return Err("Failed to deserialize codebook frame".to_string()),
        };

        // 3. Codebook decode
        let raw_data = match self.codebook_codec.decode(&frame) {
            Some(d) => d,
            None => return Err("Failed to decode codebook frame".to_string()),
        };

        // 4. Deliver to application
        let media_frame = MediaFrame {
            frame_type: match channel_type {
                ChannelType::Audio => FrameType::Audio,
                ChannelType::Video => FrameType::Video,
                _ => FrameType::Audio,
            },
            data: raw_data,
            timestamp_us: frame.timestamp_us,
        };

        let _ = self.media_tx.send(media_frame);

        // 5. Update stats
        let mut stats = self.stats.write().await;
        stats.frames_received += 1;
        stats.bytes_received += encrypted.len() as u64;

        Ok(())
    }

    /// Record an ACK for BBR (call when packet delivery is confirmed)
    pub async fn on_ack(&self, bytes: usize, rtt: Duration) {
        let mut bbr = self.bbr.write().await;
        bbr.on_ack(bytes, rtt);

        let mut stats = self.stats.write().await;
        stats.current_bandwidth = bbr.bandwidth();
        stats.current_cwnd = bbr.cwnd();
    }

    /// Record packet loss for BBR
    pub async fn on_loss(&self) {
        let mut bbr = self.bbr.write().await;
        bbr.on_loss();
    }

    /// Get pipeline stats
    pub async fn stats(&self) -> PipelineStats {
        let stats = self.stats.read().await;
        stats.clone()
    }

    /// Start receiving loops on all duplex channels
    pub async fn start_recv_loops(&self) {
        self.duplex.start_recv_loops().await;
    }

    /// Close the pipeline
    pub async fn close(&self) {
        self.duplex.close().await;
    }
}

/// Serialize a CodebookFrame to bytes
fn serialize_codebook_frame(frame: &CodebookFrame) -> Vec<u8> {
    let mut buf = BytesMut::new();

    // Timestamp (8 bytes)
    buf.put_u64(frame.timestamp_us);

    // Reference count (2 bytes)
    buf.put_u16(frame.references.len() as u16);

    // References (3 bytes each)
    for cref in &frame.references {
        let encoded = cref.encode();
        buf.put_slice(&encoded);
    }

    // Delta length (4 bytes)
    buf.put_u32(frame.delta.len() as u32);

    // Delta data
    buf.put_slice(&frame.delta);

    buf.to_vec()
}

/// Deserialize a CodebookFrame from bytes
fn deserialize_codebook_frame(data: &[u8]) -> Option<CodebookFrame> {
    if data.len() < 14 {
        return None;
    }

    let mut cursor = &data[..];

    let timestamp_us = cursor.get_u64();
    let ref_count = cursor.get_u16() as usize;

    let mut references = Vec::with_capacity(ref_count);
    for _ in 0..ref_count {
        if cursor.remaining() < 3 {
            return None;
        }
        let mut ref_bytes = [0u8; 3];
        cursor.copy_to_slice(&mut ref_bytes);
        let cref = crate::codebook::entry::CodeReference::decode(&ref_bytes)?;
        references.push(cref);
    }

    if cursor.remaining() < 4 {
        return None;
    }
    let delta_len = cursor.get_u32() as usize;
    if cursor.remaining() < delta_len {
        return None;
    }
    let delta = cursor[..delta_len].to_vec();

    Some(CodebookFrame {
        references,
        delta,
        timestamp_us,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::codebook::entry::EntryType;

    #[test]
    fn test_serialize_deserialize_roundtrip() {
        let mut frame = CodebookFrame::new(123456789);
        frame.references.push(crate::codebook::entry::CodeReference::new(EntryType::VideoFace, 42));
        frame.delta = vec![1, 2, 3, 4, 5];

        let serialized = serialize_codebook_frame(&frame);
        let deserialized = deserialize_codebook_frame(&serialized).unwrap();

        assert_eq!(deserialized.timestamp_us, 123456789);
        assert_eq!(deserialized.references.len(), 1);
        assert_eq!(deserialized.references[0].entry_type, EntryType::VideoFace);
        assert_eq!(deserialized.references[0].index, 42);
        assert_eq!(deserialized.delta, vec![1, 2, 3, 4, 5]);
    }

    #[test]
    fn test_serialize_empty_frame() {
        let frame = CodebookFrame::new(0);
        let serialized = serialize_codebook_frame(&frame);
        let deserialized = deserialize_codebook_frame(&serialized).unwrap();

        assert_eq!(deserialized.timestamp_us, 0);
        assert!(deserialized.references.is_empty());
        assert!(deserialized.delta.is_empty());
    }

    #[test]
    fn test_serialize_multiple_refs() {
        let mut frame = CodebookFrame::new(999);
        frame.references.push(crate::codebook::entry::CodeReference::new(EntryType::AudioPhoneme, 1));
        frame.references.push(crate::codebook::entry::CodeReference::new(EntryType::VideoBackground, 2));
        frame.references.push(crate::codebook::entry::CodeReference::new(EntryType::AudioNoise, 3));

        let serialized = serialize_codebook_frame(&frame);
        let deserialized = deserialize_codebook_frame(&serialized).unwrap();

        assert_eq!(deserialized.references.len(), 3);
        assert_eq!(deserialized.references[0].index, 1);
        assert_eq!(deserialized.references[1].index, 2);
        assert_eq!(deserialized.references[2].index, 3);
    }
}
