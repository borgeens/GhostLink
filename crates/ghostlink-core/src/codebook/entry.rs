use serde::{Deserialize, Serialize};

/// Type of codebook entry
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum EntryType {
    /// Audio phoneme fragment
    AudioPhoneme,
    /// Audio noise pattern (keyboard, ambient)
    AudioNoise,
    /// Audio silence template
    AudioSilence,
    /// Video background template
    VideoBackground,
    /// Video face template
    VideoFace,
    /// Video expression template
    VideoExpression,
    /// Video motion pattern
    VideoMotion,
    /// Generic data pattern
    DataPattern,
}

/// A single entry in the codebook.
///
/// Each entry maps a short code (like "bc213") to a piece of data
/// (like a audio/video template or pattern).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CodeEntry {
    /// Short reference code (e.g., "bg03", "face07", "expr_smile")
    pub code: String,
    /// Type of entry
    pub entry_type: EntryType,
    /// The actual data (template bytes, feature vector, etc.)
    pub data: Vec<u8>,
    /// Priority/usage frequency (higher = more commonly used)
    pub priority: u32,
    /// Size of the entry in bytes
    pub size: usize,
}

impl CodeEntry {
    pub fn new(code: String, entry_type: EntryType, data: Vec<u8>, priority: u32) -> Self {
        let size = data.len();
        Self {
            code,
            entry_type,
            data,
            priority,
            size,
        }
    }

    /// Create a code entry from a code string
    pub fn from_code(code: &str, entry_type: EntryType, data: Vec<u8>) -> Self {
        Self::new(code.to_string(), entry_type, data, 1)
    }
}

/// Compact reference to a codebook entry (for wire format)
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct CodeReference {
    /// Entry type (1 byte)
    pub entry_type: EntryType,
    /// Index within the type category (2 bytes)
    pub index: u16,
}

impl CodeReference {
    pub fn new(entry_type: EntryType, index: u16) -> Self {
        Self { entry_type, index }
    }

    /// Encode to compact bytes (3 bytes total)
    pub fn encode(&self) -> [u8; 3] {
        let type_byte = self.entry_type as u8;
        let index_bytes = self.index.to_le_bytes();
        [type_byte, index_bytes[0], index_bytes[1]]
    }

    /// Decode from compact bytes
    pub fn decode(data: &[u8; 3]) -> Option<Self> {
        let entry_type = match data[0] {
            0 => EntryType::AudioPhoneme,
            1 => EntryType::AudioNoise,
            2 => EntryType::AudioSilence,
            3 => EntryType::VideoBackground,
            4 => EntryType::VideoFace,
            5 => EntryType::VideoExpression,
            6 => EntryType::VideoMotion,
            7 => EntryType::DataPattern,
            _ => return None,
        };
        let index = u16::from_le_bytes([data[1], data[2]]);
        Some(Self { entry_type, index })
    }
}

/// A codebook frame: references + delta data
///
/// Instead of sending raw pixels/audio, send:
/// - Which codebook entries to use (references)
/// - The difference from those entries (delta)
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CodebookFrame {
    /// Which codebook entries this frame references
    pub references: Vec<CodeReference>,
    /// Delta data (difference from the referenced templates)
    pub delta: Vec<u8>,
    /// Frame timestamp
    pub timestamp_us: u64,
}

impl CodebookFrame {
    pub fn new(timestamp_us: u64) -> Self {
        Self {
            references: Vec::new(),
            delta: Vec::new(),
            timestamp_us,
        }
    }

    /// Total wire size of this frame
    pub fn wire_size(&self) -> usize {
        // 4 bytes: ref count
        // 3 bytes per reference
        // 4 bytes: delta length
        // delta data
        4 + self.references.len() * 3 + 4 + self.delta.len()
    }
}
