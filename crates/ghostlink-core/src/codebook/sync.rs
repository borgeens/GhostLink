use bytes::{Buf, BufMut, Bytes, BytesMut};
use super::entry::{CodeEntry, EntryType};
use super::dictionary::Codebook;

/// Codebook synchronization protocol.
///
/// When two peers start a call, they need to sync their session dictionaries.
/// This module handles the sync protocol.
pub struct CodebookSync;

impl CodebookSync {
    /// Serialize session entries for sending to peer
    pub fn serialize_entries(entries: &[CodeEntry]) -> Bytes {
        let mut buf = BytesMut::new();

        // Entry count
        buf.put_u32(entries.len() as u32);

        for entry in entries {
            // Entry type (1 byte)
            buf.put_u8(entry.entry_type as u8);

            // Code length + code
            let code_bytes = entry.code.as_bytes();
            buf.put_u16(code_bytes.len() as u16);
            buf.put_slice(code_bytes);

            // Data length + data
            buf.put_u32(entry.data.len() as u32);
            buf.put_slice(&entry.data);

            // Priority
            buf.put_u32(entry.priority);
        }

        buf.freeze()
    }

    /// Deserialize entries received from peer
    pub fn deserialize_entries(data: &[u8]) -> Option<Vec<CodeEntry>> {
        let mut cursor = &data[..];

        if cursor.remaining() < 4 {
            return None;
        }
        let count = cursor.get_u32() as usize;

        let mut entries = Vec::with_capacity(count);

        for _ in 0..count {
            if cursor.remaining() < 1 {
                return None;
            }
            let type_byte = cursor.get_u8();
            let entry_type = match type_byte {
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

            if cursor.remaining() < 2 {
                return None;
            }
            let code_len = cursor.get_u16() as usize;
            if cursor.remaining() < code_len {
                return None;
            }
            let code = String::from_utf8(cursor[..code_len].to_vec()).ok()?;
            cursor.advance(code_len);

            if cursor.remaining() < 4 {
                return None;
            }
            let data_len = cursor.get_u32() as usize;
            if cursor.remaining() < data_len {
                return None;
            }
            let entry_data = cursor[..data_len].to_vec();
            cursor.advance(data_len);

            if cursor.remaining() < 4 {
                return None;
            }
            let priority = cursor.get_u32();

            entries.push(CodeEntry::new(code, entry_type, entry_data, priority));
        }

        Some(entries)
    }

    /// Apply received entries to local codebook
    pub fn apply_remote_entries(codebook: &Codebook, entries: Vec<CodeEntry>) {
        let count = entries.len();
        for entry in entries {
            codebook.add_session(entry);
        }
        tracing::info!("Synced {} codebook entries from peer", count);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_serialize_deserialize_roundtrip() {
        let entries = vec![
            CodeEntry::new("bg01".to_string(), EntryType::VideoBackground, vec![1, 2, 3], 10),
            CodeEntry::new("face01".to_string(), EntryType::VideoFace, vec![4, 5, 6, 7], 20),
        ];

        let serialized = CodebookSync::serialize_entries(&entries);
        let deserialized = CodebookSync::deserialize_entries(&serialized).unwrap();

        assert_eq!(deserialized.len(), 2);
        assert_eq!(deserialized[0].code, "bg01");
        assert_eq!(deserialized[0].entry_type, EntryType::VideoBackground);
        assert_eq!(deserialized[0].data, vec![1, 2, 3]);
        assert_eq!(deserialized[0].priority, 10);
        assert_eq!(deserialized[1].code, "face01");
        assert_eq!(deserialized[1].data, vec![4, 5, 6, 7]);
    }

    #[test]
    fn test_empty_entries() {
        let entries = vec![];
        let serialized = CodebookSync::serialize_entries(&entries);
        let deserialized = CodebookSync::deserialize_entries(&serialized).unwrap();
        assert!(deserialized.is_empty());
    }

    #[test]
    fn test_apply_remote() {
        let codebook = Codebook::new();
        let entries = vec![
            CodeEntry::new("remote_bg".to_string(), EntryType::VideoBackground, vec![10, 20], 5),
        ];
        CodebookSync::apply_remote_entries(&codebook, entries);

        let found = codebook.get("remote_bg").unwrap();
        assert_eq!(found.data, vec![10, 20]);
    }
}
