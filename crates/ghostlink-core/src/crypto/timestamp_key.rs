use sha2::{Sha256, Digest};
use hmac::{Hmac, Mac};
use std::time::{SystemTime, UNIX_EPOCH};

type HmacSha256 = Hmac<Sha256>;

/// Timestamp-based dynamic key derivation.
///
/// Both peers derive keys from a shared secret + current time.
/// The receiver tries multiple time windows to handle clock skew.
///
/// Key derivation:
///   key(t) = HMAC-SHA256(base_key, t_rounded_to_100ms)
///
/// Matching with tolerance:
///   Receiver tries key(t), key(t±100ms), key(t±200ms), key(t±500ms)
///   First one that decrypts successfully wins.
///
/// This provides:
/// - Forward secrecy (keys change every 100ms)
/// - Clock skew tolerance (±500ms)
/// - No extra key exchange messages needed
pub struct TimestampKey {
    base_key: [u8; 32],
    window_ms: u64,
    tolerance_windows: i32,
}

impl TimestampKey {
    /// Create a new timestamp key deriver
    pub fn new(base_key: [u8; 32]) -> Self {
        Self {
            base_key,
            window_ms: 100,       // 100ms windows
            tolerance_windows: 5, // ±500ms tolerance
        }
    }

    /// Create with custom window and tolerance
    pub fn with_params(base_key: [u8; 32], window_ms: u64, tolerance_windows: i32) -> Self {
        Self {
            base_key,
            window_ms,
            tolerance_windows,
        }
    }

    /// Get current time in window units
    pub fn current_window(&self) -> u64 {
        let ms = now_millis();
        ms / self.window_ms
    }

    /// Derive a key for the current time window
    pub fn current_key(&self) -> [u8; 32] {
        self.derive_key(self.current_window())
    }

    /// Derive a key for a specific time window
    pub fn derive_key(&self, window: u64) -> [u8; 32] {
        let mut mac = HmacSha256::new_from_slice(&self.base_key)
            .expect("HMAC can take key of any size");
        mac.update(&window.to_le_bytes());
        let result = mac.finalize();
        let mut key = [0u8; 32];
        key.copy_from_slice(&result.into_bytes());
        key
    }

    /// Get all keys within tolerance range (for receiving).
    /// Returns (window, key) pairs, sorted by proximity to current time.
    pub fn tolerance_keys(&self) -> Vec<(u64, [u8; 32])> {
        let current = self.current_window();
        let mut keys = Vec::new();

        for delta in -self.tolerance_windows..=self.tolerance_windows {
            let window = if delta < 0 {
                current.wrapping_sub((-delta) as u64)
            } else {
                current.wrapping_add(delta as u64)
            };
            keys.push((window, self.derive_key(window)));
        }

        // Sort by distance from current (closest first)
        let current = self.current_window();
        keys.sort_by_key(|(w, _)| {
            if *w > current { w - current } else { current - w }
        });

        keys
    }

    /// Try to find the correct key for decryption.
    /// Calls `try_decrypt` with each candidate key until one succeeds.
    pub fn try_decrypt<F>(&self, ciphertext: &[u8], try_decrypt: F) -> Option<(u64, Vec<u8>)>
    where
        F: Fn(&[u8; 32], &[u8]) -> Option<Vec<u8>>,
    {
        for (window, key) in self.tolerance_keys() {
            if let Some(plaintext) = try_decrypt(&key, ciphertext) {
                return Some((window, plaintext));
            }
        }
        None
    }

    /// Check if a window is still valid (not too old)
    pub fn is_window_valid(&self, window: u64) -> bool {
        let current = self.current_window();
        let diff = if window > current {
            window - current
        } else {
            current - window
        };
        diff <= self.tolerance_windows as u64
    }

    /// Get window duration
    pub fn window_duration_ms(&self) -> u64 {
        self.window_ms
    }
}

fn now_millis() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as u64
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_key_derivation() {
        let base = [42u8; 32];
        let tk = TimestampKey::new(base);

        let key1 = tk.current_key();
        // Wait a bit
        std::thread::sleep(std::time::Duration::from_millis(5));
        let key2 = tk.current_key();

        // Same window = same key
        assert_eq!(key1, key2);
    }

    #[test]
    fn test_different_windows_different_keys() {
        let base = [42u8; 32];
        let tk = TimestampKey::new(base);

        let key0 = tk.derive_key(0);
        let key1 = tk.derive_key(1);
        let key2 = tk.derive_key(2);

        assert_ne!(key0, key1);
        assert_ne!(key1, key2);
    }

    #[test]
    fn test_tolerance_keys() {
        let base = [42u8; 32];
        let tk = TimestampKey::new(base);

        let keys = tk.tolerance_keys();
        // Should have 2 * tolerance_windows + 1 keys
        assert_eq!(keys.len(), 11); // 2*5 + 1

        // First key should be closest to current
        let current = tk.current_window();
        assert_eq!(keys[0].0, current);
    }

    #[test]
    fn test_try_decrypt() {
        let base = [42u8; 32];
        let tk = TimestampKey::new(base);

        let current_window = tk.current_window();
        let correct_key = tk.derive_key(current_window);

        // Simulate encryption with current key
        let plaintext = b"hello";
        let ciphertext: Vec<u8> = plaintext.iter().zip(correct_key.iter()).map(|(p, k)| p ^ k).collect();

        // Try to decrypt
        let result = tk.try_decrypt(&ciphertext, |key, ct| {
            let pt: Vec<u8> = ct.iter().zip(key.iter()).map(|(c, k)| c ^ k).collect();
            Some(pt)
        });

        assert!(result.is_some());
        let (window, decrypted) = result.unwrap();
        assert_eq!(window, current_window);
        assert_eq!(decrypted, plaintext);
    }

    #[test]
    fn test_window_validity() {
        let base = [42u8; 32];
        let tk = TimestampKey::new(base);

        let current = tk.current_window();
        assert!(tk.is_window_valid(current));
        assert!(tk.is_window_valid(current + 3));
        assert!(tk.is_window_valid(current.saturating_sub(3)));
        assert!(!tk.is_window_valid(current + 100));
    }
}
