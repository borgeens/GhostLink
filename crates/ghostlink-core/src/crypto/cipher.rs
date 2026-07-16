use chacha20poly1305::{
    aead::{Aead, KeyInit, OsRng},
    ChaCha20Poly1305, Nonce,
};
use thiserror::Error;

#[derive(Debug, Error)]
pub enum CipherError {
    #[error("encryption failed: {0}")]
    EncryptFailed(String),
    #[error("decryption failed: {0}")]
    DecryptFailed(String),
    #[error("invalid key length: expected 32, got {0}")]
    InvalidKeyLength(usize),
    #[error("invalid nonce length: expected 12, got {0}")]
    InvalidNonceLength(usize),
}

/// ChaCha20-Poly1305 cipher for per-packet encryption.
///
/// Each packet is independently encrypted with a unique nonce,
/// so no connection state is needed for decryption.
pub struct Cipher {
    cipher: ChaCha20Poly1305,
    key: [u8; 32],
}

impl Cipher {
    /// Create cipher from a 32-byte key
    pub fn new(key: &[u8; 32]) -> Self {
        Self {
            cipher: ChaCha20Poly1305::new(key.into()),
            key: *key,
        }
    }

    /// Get the raw key bytes
    pub fn key_bytes(&self) -> &[u8; 32] {
        &self.key
    }

    /// Create a new Cipher sharing the same key (for use in separate tasks)
    pub fn clone_shared(&self) -> Self {
        Self::new(&self.key)
    }

    /// Generate a random 32-byte key
    pub fn generate_key() -> [u8; 32] {
        use rand::RngCore;
        let mut key = [0u8; 32];
        OsRng.fill_bytes(&mut key);
        key
    }

    /// Generate a random 12-byte nonce
    pub fn generate_nonce() -> [u8; 12] {
        use rand::RngCore;
        let mut nonce = [0u8; 12];
        OsRng.fill_bytes(&mut nonce);
        nonce
    }

    /// Encrypt plaintext with a random nonce.
    /// Returns: nonce (12 bytes) || ciphertext || auth_tag (16 bytes)
    pub fn encrypt(&self, plaintext: &[u8]) -> Result<Vec<u8>, CipherError> {
        let nonce_bytes = Self::generate_nonce();
        let nonce = Nonce::from_slice(&nonce_bytes);

        let ciphertext = self
            .cipher
            .encrypt(nonce, plaintext)
            .map_err(|e| CipherError::EncryptFailed(e.to_string()))?;

        let mut result = Vec::with_capacity(12 + ciphertext.len());
        result.extend_from_slice(&nonce_bytes);
        result.extend_from_slice(&ciphertext);
        Ok(result)
    }

    /// Encrypt plaintext with a specific nonce.
    pub fn encrypt_with_nonce(
        &self,
        nonce: &[u8; 12],
        plaintext: &[u8],
    ) -> Result<Vec<u8>, CipherError> {
        let nonce = Nonce::from_slice(nonce);
        self.cipher
            .encrypt(nonce, plaintext)
            .map_err(|e| CipherError::EncryptFailed(e.to_string()))
    }

    /// Decrypt data produced by `encrypt`.
    /// Input: nonce (12 bytes) || ciphertext || auth_tag (16 bytes)
    pub fn decrypt(&self, data: &[u8]) -> Result<Vec<u8>, CipherError> {
        if data.len() < 12 {
            return Err(CipherError::InvalidNonceLength(data.len()));
        }

        let (nonce_bytes, ciphertext) = data.split_at(12);
        let nonce = Nonce::from_slice(nonce_bytes);

        self.cipher
            .decrypt(nonce, ciphertext)
            .map_err(|e| CipherError::DecryptFailed(e.to_string()))
    }

    /// Decrypt with a specific nonce
    pub fn decrypt_with_nonce(
        &self,
        nonce: &[u8; 12],
        ciphertext: &[u8],
    ) -> Result<Vec<u8>, CipherError> {
        let nonce = Nonce::from_slice(nonce);
        self.cipher
            .decrypt(nonce, ciphertext)
            .map_err(|e| CipherError::DecryptFailed(e.to_string()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_encrypt_decrypt_roundtrip() {
        let key = Cipher::generate_key();
        let cipher = Cipher::new(&key);

        let plaintext = b"hello ghostlink - secret message";
        let encrypted = cipher.encrypt(plaintext).unwrap();
        let decrypted = cipher.decrypt(&encrypted).unwrap();

        assert_eq!(plaintext.as_slice(), decrypted.as_slice());
    }

    #[test]
    fn test_different_nonces() {
        let key = Cipher::generate_key();
        let cipher = Cipher::new(&key);

        let plaintext = b"same message";
        let enc1 = cipher.encrypt(plaintext).unwrap();
        let enc2 = cipher.encrypt(plaintext).unwrap();

        // Different nonces → different ciphertext
        assert_ne!(enc1, enc2);

        // Both decrypt correctly
        assert_eq!(cipher.decrypt(&enc1).unwrap(), plaintext);
        assert_eq!(cipher.decrypt(&enc2).unwrap(), plaintext);
    }

    #[test]
    fn test_wrong_key_fails() {
        let key1 = Cipher::generate_key();
        let key2 = Cipher::generate_key();
        let cipher1 = Cipher::new(&key1);
        let cipher2 = Cipher::new(&key2);

        let encrypted = cipher1.encrypt(b"secret").unwrap();
        assert!(cipher2.decrypt(&encrypted).is_err());
    }

    #[test]
    fn test_tampered_ciphertext_fails() {
        let key = Cipher::generate_key();
        let cipher = Cipher::new(&key);

        let mut encrypted = cipher.encrypt(b"secret").unwrap();
        // Tamper with ciphertext
        if encrypted.len() > 15 {
            encrypted[15] ^= 0xFF;
        }
        assert!(cipher.decrypt(&encrypted).is_err());
    }
}
