use ed25519_dalek::{Signer, SigningKey, Verifier, VerifyingKey};
use rand::rngs::OsRng;
use thiserror::Error;

#[derive(Debug, Error)]
pub enum SignatureError {
    #[error("invalid key length")]
    InvalidKeyLength,
    #[error("signature verification failed")]
    VerificationFailed,
    #[error("signing failed: {0}")]
    SigningFailed(String),
}

/// Ed25519 signature bytes
#[derive(Debug, Clone)]
pub struct Signature {
    pub bytes: [u8; 64],
}

/// Ed25519 signing operations
pub struct SignerKeypair {
    signing_key: SigningKey,
}

impl SignerKeypair {
    /// Generate a new signing keypair
    pub fn generate() -> Self {
        use rand::RngCore;
        let mut secret = [0u8; 32];
        OsRng.fill_bytes(&mut secret);
        let signing_key = SigningKey::from_bytes(&secret);
        Self { signing_key }
    }

    /// Create from raw secret key bytes
    pub fn from_secret_key(secret: &[u8; 32]) -> Result<Self, SignatureError> {
        let signing_key = SigningKey::from_bytes(secret);
        Ok(Self { signing_key })
    }

    /// Get the verifying (public) key bytes
    pub fn verifying_key_bytes(&self) -> [u8; 32] {
        self.signing_key.verifying_key().to_bytes()
    }

    /// Get the secret key bytes
    pub fn secret_key_bytes(&self) -> [u8; 32] {
        self.signing_key.to_bytes()
    }

    /// Sign a message
    pub fn sign(&self, message: &[u8]) -> Signature {
        let sig = self.signing_key.sign(message);
        Signature { bytes: sig.to_bytes() }
    }

    /// Verify a signature
    pub fn verify(
        public_key: &[u8; 32],
        message: &[u8],
        signature: &Signature,
    ) -> Result<(), SignatureError> {
        let verifying_key =
            VerifyingKey::from_bytes(public_key).map_err(|_| SignatureError::InvalidKeyLength)?;
        let sig = ed25519_dalek::Signature::from_bytes(&signature.bytes);
        verifying_key
            .verify(message, &sig)
            .map_err(|_| SignatureError::VerificationFailed)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_sign_verify() {
        let kp = SignerKeypair::generate();
        let message = b"connection token data";

        let sig = kp.sign(message);
        let pub_key = kp.verifying_key_bytes();

        assert!(SignerKeypair::verify(&pub_key, message, &sig).is_ok());
    }

    #[test]
    fn test_wrong_message_fails() {
        let kp = SignerKeypair::generate();
        let sig = kp.sign(b"message A");
        let pub_key = kp.verifying_key_bytes();

        assert!(SignerKeypair::verify(&pub_key, b"message B", &sig).is_err());
    }
}
