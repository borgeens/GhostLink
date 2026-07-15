use x25519_dalek::{PublicKey, StaticSecret};
use sha2::{Sha256, Digest};
use rand::rngs::OsRng;

/// X25519 Diffie-Hellman key exchange for establishing shared secrets.
///
/// Used during ConnectionToken exchange to derive per-session encryption keys.
pub struct KeyExchange;

impl KeyExchange {
    /// Generate a new keypair
    pub fn generate_keypair() -> ([u8; 32], [u8; 32]) {
        let secret = StaticSecret::random_from_rng(OsRng);
        let public = PublicKey::from(&secret);
        (secret.to_bytes(), public.to_bytes())
    }

    /// Compute shared secret from our secret key and their public key
    pub fn compute_shared_secret(secret_key: &[u8; 32], their_public: &[u8; 32]) -> [u8; 32] {
        let secret = StaticSecret::from(*secret_key);
        let public = PublicKey::from(*their_public);
        let shared = secret.diffie_hellman(&public);
        *shared.as_bytes()
    }

    /// Derive a symmetric encryption key from shared secret using HKDF-like construction
    pub fn derive_key(shared_secret: &[u8; 32], context: &[u8]) -> [u8; 32] {
        let mut hasher = Sha256::new();
        hasher.update(shared_secret);
        hasher.update(context);
        hasher.update(b"ghostlink-v1-key");
        let result = hasher.finalize();
        let mut key = [0u8; 32];
        key.copy_from_slice(&result);
        key
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_key_exchange() {
        let (alice_secret, alice_public) = KeyExchange::generate_keypair();
        let (bob_secret, bob_public) = KeyExchange::generate_keypair();

        let alice_shared = KeyExchange::compute_shared_secret(&alice_secret, &bob_public);
        let bob_shared = KeyExchange::compute_shared_secret(&bob_secret, &alice_public);

        // Both sides derive the same shared secret
        assert_eq!(alice_shared, bob_shared);
    }

    #[test]
    fn test_derive_key() {
        let (secret, public) = KeyExchange::generate_keypair();
        let shared = KeyExchange::compute_shared_secret(&secret, &public);

        let key1 = KeyExchange::derive_key(&shared, b"context1");
        let key2 = KeyExchange::derive_key(&shared, b"context2");
        let key3 = KeyExchange::derive_key(&shared, b"context1");

        // Different contexts → different keys
        assert_ne!(key1, key2);
        // Same context → same key
        assert_eq!(key1, key3);
    }
}
