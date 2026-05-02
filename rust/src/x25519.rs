// ─────────────────────────────────────────────────────────────────────────────
// X25519 Diffie-Hellman — Constant-Time via x25519-dalek
//
// Provides key pair generation and shared secret computation for the
// Double Ratchet protocol. Uses the `x25519-dalek` crate which guarantees
// constant-time scalar multiplication (immune to timing side-channels).
// ─────────────────────────────────────────────────────────────────────────────

use x25519_dalek::{PublicKey, StaticSecret};
use rand::rngs::OsRng;
use anyhow::Result;

/// A serialized X25519 key pair (private + public).
pub struct X25519KeyPair {
    /// 32-byte private key (clamped scalar).
    pub private_key: Vec<u8>,
    /// 32-byte public key (point on Curve25519).
    pub public_key: Vec<u8>,
}

/// Generate a new random X25519 key pair.
///
/// Uses OS-level CSPRNG (e.g., `/dev/urandom` on Linux, `BCryptGenRandom`
/// on Windows).
pub fn generate_keypair() -> X25519KeyPair {
    let secret = StaticSecret::random_from_rng(OsRng);
    let public = PublicKey::from(&secret);

    X25519KeyPair {
        private_key: secret.to_bytes().to_vec(),
        public_key: public.to_bytes().to_vec(),
    }
}

/// Generate a key pair from a seed (deterministic).
///
/// Used when deriving identity keys from Argon2id output.
/// The 32-byte seed is used directly as the private key (after clamping).
pub fn keypair_from_seed(seed: Vec<u8>) -> Result<X25519KeyPair> {
    if seed.len() != 32 {
        anyhow::bail!("X25519 seed must be exactly 32 bytes, got {}", seed.len());
    }

    let mut key_bytes = [0u8; 32];
    key_bytes.copy_from_slice(&seed);

    let secret = StaticSecret::from(key_bytes);
    let public = PublicKey::from(&secret);

    // Zero the local copy
    key_bytes.fill(0);

    Ok(X25519KeyPair {
        private_key: secret.to_bytes().to_vec(),
        public_key: public.to_bytes().to_vec(),
    })
}

/// Compute the X25519 shared secret.
///
/// # Arguments
/// * `private_key` – Our 32-byte private key.
/// * `peer_public_key` – The peer's 32-byte public key.
///
/// # Returns
/// 32-byte shared secret.
pub fn compute_shared_secret(
    private_key: Vec<u8>,
    peer_public_key: Vec<u8>,
) -> Result<Vec<u8>> {
    if private_key.len() != 32 {
        anyhow::bail!("Private key must be 32 bytes");
    }
    if peer_public_key.len() != 32 {
        anyhow::bail!("Public key must be 32 bytes");
    }

    let mut priv_bytes = [0u8; 32];
    priv_bytes.copy_from_slice(&private_key);
    let secret = StaticSecret::from(priv_bytes);

    let mut pub_bytes = [0u8; 32];
    pub_bytes.copy_from_slice(&peer_public_key);
    let peer_public = PublicKey::from(pub_bytes);

    let shared = secret.diffie_hellman(&peer_public);

    // Zero local copies
    priv_bytes.fill(0);
    pub_bytes.fill(0);

    Ok(shared.to_bytes().to_vec())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn keypair_roundtrip() {
        let kp = generate_keypair();
        assert_eq!(kp.private_key.len(), 32);
        assert_eq!(kp.public_key.len(), 32);
    }

    #[test]
    fn shared_secret_agreement() {
        let alice = generate_keypair();
        let bob = generate_keypair();

        let alice_shared = compute_shared_secret(
            alice.private_key.clone(),
            bob.public_key.clone(),
        ).unwrap();

        let bob_shared = compute_shared_secret(
            bob.private_key.clone(),
            alice.public_key.clone(),
        ).unwrap();

        assert_eq!(alice_shared, bob_shared);
        assert_eq!(alice_shared.len(), 32);
    }

    #[test]
    fn deterministic_from_seed() {
        let seed = vec![42u8; 32];
        let kp1 = keypair_from_seed(seed.clone()).unwrap();
        let kp2 = keypair_from_seed(seed).unwrap();

        assert_eq!(kp1.private_key, kp2.private_key);
        assert_eq!(kp1.public_key, kp2.public_key);
    }
}
