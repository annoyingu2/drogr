// ─────────────────────────────────────────────────────────────────────────────
// AES-256-GCM Authenticated Encryption — via aes-gcm crate
//
// Provides encrypt/decrypt with constant-time tag verification via the
// `subtle` crate (used internally by `aes-gcm`). Hardware AES-NI
// acceleration is used when available.
// ─────────────────────────────────────────────────────────────────────────────

use aes_gcm::{
    aead::{Aead, KeyInit},
    Aes256Gcm, Key, Nonce,
};
use anyhow::Result;

/// Encrypt plaintext with AES-256-GCM.
///
/// # Arguments
/// * `key` – 32-byte encryption key.
/// * `plaintext` – Data to encrypt.
/// * `aad` – Additional authenticated data (authenticated but not encrypted).
///
/// # Returns
/// Packed bytes: `[12-byte nonce | ciphertext | 16-byte tag]`
pub fn encrypt(
    key: Vec<u8>,
    plaintext: Vec<u8>,
    aad: Vec<u8>,
) -> Result<Vec<u8>> {
    if key.len() != 32 {
        anyhow::bail!("AES-256-GCM key must be 32 bytes, got {}", key.len());
    }

    let cipher_key = Key::<Aes256Gcm>::from_slice(&key);
    let cipher = Aes256Gcm::new(cipher_key);

    // Generate a random 96-bit nonce.
    let nonce_bytes: [u8; 12] = rand::random();
    let nonce = Nonce::from_slice(&nonce_bytes);

    // Encrypt with AAD.
    let ciphertext = if aad.is_empty() {
        cipher
            .encrypt(nonce, plaintext.as_ref())
            .map_err(|e| anyhow::anyhow!("AES-GCM encryption failed: {}", e))?
    } else {
        use aes_gcm::aead::Payload;
        cipher
            .encrypt(
                nonce,
                Payload {
                    msg: &plaintext,
                    aad: &aad,
                },
            )
            .map_err(|e| anyhow::anyhow!("AES-GCM encryption failed: {}", e))?
    };

    // Pack: nonce || ciphertext_with_tag
    let mut result = Vec::with_capacity(12 + ciphertext.len());
    result.extend_from_slice(&nonce_bytes);
    result.extend_from_slice(&ciphertext);

    Ok(result)
}

/// Decrypt AES-256-GCM ciphertext.
///
/// # Arguments
/// * `key` – 32-byte encryption key.
/// * `packed` – Packed bytes from `encrypt`: `[12-byte nonce | ciphertext | 16-byte tag]`
/// * `aad` – Additional authenticated data (must match what was used during encryption).
///
/// # Returns
/// The decrypted plaintext.
pub fn decrypt(
    key: Vec<u8>,
    packed: Vec<u8>,
    aad: Vec<u8>,
) -> Result<Vec<u8>> {
    if key.len() != 32 {
        anyhow::bail!("AES-256-GCM key must be 32 bytes, got {}", key.len());
    }
    if packed.len() < 12 + 16 {
        anyhow::bail!(
            "Ciphertext too short (need at least 28 bytes for nonce+tag, got {})",
            packed.len()
        );
    }

    let cipher_key = Key::<Aes256Gcm>::from_slice(&key);
    let cipher = Aes256Gcm::new(cipher_key);

    let nonce = Nonce::from_slice(&packed[..12]);
    let ciphertext_with_tag = &packed[12..];

    let plaintext = if aad.is_empty() {
        cipher
            .decrypt(nonce, ciphertext_with_tag)
            .map_err(|e| anyhow::anyhow!("AES-GCM decryption failed (bad key or tampered): {}", e))?
    } else {
        use aes_gcm::aead::Payload;
        cipher
            .decrypt(
                nonce,
                Payload {
                    msg: ciphertext_with_tag,
                    aad: &aad,
                },
            )
            .map_err(|e| anyhow::anyhow!("AES-GCM decryption failed (bad key or tampered): {}", e))?
    };

    Ok(plaintext)
}

/// Generate a random 32-byte AES-256 key using OS CSPRNG.
pub fn generate_key() -> Vec<u8> {
    let bytes: [u8; 32] = rand::random();
    bytes.to_vec()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn encrypt_decrypt_roundtrip() {
        let key = generate_key();
        let plaintext = b"Hello, DROGR!".to_vec();
        let aad = b"header-data".to_vec();

        let packed = encrypt(key.clone(), plaintext.clone(), aad.clone()).unwrap();
        let decrypted = decrypt(key, packed, aad).unwrap();

        assert_eq!(decrypted, plaintext);
    }

    #[test]
    fn tampered_ciphertext_fails() {
        let key = generate_key();
        let plaintext = b"secret message".to_vec();

        let mut packed = encrypt(key.clone(), plaintext, vec![]).unwrap();

        // Flip a bit in the ciphertext.
        let last = packed.len() - 1;
        packed[last] ^= 1;

        let result = decrypt(key, packed, vec![]);
        assert!(result.is_err());
    }

    #[test]
    fn wrong_key_fails() {
        let key1 = generate_key();
        let key2 = generate_key();
        let plaintext = b"secret".to_vec();

        let packed = encrypt(key1, plaintext, vec![]).unwrap();
        let result = decrypt(key2, packed, vec![]);
        assert!(result.is_err());
    }

    #[test]
    fn wrong_aad_fails() {
        let key = generate_key();
        let plaintext = b"data".to_vec();

        let packed = encrypt(key.clone(), plaintext, b"aad1".to_vec()).unwrap();
        let result = decrypt(key, packed, b"aad2".to_vec());
        assert!(result.is_err());
    }

    #[test]
    fn empty_plaintext_works() {
        let key = generate_key();
        let packed = encrypt(key.clone(), vec![], vec![]).unwrap();
        let decrypted = decrypt(key, packed, vec![]).unwrap();
        assert!(decrypted.is_empty());
    }
}
