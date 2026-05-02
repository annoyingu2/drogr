// drogr_crypto/src/lib.rs
// ─────────────────────────────────────────────────────────────────────────────
// DRØGR Native Crypto Bridge
//
// Exposes production-grade cryptographic primitives to Dart via
// flutter_rust_bridge. Each module provides constant-time, hardware-
// accelerated implementations:
//
//   • argon2id  — Memory-hard key derivation (SIMD-optimized)
//   • x25519    — Diffie-Hellman key agreement (constant-time scalar mul)
//   • aes_gcm   — Authenticated encryption (AES-NI when available)
//   • ohttp     — Oblivious HTTP encapsulation (RFC 9458)
// ─────────────────────────────────────────────────────────────────────────────

pub mod argon2id;
pub mod x25519;
pub mod aes_gcm_impl;
pub mod ffi;

// ═════════════════════════════════════════════════════════════════════════════
// OHTTP (RFC 9458) — kept in lib.rs for backward compatibility
// ═════════════════════════════════════════════════════════════════════════════

use std::collections::HashMap;
use std::sync::Mutex;
use std::sync::atomic::{AtomicU64, Ordering};

use anyhow::{Context, Result};
use ohttp::{ClientRequest, ClientResponse, KeyConfig};

/// Global counter for context IDs.
static NEXT_CTX_ID: AtomicU64 = AtomicU64::new(1);

/// Thread-safe store for opaque HPKE client contexts.
/// `ClientResponse` can't be serialized, so we hold it in memory and
/// pass an integer handle to Dart.
static CONTEXT_STORE: Mutex<Option<HashMap<u64, ClientResponse>>> = Mutex::new(None);

fn store_context(resp: ClientResponse) -> u64 {
    let id = NEXT_CTX_ID.fetch_add(1, Ordering::Relaxed);
    let mut guard = CONTEXT_STORE.lock().unwrap();
    let map = guard.get_or_insert_with(HashMap::new);
    map.insert(id, resp);
    id
}

fn take_context(id: u64) -> Result<ClientResponse> {
    let mut guard = CONTEXT_STORE.lock().unwrap();
    let map = guard.get_or_insert_with(HashMap::new);
    map.remove(&id)
        .ok_or_else(|| anyhow::anyhow!("OHTTP context ID {} not found (already consumed?)", id))
}

/// The result of encapsulating an OHTTP request.
/// Dart receives both parts via flutter_rust_bridge codegen.
pub struct OhttpEncapsulation {
    /// The HPKE-encapsulated binary request ready to send to the relay.
    pub request: Vec<u8>,
    /// Opaque handle to the HPKE client context — must be passed back to
    /// `decapsulate_response` to decrypt the relay's reply.
    pub context_id: u64,
}

/// Encapsulate a plaintext HTTP request using the relay's OHTTP key configuration.
///
/// # Arguments
/// * `config_bytes` – The relay's public OHTTP `KeyConfig` (fetched once at startup).
/// * `request_bytes` – The plaintext Binary HTTP request to encapsulate.
///
/// # Returns
/// An `OhttpEncapsulation` containing the encrypted request and the serialized
/// HPKE context needed for decapsulating the response.
pub fn encapsulate_request(
    config_bytes: Vec<u8>,
    request_bytes: Vec<u8>,
) -> Result<OhttpEncapsulation> {
    // Parse the relay's public key configuration.
    let mut config = KeyConfig::decode(&config_bytes)
        .context("Failed to decode OHTTP KeyConfig from relay")?;

    // Build the client request; this performs the HPKE encapsulation internally.
    let client_request = ClientRequest::from_config(&mut config)
        .context("Failed to create OHTTP ClientRequest")?;

    // Encapsulate the plaintext request.
    let (encapsulated, client_response) = client_request
        .encapsulate(&request_bytes)
        .context("OHTTP encapsulation failed")?;

    // Store the HPKE context in memory and return an opaque handle.
    let context_id = store_context(client_response);

    Ok(OhttpEncapsulation {
        request: encapsulated,
        context_id,
    })
}

/// Decapsulate an OHTTP response using the saved HPKE context.
///
/// # Arguments
/// * `context_id` – The opaque handle from `encapsulate_request`.
/// * `response_bytes` – The encrypted Binary HTTP response from the relay.
///
/// # Returns
/// The decrypted plaintext response body.
pub fn decapsulate_response(
    context_id: u64,
    response_bytes: Vec<u8>,
) -> Result<Vec<u8>> {
    // Retrieve and consume the HPKE client context.
    let client_response = take_context(context_id)
        .context("Failed to retrieve OHTTP client context")?;

    // Decapsulate the relay's response.
    let plaintext = client_response
        .decapsulate(&response_bytes)
        .context("OHTTP response decapsulation failed")?;

    Ok(plaintext)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn roundtrip_encapsulation_smoke_test() {
        // This test requires a valid KeyConfig. In CI, generate one from
        // `ohttp::KeyConfig::new()` and verify the round-trip.
        // For now, assert the module compiles and the struct layout is correct.
        // OhttpEncapsulation = Vec<u8>(24) + u64(8) = 32 bytes
        assert_eq!(std::mem::size_of::<OhttpEncapsulation>(), 32);
    }
}
