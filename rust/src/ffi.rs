// ─────────────────────────────────────────────────────────────────────────────
// C-ABI FFI Exports — Direct function exports for dart:ffi
//
// These `extern "C"` functions provide a stable C ABI that Dart can call
// directly via dart:ffi, without requiring flutter_rust_bridge codegen.
//
// Memory contract:
//   • Caller passes pointers + lengths (Dart allocates via ffi.malloc).
//   • Callee returns heap-allocated DrogrBuffer or DrogrKeyPair.
//   • Caller must call drogr_free_buffer / drogr_free_keypair to release.
// ─────────────────────────────────────────────────────────────────────────────

use std::ptr;
use std::slice;

use crate::argon2id;
use crate::x25519;
use crate::aes_gcm_impl;
use crate::{encapsulate_request, decapsulate_response};

/// Heap-allocated byte buffer returned to Dart.
#[repr(C)]
pub struct DrogrBuffer {
    pub data: *mut u8,
    pub length: u64,
}

/// Heap-allocated X25519 key pair returned to Dart.
#[repr(C)]
pub struct DrogrKeyPair {
    pub private_key: *mut u8,
    pub private_key_len: u64,
    pub public_key: *mut u8,
    pub public_key_len: u64,
}

// ═════════════════════════════════════════════════════════════════════════════
// ARGON2ID
// ═════════════════════════════════════════════════════════════════════════════

/// Derive keys using Argon2id.
///
/// Returns a heap-allocated DrogrBuffer. Caller must free with `drogr_free_buffer`.
/// Returns null on error.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn drogr_argon2id_derive(
    secret: *const u8, secret_len: u64,
    salt: *const u8, salt_len: u64,
    memory_kib: u32,
    iterations: u32,
    parallelism: u32,
    output_len: u64,
) -> *mut DrogrBuffer {
    let secret_slice = unsafe { slice::from_raw_parts(secret, secret_len as usize) };
    let salt_slice = unsafe { slice::from_raw_parts(salt, salt_len as usize) };

    let result = argon2id::derive_key(
        secret_slice.to_vec(),
        salt_slice.to_vec(),
        memory_kib,
        iterations,
        parallelism,
        output_len as usize,
    );

    match result {
        Ok(data) => alloc_buffer(data),
        Err(_) => ptr::null_mut(),
    }
}

// ═════════════════════════════════════════════════════════════════════════════
// X25519
// ═════════════════════════════════════════════════════════════════════════════

/// Generate a random X25519 key pair.
#[unsafe(no_mangle)]
pub extern "C" fn drogr_x25519_generate() -> *mut DrogrKeyPair {
    let kp = x25519::generate_keypair();
    alloc_keypair(kp.private_key, kp.public_key)
}

/// Generate an X25519 key pair from a 32-byte seed.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn drogr_x25519_from_seed(
    seed: *const u8, seed_len: u64,
) -> *mut DrogrKeyPair {
    let seed_slice = unsafe { slice::from_raw_parts(seed, seed_len as usize) };

    match x25519::keypair_from_seed(seed_slice.to_vec()) {
        Ok(kp) => alloc_keypair(kp.private_key, kp.public_key),
        Err(_) => ptr::null_mut(),
    }
}

/// Compute X25519 shared secret.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn drogr_x25519_shared_secret(
    private_key: *const u8, private_key_len: u64,
    public_key: *const u8, public_key_len: u64,
) -> *mut DrogrBuffer {
    let priv_slice = unsafe { slice::from_raw_parts(private_key, private_key_len as usize) };
    let pub_slice = unsafe { slice::from_raw_parts(public_key, public_key_len as usize) };

    match x25519::compute_shared_secret(priv_slice.to_vec(), pub_slice.to_vec()) {
        Ok(data) => alloc_buffer(data),
        Err(_) => ptr::null_mut(),
    }
}

// ═════════════════════════════════════════════════════════════════════════════
// AES-256-GCM
// ═════════════════════════════════════════════════════════════════════════════

/// Encrypt with AES-256-GCM. Returns packed [nonce|ciphertext|tag].
#[unsafe(no_mangle)]
pub unsafe extern "C" fn drogr_aes_gcm_encrypt(
    key: *const u8, key_len: u64,
    plaintext: *const u8, plaintext_len: u64,
    aad: *const u8, aad_len: u64,
) -> *mut DrogrBuffer {
    let key_slice = unsafe { slice::from_raw_parts(key, key_len as usize) };
    let pt_slice = unsafe { slice::from_raw_parts(plaintext, plaintext_len as usize) };
    let aad_slice = if aad.is_null() || aad_len == 0 {
        &[]
    } else {
        unsafe { slice::from_raw_parts(aad, aad_len as usize) }
    };

    match aes_gcm_impl::encrypt(key_slice.to_vec(), pt_slice.to_vec(), aad_slice.to_vec()) {
        Ok(data) => alloc_buffer(data),
        Err(_) => ptr::null_mut(),
    }
}

/// Decrypt AES-256-GCM. Input is packed [nonce|ciphertext|tag].
#[unsafe(no_mangle)]
pub unsafe extern "C" fn drogr_aes_gcm_decrypt(
    key: *const u8, key_len: u64,
    packed: *const u8, packed_len: u64,
    aad: *const u8, aad_len: u64,
) -> *mut DrogrBuffer {
    let key_slice = unsafe { slice::from_raw_parts(key, key_len as usize) };
    let packed_slice = unsafe { slice::from_raw_parts(packed, packed_len as usize) };
    let aad_slice = if aad.is_null() || aad_len == 0 {
        &[]
    } else {
        unsafe { slice::from_raw_parts(aad, aad_len as usize) }
    };

    match aes_gcm_impl::decrypt(key_slice.to_vec(), packed_slice.to_vec(), aad_slice.to_vec()) {
        Ok(data) => alloc_buffer(data),
        Err(_) => ptr::null_mut(),
    }
}

// ═════════════════════════════════════════════════════════════════════════════
// MEMORY MANAGEMENT
// ═════════════════════════════════════════════════════════════════════════════

/// Free a DrogrBuffer allocated by Rust.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn drogr_free_buffer(buf: *mut DrogrBuffer) {
    if buf.is_null() { return; }
    let buf = unsafe { Box::from_raw(buf) };
    if !buf.data.is_null() && buf.length > 0 {
        // Zero the buffer before freeing (security hardening).
        unsafe {
            ptr::write_bytes(buf.data, 0, buf.length as usize);
            let _ = Vec::from_raw_parts(buf.data, buf.length as usize, buf.length as usize);
        }
    }
}

/// Free a DrogrKeyPair allocated by Rust.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn drogr_free_keypair(kp: *mut DrogrKeyPair) {
    if kp.is_null() { return; }
    let kp = unsafe { Box::from_raw(kp) };
    if !kp.private_key.is_null() && kp.private_key_len > 0 {
        unsafe {
            ptr::write_bytes(kp.private_key, 0, kp.private_key_len as usize);
            let _ = Vec::from_raw_parts(kp.private_key, kp.private_key_len as usize, kp.private_key_len as usize);
        }
    }
    if !kp.public_key.is_null() && kp.public_key_len > 0 {
        unsafe {
            let _ = Vec::from_raw_parts(kp.public_key, kp.public_key_len as usize, kp.public_key_len as usize);
        }
    }
}

// ═════════════════════════════════════════════════════════════════════════════
// OHTTP (RFC 9458)
// ═════════════════════════════════════════════════════════════════════════════

/// Result of OHTTP encapsulation: encrypted request + opaque context handle.
#[repr(C)]
pub struct DrogrOhttpResult {
    /// Heap-allocated encrypted request bytes.
    pub request: *mut u8,
    pub request_len: u64,
    /// Opaque handle to the HPKE client context stored in Rust memory.
    /// Pass this to `drogr_ohttp_decapsulate` to decrypt the relay's response.
    pub context_id: u64,
}

/// Encapsulate a plaintext request using the relay's OHTTP key configuration.
///
/// Returns a heap-allocated `DrogrOhttpResult`, or null on error.
/// Caller must free with `drogr_free_ohttp_result`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn drogr_ohttp_encapsulate(
    config: *const u8, config_len: u64,
    request: *const u8, request_len: u64,
) -> *mut DrogrOhttpResult {
    if config.is_null() || request.is_null() {
        return ptr::null_mut();
    }

    let config_slice = unsafe { slice::from_raw_parts(config, config_len as usize) };
    let request_slice = unsafe { slice::from_raw_parts(request, request_len as usize) };

    match encapsulate_request(config_slice.to_vec(), request_slice.to_vec()) {
        Ok(enc) => {
            let req_len = enc.request.len() as u64;
            let mut req_data = enc.request.into_boxed_slice();
            let req_ptr = req_data.as_mut_ptr();
            std::mem::forget(req_data);

            let result = Box::new(DrogrOhttpResult {
                request: req_ptr,
                request_len: req_len,
                context_id: enc.context_id,
            });
            Box::into_raw(result)
        }
        Err(_) => ptr::null_mut(),
    }
}

/// Decapsulate an OHTTP response using the saved HPKE context.
///
/// `context_id` is the handle from a prior `drogr_ohttp_encapsulate` call.
/// Returns a heap-allocated `DrogrBuffer` with the decrypted plaintext,
/// or null on error. Caller must free with `drogr_free_buffer`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn drogr_ohttp_decapsulate(
    context_id: u64,
    response: *const u8, response_len: u64,
) -> *mut DrogrBuffer {
    if response.is_null() {
        return ptr::null_mut();
    }

    let response_slice = unsafe { slice::from_raw_parts(response, response_len as usize) };

    match decapsulate_response(context_id, response_slice.to_vec()) {
        Ok(data) => alloc_buffer(data),
        Err(_) => ptr::null_mut(),
    }
}

/// Free a DrogrOhttpResult allocated by Rust.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn drogr_free_ohttp_result(result: *mut DrogrOhttpResult) {
    if result.is_null() { return; }
    let result = unsafe { Box::from_raw(result) };
    if !result.request.is_null() && result.request_len > 0 {
        unsafe {
            // Zero the request before freeing (security hardening).
            ptr::write_bytes(result.request, 0, result.request_len as usize);
            let _ = Vec::from_raw_parts(result.request, result.request_len as usize, result.request_len as usize);
        }
    }
    // context_id is just a u64, no heap to free.
}

// ═════════════════════════════════════════════════════════════════════════════
// INTERNAL HELPERS
// ═════════════════════════════════════════════════════════════════════════════

fn alloc_buffer(data: Vec<u8>) -> *mut DrogrBuffer {
    let length = data.len() as u64;
    let mut data = data.into_boxed_slice();
    let ptr = data.as_mut_ptr();
    std::mem::forget(data);

    let buf = Box::new(DrogrBuffer { data: ptr, length });
    Box::into_raw(buf)
}

fn alloc_keypair(private_key: Vec<u8>, public_key: Vec<u8>) -> *mut DrogrKeyPair {
    let priv_len = private_key.len() as u64;
    let pub_len = public_key.len() as u64;

    let mut priv_data = private_key.into_boxed_slice();
    let priv_ptr = priv_data.as_mut_ptr();
    std::mem::forget(priv_data);

    let mut pub_data = public_key.into_boxed_slice();
    let pub_ptr = pub_data.as_mut_ptr();
    std::mem::forget(pub_data);

    let kp = Box::new(DrogrKeyPair {
        private_key: priv_ptr,
        private_key_len: priv_len,
        public_key: pub_ptr,
        public_key_len: pub_len,
    });
    Box::into_raw(kp)
}
