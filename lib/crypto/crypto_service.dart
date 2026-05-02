// ─────────────────────────────────────────────────────────────────────────────
// CryptoService — Argon2id KDF + Deterministic Ephemeral Identity
//
// Derives all session keys from a single offline shared secret.
// No keys are ever stored on disk or transmitted to a server.
//
// ┌─────────────────────────────────────────────────────────────────────────┐
// │ TODO: POST-QUANTUM MIGRATION — Kyber-768 Key Encapsulation            │
// │                                                                       │
// │ When the `ohttp` crate and Dart crypto ecosystem update to support    │
// │ NIST FIPS 203 (ML-KEM / Kyber-768), integrate a hybrid KEM here:     │
// │                                                                       │
// │ 1. After Argon2id derivation, generate an ephemeral Kyber-768 key    │
// │    pair alongside the existing X25519 pair.                           │
// │                                                                       │
// │ 2. Exchange Kyber-768 public keys via the signaling dead-drop        │
// │    (encrypted under the existing AES-GCM symmetric key).             │
// │                                                                       │
// │ 3. Combine the X25519 shared secret with the Kyber-768 shared        │
// │    secret using a dual-KDF construction:                              │
// │      finalSecret = HKDF(X25519_SS ‖ Kyber_SS, salt, info)           │
// │                                                                       │
// │ 4. Use `finalSecret` as the root key for the Double Ratchet,         │
// │    replacing the current X25519-only derivation in                    │
// │    `DoubleRatchet.initializeAlice()` / `initializeBob()`.            │
// │                                                                       │
// │ 5. Update the OHTTP bridge (rust/src/lib.rs) to use the PQC-aware   │
// │    ohttp crate version once available (target: 2026 NIST timeline).  │
// │                                                                       │
// │ Tracking: https://csrc.nist.gov/projects/post-quantum-cryptography   │
// │ Estimated availability: H2 2026 (FIPS 203 final + Rust crate update) │
// └─────────────────────────────────────────────────────────────────────────┘
// ─────────────────────────────────────────────────────────────────────────────

import 'dart:convert';
import 'dart:typed_data';

import 'package:cryptography/cryptography.dart';
import 'package:flutter/foundation.dart' show compute;

import 'native_crypto.dart';
import 'secure_bytes.dart';

/// The result of [CryptoService.deriveSessionKeys].
///
/// Uses a Dart 3 record for a clean, immutable return type.
typedef SessionKeys = ({
  String roomId,
  SecureBytes symmetricKey,
  KeyPair identityKeyPair,
  KeyPair baseKeyPair,
});

class CryptoService {
  /// Argon2id parameters — tuned for mobile (memory-hard but < 1s on mid-range).
  static const int _argonMemory = 65536; // 64 MiB
  static const int _argonIterations = 3;
  static const int _argonParallelism = 2;
  static const int _argonHashLength = 64; // 32 for identity + 32 for base key

  /// Salt for the KDF. In a production system this would be derived from a
  /// well-known constant or exchanged out-of-band. Using a fixed domain
  /// separator ensures determinism from the shared secret alone.
  static final Uint8List _salt =
      Uint8List.fromList(utf8.encode('drogr-ghost-mailbox-v2-2026'));

  /// Derive all session material from a single offline shared secret.
  ///
  /// Returns a [SessionKeys] record containing:
  /// - `roomId`:          Hex string used to locate the signaling dead-drop.
  /// - `symmetricKey`:    Initial AES-GCM key for encrypting the signaling blobs.
  /// - `identityKeyPair`: X25519 key pair for the Double Ratchet identity.
  /// - `baseKeyPair`:     X25519 key pair used as the initial ratchet base key.
  ///
  /// Both peers independently call this with the same secret and arrive at
  /// identical key material — enabling "Immediate Start" Double Ratchet with
  /// no registration server.
  static Future<SessionKeys> deriveSessionKeys(String secret) async {
    // ── Try native (Rust) path first ────────────────────────────────────────
    // Native Argon2id runs in its own thread via FFI, so no isolate needed.
    if (NativeCrypto.available) {
      return _deriveSessionKeysNative(secret);
    }
    // ── Pure-Dart fallback — run in a separate Isolate via compute() ─────
    // Argon2id is CPU-intensive (64 MiB memory-hard). Running it on the
    // main isolate freezes the UI and blocks the MQTT client from handling
    // signaling packets in parallel with key generation.
    return compute(_deriveSessionKeysDartIsolate, secret);
  }

  /// Top-level wrapper for compute() — must be a static/top-level function.
  /// Calls the pure-Dart KDF and returns a serializable record.
  static Future<SessionKeys> _deriveSessionKeysDartIsolate(String secret) async {
    return _deriveSessionKeysDart(secret);
  }

  /// Native key derivation — calls Rust Argon2id + X25519 via FFI.
  static Future<SessionKeys> _deriveSessionKeysNative(String secret) async {
    final secretBytes = Uint8List.fromList(utf8.encode(secret));

    // 1. Argon2id via Rust
    final seed = NativeCrypto.argon2idDerive(
      secret: secretBytes,
      salt: _salt,
      memoryKib: _argonMemory,
      iterations: _argonIterations,
      parallelism: _argonParallelism,
      outputLen: _argonHashLength,
    );
    if (seed == null) {
      throw StateError('Native Argon2id derivation failed');
    }
    final secureSeed = SecureBytes(seed);

    // 2. Split the 64-byte output
    final identitySeedBytes = seed.sublist(0, 32);
    final baseSeedBytes = seed.sublist(32, 64);

    // 3. Derive deterministic X25519 key pairs via Rust
    final identityKp = NativeCrypto.x25519FromSeed(identitySeedBytes);
    final baseKp = NativeCrypto.x25519FromSeed(baseSeedBytes);
    if (identityKp == null || baseKp == null) {
      throw StateError('Native X25519 seed derivation failed');
    }

    // Convert to cryptography package key types (for DoubleRatchet compat)
    final identityKeyPair = SimpleKeyPairData(
      identityKp.privateKey,
      publicKey: SimplePublicKey(identityKp.publicKey, type: KeyPairType.x25519),
      type: KeyPairType.x25519,
    );
    final baseKeyPair = SimpleKeyPairData(
      baseKp.privateKey,
      publicKey: SimplePublicKey(baseKp.publicKey, type: KeyPairType.x25519),
      type: KeyPairType.x25519,
    );

    // 4. RoomID = first 16 bytes of identity public key, hex
    final roomId = identityKp.publicKey
        .sublist(0, 16)
        .map((b) => b.toRadixString(16).padLeft(2, '0'))
        .join();

    // 5. Symmetric key via HKDF-SHA256 (still uses Dart — HKDF is fast & safe)
    final hkdf = Hkdf(hmac: Hmac.sha256(), outputLength: 32);
    final symmetricKeyMaterial = await hkdf.deriveKey(
      secretKey: SecretKey(seed),
      nonce: Uint8List.fromList(utf8.encode('drogr-symmetric-v1')),
      info: utf8.encode('ghost-mailbox-aes-gcm'),
    );
    final symmetricKey = SecureBytes(
        Uint8List.fromList(await symmetricKeyMaterial.extractBytes()));

    // 6. Zero intermediate material
    secureSeed.dispose();

    return (
      roomId: roomId,
      symmetricKey: symmetricKey,
      identityKeyPair: identityKeyPair,
      baseKeyPair: baseKeyPair,
    );
  }

  /// Pure-Dart fallback (original implementation).
  static Future<SessionKeys> _deriveSessionKeysDart(String secret) async {
    // ── 1. Argon2id KDF ─────────────────────────────────────────────────────
    final argon2 = Argon2id(
      hashLength: _argonHashLength,
      memory: _argonMemory,
      iterations: _argonIterations,
      parallelism: _argonParallelism,
    );

    final secretBytes = utf8.encode(secret);

    final hash = await argon2.deriveKey(
      secretKey: SecretKey(secretBytes),
      nonce: _salt,
    );
    final seed = SecureBytes(Uint8List.fromList(await hash.extractBytes()));

    // ── 2. Split the 64-byte output ─────────────────────────────────────────
    // First 32 bytes  → X25519 IdentityKeyPair seed
    // Last  32 bytes  → X25519 BaseKeyPair seed
    final identitySeed = seed.sublist(0, 32);
    final baseSeed = seed.sublist(32, 64);

    // ── 3. Derive deterministic X25519 key pairs ────────────────────────────
    final x25519 = X25519();
    final identityKeyPair = await x25519.newKeyPairFromSeed(identitySeed.bytes);
    final baseKeyPair = await x25519.newKeyPairFromSeed(baseSeed.bytes);

    // ── 4. Derive the RoomID (first 16 bytes of identity public key, hex) ──
    final identityPublicKey = await identityKeyPair.extractPublicKey();
    final pubBytes = identityPublicKey.bytes;
    final roomId = pubBytes
        .sublist(0, 16)
        .map((b) => b.toRadixString(16).padLeft(2, '0'))
        .join();

    // ── 5. Derive the initial symmetric key (for signaling blob encryption) ─
    // Use HKDF-SHA256 over the full Argon2id output to separate domains.
    final hkdf = Hkdf(hmac: Hmac.sha256(), outputLength: 32);
    final symmetricKeyMaterial = await hkdf.deriveKey(
      secretKey: SecretKey(seed.bytes),
      nonce: Uint8List.fromList(utf8.encode('drogr-symmetric-v1')),
      info: utf8.encode('ghost-mailbox-aes-gcm'),
    );
    final symmetricKey =
        SecureBytes(Uint8List.fromList(await symmetricKeyMaterial.extractBytes()));

    // ── 6. Zero intermediate seed material ──────────────────────────────────
    identitySeed.dispose();
    baseSeed.dispose();
    seed.dispose();

    return (
      roomId: roomId,
      symmetricKey: symmetricKey,
      identityKeyPair: identityKeyPair,
      baseKeyPair: baseKeyPair,
    );
  }

  /// Encrypt a plaintext blob with AES-256-GCM using the session symmetric key.
  static Future<Uint8List> encrypt(Uint8List plaintext, SecureBytes key) async {
    // Try native path first.
    if (NativeCrypto.available) {
      final result = NativeCrypto.aesGcmEncrypt(
        key: key.bytes,
        plaintext: plaintext,
      );
      if (result != null) return result;
      // Fall through to Dart on error.
    }

    final algo = AesGcm.with256bits();
    final secretKey = SecretKey(key.bytes);
    final secretBox = await algo.encrypt(
      plaintext,
      secretKey: secretKey,
    );
    // Pack as: nonce (12) || ciphertext || mac (16)
    final out = BytesBuilder(copy: false);
    out.add(secretBox.nonce);
    out.add(secretBox.cipherText);
    out.add(secretBox.mac.bytes);
    return out.toBytes();
  }

  /// Decrypt a blob previously encrypted with [encrypt].
  static Future<Uint8List> decrypt(Uint8List packed, SecureBytes key) async {
    // Try native path first.
    if (NativeCrypto.available) {
      final result = NativeCrypto.aesGcmDecrypt(
        key: key.bytes,
        packed: packed,
      );
      if (result != null) return result;
      // Fall through to Dart on error.
    }

    final algo = AesGcm.with256bits();
    final secretKey = SecretKey(key.bytes);

    // Unpack: nonce (12) || ciphertext || mac (16)
    final nonce = packed.sublist(0, 12);
    final cipherText = packed.sublist(12, packed.length - 16);
    final mac = Mac(packed.sublist(packed.length - 16));

    final secretBox = SecretBox(cipherText, nonce: nonce, mac: mac);
    final plaintext = await algo.decrypt(secretBox, secretKey: secretKey);
    return Uint8List.fromList(plaintext);
  }
}
