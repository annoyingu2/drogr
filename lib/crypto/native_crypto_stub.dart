// ─────────────────────────────────────────────────────────────────────────────
// NativeCrypto — Web Stub (dart:ffi not available)
//
// Provides the same public API surface as native_crypto_ffi.dart but always
// returns "not available". This allows crypto_service.dart to compile on web
// without conditional imports at every call site.
// ─────────────────────────────────────────────────────────────────────────────

import 'dart:typed_data';

/// Always false on web — native Rust crypto is not available.
bool get isNativeCryptoAvailable => false;

/// No-op on web. Always returns false.
bool initNativeCrypto() => false;

/// Stub NativeCrypto class for web. All methods return null / false.
class NativeCrypto {
  NativeCrypto._();

  static bool get available => false;

  static Uint8List? argon2idDerive({
    required Uint8List secret,
    required Uint8List salt,
    int memoryKib = 65536,
    int iterations = 3,
    int parallelism = 2,
    int outputLen = 64,
  }) => null;

  static ({Uint8List privateKey, Uint8List publicKey})? x25519Generate() => null;

  static ({Uint8List privateKey, Uint8List publicKey})? x25519FromSeed(
      Uint8List seed) => null;

  static Uint8List? x25519SharedSecret({
    required Uint8List privateKey,
    required Uint8List publicKey,
  }) => null;

  static Uint8List? aesGcmEncrypt({
    required Uint8List key,
    required Uint8List plaintext,
    Uint8List? aad,
  }) => null;

  static Uint8List? aesGcmDecrypt({
    required Uint8List key,
    required Uint8List packed,
    Uint8List? aad,
  }) => null;
}
