// ─────────────────────────────────────────────────────────────────────────────
// NativeCrypto — Dart FFI Bridge to Rust drogr_crypto Library
//
// Provides:
//   • Argon2id key derivation (SIMD-optimized, constant-time)
//   • X25519 Diffie-Hellman (constant-time scalar multiplication)
//   • AES-256-GCM encryption/decryption (hardware AES-NI when available)
//
// The Rust library is loaded via dart:ffi. On Android, the shared library
// is bundled in jniLibs and loaded by name. On other platforms, it falls
// back to the pure-Dart implementations.
// ─────────────────────────────────────────────────────────────────────────────

import 'dart:ffi';
import 'dart:io';
import 'dart:typed_data';

import 'package:ffi/ffi.dart';

// ═════════════════════════════════════════════════════════════════════════════
// C API TYPES (matching the Rust FFI exports)
// ═════════════════════════════════════════════════════════════════════════════

/// Result buffer returned from Rust. Caller must free after copying.
final class DrogrBuffer extends Struct {
  external Pointer<Uint8> data;

  @Uint64()
  external int length;
}

/// X25519 key pair returned from Rust.
final class DrogrKeyPair extends Struct {
  external Pointer<Uint8> privateKey;

  @Uint64()
  external int privateKeyLen;

  external Pointer<Uint8> publicKey;

  @Uint64()
  external int publicKeyLen;
}

// ═════════════════════════════════════════════════════════════════════════════
// NATIVE FUNCTION SIGNATURES
// ═════════════════════════════════════════════════════════════════════════════

// Argon2id
typedef _ArgonDeriveC = Pointer<DrogrBuffer> Function(
  Pointer<Uint8> secret, Uint64 secretLen,
  Pointer<Uint8> salt, Uint64 saltLen,
  Uint32 memoryKib, Uint32 iterations, Uint32 parallelism, Uint64 outputLen,
);
typedef _ArgonDeriveDart = Pointer<DrogrBuffer> Function(
  Pointer<Uint8> secret, int secretLen,
  Pointer<Uint8> salt, int saltLen,
  int memoryKib, int iterations, int parallelism, int outputLen,
);

// X25519
typedef _X25519GenerateC = Pointer<DrogrKeyPair> Function();
typedef _X25519GenerateDart = Pointer<DrogrKeyPair> Function();

typedef _X25519FromSeedC = Pointer<DrogrKeyPair> Function(
  Pointer<Uint8> seed, Uint64 seedLen,
);
typedef _X25519FromSeedDart = Pointer<DrogrKeyPair> Function(
  Pointer<Uint8> seed, int seedLen,
);

typedef _X25519SharedSecretC = Pointer<DrogrBuffer> Function(
  Pointer<Uint8> privateKey, Uint64 privateKeyLen,
  Pointer<Uint8> publicKey, Uint64 publicKeyLen,
);
typedef _X25519SharedSecretDart = Pointer<DrogrBuffer> Function(
  Pointer<Uint8> privateKey, int privateKeyLen,
  Pointer<Uint8> publicKey, int publicKeyLen,
);

// AES-256-GCM
typedef _AesEncryptC = Pointer<DrogrBuffer> Function(
  Pointer<Uint8> key, Uint64 keyLen,
  Pointer<Uint8> plaintext, Uint64 plaintextLen,
  Pointer<Uint8> aad, Uint64 aadLen,
);
typedef _AesEncryptDart = Pointer<DrogrBuffer> Function(
  Pointer<Uint8> key, int keyLen,
  Pointer<Uint8> plaintext, int plaintextLen,
  Pointer<Uint8> aad, int aadLen,
);

typedef _AesDecryptC = Pointer<DrogrBuffer> Function(
  Pointer<Uint8> key, Uint64 keyLen,
  Pointer<Uint8> packed, Uint64 packedLen,
  Pointer<Uint8> aad, Uint64 aadLen,
);
typedef _AesDecryptDart = Pointer<DrogrBuffer> Function(
  Pointer<Uint8> key, int keyLen,
  Pointer<Uint8> packed, int packedLen,
  Pointer<Uint8> aad, int aadLen,
);

// Free
typedef _FreeBufferC = Void Function(Pointer<DrogrBuffer>);
typedef _FreeBufferDart = void Function(Pointer<DrogrBuffer>);

typedef _FreeKeyPairC = Void Function(Pointer<DrogrKeyPair>);
typedef _FreeKeyPairDart = void Function(Pointer<DrogrKeyPair>);

// ═════════════════════════════════════════════════════════════════════════════
// NATIVE CRYPTO SERVICE
// ═════════════════════════════════════════════════════════════════════════════

/// Whether the native Rust crypto library is available on this platform.
bool get isNativeCryptoAvailable => _lib != null;

DynamicLibrary? _lib;

bool _initialized = false;

/// Initialize the native crypto library. Returns true if loaded successfully.
bool initNativeCrypto() {
  if (_initialized) return _lib != null;
  _initialized = true;

  try {
    if (Platform.isAndroid) {
      _lib = DynamicLibrary.open('libdrogr_crypto.so');
    } else if (Platform.isIOS) {
      _lib = DynamicLibrary.process(); // Static library linked into the app.
    } else if (Platform.isLinux) {
      _lib = DynamicLibrary.open('libdrogr_crypto.so');
    } else if (Platform.isMacOS) {
      _lib = DynamicLibrary.open('libdrogr_crypto.dylib');
    } else if (Platform.isWindows) {
      _lib = DynamicLibrary.open('drogr_crypto.dll');
    }
    if (_lib != null) {
      _lookupSymbols(_lib!);
    }
  } catch (e) {
    _lib = null;
    // Native library not available — fall back to pure Dart.
  }
  return _lib != null;
}

// ═════════════════════════════════════════════════════════════════════════════
// RESOLVED FUNCTION POINTERS (lazy-initialized)
// ═════════════════════════════════════════════════════════════════════════════

late final _ArgonDeriveDart _argonDerive;
late final _X25519GenerateDart _x25519Generate;
late final _X25519FromSeedDart _x25519FromSeed;
late final _X25519SharedSecretDart _x25519SharedSecret;
late final _AesEncryptDart _aesEncrypt;
late final _AesDecryptDart _aesDecrypt;
late final _FreeBufferDart _freeBuffer;
late final _FreeKeyPairDart _freeKeyPair;

void _lookupSymbols(DynamicLibrary lib) {
  _argonDerive = lib.lookupFunction<_ArgonDeriveC, _ArgonDeriveDart>(
      'drogr_argon2id_derive');
  _x25519Generate = lib.lookupFunction<_X25519GenerateC, _X25519GenerateDart>(
      'drogr_x25519_generate');
  _x25519FromSeed = lib.lookupFunction<_X25519FromSeedC, _X25519FromSeedDart>(
      'drogr_x25519_from_seed');
  _x25519SharedSecret =
      lib.lookupFunction<_X25519SharedSecretC, _X25519SharedSecretDart>(
          'drogr_x25519_shared_secret');
  _aesEncrypt = lib.lookupFunction<_AesEncryptC, _AesEncryptDart>(
      'drogr_aes_gcm_encrypt');
  _aesDecrypt = lib.lookupFunction<_AesDecryptC, _AesDecryptDart>(
      'drogr_aes_gcm_decrypt');
  _freeBuffer = lib.lookupFunction<_FreeBufferC, _FreeBufferDart>(
      'drogr_free_buffer');
  _freeKeyPair = lib.lookupFunction<_FreeKeyPairC, _FreeKeyPairDart>(
      'drogr_free_keypair');
}

// ═════════════════════════════════════════════════════════════════════════════
// HELPER: copy bytes to native heap and back
// ═════════════════════════════════════════════════════════════════════════════

/// Allocate native memory and copy [data] into it. Caller must free.
Pointer<Uint8> _toNative(Uint8List data) {
  final ptr = malloc<Uint8>(data.length);
  ptr.asTypedList(data.length).setAll(0, data);
  return ptr;
}

/// Copy [length] bytes from [ptr] into a Dart [Uint8List].
Uint8List _fromNative(Pointer<Uint8> ptr, int length) {
  return Uint8List.fromList(ptr.asTypedList(length));
}

// ═════════════════════════════════════════════════════════════════════════════
// HIGH-LEVEL API
// ═════════════════════════════════════════════════════════════════════════════

/// High-level API for the Rust crypto library.
/// Falls back gracefully — check [isNativeCryptoAvailable] before calling.
class NativeCrypto {
  NativeCrypto._();

  /// Whether native crypto is loaded and ready.
  static bool get available => isNativeCryptoAvailable;

  // ─── Argon2id ──────────────────────────────────────────────────────────

  /// Derive a key using Argon2id. Returns null on error.
  static Uint8List? argon2idDerive({
    required Uint8List secret,
    required Uint8List salt,
    int memoryKib = 65536,
    int iterations = 3,
    int parallelism = 2,
    int outputLen = 64,
  }) {
    final secretPtr = _toNative(secret);
    final saltPtr = _toNative(salt);

    try {
      final result = _argonDerive(
        secretPtr, secret.length,
        saltPtr, salt.length,
        memoryKib, iterations, parallelism, outputLen,
      );

      if (result == nullptr) return null;

      final buf = result.ref;
      final output = _fromNative(buf.data, buf.length);
      _freeBuffer(result);
      return output;
    } finally {
      malloc.free(secretPtr);
      malloc.free(saltPtr);
    }
  }

  // ─── X25519 ────────────────────────────────────────────────────────────

  /// Generate a random X25519 key pair.
  /// Returns (privateKey, publicKey) or null on error.
  static ({Uint8List privateKey, Uint8List publicKey})? x25519Generate() {
    final result = _x25519Generate();
    if (result == nullptr) return null;

    final kp = result.ref;
    final privateKey = _fromNative(kp.privateKey, kp.privateKeyLen);
    final publicKey = _fromNative(kp.publicKey, kp.publicKeyLen);
    _freeKeyPair(result);
    return (privateKey: privateKey, publicKey: publicKey);
  }

  /// Generate an X25519 key pair from a 32-byte seed; deterministic.
  static ({Uint8List privateKey, Uint8List publicKey})? x25519FromSeed(
      Uint8List seed) {
    final seedPtr = _toNative(seed);
    try {
      final result = _x25519FromSeed(seedPtr, seed.length);
      if (result == nullptr) return null;

      final kp = result.ref;
      final privateKey = _fromNative(kp.privateKey, kp.privateKeyLen);
      final publicKey = _fromNative(kp.publicKey, kp.publicKeyLen);
      _freeKeyPair(result);
      return (privateKey: privateKey, publicKey: publicKey);
    } finally {
      malloc.free(seedPtr);
    }
  }

  /// Compute an X25519 shared secret.
  static Uint8List? x25519SharedSecret({
    required Uint8List privateKey,
    required Uint8List publicKey,
  }) {
    final privPtr = _toNative(privateKey);
    final pubPtr = _toNative(publicKey);
    try {
      final result = _x25519SharedSecret(
        privPtr, privateKey.length,
        pubPtr, publicKey.length,
      );
      if (result == nullptr) return null;

      final buf = result.ref;
      final output = _fromNative(buf.data, buf.length);
      _freeBuffer(result);
      return output;
    } finally {
      malloc.free(privPtr);
      malloc.free(pubPtr);
    }
  }

  // ─── AES-256-GCM ──────────────────────────────────────────────────────

  /// Encrypt with AES-256-GCM. Returns packed [nonce|ciphertext|tag].
  static Uint8List? aesGcmEncrypt({
    required Uint8List key,
    required Uint8List plaintext,
    Uint8List? aad,
  }) {
    final keyPtr = _toNative(key);
    final ptPtr = _toNative(plaintext);
    final aadData = aad ?? Uint8List(0);
    final aadPtr = aadData.isNotEmpty ? _toNative(aadData) : nullptr.cast<Uint8>();
    try {
      final result = _aesEncrypt(
        keyPtr, key.length,
        ptPtr, plaintext.length,
        aadPtr, aadData.length,
      );
      if (result == nullptr) return null;

      final buf = result.ref;
      final output = _fromNative(buf.data, buf.length);
      _freeBuffer(result);
      return output;
    } finally {
      malloc.free(keyPtr);
      malloc.free(ptPtr);
      if (aadData.isNotEmpty) malloc.free(aadPtr);
    }
  }

  /// Decrypt AES-256-GCM packed data [nonce|ciphertext|tag].
  static Uint8List? aesGcmDecrypt({
    required Uint8List key,
    required Uint8List packed,
    Uint8List? aad,
  }) {
    final keyPtr = _toNative(key);
    final packedPtr = _toNative(packed);
    final aadData = aad ?? Uint8List(0);
    final aadPtr = aadData.isNotEmpty ? _toNative(aadData) : nullptr.cast<Uint8>();
    try {
      final result = _aesDecrypt(
        keyPtr, key.length,
        packedPtr, packed.length,
        aadPtr, aadData.length,
      );
      if (result == nullptr) return null;

      final buf = result.ref;
      final output = _fromNative(buf.data, buf.length);
      _freeBuffer(result);
      return output;
    } finally {
      malloc.free(keyPtr);
      malloc.free(packedPtr);
      if (aadData.isNotEmpty) malloc.free(aadPtr);
    }
  }
}
