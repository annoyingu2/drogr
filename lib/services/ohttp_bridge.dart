// ─────────────────────────────────────────────────────────────────────────────
// OHTTP Bridge — Dart FFI bindings to Rust OHTTP (RFC 9458) implementation.
//
// The Rust side stores the opaque HPKE ClientResponse in an in-process
// HashMap and returns a u64 handle (context_id). This handle must be passed
// back to decapsulateResponse to decrypt the relay's reply.
//
// On platforms without native crypto (web), this falls back to throwing
// UnimplementedError — OHTTP is not available without the Rust library.
// ─────────────────────────────────────────────────────────────────────────────

import 'dart:ffi';
import 'dart:io';
import 'dart:typed_data';

import 'package:ffi/ffi.dart';

import '../crypto/native_crypto.dart' show isNativeCryptoAvailable;

// ═════════════════════════════════════════════════════════════════════════════
// C STRUCT (matching Rust DrogrOhttpResult in ffi.rs — name kept for FFI ABI compat)
// ═════════════════════════════════════════════════════════════════════════════

/// Result of OHTTP encapsulation returned from Rust.
final class DrogrOhttpResult extends Struct {
  external Pointer<Uint8> request;

  @Uint64()
  external int requestLen;

  @Uint64()
  external int contextId;
}

// Re-use DrogrBuffer from the crypto FFI module for decapsulate results.
// (Name kept for FFI ABI compatibility with compiled Rust .so)
final class _DrogrBuffer extends Struct {
  external Pointer<Uint8> data;

  @Uint64()
  external int length;
}

// ═════════════════════════════════════════════════════════════════════════════
// NATIVE FUNCTION SIGNATURES
// ═════════════════════════════════════════════════════════════════════════════

typedef _OhttpEncapsulateC = Pointer<DrogrOhttpResult> Function(
  Pointer<Uint8> config, Uint64 configLen,
  Pointer<Uint8> request, Uint64 requestLen,
);
typedef _OhttpEncapsulateDart = Pointer<DrogrOhttpResult> Function(
  Pointer<Uint8> config, int configLen,
  Pointer<Uint8> request, int requestLen,
);

typedef _OhttpDecapsulateC = Pointer<_DrogrBuffer> Function(
  Uint64 contextId,
  Pointer<Uint8> response, Uint64 responseLen,
);
typedef _OhttpDecapsulateDart = Pointer<_DrogrBuffer> Function(
  int contextId,
  Pointer<Uint8> response, int responseLen,
);

typedef _FreeOhttpResultC = Void Function(Pointer<DrogrOhttpResult>);
typedef _FreeOhttpResultDart = void Function(Pointer<DrogrOhttpResult>);

typedef _FreeBufferC = Void Function(Pointer<_DrogrBuffer>);
typedef _FreeBufferDart = void Function(Pointer<_DrogrBuffer>);

// ═════════════════════════════════════════════════════════════════════════════
// SYMBOL RESOLUTION
// ═════════════════════════════════════════════════════════════════════════════

bool _ohttpInitialized = false;
bool _ohttpAvailable = false;

late _OhttpEncapsulateDart _ohttpEncapsulate;
late _OhttpDecapsulateDart _ohttpDecapsulate;
late _FreeOhttpResultDart _freeOhttpResult;
late _FreeBufferDart _freeBuffer;

/// Initialize OHTTP FFI symbols. Call after [initNativeCrypto].
/// Returns true if all OHTTP symbols were resolved.
bool initOhttpBridge() {
  if (_ohttpInitialized) return _ohttpAvailable;
  _ohttpInitialized = true;

  if (!isNativeCryptoAvailable) {
    _ohttpAvailable = false;
    return false;
  }

  try {
    // The native library is already loaded by native_crypto_ffi.dart.
    // Re-open it (returns the same handle on all platforms).
    DynamicLibrary lib;
    if (Platform.isAndroid || Platform.isLinux) {
      lib = DynamicLibrary.open('libdrogr_crypto.so');
    } else if (Platform.isIOS) {
      lib = DynamicLibrary.process();
    } else if (Platform.isMacOS) {
      lib = DynamicLibrary.open('libdrogr_crypto.dylib');
    } else if (Platform.isWindows) {
      lib = DynamicLibrary.open('drogr_crypto.dll');
    } else {
      _ohttpAvailable = false;
      return false;
    }

    _ohttpEncapsulate =
        lib.lookupFunction<_OhttpEncapsulateC, _OhttpEncapsulateDart>(
            'drogr_ohttp_encapsulate');
    _ohttpDecapsulate =
        lib.lookupFunction<_OhttpDecapsulateC, _OhttpDecapsulateDart>(
            'drogr_ohttp_decapsulate');
    _freeOhttpResult =
        lib.lookupFunction<_FreeOhttpResultC, _FreeOhttpResultDart>(
            'drogr_free_ohttp_result');
    _freeBuffer = lib.lookupFunction<_FreeBufferC, _FreeBufferDart>(
        'drogr_free_buffer');

    _ohttpAvailable = true;
  } catch (_) {
    _ohttpAvailable = false;
  }
  return _ohttpAvailable;
}

// ═════════════════════════════════════════════════════════════════════════════
// HELPERS
// ═════════════════════════════════════════════════════════════════════════════

Pointer<Uint8> _toNative(Uint8List data) {
  final ptr = malloc<Uint8>(data.length);
  ptr.asTypedList(data.length).setAll(0, data);
  return ptr;
}

Uint8List _fromNative(Pointer<Uint8> ptr, int length) {
  return Uint8List.fromList(ptr.asTypedList(length));
}

// ═════════════════════════════════════════════════════════════════════════════
// PUBLIC API
// ═════════════════════════════════════════════════════════════════════════════

/// Result of OHTTP encapsulation.
class OhttpEncapsulation {
  /// The HPKE-encapsulated request bytes to send to the OHTTP relay.
  final Uint8List request;

  /// Opaque handle to the HPKE client context stored in Rust memory.
  /// Pass this to [OhttpBridge.decapsulateResponse] to decrypt the response.
  final int contextId;

  const OhttpEncapsulation({
    required this.request,
    required this.contextId,
  });
}

/// FFI bridge to the Rust OHTTP (RFC 9458) implementation.
///
/// Provides HPKE encapsulation/decapsulation for metadata-private signaling.
/// The HPKE client context lives in Rust process memory, referenced by an
/// opaque u64 handle — it cannot be serialized or transmitted.
class OhttpBridge {
  OhttpBridge._();

  /// Whether the native OHTTP bridge is available.
  static bool get available => _ohttpAvailable;

  /// Encapsulate a plaintext request using the relay's OHTTP key config.
  ///
  /// Returns an [OhttpEncapsulation] containing:
  /// - `request`: The encrypted request to send to the relay.
  /// - `contextId`: Opaque handle for decapsulating the response.
  ///
  /// Throws [StateError] if the native library is not available.
  static OhttpEncapsulation encapsulateRequest({
    required Uint8List configBytes,
    required Uint8List requestBytes,
  }) {
    if (!_ohttpAvailable) {
      throw StateError(
        'OHTTP native library not available. '
        'Call initOhttpBridge() after initNativeCrypto().',
      );
    }

    final configPtr = _toNative(configBytes);
    final requestPtr = _toNative(requestBytes);

    try {
      final result = _ohttpEncapsulate(
        configPtr, configBytes.length,
        requestPtr, requestBytes.length,
      );

      if (result == nullptr) {
        throw StateError('OHTTP encapsulation failed (Rust returned null)');
      }

      final r = result.ref;
      final encryptedRequest = _fromNative(r.request, r.requestLen);
      final contextId = r.contextId;
      _freeOhttpResult(result);

      return OhttpEncapsulation(
        request: encryptedRequest,
        contextId: contextId,
      );
    } finally {
      malloc.free(configPtr);
      malloc.free(requestPtr);
    }
  }

  /// Decapsulate an OHTTP response using the saved HPKE context.
  ///
  /// [contextId] must be the handle from a prior [encapsulateRequest] call.
  /// Each context can only be used once — the Rust side removes it after use.
  ///
  /// Returns the decrypted plaintext response.
  static Uint8List decapsulateResponse({
    required int contextId,
    required Uint8List responseBytes,
  }) {
    if (!_ohttpAvailable) {
      throw StateError(
        'OHTTP native library not available. '
        'Call initOhttpBridge() after initNativeCrypto().',
      );
    }

    final responsePtr = _toNative(responseBytes);

    try {
      final result = _ohttpDecapsulate(
        contextId,
        responsePtr, responseBytes.length,
      );

      if (result == nullptr) {
        throw StateError(
          'OHTTP decapsulation failed (Rust returned null). '
          'Context may have been consumed or response is malformed.',
        );
      }

      final buf = result.ref;
      final plaintext = _fromNative(buf.data, buf.length);
      _freeBuffer(result);
      return plaintext;
    } finally {
      malloc.free(responsePtr);
    }
  }
}

