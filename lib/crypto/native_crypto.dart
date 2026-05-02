// ─────────────────────────────────────────────────────────────────────────────
// NativeCrypto — Conditional Export
//
// Uses dart:ffi on platforms that support it (Android, iOS, Desktop),
// falls back to a no-op stub on web.
// ─────────────────────────────────────────────────────────────────────────────

export 'native_crypto_stub.dart'
    if (dart.library.ffi) 'native_crypto_ffi.dart';
