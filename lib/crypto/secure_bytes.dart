// ─────────────────────────────────────────────────────────────────────────────
// Secure Memory Utilities
// Provides zeroing and safe handling for sensitive byte arrays in Dart.
// ─────────────────────────────────────────────────────────────────────────────

import 'dart:typed_data';

/// A wrapper around [Uint8List] that ensures the underlying bytes are
/// zeroed before the reference is dropped.
///
/// Dart is garbage-collected, so we cannot guarantee *when* memory is freed.
/// However, overwriting with zeros minimises the window during which key
/// material sits in reachable memory.
class SecureBytes {
  Uint8List _bytes;
  bool _disposed = false;

  SecureBytes(this._bytes);

  /// Create from a sublist (copies into a new buffer).
  factory SecureBytes.fromList(List<int> source) =>
      SecureBytes(Uint8List.fromList(source));

  /// The underlying bytes. Throws if already disposed.
  Uint8List get bytes {
    if (_disposed) {
      throw StateError('SecureBytes: accessed after disposal');
    }
    return _bytes;
  }

  int get length => _bytes.length;

  /// Extract a subrange as a new [SecureBytes] (copies data).
  SecureBytes sublist(int start, [int? end]) =>
      SecureBytes(Uint8List.fromList(_bytes.sublist(start, end)));

  /// Zero out every byte, then mark as disposed.
  void dispose() {
    if (!_disposed) {
      _bytes.fillRange(0, _bytes.length, 0);
      _disposed = true;
    }
  }

  /// Whether [dispose] has been called.
  bool get isDisposed => _disposed;
}
