// ─────────────────────────────────────────────────────────────────────────────
// SdpCodec — Compress, Encrypt, and Encode WebRTC SDPs
//
// Converts an SDP string into a shareable invite/response code:
//   SDP → gzip → AES-256-GCM encrypt (session key) → base64url
//
// The resulting string can be shared via any channel (SMS, email, messenger).
// Without the shared secret, the invite code is opaque ciphertext.
// ─────────────────────────────────────────────────────────────────────────────

import 'dart:convert';
import 'dart:io' show gzip;
import 'dart:typed_data';

import '../crypto/crypto_service.dart';
import '../crypto/secure_bytes.dart';

class SdpCodec {
  /// Encode an SDP into a shareable string.
  ///
  /// Pipeline: SDP → gzip compress → AES-256-GCM encrypt → base64url.
  /// The result is safe for copy-paste through any messaging channel.
  static Future<String> encode(String sdp, SecureBytes sessionKey) async {
    final compressed = gzip.encode(utf8.encode(sdp));
    final encrypted = await CryptoService.encrypt(
      Uint8List.fromList(compressed),
      sessionKey,
    );
    // base64url without padding — shorter and URL-safe.
    return base64Url.encode(encrypted).replaceAll('=', '');
  }

  /// Decode a shareable string back into an SDP.
  ///
  /// Pipeline: base64url → AES-256-GCM decrypt → gunzip → SDP string.
  /// Throws if the session key doesn't match (wrong shared secret).
  static Future<String> decode(String encoded, SecureBytes sessionKey) async {
    // Re-add base64 padding.
    final padded = encoded + '=' * ((4 - encoded.length % 4) % 4);
    final encrypted = base64Url.decode(padded);
    final compressed = await CryptoService.decrypt(
      Uint8List.fromList(encrypted),
      sessionKey,
    );
    final sdpBytes = gzip.decode(compressed);
    return utf8.decode(sdpBytes);
  }
}
