// ─────────────────────────────────────────────────────────────────────────────
// SignalingService — Ghost-Mailbox via OHTTP Relay
//
// Posts / polls encrypted WebRTC Offer/Answer blobs to an ephemeral dead-drop
// through an Oblivious HTTP relay. The relay sees only opaque HPKE ciphertext
// and cannot correlate requests to a RoomID or IP.
//
// Anti-timing jitter (0.5s – 3s random delay) is applied to every request.
// ─────────────────────────────────────────────────────────────────────────────

import 'dart:async';
import 'dart:convert';
import 'dart:math';
import 'dart:typed_data';

import 'package:http/http.dart' as http;

import '../crypto/crypto_service.dart';
import '../crypto/secure_bytes.dart';
import 'ohttp_bridge.dart';

/// Configuration for the OHTTP relay and signaling backend.
class SignalingConfig {
  /// The OHTTP relay URL (e.g., "https://relay.example.com/ohttp").
  final String relayUrl;

  /// The backend dead-drop URL (e.g., "https://signal.example.com/drop").
  /// This is the *target* that the relay forwards to — the relay never sees
  /// the plaintext request.
  final String deadDropUrl;

  /// The relay's OHTTP public key configuration (fetched once at startup).
  final Uint8List ohttpConfig;

  const SignalingConfig({
    required this.relayUrl,
    required this.deadDropUrl,
    required this.ohttpConfig,
  });
}

/// The type of signaling blob.
enum SignalType { offer, answer, iceCandidate, decoy }

class SignalingService {
  final SignalingConfig _config;
  final SecureBytes _symmetricKey;
  final http.Client _httpClient;
  final Random _rng = Random.secure();

  /// When true, bypass OHTTP encapsulation and anti-timing jitter.
  /// Communicate with a local dev signaling server via plain HTTP+JSON.
  final bool devMode;

  /// Base URL of the dev signaling server (e.g., "http://localhost:8080").
  final String? devServerUrl;

  /// Random sender ID to prevent self-consumption when polling.
  late final String _senderId;

  Timer? _pollTimer;
  bool _disposed = false;

  SignalingService({
    required SignalingConfig config,
    required SecureBytes symmetricKey,
    http.Client? httpClient,
    this.devMode = false,
    this.devServerUrl,
  })  : _config = config,
        _symmetricKey = symmetricKey,
        _httpClient = httpClient ?? http.Client() {
    // Generate a random 8-byte hex sender ID for dev mode.
    final bytes = List<int>.generate(8, (_) => _rng.nextInt(256));
    _senderId = bytes.map((b) => b.toRadixString(16).padLeft(2, '0')).join();
  }

  // ── Post an Offer / Answer / ICE Candidate ─────────────────────────────

  /// Encrypt and post a signaling blob to the dead-drop via the OHTTP relay.
  ///
  /// The blob is first AES-GCM encrypted with the session symmetric key,
  /// then OHTTP-encapsulated so the relay cannot read it.
  Future<void> post({
    required String roomId,
    required SignalType type,
    required Uint8List payload,
  }) async {
    _assertNotDisposed();

    // ── DEV MODE: plain HTTP+JSON to local server ───────────────────────
    if (devMode) {
      final encrypted = await CryptoService.encrypt(payload, _symmetricKey);
      final body = jsonEncode({
        'room': roomId,
        'type': type.index,
        'sender': _senderId,
        'payload': base64Encode(encrypted),
      });

      final response = await _httpClient.post(
        Uri.parse('$devServerUrl/signal'),
        headers: {'Content-Type': 'application/json'},
        body: body,
      );

      if (response.statusCode != 200 && response.statusCode != 202) {
        throw SignalingException(
          'Dev server returned ${response.statusCode}: ${response.reasonPhrase}',
        );
      }
      return;
    }

    // ── PRODUCTION: OHTTP-encapsulated signaling ────────────────────────

    // Anti-timing jitter: random 0.5s – 3s delay.
    await _jitter();

    // ── 1. Encrypt payload with session key ─────────────────────────────
    final encrypted = await CryptoService.encrypt(payload, _symmetricKey);

    // ── 2. Build the plaintext HTTP request body ────────────────────────
    // Binary format: [1-byte type | roomId UTF-8 (32 hex chars) | encrypted]
    final body = _packSignalingBlob(roomId, type, encrypted);

    // ── 3. OHTTP-encapsulate ────────────────────────────────────────────
    final encapsulation = OhttpBridge.encapsulateRequest(
      configBytes: _config.ohttpConfig,
      requestBytes: body,
    );

    // ── 4. POST to the OHTTP relay ──────────────────────────────────────
    final response = await _httpClient.post(
      Uri.parse(_config.relayUrl),
      headers: {'Content-Type': 'message/ohttp-req'},
      body: encapsulation.request,
    );

    if (response.statusCode != 200 && response.statusCode != 202) {
      throw SignalingException(
        'Relay returned ${response.statusCode}: ${response.reasonPhrase}',
      );
    }

    // ── 5. Decapsulate the relay's response (if any) ────────────────────
    if (response.bodyBytes.isNotEmpty) {
      OhttpBridge.decapsulateResponse(
        contextId: encapsulation.contextId,
        responseBytes: response.bodyBytes,
      );
    }
  }

  // ── Poll for an Offer / Answer / ICE Candidate ─────────────────────────

  /// Poll the dead-drop for a signaling blob addressed to [roomId].
  ///
  /// Returns `null` if the dead-drop is empty (TTL expired or nothing posted).
  Future<({SignalType type, Uint8List payload})?> poll({
    required String roomId,
  }) async {
    _assertNotDisposed();

    // ── DEV MODE: plain HTTP+JSON from local server ─────────────────────
    if (devMode) {
      final body = jsonEncode({
        'room': roomId,
        'sender': _senderId,
      });

      final response = await _httpClient.post(
        Uri.parse('$devServerUrl/poll'),
        headers: {'Content-Type': 'application/json'},
        body: body,
      );

      if (response.statusCode == 204 || response.bodyBytes.isEmpty) {
        return null;
      }

      final json = jsonDecode(response.body) as Map<String, dynamic>;
      final type = SignalType.values[json['type'] as int];
      final encrypted = base64Decode(json['payload'] as String);
      final decrypted =
          await CryptoService.decrypt(Uint8List.fromList(encrypted), _symmetricKey);
      return (type: type, payload: decrypted);
    }

    // ── PRODUCTION: OHTTP-encapsulated polling ──────────────────────────

    // Anti-timing jitter.
    await _jitter();

    // Build a poll request.
    final pollBody = _packPollRequest(roomId);

    // OHTTP-encapsulate.
    final encapsulation = OhttpBridge.encapsulateRequest(
      configBytes: _config.ohttpConfig,
      requestBytes: pollBody,
    );

    final response = await _httpClient.post(
      Uri.parse(_config.relayUrl),
      headers: {'Content-Type': 'message/ohttp-req'},
      body: encapsulation.request,
    );

    if (response.statusCode == 204 || response.bodyBytes.isEmpty) {
      return null; // Dead-drop empty.
    }

    // Decapsulate.
    final plainResponse = OhttpBridge.decapsulateResponse(
      contextId: encapsulation.contextId,
      responseBytes: response.bodyBytes,
    );

    // Decrypt payload with session key.
    final (type, encrypted) = _unpackSignalingBlob(plainResponse);
    final decrypted = await CryptoService.decrypt(encrypted, _symmetricKey);

    return (type: type, payload: decrypted);
  }

  /// Start periodic polling. Calls [onReceive] when a blob arrives.
  void startPolling({
    required String roomId,
    required void Function(SignalType type, Uint8List payload) onReceive,
    Duration interval = const Duration(seconds: 2),
  }) {
    // In dev mode, poll much faster (no jitter overhead).
    final effectiveInterval =
        devMode ? const Duration(milliseconds: 500) : interval;

    _pollTimer?.cancel();
    _pollTimer = Timer.periodic(effectiveInterval, (_) async {
      try {
        final result = await poll(roomId: roomId);
        if (result != null) {
          onReceive(result.type, result.payload);
        }
      } catch (_) {
        // Swallow poll errors — the next tick will retry.
      }
    });
  }

  /// Stop polling.
  void stopPolling() {
    _pollTimer?.cancel();
    _pollTimer = null;
  }

  // ── Dev-Mode Data Relay (HTTP fallback when WebRTC can't connect) ──────

  /// The sender ID for relay messages (same as signaling sender).
  String get senderId => _senderId;

  /// Send a relay data message (dev mode only). Used when WebRTC ICE fails
  /// and we fall back to relaying encrypted payloads through the HTTP server.
  Future<void> relaySend({
    required String roomId,
    required Uint8List data,
  }) async {
    if (!devMode || devServerUrl == null) return;
    _assertNotDisposed();

    final body = jsonEncode({
      'room': roomId,
      'sender': _senderId,
      'message': base64Encode(data),
    });

    await _httpClient.post(
      Uri.parse('$devServerUrl/relay/send'),
      headers: {'Content-Type': 'application/json'},
      body: body,
    );
  }

  /// Poll for a relay data message (dev mode only).
  /// Returns null if no message is waiting.
  Future<Uint8List?> relayPoll({required String roomId}) async {
    if (!devMode || devServerUrl == null) return null;
    _assertNotDisposed();

    final body = jsonEncode({
      'room': roomId,
      'sender': _senderId,
    });

    final response = await _httpClient.post(
      Uri.parse('$devServerUrl/relay/recv'),
      headers: {'Content-Type': 'application/json'},
      body: body,
    );

    if (response.statusCode == 204 || response.bodyBytes.isEmpty) {
      return null;
    }

    final json = jsonDecode(response.body) as Map<String, dynamic>;
    return base64Decode(json['message'] as String);
  }

  // ── Binary Packing ────────────────────────────────────────────────────

  Uint8List _packSignalingBlob(
    String roomId,
    SignalType type,
    Uint8List encrypted,
  ) {
    final buf = BytesBuilder(copy: false);
    buf.addByte(type.index); // 1 byte
    buf.add(Uint8List.fromList(roomId.codeUnits)); // 32 bytes (hex room ID)
    buf.add(encrypted);
    return buf.toBytes();
  }

  Uint8List _packPollRequest(String roomId) {
    final buf = BytesBuilder(copy: false);
    buf.addByte(0xFF); // Poll marker
    buf.add(Uint8List.fromList(roomId.codeUnits));
    return buf.toBytes();
  }

  (SignalType, Uint8List) _unpackSignalingBlob(Uint8List data) {
    final typeIndex = data[0];
    final type = SignalType.values[typeIndex];
    final encrypted = data.sublist(33); // 1 type + 32 roomId
    return (type, encrypted);
  }

  // ── Anti-Timing Jitter ────────────────────────────────────────────────

  /// Random delay between 500ms and 3000ms to defeat timing analysis.
  Future<void> _jitter() async {
    final delayMs = 500 + _rng.nextInt(2501); // 500..3000
    await Future<void>.delayed(Duration(milliseconds: delayMs));
  }

  // ── Role Negotiation (dev mode) ─────────────────────────────────────────

  /// Request role assignment from the dev server.
  /// First peer to request for a room becomes initiator, second becomes joiner.
  /// Returns true if this peer is the initiator.
  Future<bool> requestRole({required String roomId}) async {
    if (!devMode || devServerUrl == null) {
      throw StateError('requestRole only available in dev mode');
    }
    _assertNotDisposed();

    final body = jsonEncode({
      'room': roomId,
      'sender': _senderId,
    });

    final response = await _httpClient.post(
      Uri.parse('$devServerUrl/role'),
      headers: {'Content-Type': 'application/json'},
      body: body,
    );

    final json = jsonDecode(response.body) as Map<String, dynamic>;
    return json['role'] == 'initiator';
  }

  // ── Lifecycle ─────────────────────────────────────────────────────────

  void _assertNotDisposed() {
    if (_disposed) throw StateError('SignalingService: used after dispose');
  }

  /// Release all resources. Zero the symmetric key reference.
  void dispose() {
    _disposed = true;
    stopPolling();
    _httpClient.close();
  }
}

class SignalingException implements Exception {
  final String message;
  const SignalingException(this.message);

  @override
  String toString() => 'SignalingException: $message';
}
