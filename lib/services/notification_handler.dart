// ─────────────────────────────────────────────────────────────────────────────
// NotificationHandler — Silent Push Wake-Up for Ghost-Mailbox
//
// Problem: WebRTC can't "wake up" a backgrounded app. If Alice sends an
// offer while Bob's app is asleep, Bob never responds.
//
// Solution: Use a **data-only** silent push notification (FCM/APNs) that
// contains ZERO content — just a trigger that tells the app:
// "Check your derived OHTTP mailbox."
//
// Zero-Knowledge guarantee:
//   • The push payload is empty (no room ID, no data, no metadata).
//   • The push token is registered via the OHTTP relay, so the push
//     provider cannot link the token to a real identity.
//   • The app wakes in the background, polls its dead-drop via OHTTP,
//     fetches any pending offer, and prepares the answer.
// ─────────────────────────────────────────────────────────────────────────────

import 'dart:async';
import 'dart:convert';
import 'dart:typed_data';

import '../crypto/crypto_service.dart';
import '../crypto/secure_bytes.dart';
import 'ohttp_bridge.dart';
import 'signaling_service.dart';
import 'package:http/http.dart' as http;

/// Callback fired when a background poll finds a pending signaling blob.
typedef OnBackgroundSignal = Future<void> Function(
  SignalType type,
  Uint8List payload,
);

class NotificationHandler {
  /// The OHTTP relay URL (shared with SignalingService).
  final String relayUrl;

  /// The backend endpoint for registering/unregistering push tokens.
  final String pushRegistrationUrl;

  /// The OHTTP relay's public key config.
  final Uint8List ohttpConfig;

  /// Session symmetric key.
  final SecureBytes symmetricKey;

  /// Room ID to poll when woken.
  final String roomId;

  /// Signaling service to reuse for polling.
  final SignalingService signalingService;

  /// Callback when a pending offer/answer is found during background wake.
  final OnBackgroundSignal? onBackgroundSignal;

  final http.Client _httpClient;
  bool _disposed = false;

  NotificationHandler({
    required this.relayUrl,
    required this.pushRegistrationUrl,
    required this.ohttpConfig,
    required this.symmetricKey,
    required this.roomId,
    required this.signalingService,
    this.onBackgroundSignal,
    http.Client? httpClient,
  }) : _httpClient = httpClient ?? http.Client();

  // ═══════════════════════════════════════════════════════════════════════════
  // PUSH TOKEN REGISTRATION (via OHTTP — blinded)
  // ═══════════════════════════════════════════════════════════════════════════

  /// Register a push token with the signaling backend through the OHTTP relay.
  ///
  /// The backend stores: (roomId → pushToken) with a short TTL.
  /// The OHTTP relay sees nothing — the request is fully encrypted.
  /// The push provider (FCM/APNs) sees only the token, not the room.
  Future<void> registerPushToken(String pushToken) async {
    _assertNotDisposed();

    final payload = Uint8List.fromList(utf8.encode(jsonEncode({
      'action': 'register_push',
      'room_id': roomId,
      'token': pushToken,
    })));

    // Encrypt with session key.
    final encrypted = await CryptoService.encrypt(payload, symmetricKey);

    // OHTTP-encapsulate.
    final encapsulation = OhttpBridge.encapsulateRequest(
      configBytes: ohttpConfig,
      requestBytes: encrypted,
    );

    final response = await _httpClient.post(
      Uri.parse(relayUrl),
      headers: {'Content-Type': 'message/ohttp-req'},
      body: encapsulation.request,
    );

    if (response.statusCode != 200 && response.statusCode != 202) {
      throw NotificationException(
        'Push token registration failed: ${response.statusCode}',
      );
    }
  }

  /// Unregister the push token (e.g., on session teardown).
  Future<void> unregisterPushToken(String pushToken) async {
    _assertNotDisposed();

    final payload = Uint8List.fromList(utf8.encode(jsonEncode({
      'action': 'unregister_push',
      'room_id': roomId,
      'token': pushToken,
    })));

    final encrypted = await CryptoService.encrypt(payload, symmetricKey);

    final encapsulation = OhttpBridge.encapsulateRequest(
      configBytes: ohttpConfig,
      requestBytes: encrypted,
    );

    await _httpClient.post(
      Uri.parse(relayUrl),
      headers: {'Content-Type': 'message/ohttp-req'},
      body: encapsulation.request,
    );
  }

  // ═══════════════════════════════════════════════════════════════════════════
  // BACKGROUND WAKE-UP HANDLER
  // ═══════════════════════════════════════════════════════════════════════════

  /// Call this from your platform-specific push notification handler
  /// (e.g., FirebaseMessaging.onBackgroundMessage).
  ///
  /// The silent push contains ZERO data — it's just a wake-up trigger.
  /// This method polls the OHTTP mailbox and, if a pending signaling blob
  /// is found, fires [onBackgroundSignal].
  Future<void> handleSilentPush() async {
    _assertNotDisposed();

    // Poll the dead-drop for any pending signaling blobs.
    final result = await signalingService.poll(roomId: roomId);

    if (result != null && onBackgroundSignal != null) {
      await onBackgroundSignal!(result.type, result.payload);
    }
  }

  // ═══════════════════════════════════════════════════════════════════════════
  // SENDING A SILENT PUSH TO THE PEER
  // ═══════════════════════════════════════════════════════════════════════════

  /// After posting an offer to the dead-drop, call this to send the peer
  /// a silent push so they wake up and poll.
  ///
  /// The backend receives (roomId) and looks up the registered push token,
  /// then sends a data-only push with an empty payload.
  Future<void> notifyPeer() async {
    _assertNotDisposed();

    final payload = Uint8List.fromList(utf8.encode(jsonEncode({
      'action': 'notify_peer',
      'room_id': roomId,
    })));

    final encrypted = await CryptoService.encrypt(payload, symmetricKey);

    final encapsulation = OhttpBridge.encapsulateRequest(
      configBytes: ohttpConfig,
      requestBytes: encrypted,
    );

    final response = await _httpClient.post(
      Uri.parse(relayUrl),
      headers: {'Content-Type': 'message/ohttp-req'},
      body: encapsulation.request,
    );

    if (response.statusCode != 200 && response.statusCode != 202) {
      // Non-critical — the peer might have their app open already.
      // Swallow silently; the dead-drop will be polled eventually.
    }
  }

  // ═══════════════════════════════════════════════════════════════════════════
  // LIFECYCLE
  // ═══════════════════════════════════════════════════════════════════════════

  void _assertNotDisposed() {
    if (_disposed) {
      throw StateError('NotificationHandler: used after dispose');
    }
  }

  void dispose() {
    _disposed = true;
    _httpClient.close();
  }
}

class NotificationException implements Exception {
  final String message;
  const NotificationException(this.message);

  @override
  String toString() => 'NotificationException: $message';
}
