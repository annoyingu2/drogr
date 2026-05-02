// ─────────────────────────────────────────────────────────────────────────────
// ChatForegroundService — Platform channel wrapper for Android foreground
// service that keeps the MQTT connection alive during a chat session.
//
// Shows a persistent "DRØGR: Secure Ghost-Link Active" notification.
// Prevents Samsung S25 and other aggressive-kill OEMs from terminating
// the Flutter engine and MQTT socket when the screen is off or the app
// is backgrounded.
//
// Note: The 5-minute Ghost auto-wipe policy is still enforced by
// MqttSignalingService.onAppBackground() — this service only keeps the
// process alive so that the wipe timer actually fires instead of the OS
// killing the process before the timer expires.
// ─────────────────────────────────────────────────────────────────────────────

import 'dart:io';
import 'package:flutter/services.dart';
import 'package:flutter/foundation.dart' show debugPrint, kDebugMode;

class ChatForegroundService {
  static const _channel = MethodChannel('drogr/chat_service');

  static bool _running = false;

  /// Whether the chat foreground service is currently active.
  static bool get isRunning => _running;

  /// Start the foreground service (Android only).
  ///
  /// Call this when a chat session becomes active (MQTT relay connected
  /// or P2P connected) to prevent the OS from killing the process.
  static Future<void> start() async {
    if (!Platform.isAndroid) return;
    if (_running) return;
    try {
      await _channel.invokeMethod('startChatService');
      _running = true;
      if (kDebugMode) debugPrint('[ChatService] foreground service started');
    } on PlatformException catch (e) {
      if (kDebugMode) debugPrint('[ChatService] start failed: $e');
    }
  }

  /// Stop the foreground service.
  ///
  /// Call this when the chat session ends (dispose, ghost wipe, user exit).
  static Future<void> stop() async {
    if (!Platform.isAndroid) return;
    if (!_running) return;
    try {
      await _channel.invokeMethod('stopChatService');
      _running = false;
      if (kDebugMode) debugPrint('[ChatService] foreground service stopped');
    } on PlatformException catch (e) {
      if (kDebugMode) debugPrint('[ChatService] stop failed: $e');
    }
  }
}
