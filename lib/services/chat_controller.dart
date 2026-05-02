// ─────────────────────────────────────────────────────────────────────────────
// ChatController — RAM-Only Ephemeral Message Stream
//
// All messages live exclusively in RAM as a List<ChatMessage>.
// No ChangeNotifier, Provider, or widget-tree state is used.
// A StreamController pushes updates to the UI.
//
// Memory Hardening:
//   • wipeMessages() zeros every Uint8List buffer but keeps the stream open
//     so the session stays alive and new messages can flow.
//   • AppLifecycleListener triggers wipeMessages() if the app is backgrounded
//     or hidden for more than 5 minutes.
//   • clearAll() does a full teardown (zeros + closes stream) — used only
//     by Nuke / session end.
//
// All message lists are RAM-only (Volatile memory). No local persistence.
// ─────────────────────────────────────────────────────────────────────────────

import 'dart:async';
import 'dart:convert';
import 'dart:io';
import 'dart:typed_data';

import 'package:flutter/foundation.dart' show debugPrint, kDebugMode;
import 'package:flutter/widgets.dart';

/// A single chat message stored in RAM.
/// Available burn timer presets.
enum BurnDuration {
  off(Duration.zero, 'Off'),
  thirtySeconds(Duration(seconds: 30), '30s'),
  fiveMinutes(Duration(minutes: 5), '5m'),
  oneHour(Duration(hours: 1), '1h'),
  twentyFourHours(Duration(hours: 24), '24h');

  final Duration duration;
  final String label;
  const BurnDuration(this.duration, this.label);
}

class ChatMessage {
  /// Raw plaintext bytes (zeroed on burn/clearAll).
  Uint8List content;

  /// Whether this message was sent by us.
  final bool isMine;

  /// Whether this is a local-only system event (e.g. "Peer connected").
  final bool isSystem;

  /// Wall-clock timestamp (never persisted — RAM only).
  final DateTime timestamp;

  /// If this is a file message, the path where the file was saved.
  /// Null for text messages.
  final String? filePath;

  /// If this is a file message, the original filename.
  final String? fileName;

  /// Burn timer duration. When non-zero, the message self-destructs after
  /// this duration from when it was first displayed to the user.
  final Duration burnAfter;

  /// Whether this message has been securely erased.
  bool _burned = false;
  bool get isBurned => _burned;

  ChatMessage({
    required this.content,
    required this.isMine,
    this.isSystem = false,
    this.filePath,
    this.fileName,
    this.burnAfter = Duration.zero,
    DateTime? timestamp,
  }) : timestamp = timestamp ?? DateTime.now();

  /// True when this message represents a received/sent file.
  bool get isFile => filePath != null;

  /// Whether this message has a burn timer.
  bool get hasBurnTimer => burnAfter > Duration.zero;

  /// Human-readable text (UTF-8 decode).
  String get text =>
      _burned ? '' : utf8.decode(content, allowMalformed: true);

  /// Securely erase the message content: overwrite with zeros, then ones,
  /// then zeros again (3-pass wipe) to defeat file-carving recovery.
  void secureErase() {
    if (_burned) return;
    // Pass 1: zeros
    content.fillRange(0, content.length, 0x00);
    // Pass 2: ones
    content.fillRange(0, content.length, 0xFF);
    // Pass 3: zeros (final)
    content.fillRange(0, content.length, 0x00);
    _burned = true;
  }
}

class ChatController {
  // ── Message buffer (RAM only) ──────────────────────────────────────────
  final List<ChatMessage> _messages = [];

  // ── Burn timers ────────────────────────────────────────────────────────
  final Map<ChatMessage, Timer> _burnTimers = {};

  /// Current session-wide burn duration. RAM-only, defaults to off.
  BurnDuration burnDuration = BurnDuration.off;

  // ── Stream for the UI ─────────────────────────────────────────────────
  final StreamController<List<ChatMessage>> _streamController =
      StreamController<List<ChatMessage>>.broadcast();

  /// The stream the UI listens to for message updates.
  Stream<List<ChatMessage>> get messageStream => _streamController.stream;

  /// Current snapshot of messages.
  List<ChatMessage> get messages => List.unmodifiable(_messages);

  // ── Lifecycle wipe timer ──────────────────────────────────────────────
  AppLifecycleListener? _lifecycleListener;
  Timer? _wipeTimer;
  static const Duration _wipeTimeout = Duration(seconds: 300); // 5 minutes

  bool _disposed = false;

  // ═══════════════════════════════════════════════════════════════════════════
  // INITIALISATION
  // ═══════════════════════════════════════════════════════════════════════════

  /// Call once after construction to register the lifecycle observer.
  void initialize() {
    _lifecycleListener = AppLifecycleListener(
      onHide: _startWipeTimer,
      onPause: _startWipeTimer,
      onDetach: () => wipeMessages(), // Immediate wipe on detach, keep session alive.
      onResume: _cancelWipeTimer,
      onShow: _cancelWipeTimer,
    );
  }

  static void _log(String msg) {
    if (kDebugMode) debugPrint('[ChatCtrl] $msg');
  }

  // ═══════════════════════════════════════════════════════════════════════════
  // MESSAGE OPERATIONS
  // ═══════════════════════════════════════════════════════════════════════════

  /// Add an outgoing message (sent by us).
  void addSentMessage(Uint8List content) {
    _assertNotDisposed();
    final msg = ChatMessage(
      content: Uint8List.fromList(content),
      isMine: true,
      burnAfter: burnDuration.duration,
    );
    _messages.add(msg);
    _emit();
    _scheduleBurn(msg);
  }

  /// Add a local-only system event (e.g. "Peer connected").
  /// Never sent over the wire — zero metadata leakage.
  void addSystemEvent(String text) {
    _assertNotDisposed();
    final msg = ChatMessage(
      content: Uint8List.fromList(utf8.encode(text)),
      isMine: false,
      isSystem: true,
    );
    _messages.add(msg);
    _emit();
  }

  /// Add an incoming message (received from the peer).
  void addReceivedMessage(Uint8List content) {
    _assertNotDisposed();
    final msg = ChatMessage(
      content: Uint8List.fromList(content),
      isMine: false,
      burnAfter: burnDuration.duration,
    );
    _messages.add(msg);
    _emit();
    _scheduleBurn(msg);
  }

  /// Add an incoming file message (received from the peer).
  void addReceivedFile({
    required Uint8List displayContent,
    required String filePath,
    required String fileName,
  }) {
    _assertNotDisposed();
    final msg = ChatMessage(
      content: Uint8List.fromList(displayContent),
      isMine: false,
      filePath: filePath,
      fileName: fileName,
      burnAfter: burnDuration.duration,
    );
    _messages.add(msg);
    _emit();
    _scheduleBurn(msg);
  }

  /// Add an outgoing file message (sent by us).
  void addSentFile({
    required Uint8List displayContent,
    required String filePath,
    required String fileName,
  }) {
    _assertNotDisposed();
    final msg = ChatMessage(
      content: Uint8List.fromList(displayContent),
      isMine: true,
      filePath: filePath,
      fileName: fileName,
      burnAfter: burnDuration.duration,
    );
    _messages.add(msg);
    _emit();
    _scheduleBurn(msg);
  }

  void _emit() {
    if (!_streamController.isClosed) {
      _streamController.add(List.unmodifiable(_messages));
    }
  }

  // ═════════════════════════════════════════════════════════════════════════════
  // BURN TIMER — Disappearing Messages
  // ═════════════════════════════════════════════════════════════════════════════

  /// Schedule a burn (secure erase + remove) after the message's burn timer.
  void _scheduleBurn(ChatMessage msg) {
    if (!msg.hasBurnTimer) return;

    _burnTimers[msg] = Timer(msg.burnAfter, () {
      _burnMessage(msg);
    });
  }

  /// Securely erase a single message and remove it from the list.
  void _burnMessage(ChatMessage msg) {
    // 3-pass secure erase of the content bytes.
    msg.secureErase();

    // If this is a file, securely delete the file on disk.
    if (msg.filePath != null) {
      _secureDeleteFile(msg.filePath!);
    }

    // Remove from the list and update the UI.
    _messages.remove(msg);
    _burnTimers.remove(msg);
    _emit();
    _log('message burned (${msg.burnAfter.inSeconds}s timer)');
  }

  /// Securely delete a file: overwrite with zeros, then delete.
  void _secureDeleteFile(String path) {
    try {
      final file = File(path);
      if (file.existsSync()) {
        final len = file.lengthSync();
        // Overwrite with zeros.
        file.writeAsBytesSync(Uint8List(len), flush: true);
        // Overwrite with ones.
        file.writeAsBytesSync(Uint8List(len)..fillRange(0, len, 0xFF), flush: true);
        // Delete.
        file.deleteSync();
        _log('securely deleted file: $path');
      }
    } catch (e) {
      _log('secure file delete failed: $e');
    }
  }

  /// Cancel all active burn timers.
  void _cancelBurnTimers() {
    for (final timer in _burnTimers.values) {
      timer.cancel();
    }
    _burnTimers.clear();
  }

  // ═══════════════════════════════════════════════════════════════════════════
  // MEMORY HARDENING — SECURE WIPE
  // ═══════════════════════════════════════════════════════════════════════════

  /// Zero every message buffer and clear the list, but keep the stream
  /// open so the session stays alive. New messages can still be sent and
  /// received after this call — the UI will simply show an empty chat.
  void wipeMessages() {
    _cancelBurnTimers();
    for (final msg in _messages) {
      msg.secureErase();
    }
    _messages.clear();
    _emit(); // Push empty list to the UI.
  }

  /// Zero every message buffer, clear the list, and permanently close the
  /// stream. After this call the controller is disposed — create a new
  /// session to chat again. Used only by Nuke / session teardown.
  void clearAll() {
    wipeMessages();

    // ── Close the stream ────────────────────────────────────────────────
    if (!_streamController.isClosed) {
      _streamController.close();
    }

    _cancelWipeTimer();
    _disposed = true;
  }

  // ── Wipe Timer ────────────────────────────────────────────────────────

  void _startWipeTimer() {
    _cancelWipeTimer();
    _wipeTimer = Timer(_wipeTimeout, () {
      wipeMessages(); // Wipe messages only — keep the session alive.
    });
  }

  void _cancelWipeTimer() {
    _wipeTimer?.cancel();
    _wipeTimer = null;
  }

  // ── Lifecycle ─────────────────────────────────────────────────────────

  void _assertNotDisposed() {
    if (_disposed) throw StateError('ChatController: used after clearAll()');
  }

  /// Full disposal — zeros all buffers and removes the lifecycle listener.
  void dispose() {
    if (!_disposed) clearAll();
    _cancelBurnTimers();
    _lifecycleListener?.dispose();
    _lifecycleListener = null;
  }
}
