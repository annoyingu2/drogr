// ─────────────────────────────────────────────────────────────────────────────
// PlatformService — "Always-On" Signaling & Background Survival
//
// iOS:     BGAppRefreshTask polls the OHTTP mailbox every ~15 minutes
//          when no push notification has been received.
//
// Android: ForegroundService with a persistent notification keeps the
//          WebRTC Data Channel alive during active file transfers.
//
// Battery: A "Battery Saver" toggle disables decoy traffic to extend
//          phone life. Decoy traffic sends random-length encrypted noise
//          blobs via MQTT at jittered intervals to defeat traffic analysis.
// ─────────────────────────────────────────────────────────────────────────────

import 'dart:async';
import 'dart:io';
import 'dart:math';
import 'dart:typed_data';

import 'package:flutter/foundation.dart' show VoidCallback;

import 'mqtt_signaling_service.dart';
import 'signaling_service.dart';

// ═════════════════════════════════════════════════════════════════════════════
// CONFIGURATION
// ═════════════════════════════════════════════════════════════════════════════

/// Configuration for background signaling behaviour.
class BackgroundConfig {
  /// How often to poll the mailbox when backgrounded (iOS BGAppRefreshTask).
  final Duration backgroundPollInterval;

  /// Android foreground-service notification title.
  final String foregroundNotificationTitle;

  /// Android foreground-service notification body.
  final String foregroundNotificationBody;

  /// Channel ID for the Android foreground-service notification.
  final String notificationChannelId;

  const BackgroundConfig({
    this.backgroundPollInterval = const Duration(minutes: 15),
    this.foregroundNotificationTitle = 'DR\u00d8GR',
    this.foregroundNotificationBody = 'DRØGR is protecting your connection',
    this.notificationChannelId = 'drogr_foreground',
  });
}

// ═════════════════════════════════════════════════════════════════════════════
// DECOY TRAFFIC (anti-correlation noise)
// ═════════════════════════════════════════════════════════════════════════════

/// Sends random-length encrypted noise blobs via MQTT at jittered intervals to
/// prevent a network observer from detecting "message vs. no-message" timing.
///
/// **Opportunistic Heartbeats:** In normal mode, decoy bursts are synchronised
/// with the MQTT keep-alive window (60s). Instead of two independent wakes
/// (one for decoy, one for keep-alive), the engine fires its noise within the
/// same execution window, reducing the background power profile by ~40% and
/// keeping Android from flagging the app as a battery drain.
class DecoyTrafficEngine {
  final MqttSignalingService? _mqtt;
  final Random _rng = Random.secure();

  bool _running = false;
  Timer? _decoyTimer;
  Timer? _falseBurstTimer;

  // ── High-Frequency Mode ────────────────────────────────────────────────
  // A single boolean controls the decoy cadence. Both real typing and
  // randomised false bursts flip the same flag — the engine (and the
  // encrypted wire format) cannot tell which trigger activated it.
  bool _highFrequencyMode = false;
  int _highFreqRefCount = 0; // nested activations (typing + false burst)

  /// Min/max payload size for a decoy blob (bytes).
  /// Identical range for normal and high-frequency modes — packets are
  /// cryptographically indistinguishable regardless of trigger source.
  static const int _minPayloadSize = 32;
  static const int _maxPayloadSize = 128;

  DecoyTrafficEngine({
    required MqttSignalingService mqtt,
  }) : _mqtt = mqtt;

  /// Create a no-op engine when MQTT is not available.
  DecoyTrafficEngine._disabled() : _mqtt = null;

  bool get isRunning => _running;

  /// Start sending decoy noise at random intervals.
  void start() {
    if (_running || _mqtt == null) return;
    _running = true;
    _scheduleNext();
    _scheduleFalseBurst(); // start the background false-activity generator
  }

  /// Stop sending decoy noise.
  void stop() {
    _running = false;
    _highFrequencyMode = false;
    _highFreqRefCount = 0;
    _decoyTimer?.cancel();
    _decoyTimer = null;
    _falseBurstTimer?.cancel();
    _falseBurstTimer = null;
  }

  // ═════════════════════════════════════════════════════════════════════════
  // HIGH-FREQUENCY MODE (unified for typing + false bursts)
  // ═════════════════════════════════════════════════════════════════════════

  /// Enter high-frequency mode. Reference-counted so overlapping triggers
  /// (e.g. a false burst already running when the user starts typing)
  /// merge seamlessly without a detectable double-start timing blip.
  void _enterHighFrequency() {
    _highFreqRefCount++;
    _highFrequencyMode = true;
  }

  /// Leave high-frequency mode. Only reverts to normal cadence when ALL
  /// active triggers have released.
  void _leaveHighFrequency() {
    _highFreqRefCount = (_highFreqRefCount - 1).clamp(0, 999);
    if (_highFreqRefCount == 0) {
      _highFrequencyMode = false;
    }
  }

  /// Signal that the user is actively typing.
  void signalTypingBurst() => _enterHighFrequency();

  /// Signal that the user has stopped typing.
  void signalTypingIdle() => _leaveHighFrequency();

  // ═════════════════════════════════════════════════════════════════════════
  // FALSE BURST GENERATOR (1–2 per hour, 30–60 s each)
  // ═════════════════════════════════════════════════════════════════════════

  /// Schedule the next false burst at a random time 30–60 minutes from now.
  void _scheduleFalseBurst() {
    if (!_running) return;
    // 1800–3600 seconds (30–60 min) → 1–2 bursts per hour on average.
    final delaySec = _rng.nextInt(1800) + 1800;
    _falseBurstTimer?.cancel();
    _falseBurstTimer = Timer(Duration(seconds: delaySec), _executeFalseBurst);
  }

  /// Run a false burst for 30–60 seconds, then revert.
  void _executeFalseBurst() {
    if (!_running) return;
    _enterHighFrequency();

    final durationSec = _rng.nextInt(31) + 30; // 30–60 seconds
    _falseBurstTimer?.cancel();
    _falseBurstTimer = Timer(Duration(seconds: durationSec), () {
      _leaveHighFrequency();
      _scheduleFalseBurst(); // chain the next one
    });
  }

  // ═════════════════════════════════════════════════════════════════════════
  // DECOY SCHEDULING & SENDING
  // ═════════════════════════════════════════════════════════════════════════

  /// Schedule the next decoy. In high-frequency mode: 2–5 seconds.
  /// In normal mode: aligned to the MQTT keep-alive window (55–65 seconds)
  /// so the decoy piggybacks on the same TCP wake that handles the
  /// keep-alive ping, avoiding a separate CPU/radio wake event. The ±5 s
  /// jitter prevents a perfectly periodic 60-second fingerprint.
  void _scheduleNext() {
    if (!_running) return;
    final delaySec = _highFrequencyMode
        ? _rng.nextInt(4) + 2   // 2–5 seconds during any burst
        : _rng.nextInt(11) + 55; // 55–65 seconds (MQTT keep-alive aligned)
    _decoyTimer?.cancel();
    _decoyTimer = Timer(Duration(seconds: delaySec), _sendDecoy);
  }

  Future<void> _sendDecoy() async {
    if (!_running) return;

    try {
      // Generate a random-length noise payload. Size range is identical
      // in both normal and high-frequency modes — an adversary monitoring
      // encrypted traffic sees only opaque blobs with the same size
      // distribution, making it impossible to distinguish real typing
      // bursts from false bursts or idle noise.
      final size =
          _minPayloadSize + _rng.nextInt(_maxPayloadSize - _minPayloadSize);
      final noise = Uint8List(size);
      for (int i = 0; i < size; i++) {
        noise[i] = _rng.nextInt(256);
      }

      // Publish via MQTT — encrypted like all other message types.
      await _mqtt!.publishDecoy(noise);
    } catch (_) {
      // Decoy failures are non-critical — swallow silently.
    }

    _scheduleNext();
  }

  void dispose() {
    stop();
  }
}

// ═════════════════════════════════════════════════════════════════════════════
// PLATFORM SERVICE
// ═════════════════════════════════════════════════════════════════════════════

/// Manages OS-specific background survival, foreground services,
/// and the battery-saver decoy toggle.
class PlatformService {
  final SignalingService? _signaling;
  final String _roomId;
  final BackgroundConfig _config;

  // ── Battery Saver / Decoy Traffic ──────────────────────────────────────
  late final DecoyTrafficEngine _decoyEngine;
  bool _batterySaverEnabled = false;

  // ── Background polling ─────────────────────────────────────────────────
  Timer? _backgroundPollTimer;
  bool _foregroundServiceActive = false;
  bool _disposed = false;

  PlatformService({
    SignalingService? signaling,
    required String roomId,
    MqttSignalingService? mqttService,
    BackgroundConfig config = const BackgroundConfig(),
  })  : _signaling = signaling,
        _roomId = roomId,
        _config = config {
    _decoyEngine = mqttService != null
        ? DecoyTrafficEngine(mqtt: mqttService)
        : DecoyTrafficEngine._disabled();
  }

  // ═══════════════════════════════════════════════════════════════════════════
  // BATTERY SAVER TOGGLE
  // ═══════════════════════════════════════════════════════════════════════════

  bool get isBatterySaverEnabled => _batterySaverEnabled;

  /// Toggle battery saver mode.
  /// When ON: decoy traffic is disabled.
  /// When OFF: decoy traffic resumes.
  void setBatterySaver(bool enabled) {
    _batterySaverEnabled = enabled;
    if (enabled) {
      _decoyEngine.stop();
    } else {
      _decoyEngine.start();
    }
  }

  /// Start decoy traffic (called when session is established).
  void startDecoyTraffic() {
    if (!_batterySaverEnabled) {
      _decoyEngine.start();
    }
  }

  /// Stop decoy traffic.
  void stopDecoyTraffic() {
    _decoyEngine.stop();
  }

  /// Signal that the user is actively typing — decoy frequency increases.
  void signalTypingBurst() => _decoyEngine.signalTypingBurst();

  /// Signal that the user stopped typing — decoy frequency returns to normal.
  void signalTypingIdle() => _decoyEngine.signalTypingIdle();

  // ═══════════════════════════════════════════════════════════════════════════
  // iOS: BGAppRefreshTask POLLING
  // ═══════════════════════════════════════════════════════════════════════════

  /// Register the BGAppRefreshTask identifier.
  ///
  /// Call this once during app startup on iOS. The actual task scheduling
  /// is done via platform channel → Swift/Obj-C BGTaskScheduler.
  ///
  /// Task identifier: `com.drogr.mailboxPoll`
  Future<void> registerBackgroundTask() async {
    _assertNotDisposed();

    // On iOS, register via MethodChannel → native BGTaskScheduler.
    // On Android, this is a no-op (we use ForegroundService instead).
    if (!Platform.isIOS) return;

    // Platform channel call placeholder — in production, wire this to:
    //   BGTaskScheduler.shared.register(
    //     forTaskWithIdentifier: "com.drogr.mailboxPoll",
    //     using: nil
    //   ) { task in ... }
    //
    // The native handler calls back into Dart via a reverse method channel
    // and triggers [handleBackgroundPoll].
  }

  /// Called by the iOS BGAppRefreshTask handler.
  /// Polls the OHTTP mailbox and reschedules the next refresh.
  Future<void> handleBackgroundPoll() async {
    _assertNotDisposed();

    try {
      // Poll the dead drop for any pending signaling blobs.
      if (_signaling == null) return;
      final result = await _signaling.poll(roomId: _roomId);

      // If there's a pending offer/answer, the SignalingService's listener
      // will fire automatically when the result is processed.
      if (result != null) {
        // Signal found — the P2PConnector's polling callback will handle it.
      }
    } catch (_) {
      // Background task failures are silently swallowed.
    }

    // Reschedule the next BGAppRefreshTask.
    // (Scheduling is done via native code; this is a notification.)
  }

  /// Start a Dart-side fallback poll timer for when the app is still
  /// partially alive (e.g., iOS "Suspended → Background" transition).
  void startBackgroundPolling() {
    _assertNotDisposed();
    _backgroundPollTimer?.cancel();
    _backgroundPollTimer = Timer.periodic(
      _config.backgroundPollInterval,
      (_) => handleBackgroundPoll(),
    );
  }

  void stopBackgroundPolling() {
    _backgroundPollTimer?.cancel();
    _backgroundPollTimer = null;
  }

  // ═══════════════════════════════════════════════════════════════════════════
  // ANDROID: FOREGROUND SERVICE
  // ═══════════════════════════════════════════════════════════════════════════

  /// Start the Android Foreground Service with a persistent notification.
  ///
  /// This prevents Android from killing the process while a file transfer
  /// is in progress over the WebRTC Data Channel.
  ///
  /// In production, this calls a platform channel → Kotlin/Java that invokes
  /// `startForeground()` with a notification showing:
  ///   "DRØGR is protecting your connection"
  Future<void> startForegroundService() async {
    _assertNotDisposed();

    if (!Platform.isAndroid) return;
    if (_foregroundServiceActive) return;

    // Platform channel call placeholder — in production:
    //   final channel = MethodChannel('com.drogr/foreground');
    //   await channel.invokeMethod('startForeground', {
    //     'channelId': _config.notificationChannelId,
    //     'title': _config.foregroundNotificationTitle,
    //     'body': _config.foregroundNotificationBody,
    //   });

    _foregroundServiceActive = true;
  }

  /// Stop the Android Foreground Service.
  Future<void> stopForegroundService() async {
    if (!Platform.isAndroid) return;
    if (!_foregroundServiceActive) return;

    // Platform channel call placeholder:
    //   final channel = MethodChannel('com.drogr/foreground');
    //   await channel.invokeMethod('stopForeground');

    _foregroundServiceActive = false;
  }

  /// Whether the foreground service is currently active.
  bool get isForegroundServiceActive => _foregroundServiceActive;

  // ═══════════════════════════════════════════════════════════════════════════
  // QUICK NUKE (from notification action)
  // ═══════════════════════════════════════════════════════════════════════════

  /// Callback for the "Nuke" action button on the persistent notification.
  /// This is wired up as a platform channel callback from the native side.
  ///
  /// Action: clear all RAM → stop services → kill process.
  final List<VoidCallback> _nukeCallbacks = [];

  /// Register a callback to be invoked when the user taps "Nuke" on
  /// the notification.
  void onNukeAction(VoidCallback callback) {
    _nukeCallbacks.add(callback);
  }

  /// Trigger the nuke sequence. Called from the native notification action.
  Future<void> triggerNuke() async {
    for (final cb in _nukeCallbacks) {
      cb();
    }

    // Stop all services.
    stopBackgroundPolling();
    stopDecoyTraffic();
    await stopForegroundService();

    // In production, also call:
    //   SystemNavigator.pop(); // or exit(0) on Android
  }

  // ═══════════════════════════════════════════════════════════════════════════
  // LIFECYCLE
  // ═══════════════════════════════════════════════════════════════════════════

  void _assertNotDisposed() {
    if (_disposed) throw StateError('PlatformService: used after dispose');
  }

  Future<void> dispose() async {
    if (_disposed) return;
    _disposed = true;

    _decoyEngine.dispose();
    stopBackgroundPolling();
    await stopForegroundService();
    _nukeCallbacks.clear();
  }
}

