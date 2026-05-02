// ─────────────────────────────────────────────────────────────────────────────
// PanicGestureService — Physical Security via Accelerometer
//
// Two panic gestures for physical OpSec:
//
//   1. FLIP-TO-LOCK: Phone placed face-down (Z-axis inversion) triggers an
//      immediate screen lock + RAM scrub. Non-destructive — biometric unlock
//      restores the session. Protects against "grab from hand → read screen."
//
//   2. SHAKE-TO-NUKE: Three violent shakes within 1 second triggers a full
//      emergency wipe (nukeAll). Destructive — all keys zeroed, all stores
//      nuked, process killed. Protects against imminent device seizure.
//
// Technical notes:
//   • Uses sensors_plus accelerometerEventStream (raw, no gravity filter).
//   • Only active while the app is in the foreground — Android suspends
//     sensor listeners when the Activity is paused.
//   • Face-down detection uses a sustained Z-axis < -8.0 m/s² for 300ms
//     to avoid false triggers from brief flips.
//   • Shake detection requires magnitude > 25 m/s² (very violent) with
//     3 spikes in <1s. Normal phone handling never triggers this.
// ─────────────────────────────────────────────────────────────────────────────

import 'dart:async';
import 'dart:math';

import 'package:flutter/foundation.dart' show VoidCallback, debugPrint, kDebugMode;
import 'package:sensors_plus/sensors_plus.dart';

/// Thresholds tuned to avoid false positives.
const double _kFaceDownZThreshold = -8.0; // m/s² (gravity is ~9.8)
const Duration _kFaceDownHoldTime = Duration(milliseconds: 300);
const double _kShakeMagnitudeThreshold = 25.0; // m/s² (very violent)
const int _kShakeCountRequired = 3;
const Duration _kShakeWindow = Duration(seconds: 1);

class PanicGestureService {
  /// Callback when face-down is detected (lock + RAM scrub).
  final VoidCallback? onFlipToLock;

  /// Callback when shake-to-nuke is detected (emergency wipe).
  final VoidCallback? onShakeToNuke;

  StreamSubscription<AccelerometerEvent>? _subscription;

  // ── Face-down state ────────────────────────────────────────────────────
  DateTime? _faceDownStart;
  bool _faceDownTriggered = false;

  // ── Shake state ────────────────────────────────────────────────────────
  final List<DateTime> _shakeTimestamps = [];
  bool _nukeTriggered = false;

  PanicGestureService({
    this.onFlipToLock,
    this.onShakeToNuke,
  });

  /// Start listening to accelerometer events.
  void start() {
    _subscription?.cancel();
    _faceDownTriggered = false;
    _nukeTriggered = false;
    _shakeTimestamps.clear();

    try {
      _subscription = accelerometerEventStream().listen(
        _onAccelerometerEvent,
        onError: (_) {
          // Sensor error mid-stream — disable gracefully.
          if (kDebugMode) debugPrint('[PanicGesture] sensor stream error — disabled');
          _subscription?.cancel();
          _subscription = null;
        },
      );
    } catch (e) {
      // No accelerometer hardware (budget tablets / emulators).
      if (kDebugMode) debugPrint('[PanicGesture] accelerometer unavailable — disabled ($e)');
      _subscription = null;
      return;
    }

    if (kDebugMode) debugPrint('[PanicGesture] started');
  }

  /// Stop listening (saves battery when app is backgrounded).
  void stop() {
    _subscription?.cancel();
    _subscription = null;
    _faceDownStart = null;
    _faceDownTriggered = false;
    _shakeTimestamps.clear();
    if (kDebugMode) debugPrint('[PanicGesture] stopped');
  }

  void dispose() {
    stop();
  }

  void _onAccelerometerEvent(AccelerometerEvent event) {
    _checkFaceDown(event);
    _checkShake(event);
  }

  // ═══════════════════════════════════════════════════════════════════════════
  // FLIP-TO-LOCK — Face-down detection via Z-axis inversion
  // ═══════════════════════════════════════════════════════════════════════════

  void _checkFaceDown(AccelerometerEvent event) {
    if (_faceDownTriggered) return; // already triggered this session

    if (event.z < _kFaceDownZThreshold) {
      // Phone is face-down. Start or continue the hold timer.
      _faceDownStart ??= DateTime.now();

      if (DateTime.now().difference(_faceDownStart!) >= _kFaceDownHoldTime) {
        _faceDownTriggered = true;
        if (kDebugMode) debugPrint('[PanicGesture] FLIP-TO-LOCK triggered');
        onFlipToLock?.call();
      }
    } else {
      // Phone is right-side up — reset.
      _faceDownStart = null;
    }
  }

  /// Reset the face-down trigger so it can fire again (e.g. after unlock).
  void resetFlipTrigger() {
    _faceDownTriggered = false;
    _faceDownStart = null;
  }

  // ═══════════════════════════════════════════════════════════════════════════
  // SHAKE-TO-NUKE — Violent shake detection via acceleration magnitude
  // ═══════════════════════════════════════════════════════════════════════════

  void _checkShake(AccelerometerEvent event) {
    if (_nukeTriggered) return; // one-shot

    // Compute total acceleration magnitude.
    final magnitude = sqrt(
      event.x * event.x + event.y * event.y + event.z * event.z,
    );

    if (magnitude > _kShakeMagnitudeThreshold) {
      final now = DateTime.now();
      _shakeTimestamps.add(now);

      // Prune old timestamps outside the window.
      _shakeTimestamps.removeWhere(
        (t) => now.difference(t) > _kShakeWindow,
      );

      if (_shakeTimestamps.length >= _kShakeCountRequired) {
        _nukeTriggered = true;
        _shakeTimestamps.clear();
        if (kDebugMode) debugPrint('[PanicGesture] SHAKE-TO-NUKE triggered');
        onShakeToNuke?.call();
      }
    }
  }
}
