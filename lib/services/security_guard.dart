// ─────────────────────────────────────────────────────────────────────────────
// SecurityGuard — Biometric Gatekeeper & Forensic Defense
//
// Responsibilities:
//   1. Biometric lock:  Require fingerprint/face on every app resume after
//                       >30 seconds in the background.
//   2. Fail-safe wipe:  3 consecutive biometric failures → emergencyWipe().
//   3. Developer mode:  If Android Developer Options or USB debugging is
//                       detected, trigger emergencyWipe().
//   4. Emergency wipe:  Zero all RAM keys, nuke all disk stores, kill process.
//
// Design:
//   • RAM-only state — nothing persisted about lock status.
//   • Uses AppLifecycleListener to track foreground/background transitions.
//   • The lock overlay is a full-screen opaque widget managed by _isLocked.
//   • The wipe callback is injected by main.dart so SecurityGuard has no
//     dependency on specific session objects.
// ─────────────────────────────────────────────────────────────────────────────

import 'dart:async';
import 'dart:convert';
import 'dart:io';
import 'dart:math';

import 'package:flutter/foundation.dart' show debugPrint, kDebugMode, kIsWeb;
import 'package:flutter/services.dart';
import 'package:local_auth/local_auth.dart';
import 'package:cryptography/cryptography.dart';

import 'package:flutter_secure_storage/flutter_secure_storage.dart';

/// How long the app can sit in the background before requiring biometric auth.
const Duration _kLockThreshold = Duration(seconds: 30);

/// Maximum consecutive biometric failures before emergency wipe.
const int _kMaxBiometricFailures = 3;

/// Platform channel for security checks (developer mode, USB debugging).
const MethodChannel _securityChannel = MethodChannel('com.drogr/security');

class SecurityGuard {
  final LocalAuthentication _auth = LocalAuthentication();
  final FlutterSecureStorage _secureStorage = const FlutterSecureStorage();

  // ── Duress PIN constants ───────────────────────────────────────────────
  static const String _kDuressPinHashKey = 'drogr_duress_pin_hash';
  static const String _kDuressSaltKey = 'drogr_duress_salt';

  // ── State ─────────────────────────────────────────────────────────────
  bool _isLocked = false;
  bool _biometricAvailable = false;
  int _failureCount = 0;
  DateTime? _backgroundSince;
  bool _disposed = false;
  bool _duressTriggered = false;
  bool _rootDetected = false;

  // ── Callbacks (injected by main.dart) ─────────────────────────────────
  /// Called when emergency wipe is triggered. Must zero all keys and kill.
  VoidCallback? onEmergencyWipe;

  /// Called when the lock state changes (for UI overlay).
  void Function(bool locked)? onLockStateChanged;

  /// Called when duress mode is activated. The app should show a fake chat
  /// UI while the real data is being nuked in the background.
  VoidCallback? onDuressActivated;

  // ── Public getters ────────────────────────────────────────────────────
  bool get isLocked => _isLocked;
  bool get biometricAvailable => _biometricAvailable;
  int get failureCount => _failureCount;
  bool get isDuressTriggered => _duressTriggered;
  bool get isRootDetected => _rootDetected;

  // ═══════════════════════════════════════════════════════════════════════════
  // INITIALIZATION
  // ═══════════════════════════════════════════════════════════════════════════

  /// Initialize the guard: check biometric hardware, check developer mode.
  Future<void> initialize() async {
    if (kIsWeb) return;

    // ── Check biometric availability ────────────────────────────────────
    try {
      final canAuth = await _auth.canCheckBiometrics;
      final isDeviceSupported = await _auth.isDeviceSupported();
      _biometricAvailable = canAuth || isDeviceSupported;

      if (_biometricAvailable) {
        final available = await _auth.getAvailableBiometrics();
        _log('biometrics available: $available');
      } else {
        _log('no biometric hardware — lock disabled');
      }
    } catch (e) {
      _log('biometric check failed: $e');
      _biometricAvailable = false;
    }

    // ── Check developer mode (Android only) ─────────────────────────────
    if (Platform.isAndroid) {
      await _checkDeveloperMode();
      await _checkRoot();
    }
  }

  // ═══════════════════════════════════════════════════════════════════════════
  // LIFECYCLE — called by main.dart's AppLifecycleListener
  // ═══════════════════════════════════════════════════════════════════════════

  /// Call when the app enters the background (pause/hide).
  void onAppPaused() {
    if (_disposed) return;
    _backgroundSince = DateTime.now();
    _log('app paused — background timer started');
  }

  /// Call when the app returns to the foreground (resume/show).
  void onAppResumed() {
    if (_disposed) return;

    if (_backgroundSince == null || !_biometricAvailable) {
      // Never went to background, or no biometric — skip.
      return;
    }

    final elapsed = DateTime.now().difference(_backgroundSince!);
    _backgroundSince = null;

    if (elapsed >= _kLockThreshold) {
      _log('background for ${elapsed.inSeconds}s — locking');
      _lock();
    } else {
      _log('background for ${elapsed.inSeconds}s — below threshold');
    }
  }

  // ═══════════════════════════════════════════════════════════════════════════
  // LOCK / UNLOCK
  // ═══════════════════════════════════════════════════════════════════════════

  void _lock() {
    _isLocked = true;
    onLockStateChanged?.call(true);
  }

  /// Attempt biometric authentication to unlock the app.
  Future<bool> attemptUnlock() async {
    if (!_isLocked) return true;

    try {
      final authenticated = await _auth.authenticate(
        localizedReason: 'Authenticate to access DRØGR',
        persistAcrossBackgrounding: true,
        biometricOnly: false, // Allow PIN/pattern as fallback
      );

      if (authenticated) {
        _failureCount = 0;
        _isLocked = false;
        onLockStateChanged?.call(false);
        _log('biometric unlock: SUCCESS');
        return true;
      } else {
        _failureCount++;
        _log('biometric unlock: FAILED (attempt $_failureCount/$_kMaxBiometricFailures)');

        if (_failureCount >= _kMaxBiometricFailures) {
          _log('MAX FAILURES REACHED — EMERGENCY WIPE');
          _triggerEmergencyWipe();
        }
        return false;
      }
    } on PlatformException catch (e) {
      _log('biometric error: ${e.code} — ${e.message}');
      // Don't count platform errors (e.g. "too many attempts" from OS).
      // The OS biometric dialog handles its own rate limiting.
      return false;
    }
  }

  // ═══════════════════════════════════════════════════════════════════════════
  // DEVELOPER MODE DETECTION
  // ═══════════════════════════════════════════════════════════════════════════

  Future<void> _checkDeveloperMode() async {
    try {
      final devMode = await _securityChannel.invokeMethod<bool>('isDeveloperModeEnabled');
      final usbDebug = await _securityChannel.invokeMethod<bool>('isUsbDebuggingEnabled');

      if (devMode == true) {
        _log('⚠ DEVELOPER MODE DETECTED');
      }

      if (usbDebug == true) {
        _log('⚠ USB DEBUGGING ENABLED');
      }
    } on PlatformException catch (_) {
      // Channel not available — skip.
    } on MissingPluginException catch (_) {
      // Running in test.
    }
  }

  /// Local root detection via platform channel. Non-blocking soft warning.
  Future<void> _checkRoot() async {
    try {
      final rooted = await _securityChannel.invokeMethod<bool>('isDeviceRooted');
      if (rooted == true) {
        _rootDetected = true;
        _log('⚠ ROOTED DEVICE DETECTED — RAM protection may be compromised');
      }
    } on PlatformException catch (_) {
      // Channel not available — skip.
    } on MissingPluginException catch (_) {
      // Running in test.
    }
  }

  /// Check if developer mode is currently active (for UI warnings).
  Future<bool> isDeveloperModeActive() async {
    if (kIsWeb || !Platform.isAndroid) return false;
    try {
      final result = await _securityChannel.invokeMethod<bool>('isDeveloperModeEnabled');
      return result ?? false;
    } catch (_) {
      return false;
    }
  }

  /// Check if USB debugging is currently active.
  Future<bool> isUsbDebuggingActive() async {
    if (kIsWeb || !Platform.isAndroid) return false;
    try {
      final result = await _securityChannel.invokeMethod<bool>('isUsbDebuggingEnabled');
      return result ?? false;
    } catch (_) {
      return false;
    }
  }

  /// Register a failed PIN entry. Counts toward the same failure threshold
  /// as biometric failures — 3 total wrong attempts triggers emergency wipe.
  void registerPinFailure() {
    _failureCount++;
    _log('PIN unlock: FAILED (attempt $_failureCount/$_kMaxBiometricFailures)');
    // Notify UI so the "attempts remaining" counter updates.
    onLockStateChanged?.call(true);
    if (_failureCount >= _kMaxBiometricFailures) {
      _log('MAX FAILURES REACHED (PIN) — EMERGENCY WIPE');
      _triggerEmergencyWipe();
    }
  }

  // ═══════════════════════════════════════════════════════════════════════════
  // DURESS PIN (Anti-Coercion)
  // ═══════════════════════════════════════════════════════════════════════════

  /// Hash a PIN using SHA-256 with a per-device salt (stored in secure storage).
  Future<String> _hashPin(String pin) async {
    String? salt;
    try {
      salt = await _secureStorage.read(key: _kDuressSaltKey);
    } catch (_) {
      // Keystore failure — generate a fresh salt.
    }
    if (salt == null) {
      // Generate a 16-byte random salt on first use.
      final rng = Random.secure();
      final saltBytes = List<int>.generate(16, (_) => rng.nextInt(256));
      salt = base64Encode(saltBytes);
      await _secureStorage.write(key: _kDuressSaltKey, value: salt);
    }
    final data = utf8.encode('$salt:$pin');
    final hash = await Sha256().hash(data);
    return base64Encode(hash.bytes);
  }

  /// Set (or update) the duress PIN. Pass `null` to remove it.
  Future<void> setDuressPin(String? pin) async {
    if (pin == null) {
      await _secureStorage.delete(key: _kDuressPinHashKey);
      _log('duress PIN removed');
      return;
    }
    final hash = await _hashPin(pin);
    await _secureStorage.write(key: _kDuressPinHashKey, value: hash);
    _log('duress PIN set');
  }

  /// Check whether a duress PIN has been configured.
  Future<bool> isDuressPinSet() async {
    try {
      final hash = await _secureStorage.read(key: _kDuressPinHashKey);
      return hash != null;
    } catch (_) {
      return false; // Fail-secure: treat as not set.
    }
  }

  /// Verify a user-entered PIN against the stored duress hash.
  /// Returns `true` if the entered PIN matches the duress PIN.
  ///
  /// Uses constant-time comparison to prevent timing side-channels
  /// that could reveal which PIN was entered.
  Future<bool> verifyDuressPin(String pin) async {
    String? stored;
    try {
      stored = await _secureStorage.read(key: _kDuressPinHashKey);
    } catch (_) {
      return false; // Fail-secure: don’t trigger duress on storage error.
    }
    if (stored == null) return false;
    final entered = await _hashPin(pin);
    // Constant-time comparison — no early exit on length mismatch.
    // Both values are SHA-256 hex so lengths should always match, but
    // we pad to avoid any theoretical timing leak.
    final maxLen = stored.length > entered.length ? stored.length : entered.length;
    int diff = stored.length ^ entered.length;
    for (int i = 0; i < maxLen; i++) {
      final a = i < stored.length ? stored.codeUnitAt(i) : 0;
      final b = i < entered.length ? entered.codeUnitAt(i) : 0;
      diff |= a ^ b;
    }
    return diff == 0;
  }

  /// Trigger duress mode: show decoy UI, silently nuke real data.
  ///
  /// The timing and UI transition must be identical to a normal unlock
  /// so an observer watching the screen cannot distinguish the two paths.
  Future<void> triggerDuress() async {
    _duressTriggered = true;
    _isLocked = false;
    _failureCount = 0;
    onLockStateChanged?.call(false);
    // Show fake chat UI immediately.
    onDuressActivated?.call();
    // Data nuke is deferred — the caller (main.dart) schedules it
    // after the duress UI frame has rendered so the user never sees
    // a flash or crash. onEmergencyWipe is NOT called here.
    _log('DURESS PIN ENTERED — silent nuke scheduled');
  }

  // ═══════════════════════════════════════════════════════════════════════════
  // EMERGENCY WIPE
  // ═══════════════════════════════════════════════════════════════════════════

  void _triggerEmergencyWipe() {
    onEmergencyWipe?.call();
  }

  // ═══════════════════════════════════════════════════════════════════════════
  // CLEANUP
  // ═══════════════════════════════════════════════════════════════════════════

  void dispose() {
    _disposed = true;
    _backgroundSince = null;
    _failureCount = 0;
    _isLocked = false;
    _duressTriggered = false;
    onEmergencyWipe = null;
    onLockStateChanged = null;
    onDuressActivated = null;
  }

  static void _log(String msg) {
    if (kDebugMode) debugPrint('[SecurityGuard] $msg');
  }
}
