// ─────────────────────────────────────────────────────────────────────────────
// ScreenSecurity — Zero-Trace Launch & App-Switcher Protection
//
// Prevents the OS App Switcher from showing a readable screenshot of the
// chat screen. Uses platform-specific APIs:
//
//   Android: FLAG_SECURE on the Activity window.
//   iOS:     Overlays a blur UIVisualEffectView when entering background.
//
// This is critical for "Device Seizure" threat mitigation — even if someone
// glances at the recent apps list, they see only a blurred/blank screen.
// ─────────────────────────────────────────────────────────────────────────────

import 'dart:async';
import 'dart:io';

import 'package:flutter/services.dart';

/// Manages secure-screen flags to prevent app-switcher screenshots.
class ScreenSecurity {
  static const MethodChannel _channel = MethodChannel('com.drogr/screen');

  bool _isSecured = false;

  /// Whether the screen is currently secured (FLAG_SECURE / blur).
  bool get isSecured => _isSecured;

  // ═══════════════════════════════════════════════════════════════════════════
  // ENABLE / DISABLE
  // ═══════════════════════════════════════════════════════════════════════════

  /// Enable secure-screen mode.
  ///
  /// - **Android**: Sets `FLAG_SECURE` on the Activity, which:
  ///   1. Prevents screenshots and screen recording.
  ///   2. Shows a blank/black thumbnail in the app switcher.
  ///
  /// - **iOS**: Registers a lifecycle observer that overlays a blur
  ///   `UIVisualEffectView` when `applicationWillResignActive` fires.
  Future<void> enable() async {
    if (_isSecured) return;

    try {
      if (Platform.isAndroid) {
        await _channel.invokeMethod('enableSecureFlag');
      } else if (Platform.isIOS) {
        await _channel.invokeMethod('enableBlurOverlay');
      }
      _isSecured = true;
    } on PlatformException catch (_) {
      // Platform channel not available (e.g., running on desktop).
      // Fail silently — this is a best-effort feature.
    } on MissingPluginException catch (_) {
      // Plugin not registered — running in test or unsupported platform.
    }
  }

  /// Disable secure-screen mode.
  Future<void> disable() async {
    if (!_isSecured) return;

    try {
      if (Platform.isAndroid) {
        await _channel.invokeMethod('disableSecureFlag');
      } else if (Platform.isIOS) {
        await _channel.invokeMethod('disableBlurOverlay');
      }
      _isSecured = false;
    } on PlatformException catch (_) {
      // Silently ignore.
    } on MissingPluginException catch (_) {
      // Silently ignore.
    }
  }

  /// Toggle secure-screen mode.
  Future<void> toggle() async {
    if (_isSecured) {
      await disable();
    } else {
      await enable();
    }
  }

  void dispose() {
    // No cleanup needed — the platform flags are cleared when the Activity
    // is destroyed (Android) or the view controller is deallocated (iOS).
    _isSecured = false;
  }
}

// ─────────────────────────────────────────────────────────────────────────────
// ANDROID NATIVE SIDE (for reference — implement in MainActivity.kt)
// ─────────────────────────────────────────────────────────────────────────────
//
//   class MainActivity : FlutterActivity() {
//       override fun configureFlutterEngine(engine: FlutterEngine) {
//           super.configureFlutterEngine(engine)
//           MethodChannel(engine.dartExecutor.binaryMessenger, "com.drogr/screen")
//               .setMethodCallHandler { call, result ->
//                   when (call.method) {
//                       "enableSecureFlag" -> {
//                           window.setFlags(
//                               WindowManager.LayoutParams.FLAG_SECURE,
//                               WindowManager.LayoutParams.FLAG_SECURE
//                           )
//                           result.success(null)
//                       }
//                       "disableSecureFlag" -> {
//                           window.clearFlags(WindowManager.LayoutParams.FLAG_SECURE)
//                           result.success(null)
//                       }
//                       else -> result.notImplemented()
//                   }
//               }
//       }
//   }
//
// ─────────────────────────────────────────────────────────────────────────────
// iOS NATIVE SIDE (for reference — implement in AppDelegate.swift)
// ─────────────────────────────────────────────────────────────────────────────
//
//   let channel = FlutterMethodChannel(
//       name: "com.drogr/screen",
//       binaryMessenger: controller.binaryMessenger
//   )
//   channel.setMethodCallHandler { (call, result) in
//       switch call.method {
//       case "enableBlurOverlay":
//           // Add a UIVisualEffectView with .systemMaterial to the window
//           // on applicationWillResignActive
//           result(nil)
//       case "disableBlurOverlay":
//           // Remove the blur overlay on applicationDidBecomeActive
//           result(nil)
//       default:
//           result(FlutterMethodNotImplemented)
//       }
//   }
// ─────────────────────────────────────────────────────────────────────────────
