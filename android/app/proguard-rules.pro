# ─────────────────────────────────────────────────────────────────────────────
# DRØGR — ProGuard / R8 Keep Rules
#
# R8 strips and renames Kotlin/Java classes. These rules protect entry points
# that Flutter, WebRTC, and native plugins call via reflection or JNI.
# ─────────────────────────────────────────────────────────────────────────────

# ── Flutter engine ───────────────────────────────────────────────────────────
-keep class io.flutter.** { *; }
-keep class io.flutter.embedding.engine.** { *; }
-keep class io.flutter.plugin.** { *; }
-keep class io.flutter.plugins.** { *; }
-keep class io.flutter.view.** { *; }

# ── Flutter WebRTC plugin ────────────────────────────────────────────────────
-keep class com.cloudwebrtc.webrtc.** { *; }
-keep class org.webrtc.** { *; }

# ── MQTT client (mqtt_client uses reflection for codec registration) ─────────
-keep class com.drogr.app.** { *; }

# ── Biometric / local_auth ──────────────────────────────────────────────────
-keep class androidx.biometric.** { *; }

# ── Flutter Secure Storage ──────────────────────────────────────────────────
-keep class com.it_nomads.fluttersecurestorage.** { *; }

# ── Sensors Plus ─────────────────────────────────────────────────────────────
-keep class dev.fluttercommunity.plus.sensors.** { *; }

# ── Connectivity Plus ────────────────────────────────────────────────────────
-keep class dev.fluttercommunity.plus.connectivity.** { *; }

# ── File Picker ──────────────────────────────────────────────────────────────
-keep class com.mr.flutter.plugin.filepicker.** { *; }

# ── Suppress warnings for missing classes from optional dependencies ─────────
-dontwarn com.google.android.play.core.**
-dontwarn com.google.errorprone.annotations.**
-dontwarn javax.annotation.**
