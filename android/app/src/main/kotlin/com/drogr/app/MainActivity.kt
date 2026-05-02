package com.drogr.app

import android.content.Intent
import android.os.Build
import android.os.Bundle
import android.provider.Settings
import android.view.WindowManager
import io.flutter.embedding.android.FlutterFragmentActivity
import io.flutter.embedding.engine.FlutterEngine
import io.flutter.plugin.common.MethodChannel
import java.io.File

class MainActivity : FlutterFragmentActivity() {
    private val CHAT_CHANNEL = "drogr/chat_service"
    private val SCREEN_CHANNEL = "com.drogr/screen"
    private val SECURITY_CHANNEL = "com.drogr/security"

    override fun onCreate(savedInstanceState: Bundle?) {
        // Apply FLAG_SECURE immediately — before any content is rendered.
        // This prevents the OS from capturing the Activity content for the
        // recent-apps thumbnail. Removed only if the user toggles it off.
        window.setFlags(
            WindowManager.LayoutParams.FLAG_SECURE,
            WindowManager.LayoutParams.FLAG_SECURE
        )
        super.onCreate(savedInstanceState)
    }

    override fun configureFlutterEngine(flutterEngine: FlutterEngine) {
        super.configureFlutterEngine(flutterEngine)

        // ── Chat foreground service channel ─────────────────────────────
        MethodChannel(flutterEngine.dartExecutor.binaryMessenger, CHAT_CHANNEL)
            .setMethodCallHandler { call, result ->
                when (call.method) {
                    "startChatService" -> {
                        val intent = Intent(this, ChatForegroundService::class.java)
                        startForegroundService(intent)
                        result.success(null)
                    }
                    "stopChatService" -> {
                        val intent = Intent(this, ChatForegroundService::class.java)
                        stopService(intent)
                        result.success(null)
                    }
                    else -> result.notImplemented()
                }
            }

        // ── Screen security channel (FLAG_SECURE) ──────────────────────
        MethodChannel(flutterEngine.dartExecutor.binaryMessenger, SCREEN_CHANNEL)
            .setMethodCallHandler { call, result ->
                when (call.method) {
                    "enableSecureFlag" -> {
                        window.setFlags(
                            WindowManager.LayoutParams.FLAG_SECURE,
                            WindowManager.LayoutParams.FLAG_SECURE
                        )
                        result.success(null)
                    }
                    "disableSecureFlag" -> {
                        window.clearFlags(WindowManager.LayoutParams.FLAG_SECURE)
                        result.success(null)
                    }
                    else -> result.notImplemented()
                }
            }

        // ── Security checks channel (developer mode detection) ─────────
        MethodChannel(flutterEngine.dartExecutor.binaryMessenger, SECURITY_CHANNEL)
            .setMethodCallHandler { call, result ->
                when (call.method) {
                    "isDeveloperModeEnabled" -> {
                        val devMode = Settings.Secure.getInt(
                            contentResolver,
                            Settings.Global.DEVELOPMENT_SETTINGS_ENABLED,
                            0
                        ) != 0
                        result.success(devMode)
                    }
                    "isUsbDebuggingEnabled" -> {
                        val adbEnabled = Settings.Secure.getInt(
                            contentResolver,
                            Settings.Global.ADB_ENABLED,
                            0
                        ) != 0
                        result.success(adbEnabled)
                    }
                    "isDeviceRooted" -> {
                        result.success(checkRoot())
                    }
                    else -> result.notImplemented()
                }
            }
    }

    /**
     * Local root detection heuristics.
     *
     * Checks for common root indicators: su binary, Magisk, test-keys
     * build fingerprint, and dangerous system properties. This is a
     * speed bump — a determined attacker can bypass all of these — but
     * it catches casual rooted devices that weaken RAM protection.
     */
    private fun checkRoot(): Boolean {
        // 1. Check for su binary in common paths.
        val suPaths = arrayOf(
            "/system/bin/su", "/system/xbin/su", "/sbin/su",
            "/data/local/xbin/su", "/data/local/bin/su",
            "/system/sd/xbin/su", "/system/bin/failsafe/su",
            "/data/local/su", "/su/bin/su"
        )
        for (path in suPaths) {
            if (File(path).exists()) return true
        }

        // 2. Check for Magisk indicators.
        val magiskPaths = arrayOf(
            "/sbin/.magisk", "/data/adb/magisk",
            "/cache/.disable_magisk",
        )
        for (path in magiskPaths) {
            if (File(path).exists()) return true
        }

        // 3. Check build tags for test-keys (non-release firmware).
        if (Build.TAGS?.contains("test-keys") == true) return true

        // 4. Check for ro.debuggable (set on eng / userdebug builds).
        try {
            val process = Runtime.getRuntime().exec(arrayOf("getprop", "ro.debuggable"))
            val value = process.inputStream.bufferedReader().readLine()?.trim()
            if (value == "1") return true
        } catch (_: Exception) { }

        return false
    }
}
