package com.drogr.app

import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.app.Service
import android.content.Intent
import android.content.pm.ServiceInfo
import android.os.Build
import android.os.IBinder
import androidx.core.app.NotificationCompat

/**
 * ChatForegroundService — keeps the Flutter engine (and MQTT connection) alive
 * when the app is backgrounded on Samsung S25 and other aggressive-kill OEMs.
 *
 * Displays a persistent low-priority notification:
 *   "DRØGR: Secure Ghost-Link Active"
 *
 * Uses FOREGROUND_SERVICE_TYPE_DATA_SYNC on Android Q+ (no microphone needed,
 * unlike the CallForegroundService which requires mic access).
 */
class ChatForegroundService : Service() {

    companion object {
        const val CHANNEL_ID = "drogr_chat_channel"
        const val NOTIFICATION_ID = 1002
        const val ACTION_STOP = "com.drogr.app.STOP_CHAT"
    }

    override fun onCreate() {
        super.onCreate()
        createNotificationChannel()
    }

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        if (intent?.action == ACTION_STOP) {
            stopForeground(STOP_FOREGROUND_REMOVE)
            stopSelf()
            return START_NOT_STICKY
        }

        val notification = buildNotification()

        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
            startForeground(
                NOTIFICATION_ID,
                notification,
                ServiceInfo.FOREGROUND_SERVICE_TYPE_DATA_SYNC
            )
        } else {
            startForeground(NOTIFICATION_ID, notification)
        }

        return START_STICKY
    }

    override fun onBind(intent: Intent?): IBinder? = null

    private fun createNotificationChannel() {
        val channel = NotificationChannel(
            CHANNEL_ID,
            "DRØGR Secure Link",
            NotificationManager.IMPORTANCE_LOW
        ).apply {
            description = "Active secure chat session"
            setShowBadge(false)
        }
        val manager = getSystemService(NotificationManager::class.java)
        manager.createNotificationChannel(channel)
    }

    private fun buildNotification(): Notification {
        // Tapping the notification opens the app.
        val launchIntent = packageManager.getLaunchIntentForPackage(packageName)
        val pendingLaunch = PendingIntent.getActivity(
            this, 0, launchIntent,
            PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE
        )

        // "End Session" action button.
        val stopIntent = Intent(this, ChatForegroundService::class.java).apply {
            action = ACTION_STOP
        }
        val pendingStop = PendingIntent.getService(
            this, 2, stopIntent,
            PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE
        )

        return NotificationCompat.Builder(this, CHANNEL_ID)
            .setContentTitle("DRØGR")
            .setContentText("Secure Ghost-Link Active")
            .setSmallIcon(android.R.drawable.ic_lock_lock)
            .setOngoing(true)
            .setSilent(true)
            .setContentIntent(pendingLaunch)
            .addAction(
                android.R.drawable.ic_menu_close_clear_cancel,
                "End Session",
                pendingStop
            )
            .build()
    }
}
