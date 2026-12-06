package com.unbihex.vpn

import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.app.Service
import android.content.Context
import android.content.Intent
import android.content.pm.ServiceInfo
import android.os.Build
import android.os.IBinder
import android.util.Log
import java.util.concurrent.Executors

/**
 * No VPN, only the local SOCKS5/HTTP proxy (#55): apps see no VPN (#27). The
 * engine runs in the app's process; this service keeps the process alive with a
 * notification. The app starts the engine itself and then calls [keep]; the
 * quick settings tile starts it here ([ACTION_TILE_START]).
 */
class UnbihexProxyService : Service() {
    companion object {
        private const val TAG = "UnbihexProxy"
        private const val NOTIFICATION_ID = 2 // the VPN uses 1
        private const val CHANNEL_ID = "proxy"
        const val ACTION_KEEP = "com.unbihex.vpn.PROXY_KEEP"
        const val ACTION_TILE_START = "com.unbihex.vpn.PROXY_TILE_START"
        const val ACTION_STOP = "com.unbihex.vpn.PROXY_STOP"
        const val EXTRA_TEXT = "text"
        /** With [ACTION_STOP]: also stop the engine (false when the app already did). */
        const val EXTRA_ENGINE = "engine"

        /** The proxy runs (for the tile). */
        @Volatile var running = false

        /** Starts or updates the foreground notification for an engine the app started. */
        fun keep(context: Context, text: String) {
            val i = Intent(context, UnbihexProxyService::class.java).setAction(ACTION_KEEP).putExtra(EXTRA_TEXT, text)
            try {
                if (Build.VERSION.SDK_INT >= 26) context.startForegroundService(i) else context.startService(i)
            } catch (e: Exception) {
                Log.w(TAG, "keep refused", e)
            }
        }

        /** Stops the service, and the engine too when [engine]. */
        fun stop(context: Context, engine: Boolean = true) {
            if (!running) return
            try {
                context.startService(
                    Intent(context, UnbihexProxyService::class.java).setAction(ACTION_STOP).putExtra(EXTRA_ENGINE, engine)
                )
            } catch (e: Exception) {
                Log.w(TAG, "stop refused", e)
            }
        }
    }

    private val worker = Executors.newSingleThreadExecutor()

    override fun onBind(intent: Intent?): IBinder? = null

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        when (intent?.action) {
            ACTION_KEEP -> {
                goForeground(intent.getStringExtra(EXTRA_TEXT) ?: "Прокси")
                running = true
            }
            ACTION_TILE_START -> {
                goForeground("Подключение…")
                val dir = applicationInfo.dataDir
                worker.execute {
                    val error = try {
                        NativeVpn.startProxy(dir)
                    } catch (e: Throwable) {
                        e.message ?: "ошибка запуска прокси"
                    }
                    if (error == null) {
                        running = true
                        VpnTileService.refresh(this)
                    } else {
                        Log.w(TAG, "proxy start: $error")
                        running = false
                        stopForeground(STOP_FOREGROUND_REMOVE)
                        stopSelf()
                        VpnTileService.refresh(this)
                    }
                }
            }
            ACTION_STOP -> {
                running = false
                val dir = applicationInfo.dataDir
                val engine = intent.getBooleanExtra(EXTRA_ENGINE, true)
                worker.execute {
                    if (engine) try {
                        NativeVpn.stopProxy(dir)
                    } catch (e: Throwable) {
                        Log.w(TAG, "proxy stop", e)
                    }
                    VpnTileService.refresh(this)
                }
                stopForeground(STOP_FOREGROUND_REMOVE)
                stopSelf(startId)
            }
            else -> stopSelf(startId)
        }
        return START_NOT_STICKY
    }

    override fun onDestroy() {
        running = false
        worker.shutdown()
        super.onDestroy()
    }

    private fun goForeground(text: String) {
        val notification = buildNotification(text)
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.UPSIDE_DOWN_CAKE) {
            startForeground(NOTIFICATION_ID, notification, ServiceInfo.FOREGROUND_SERVICE_TYPE_SPECIAL_USE)
        } else {
            startForeground(NOTIFICATION_ID, notification)
        }
    }

    private fun buildNotification(text: String): Notification {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
            val channel = NotificationChannel(CHANNEL_ID, "Прокси", NotificationManager.IMPORTANCE_LOW)
            channel.description = "Показывается, пока работает локальный прокси"
            channel.setShowBadge(false)
            getSystemService(NotificationManager::class.java).createNotificationChannel(channel)
        }
        val flags = PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE
        val stop = PendingIntent.getService(
            this, 2, Intent(this, UnbihexProxyService::class.java).setAction(ACTION_STOP), flags
        )
        val builder = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
            Notification.Builder(this, CHANNEL_ID)
        } else {
            @Suppress("DEPRECATION")
            Notification.Builder(this).setPriority(Notification.PRIORITY_LOW)
        }
        builder
            .setSmallIcon(R.drawable.ic_unbihex_vpn)
            .setContentTitle("Прокси включён")
            .setContentText(text)
            .setOngoing(true)
            .setShowWhen(false)
            .setCategory(Notification.CATEGORY_SERVICE)
            .addAction(Notification.Action.Builder(null, "Отключить", stop).build())
        packageManager.getLaunchIntentForPackage(packageName)?.let {
            builder.setContentIntent(PendingIntent.getActivity(this, 0, it, flags))
        }
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S) {
            builder.setForegroundServiceBehavior(Notification.FOREGROUND_SERVICE_IMMEDIATE)
        }
        return builder.build()
    }
}
