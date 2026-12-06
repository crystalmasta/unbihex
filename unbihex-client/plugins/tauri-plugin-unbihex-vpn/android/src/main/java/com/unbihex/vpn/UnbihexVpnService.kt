package com.unbihex.vpn

import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.app.Service
import android.content.Intent
import android.content.pm.PackageManager
import android.content.pm.ServiceInfo
import android.net.VpnService
import android.os.Build
import android.os.ParcelFileDescriptor
import android.os.Handler
import android.os.Looper
import android.widget.Toast
import android.util.Log
import androidx.annotation.Keep
import org.json.JSONObject
import java.util.concurrent.Executors

// By akurach (github.com/akurach), PR #51.
/**
 * The tile's way into the engine without an activity. The plugin depends on the app
 * here: `unbihex_client_lib` is the app crate's library, and these functions are its
 * JNI exports in `app/src-tauri/src/android_vpn.rs`; rename both together.
 */
object NativeVpn {
    init { System.loadLibrary("unbihex_client_lib") }
    external fun start(dataDir: String, service: UnbihexVpnService, generation: Long, bootstrapDns: String): String?
    external fun stop(generation: Long)
    /** The tile's label: the server in use or selected, without leading flags. */
    external fun label(dataDir: String): String?
    /** The notification's line: the server in use (with auto-select, the balancer's
     *  pick now), "Белые списки · " in front while that mode is on; empty when off. */
    external fun server(dataDir: String): String?
    /** The notification's second line: ping and traffic; empty when nothing runs. */
    external fun details(dataDir: String): String?
    /** [NetWatch]: 0 another network, 1 screen on, 2 screen off. */
    external fun netEvent(kind: Int)
    /** [NetWatch]: the default physical network [handle] with its DNS servers
     *  (JSON array of "ip:53"); a running VPN re-resolves its servers through them. */
    external fun networkChanged(handle: Long, dnsJson: String)
    /** [UnbihexProxyService]: starts the proxy engine without a VPN; null on success, else the error. */
    external fun startProxy(dataDir: String): String?
    /** [UnbihexProxyService]: stops the proxy engine and refreshes the app's window. */
    external fun stopProxy(dataDir: String)
    /** The tile: the settings say "no VPN, only the local proxy". */
    external fun proxyOnly(dataDir: String): Boolean
    /** The app's own start: this service answers the journal's owner lookups. */
    external fun attach(dataDir: String, service: UnbihexVpnService)
}

/**
 * Owns the TUN interface. The descriptor stays open here; the engine gets a detached
 * dup() of it (and makes its own dup), so closing this one (stop or revoke) plus
 * stopping the engine tears the interface down.
 *
 * The app's own package is excluded from the VPN, which keeps the engine's sockets
 * (to the proxy server, DNS and direct sites) out of the tunnel without protect().
 *
 * With the notification on, the service runs in the foreground: Android then keeps
 * the app process (and the engine in it) alive when the app is swiped away. The
 * notification's "Отключить" stops the VPN without opening the app. A start from the
 * quick settings tile ([ACTION_TILE_START]) is always a foreground start until it
 * connects; then the notification setting applies as for the app.
 *
 * Every start has a generation ([VpnLifecycle]): stops, revokes and late answers act
 * only on their own session. Every start also hands the engine the read end of a
 * pipe whose write end lives here; closing it on stop, revoke or "Отключить" is how
 * the engine learns that the VPN is gone, also while the app has no window.
 */
class UnbihexVpnService : VpnService() {
    companion object {
        const val ACTION_START = "com.unbihex.vpn.START"
        const val ACTION_TILE_START = "com.unbihex.vpn.TILE_START"
        const val ACTION_STOP = "com.unbihex.vpn.STOP"
        const val EXTRA_MTU = "mtu"
        const val EXTRA_ADDRESS = "address"
        const val EXTRA_PREFIX = "prefix"
        const val EXTRA_DNS = "dns"
        const val EXTRA_SESSION = "session"
        const val EXTRA_SERVER = "server"
        const val EXTRA_NOTIFICATION = "notification"
        const val EXTRA_GENERATION = "generation"
        const val EXTRA_APPS_MODE = "appsMode"
        const val EXTRA_APPS = "apps"
        private const val TAG = "UnbihexVpn"
        private const val CHANNEL_ID = "vpn"
        private const val NOTIFICATION_ID = 1
        /** How often the notification and the tile check the server in use. */
        private const val FOLLOW_MS = 3000L
        private val lock = Any()
        private val worker = Executors.newSingleThreadExecutor()
        /** Reads the server in use off the main thread (the native side takes a lock). */
        private val names = Executors.newSingleThreadExecutor()
        private val main = Handler(Looper.getMainLooper())
        private val lifecycle = VpnLifecycle()
        private var current: UnbihexVpnService? = null
        @Volatile var isActive = false
        val state: String get() = synchronized(lock) { lifecycle.state }
        private val callbacks = VpnStartCallbacks()

        fun registerCallback(value: Long, callback: (Int?, Int?, Long, String?) -> Unit): Boolean = synchronized(lock) {
            if (!lifecycle.isConnecting(value)) false else {
                callbacks.register(value, callback)
                true
            }
        }

        fun takeCallback(value: Long): ((Int?, Int?, Long, String?) -> Unit)? = synchronized(lock) {
            callbacks.take(value)
        }

        fun refresh(context: android.content.Context) {
            VpnTileService.refresh(context)
        }
        fun reserve(context: android.content.Context): Long? {
            val value = synchronized(lock) { lifecycle.reserve() }
            if (value != null) refresh(context)
            return value
        }

        fun cancel(context: android.content.Context, expected: Long? = null): Boolean {
            var callback: ((Int?, Int?, Long, String?) -> Unit)? = null
            val stopped = synchronized(lock) {
                val old = lifecycle.cancel(expected) ?: return false
                callback = takeCallback(old)
                isActive = false
                current?.closeTunLocked()
                old
            }
            callback?.invoke(null, null, stopped, "Запуск VPN отменён")
            refresh(context)
            worker.execute {
                try {
                    NativeVpn.stop(stopped)
                } catch (e: Throwable) {
                    Log.w(TAG, "native stop failed", e)
                }
            }
            return true
        }

        fun markConnected(context: android.content.Context, value: Long): Boolean {
            var service: UnbihexVpnService? = null
            val success = synchronized(lock) { lifecycle.connected(value).also { if (it) service = current } }
            if (success) {
                refresh(context)
                service?.followServer()
            }
            return success
        }
    }
    /** The server named in the "VPN включён" notification; null while it is not shown. */
    private var shownServer: String? = null
    private var shownDetails: String = ""
    /** The last server in use seen by [followServer], to refresh the tile on a change. */
    private var followed: String? = null
    private val follow = Runnable { checkServer() }

    /**
     * While connected, the notification and the tile follow the server in use:
     * with auto-select the balancer may move to another one at any time, also
     * while the app has no window (no status polls from the interface then).
     */
    private fun followServer() {
        NetWatch.start(this)
        main.removeCallbacks(follow)
        main.postDelayed(follow, FOLLOW_MS)
    }

    private fun checkServer() {
        val dir = applicationInfo.dataDir
        names.execute {
            val name = try { NativeVpn.server(dir) } catch (e: Throwable) { null }
            val details = try { NativeVpn.details(dir) } catch (e: Throwable) { null } ?: ""
            main.post {
                val running = synchronized(lock) {
                    val live = current === this && lifecycle.state == "connected"
                    val shown = shownServer
                    if (live && shown != null && ((!name.isNullOrBlank() && name != shown) || details != shownDetails)) {
                        val server = if (name.isNullOrBlank()) shown else name
                        try { updateNotification(server, details) } catch (e: Exception) { Log.w(TAG, "notification update failed", e) }
                    }
                    live
                }
                if (!running) return@post
                if (name != followed) {
                    followed = name
                    VpnTileService.refresh(this)
                }
                main.postDelayed(follow, FOLLOW_MS)
            }
        }
    }
    private var ownedGeneration: Long? = null
    private var tun: ParcelFileDescriptor? = null
    private var stopSignal: ParcelFileDescriptor? = null
    /** Server name and notification setting of a tile start, from the native side. */
    private var nativeServer = ""
    private var nativeNotification = true

    @Keep fun isGenerationCurrent(value: Long): Boolean = synchronized(lock) {
        lifecycle.isConnecting(value)
    }

    /**
     * Developer mode: the apps owning connections, for the native journal. In: a JSON
     * array of `{udp, src, dst}`; out: `{names: [name | null], error: first problem | null}`.
     * Only the app running the VPN may ask the system, so the service answers.
     */
    @Keep fun connectionOwnersFromNative(itemsJson: String): String = DevJournal.ownersJson(this, itemsJson)

    @Keep fun establishFromNative(value: Long, argsJson: String): IntArray {
        val args = JSONObject(argsJson)
        synchronized(lock) {
            nativeServer = args.optString("server", "")
            nativeNotification = args.optBoolean("notification", true)
        }
        val list = args.optJSONArray("apps")
        val apps = (0 until (list?.length() ?: 0)).mapNotNull { list?.optString(it) }
        return establish(value, args.optInt("mtu", 1500), args.optString("address", "10.199.233.1"),
            args.optInt("prefix", 30), args.optString("dns", "10.199.233.2"), args.optString("session", "Unbihex"),
            args.optString("appsMode", "all"), apps)
    }

    /**
     * Which apps use the VPN (issue #16). Unbihex itself always stays outside, so
     * the engine's own sockets bypass the tunnel without protect(): "only" never
     * adds it, the other modes exclude it. "only" with none of the chosen apps
     * installed would send every app, Unbihex too, into the VPN: it falls back
     * to all apps.
     */
    private fun applyApps(builder: Builder, mode: String, apps: List<String>) {
        val chosen = apps.filter { it.isNotBlank() && it != packageName }.distinct()
        if (mode == "only") {
            var added = 0
            for (app in chosen) {
                try { builder.addAllowedApplication(app); added++ }
                catch (e: PackageManager.NameNotFoundException) { Log.w(TAG, "app $app is not installed") }
            }
            if (added > 0) return
            Log.w(TAG, "none of the chosen apps is installed: every app uses the VPN")
        } else if (mode == "except") {
            for (app in chosen) {
                try { builder.addDisallowedApplication(app) }
                catch (e: PackageManager.NameNotFoundException) { Log.w(TAG, "app $app is not installed") }
            }
        }
        builder.addDisallowedApplication(packageName)
    }

    private fun establish(
        value: Long, mtu: Int, address: String, prefix: Int, dns: String, session: String,
        appsMode: String, apps: List<String>,
    ): IntArray {
        val builder = Builder().setSession(session).setMtu(mtu).addAddress(address, prefix)
            .addRoute("0.0.0.0", 0).addDnsServer(dns)
        try { builder.addAddress("fdb5:2f3c:9a17::1", 126); builder.addRoute("::", 0) }
        catch (e: Exception) { Log.w(TAG, "IPv6 is not available", e) }
        applyApps(builder, appsMode, apps)
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) builder.setMetered(false)
        synchronized(lock) {
            check(lifecycle.isConnecting(value)) { "запуск VPN отменён" }
            val pfd = builder.establish() ?: throw IllegalStateException("система не создала VPN-интерфейс")
            var pipe: Array<ParcelFileDescriptor>? = null
            var duplicate: ParcelFileDescriptor? = null
            try {
                pipe = ParcelFileDescriptor.createPipe()
                duplicate = ParcelFileDescriptor.dup(pfd.fileDescriptor)
                closeTunLocked()
                tun = pfd
                stopSignal = pipe[1]
                isActive = true
                return intArrayOf(duplicate.detachFd(), pipe[0].detachFd())
            } catch (e: Exception) {
                duplicate?.close()
                pipe?.forEach { it.close() }
                pfd.close()
                throw e
            }
        }
    }

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        if (intent == null) {
            stopSelf(startId)
            return START_NOT_STICKY
        }
        if (intent.action == ACTION_STOP) {
            val expected = intent.getLongExtra(EXTRA_GENERATION, -1L)
            if (expected >= 0) cancel(this, expected)
            synchronized(lock) {
                if (lifecycle.state == "disconnected") {
                    stopForegroundCompat()
                    stopSelf(startId)
                }
            }
            return START_NOT_STICKY
        }
        if (intent.action != ACTION_START && intent.action != ACTION_TILE_START) return START_NOT_STICKY
        val headless = intent.action == ACTION_TILE_START
        val value = intent.getLongExtra(EXTRA_GENERATION, -1L)
        val callback = if (headless) null else takeCallback(value)
        // Android requires every foreground-service launch to promote promptly, even
        // when its reservation was cancelled before the intent was delivered.
        if (headless) {
            try {
                synchronized(lock) {
                    goForeground("", lifecycle.foregroundConnecting())
                }
            } catch (e: Exception) {
                Log.e(TAG, "foreground service refused", e)
                if (cancel(this, value)) {
                    showFailure("Не удалось запустить VPN")
                    stopSelf(startId)
                }
                return START_NOT_STICKY
            }
        }
        val accepted = synchronized(lock) {
            if (!lifecycle.isConnecting(value)) false else {
                current = this
                ownedGeneration = value
                true
            }
        }
        if (!accepted) {
            callback?.invoke(null, null, value, "Запуск VPN отменён")
            synchronized(lock) {
                if (lifecycle.state == "disconnected") {
                    stopForegroundCompat()
                    stopSelf(startId)
                }
            }
            return START_NOT_STICKY
        }
        if (headless) {
            val dns = org.json.JSONArray(AndroidContext.physicalDns(this)).toString()
            worker.execute {
                val error = try {
                    NativeVpn.start(applicationInfo.dataDir, this, value, dns)
                } catch (e: Throwable) {
                    e.message ?: e.toString()
                }
                Handler(Looper.getMainLooper()).post {
                    if (error == null) {
                        // Recheck and publish together on the main thread so STOP cannot
                        // be followed by a late "connected" notification.
                        synchronized(lock) {
                            if (lifecycle.isConnecting(value) && current === this) {
                                if (markConnected(this, value)) {
                                    // As the app's start: the server's name, or no
                                    // notification when the setting is off.
                                    try {
                                        if (nativeNotification) goForeground(nativeServer) else stopForegroundCompat()
                                    } catch (e: Exception) {
                                        Log.w(TAG, "notification update failed", e)
                                    }
                                }
                            }
                        }
                    } else if (cancel(this, value)) {
                        Log.e(TAG, "VPN start failed: $error")
                        showFailure("Не удалось подключить VPN: $error")
                        stopSelf(startId)
                    }
                }
            }
        } else {
            var fds: IntArray? = null
            try {
                fds = establish(
                    value, intent.getIntExtra(EXTRA_MTU, 1500),
                    intent.getStringExtra(EXTRA_ADDRESS) ?: "10.199.233.1",
                    intent.getIntExtra(EXTRA_PREFIX, 30),
                    intent.getStringExtra(EXTRA_DNS) ?: "10.199.233.2",
                    intent.getStringExtra(EXTRA_SESSION) ?: "Unbihex",
                    intent.getStringExtra(EXTRA_APPS_MODE) ?: "all",
                    intent.getStringArrayExtra(EXTRA_APPS)?.toList() ?: emptyList()
                )
                synchronized(lock) {
                    check(lifecycle.isConnecting(value)) { "запуск VPN отменён" }
                    if (intent.getBooleanExtra(EXTRA_NOTIFICATION, true)) {
                        // Without the foreground the VPN still works, only Android may
                        // unload the process sooner: not a reason to fail the start.
                        try {
                            goForeground(intent.getStringExtra(EXTRA_SERVER) ?: "")
                        } catch (e: Exception) {
                            Log.w(TAG, "foreground service refused, running without it", e)
                        }
                    } else {
                        stopForegroundCompat()
                    }
                }
                if (callback == null) throw IllegalStateException("нет обработчика запуска VPN")
                // Before the engine starts, so its first connections get app names.
                try {
                    NativeVpn.attach(applicationInfo.dataDir, this)
                } catch (e: Throwable) {
                    Log.w(TAG, "owner lookup not attached", e)
                }
                callback.invoke(fds[0], fds[1], value, null)
                fds = null
            } catch (e: Exception) {
                fds?.forEach {
                    try { ParcelFileDescriptor.adoptFd(it).close() } catch (_: Exception) { }
                }
                if (cancel(this, value)) stopSelf(startId)
                callback?.invoke(null, null, value, e.message ?: e.toString())
            }
        }
        return START_NOT_STICKY
    }

    private fun showFailure(message: String) {
        Handler(Looper.getMainLooper()).post {
            Toast.makeText(applicationContext, message, Toast.LENGTH_LONG).show()
        }
    }

    /**
     * Shows the "VPN is on" notification and keeps the process alive in the background.
     * Throws when Android refuses the foreground service; the caller decides.
     */
    private fun goForeground(server: String, connecting: Boolean = false) {
        val notification = buildNotification(server, connecting)
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.UPSIDE_DOWN_CAKE) {
            try {
                // The type Android documents for VPN apps.
                startForeground(NOTIFICATION_ID, notification, ServiceInfo.FOREGROUND_SERVICE_TYPE_SYSTEM_EXEMPTED)
            } catch (e: Exception) {
                Log.w(TAG, "systemExempted refused, using specialUse: ${e.message}")
                startForeground(NOTIFICATION_ID, notification, ServiceInfo.FOREGROUND_SERVICE_TYPE_SPECIAL_USE)
            }
        } else {
            startForeground(NOTIFICATION_ID, notification)
        }
        shownServer = if (connecting) null else server
        shownDetails = ""
    }

    /** The shown notification names another server: replaced in place, no new foreground start. */
    private fun updateNotification(server: String, details: String) {
        getSystemService(NotificationManager::class.java).notify(NOTIFICATION_ID, buildNotification(server, false, details))
        shownServer = server
        shownDetails = details
    }

    private fun buildNotification(server: String, connecting: Boolean, details: String = ""): Notification {
        val nm = getSystemService(NotificationManager::class.java)
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
            val channel = NotificationChannel(CHANNEL_ID, "VPN", NotificationManager.IMPORTANCE_LOW)
            channel.description = "Показывается, пока работает VPN"
            channel.setShowBadge(false)
            nm.createNotificationChannel(channel)
        }
        val flags = PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE
        val open = packageManager.getLaunchIntentForPackage(packageName)?.let {
            PendingIntent.getActivity(this, 0, it, flags)
        }
        val stop = PendingIntent.getService(
            this, 1, Intent(this, UnbihexVpnService::class.java).setAction(ACTION_STOP)
                .putExtra(EXTRA_GENERATION, synchronized(lock) { lifecycle.generation }), flags
        )
        val builder = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
            Notification.Builder(this, CHANNEL_ID)
        } else {
            @Suppress("DEPRECATION")
            Notification.Builder(this).setPriority(Notification.PRIORITY_LOW)
        }
        builder
            .setSmallIcon(R.drawable.ic_unbihex_vpn)
            .setContentTitle(if (connecting) "Подключение" else "VPN включён")
            .setContentText(if (server.isEmpty()) "Unbihex" else server)
            .setSubText(details.ifEmpty { null })
            .setOngoing(true)
            .setShowWhen(false)
            .setCategory(Notification.CATEGORY_SERVICE)
            .addAction(Notification.Action.Builder(null, "Отключить", stop).build())
        if (open != null) {
            builder.setContentIntent(open)
        }
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S) {
            builder.setForegroundServiceBehavior(Notification.FOREGROUND_SERVICE_IMMEDIATE)
        }
        return builder.build()
    }

    private fun stopForegroundCompat() {
        shownServer = null
        shownDetails = ""
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.N) {
            stopForeground(Service.STOP_FOREGROUND_REMOVE)
        } else {
            @Suppress("DEPRECATION")
            stopForeground(true)
        }
    }

    private fun closeTunLocked() {
        try {
            stopSignal?.close()
        } catch (_: Exception) {
        }
        stopSignal = null
        try {
            tun?.close()
        } catch (_: Exception) {
        }
        tun = null
    }

    override fun onRevoke() {
        val value = synchronized(lock) { if (current === this) ownedGeneration else null }
        if (value != null) cancel(this, value)
        stopForegroundCompat()
        stopSelf()
    }

    override fun onDestroy() {
        main.removeCallbacks(follow)
        val value = synchronized(lock) {
            // Resources belong to this instance even if another service is current.
            closeTunLocked()
            ownedGeneration
        }
        if (value != null) cancel(this, value)
        synchronized(lock) {
            if (current === this) current = null
        }
        stopForegroundCompat()
        super.onDestroy()
    }
}
