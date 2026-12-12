package io.github.wucongkai.uuhduproxy

import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.content.Context
import android.content.Intent
import android.content.pm.ServiceInfo
import android.net.IpPrefix
import android.net.VpnService
import android.os.Build
import androidx.core.app.NotificationCompat
import io.github.wucongkai.uuhduproxy.nativecore.uucore.EventListener
import io.github.wucongkai.uuhduproxy.nativecore.uucore.Protector
import io.github.wucongkai.uuhduproxy.nativecore.uucore.Tunnel
import io.github.wucongkai.uuhduproxy.nativecore.uucore.Uucore
import java.net.InetAddress
import java.util.concurrent.Executors

class UuVpnService : VpnService() {

    companion object {
        const val ACTION_START = "io.github.wucongkai.uuhduproxy.action.START"
        const val ACTION_STOP = "io.github.wucongkai.uuhduproxy.action.STOP"

        private const val CHANNEL_ID = "uu_vpn_service"
        private const val NOTIFICATION_ID = 17891
        private const val TUN_MTU = 1500

        // RFC 2544 benchmark range avoids overlap with campus/LAN private subnets (10/8, 172.16/12, 192.168/16, 100.64/10).
        private const val TUN_IPV4 = "198.18.0.1"
        private const val TUN_DNS_IPV4 = "198.18.0.2"
        private const val TUN_IPV6 = "fd00:233:233::1"

        @Volatile
        private var activeInstance: UuVpnService? = null

        fun start(context: Context) {
            val intent = Intent(context, UuVpnService::class.java).apply {
                action = ACTION_START
            }
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
                context.startForegroundService(intent)
            } else {
                context.startService(intent)
            }
        }

        fun stop(context: Context) {
            val instance = activeInstance
            if (instance != null) {
                instance.requestStopAsync()
                return
            }
            val intent = Intent(context, UuVpnService::class.java).apply {
                action = ACTION_STOP
            }
            runCatching { context.startService(intent) }
        }
    }

    private val worker = Executors.newSingleThreadExecutor()
    private val stateLock = Any()
    private var tunnel: Tunnel? = null

    override fun onCreate() {
        super.onCreate()
        activeInstance = this
    }

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        when (intent?.action) {
            ACTION_STOP -> {
                requestStopAsync()
            }
            else -> {
                // Honor Android 8+/14+ FGS contract immediately on the main thread before async work.
                val pkg = AppState.getTargetPackage(this)
                val label = UuPackageDetector.resolveAppLabel(this, pkg).ifBlank { getString(R.string.app_name) }
                startForegroundNotification(label)
                worker.execute { startTunnelInternal() }
            }
        }
        return START_NOT_STICKY
    }

    private fun requestStopAsync() {
        worker.execute { stopTunnelInternal(stopSelfAfter = true) }
    }

    override fun onRevoke() {
        AppState.appendLog("WARN", "系统已收回 VPN 权限（可能被其他 VPN 抢占）")
        requestStopAsync()
        super.onRevoke()
    }

    override fun onDestroy() {
        if (activeInstance === this) {
            activeInstance = null
        }
        // Detach active tunnel and stop it off the main thread to avoid ANR.
        val active: Tunnel?
        synchronized(stateLock) {
            active = tunnel
            tunnel = null
        }
        AppState.updateState { it.copy(running = false, activeConns = 0L) }
        stopForegroundCompat()
        UuTileService.requestSync(this)
        if (active != null) {
            Thread({ runCatching { active.stop() } }, "uu-vpn-cleanup").start()
        }
        worker.shutdown()
        super.onDestroy()
    }

    private fun startTunnelInternal() {
        synchronized(stateLock) {
            if (tunnel != null) {
                return
            }

            val targetPkg = AppState.getTargetPackage(this)
            if (targetPkg.isBlank() || targetPkg == packageName || !UuPackageDetector.isInstalled(this, targetPkg)) {
                val err = "请先选择已安装的 UU 远程应用"
                AppState.appendLog("ERROR", err)
                AppState.updateState { it.copy(running = false, lastError = err) }
                stopForegroundCompat()
                stopSelf()
                return
            }

            val targetLabel = UuPackageDetector.resolveAppLabel(this, targetPkg)
            val bypassLan = AppState.isBypassLanEnabled(this)

            try {
                startForegroundNotification(targetLabel)

                val builder = Builder()
                    .setSession(getString(R.string.app_name))
                    .setMtu(TUN_MTU)
                    .addAddress(TUN_IPV4, 30)
                    .addRoute("0.0.0.0", 0)
                    .addDnsServer(TUN_DNS_IPV4)
                    // Capture IPv6 so campus IPv6 cannot bypass TUN; Go core suppresses AAAA and rejects IPv6.
                    .addAddress(TUN_IPV6, 128)
                    .addRoute("::", 0)
                    // Per-app VPN isolation: ONLY the selected UU Remote app enters TUN.
                    .addAllowedApplication(targetPkg)

                if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
                    builder.setMetered(false)
                }

                // On Android 13+, exclude private/campus LAN ranges so same-LAN P2P bypasses TUN with zero latency overhead.
                if (bypassLan && Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
                    val lanPrefixes = listOf(
                        "10.0.0.0" to 8,
                        "172.16.0.0" to 12,
                        "192.168.0.0" to 16,
                        "100.64.0.0" to 10
                    )
                    for ((cidrIp, prefixLen) in lanPrefixes) {
                        builder.excludeRoute(IpPrefix(InetAddress.getByName(cidrIp), prefixLen))
                    }
                }

                val pfd = builder.establish()
                    ?: throw IllegalStateException("建立本地 VPN 虚拟网卡失败（请确认已授予 VPN 权限）")

                val tunFd = pfd.detachFd()
                val protector = Protector { fd -> protect(fd) }
                val listener = object : EventListener {
                    override fun onLog(level: String?, message: String?) {
                        AppState.appendLog(level ?: "INFO", message ?: "")
                    }

                    override fun onStats(activeConns: Long, totalConns: Long, dnsQueries: Long) {
                        AppState.updateState {
                            it.copy(
                                activeConns = activeConns,
                                totalConns = totalConns,
                                dnsQueries = dnsQueries
                            )
                        }
                    }
                }

                // Go Engine.StartWithFD unconditionally takes sole ownership of tunFd (closing on error or stop).
                val t = Uucore.newTunnel(protector, listener)
                t.start(tunFd, TUN_MTU)

                tunnel = t
                AppState.appendLog(
                    "INFO",
                    "已启动分应用修复：$targetLabel ($targetPkg)" +
                        if (bypassLan && Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) "，局域网直连已开启" else ""
                )
                AppState.updateState {
                    it.copy(running = true, lastError = "")
                }
                UuTileService.requestSync(this)
            } catch (e: Exception) {
                val msg = e.message ?: e.javaClass.simpleName
                AppState.appendLog("ERROR", "启动失败: $msg")
                AppState.updateState { it.copy(running = false, lastError = msg) }
                stopForegroundCompat()
                stopSelf()
                UuTileService.requestSync(this)
            }
        }
    }

    private fun stopTunnelInternal(stopSelfAfter: Boolean) {
        synchronized(stateLock) {
            val active = tunnel
            tunnel = null
            if (active != null) {
                try {
                    active.stop()
                } catch (e: Exception) {
                    AppState.appendLog("WARN", "停止引擎异常: ${e.message}")
                }
            }
            AppState.updateState {
                it.copy(running = false, activeConns = 0L)
            }
            stopForegroundCompat()
            if (stopSelfAfter) {
                stopSelf()
            }
            UuTileService.requestSync(this)
        }
    }

    private fun startForegroundNotification(targetLabel: String) {
        ensureNotificationChannel()

        val openIntent = Intent(this, MainActivity::class.java).apply {
            flags = Intent.FLAG_ACTIVITY_SINGLE_TOP or Intent.FLAG_ACTIVITY_CLEAR_TOP
        }
        val openPending = PendingIntent.getActivity(
            this,
            0,
            openIntent,
            PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE
        )

        val stopIntent = Intent(this, UuVpnService::class.java).apply {
            action = ACTION_STOP
        }
        val stopPending = PendingIntent.getService(
            this,
            1,
            stopIntent,
            PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE
        )

        val notification: Notification = NotificationCompat.Builder(this, CHANNEL_ID)
            .setSmallIcon(R.drawable.ic_vpn_tile)
            .setContentTitle(getString(R.string.notif_title))
            .setContentText(getString(R.string.notif_text_template, targetLabel))
            .setOngoing(true)
            .setContentIntent(openPending)
            .addAction(0, getString(R.string.notif_action_stop), stopPending)
            .build()

        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.UPSIDE_DOWN_CAKE) {
            startForeground(
                NOTIFICATION_ID,
                notification,
                ServiceInfo.FOREGROUND_SERVICE_TYPE_SPECIAL_USE
            )
        } else {
            startForeground(NOTIFICATION_ID, notification)
        }
    }

    private fun stopForegroundCompat() {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.N) {
            stopForeground(STOP_FOREGROUND_REMOVE)
        } else {
            @Suppress("DEPRECATION")
            stopForeground(true)
        }
    }

    private fun ensureNotificationChannel() {
        if (Build.VERSION.SDK_INT < Build.VERSION_CODES.O) return
        val manager = getSystemService(NotificationManager::class.java) ?: return
        if (manager.getNotificationChannel(CHANNEL_ID) != null) return
        val channel = NotificationChannel(
            CHANNEL_ID,
            getString(R.string.notif_channel_name),
            NotificationManager.IMPORTANCE_LOW
        ).apply {
            setShowBadge(false)
        }
        manager.createNotificationChannel(channel)
    }
}
