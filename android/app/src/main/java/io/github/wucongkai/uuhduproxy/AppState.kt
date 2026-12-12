package io.github.wucongkai.uuhduproxy

import android.content.Context
import android.os.Handler
import android.os.Looper
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale
import java.util.concurrent.CopyOnWriteArraySet

data class TunnelSnapshot(
    val running: Boolean = false,
    val activeConns: Long = 0L,
    val totalConns: Long = 0L,
    val dnsQueries: Long = 0L,
    val lastError: String = ""
)

object AppState {
    private const val PREFS_NAME = "uu_hdu_proxy_prefs"
    private const val KEY_TARGET_PACKAGE = "target_package"
    private const val KEY_BYPASS_LAN = "bypass_lan"
    private const val MAX_LOG_LINES = 300

    private val mainHandler = Handler(Looper.getMainLooper())
    private val lock = Any()
    private val logs = ArrayDeque<String>(MAX_LOG_LINES)
    private val listeners = CopyOnWriteArraySet<Listener>()
    private val timeFmt = SimpleDateFormat("HH:mm:ss", Locale.US)

    @Volatile
    var snapshot: TunnelSnapshot = TunnelSnapshot()
        private set

    interface Listener {
        fun onStateChanged(snapshot: TunnelSnapshot)
        fun onLogsChanged(lines: List<String>)
    }

    fun addListener(listener: Listener) {
        listeners.add(listener)
        listener.onStateChanged(snapshot)
        listener.onLogsChanged(getLogs())
    }

    fun removeListener(listener: Listener) {
        listeners.remove(listener)
    }

    fun updateState(transform: (TunnelSnapshot) -> TunnelSnapshot) {
        synchronized(lock) {
            snapshot = transform(snapshot)
        }
        mainHandler.post {
            val latest = synchronized(lock) { snapshot }
            for (l in listeners) {
                l.onStateChanged(latest)
            }
        }
    }

    fun appendLog(level: String, message: String) {
        synchronized(lock) {
            val ts = timeFmt.format(Date())
            val formatted = "[$ts] [$level] $message"
            if (logs.size >= MAX_LOG_LINES) {
                logs.removeFirst()
            }
            logs.addLast(formatted)
        }
        mainHandler.post {
            val latest = getLogs()
            for (l in listeners) {
                l.onLogsChanged(latest)
            }
        }
    }

    fun clearLogs() {
        synchronized(lock) {
            logs.clear()
        }
        mainHandler.post {
            val latest = getLogs()
            for (l in listeners) {
                l.onLogsChanged(latest)
            }
        }
    }

    fun getLogs(): List<String> = synchronized(lock) { logs.toList() }

    fun getTargetPackage(context: Context): String {
        val prefs = context.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)
        return prefs.getString(KEY_TARGET_PACKAGE, "") ?: ""
    }

    fun setTargetPackage(context: Context, packageName: String) {
        context.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)
            .edit()
            .putString(KEY_TARGET_PACKAGE, packageName)
            .apply()
    }

    fun isBypassLanEnabled(context: Context): Boolean {
        val prefs = context.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)
        return prefs.getBoolean(KEY_BYPASS_LAN, true)
    }

    fun setBypassLanEnabled(context: Context, enabled: Boolean) {
        context.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)
            .edit()
            .putBoolean(KEY_BYPASS_LAN, enabled)
            .apply()
    }
}
