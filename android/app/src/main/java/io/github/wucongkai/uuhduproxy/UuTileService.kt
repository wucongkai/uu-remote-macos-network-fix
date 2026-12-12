package io.github.wucongkai.uuhduproxy

import android.app.PendingIntent
import android.content.ComponentName
import android.content.Context
import android.content.Intent
import android.net.VpnService
import android.os.Build
import android.service.quicksettings.Tile
import android.service.quicksettings.TileService

class UuTileService : TileService() {

    companion object {
        fun requestSync(context: Context) {
            runCatching {
                requestListeningState(context, ComponentName(context, UuTileService::class.java))
            }
        }
    }

    override fun onStartListening() {
        super.onStartListening()
        syncTileState()
    }

    override fun onClick() {
        super.onClick()
        if (AppState.snapshot.running) {
            UuVpnService.stop(this)
            syncTileState(forceRunning = false)
            return
        }

        val targetPkg = AppState.getTargetPackage(this)
        val prepareIntent = VpnService.prepare(this)
        if (prepareIntent != null || targetPkg.isBlank() || !UuPackageDetector.isInstalled(this, targetPkg)) {
            // Need VPN consent or app selection: open MainActivity.
            val intent = Intent(this, MainActivity::class.java).apply {
                addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
            }
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.UPSIDE_DOWN_CAKE) {
                val pending = PendingIntent.getActivity(
                    this,
                    2,
                    intent,
                    PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE
                )
                startActivityAndCollapse(pending)
            } else {
                @Suppress("DEPRECATION")
                startActivityAndCollapse(intent)
            }
            return
        }

        UuVpnService.start(this)
        syncTileState(forceRunning = true)
    }

    private fun syncTileState(forceRunning: Boolean? = null) {
        val tile = qsTile ?: return
        val running = forceRunning ?: AppState.snapshot.running
        tile.state = if (running) Tile.STATE_ACTIVE else Tile.STATE_INACTIVE
        tile.label = getString(R.string.tile_label)
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
            tile.subtitle = if (running) getString(R.string.status_running) else getString(R.string.status_stopped)
        }
        tile.updateTile()
    }
}
