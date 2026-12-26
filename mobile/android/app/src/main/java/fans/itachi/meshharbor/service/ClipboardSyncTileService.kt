package fans.itachi.meshharbor.service

import android.app.PendingIntent
import android.content.ComponentName
import android.content.Context
import android.content.Intent
import android.os.Build
import android.service.quicksettings.Tile
import android.service.quicksettings.TileService
import fans.itachi.meshharbor.ClipboardShareActivity
import fans.itachi.meshharbor.MeshHarborApplication

/**
 * Android Quick Settings Tile for 1-tap Universal Clipboard sync (K-04).
 *
 * Launches a lightweight single-frame focus trampoline (`ClipboardShareActivity`) so Android 10–16
 * grants foreground clipboard read permission, pushes changed non-sensitive clipboard items to
 * MeshHarbor (respecting `EXTRA_IS_SENSITIVE` & SHA-256 loop-guard), or pulls the latest item from PC.
 */
class ClipboardSyncTileService : TileService() {

    companion object {
        fun requestUpdate(context: Context) {
            runCatching {
                requestListeningState(
                    context,
                    ComponentName(context, ClipboardSyncTileService::class.java),
                )
            }
        }
    }

    private val core get() = MeshHarborApplication.instance.core

    override fun onStartListening() {
        super.onStartListening()
        syncTileState()
    }

    override fun onClick() {
        super.onClick()
        val syncIntent = Intent(this, ClipboardShareActivity::class.java).apply {
            flags = Intent.FLAG_ACTIVITY_NEW_TASK or Intent.FLAG_ACTIVITY_CLEAR_TOP
            putExtra(ClipboardShareActivity.EXTRA_TILE_SYNC, true)
        }
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.UPSIDE_DOWN_CAKE) {
            val pending = PendingIntent.getActivity(
                this,
                42,
                syncIntent,
                PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE,
            )
            startActivityAndCollapse(pending)
        } else {
            @Suppress("DEPRECATION")
            startActivityAndCollapse(syncIntent)
        }
        syncTileState()
    }

    private fun syncTileState() {
        val tile = qsTile ?: return
        val enabled = core.clipboardConfig.value.enabled
        val isZh = core.preferences.value.language.wire == "zh"

        tile.state = if (enabled) Tile.STATE_ACTIVE else Tile.STATE_INACTIVE
        tile.label = if (isZh) "剪贴板同步" else "Sync Clipboard"
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
            tile.subtitle = if (enabled) {
                if (isZh) "点击立即同步" else "Tap to sync"
            } else {
                if (isZh) "通用剪贴板已关闭" else "Universal Clipboard off"
            }
        }
        tile.updateTile()
    }
}
