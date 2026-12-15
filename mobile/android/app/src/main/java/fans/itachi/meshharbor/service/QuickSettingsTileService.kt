package fans.itachi.meshharbor.service

import android.app.PendingIntent
import android.content.ComponentName
import android.content.Context
import android.content.Intent
import android.net.VpnService
import android.os.Build
import android.service.quicksettings.Tile
import android.service.quicksettings.TileService
import fans.itachi.meshharbor.MainActivity
import fans.itachi.meshharbor.MeshHarborApplication
import fans.itachi.meshharbor.core.RouteMode

/**
 * Android Quick Settings Tile for one-tap MeshHarbor VPN connect/disconnect.
 */
class QuickSettingsTileService : TileService() {

    companion object {
        fun requestUpdate(context: Context) {
            runCatching {
                requestListeningState(
                    context,
                    ComponentName(context, QuickSettingsTileService::class.java),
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
        if (core.isVpnActive()) {
            MeshHarborVpnService.stop(this)
            syncTileState(forceActive = false)
            return
        }

        val prepareIntent = VpnService.prepare(this)
        if (prepareIntent == null) {
            MeshHarborVpnService.start(this)
            syncTileState(forceActive = true)
        } else {
            val launchIntent = Intent(this, MainActivity::class.java).apply {
                flags = Intent.FLAG_ACTIVITY_NEW_TASK or Intent.FLAG_ACTIVITY_SINGLE_TOP
                putExtra(MainActivity.EXTRA_REQUEST_VPN_CONNECT, true)
            }
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.UPSIDE_DOWN_CAKE) {
                val pending = PendingIntent.getActivity(
                    this,
                    40,
                    launchIntent,
                    PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE,
                )
                startActivityAndCollapse(pending)
            } else {
                @Suppress("DEPRECATION")
                startActivityAndCollapse(launchIntent)
            }
        }
    }

    private fun syncTileState(forceActive: Boolean? = null) {
        val tile = qsTile ?: return
        val status = core.engineStatus.value
        val active = forceActive ?: (core.isVpnActive() || status.connected)
        val isZh = core.preferences.value.language.wire == "zh"

        tile.state = if (active) Tile.STATE_ACTIVE else Tile.STATE_INACTIVE
        tile.label = "MeshHarbor"
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
            val modeText = when (core.preferences.value.vpnConfig.routeMode) {
                RouteMode.RULE -> if (isZh) "规则" else "Rule"
                RouteMode.GLOBAL -> if (isZh) "全局" else "Global"
                RouteMode.DIRECT -> if (isZh) "直连" else "Direct"
            }
            tile.subtitle = if (active) {
                if (isZh) "已连接 · $modeText" else "Connected · $modeText"
            } else {
                if (isZh) "未连接" else "Disconnected"
            }
        }
        tile.updateTile()
    }
}
