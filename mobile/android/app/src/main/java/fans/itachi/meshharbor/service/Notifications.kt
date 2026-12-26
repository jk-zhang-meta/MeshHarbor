package fans.itachi.meshharbor.service

import android.app.NotificationChannel
import android.app.NotificationManager
import android.content.Context
import android.os.Build

object Notifications {
    const val CHANNEL_VPN = "meshharbor_vpn_channel"
    const val CHANNEL_REMOTE_HOST = "meshharbor_remote_host_channel"
    const val CHANNEL_TRANSFER = "meshharbor_transfer_channel"

    const val NOTIF_ID_VPN = 1001
    const val NOTIF_ID_REMOTE_HOST = 1002
    const val NOTIF_ID_TRANSFER = 1003

    fun ensureChannels(context: Context) {
        if (Build.VERSION.SDK_INT < Build.VERSION_CODES.O) return
        val nm = context.getSystemService(NotificationManager::class.java) ?: return

        val vpnChannel = NotificationChannel(
            CHANNEL_VPN,
            "MeshHarbor VPN & Mesh",
            NotificationManager.IMPORTANCE_LOW,
        ).apply {
            description = "Persistent status notification while MeshHarbor VPN is connected."
            setShowBadge(false)
        }

        val hostChannel = NotificationChannel(
            CHANNEL_REMOTE_HOST,
            "Remote Control Sharing",
            NotificationManager.IMPORTANCE_HIGH,
        ).apply {
            description = "Active indicator while a desktop computer is viewing or controlling this phone."
            setShowBadge(true)
        }

        val transferChannel = NotificationChannel(
            CHANNEL_TRANSFER,
            "Quick Drop & File Transfers",
            NotificationManager.IMPORTANCE_LOW,
        ).apply {
            description = "Live progress notifications for MeshHarbor Quick Drop and SFTP transfers."
            setShowBadge(false)
        }

        nm.createNotificationChannels(listOf(vpnChannel, hostChannel, transferChannel))
    }
}
