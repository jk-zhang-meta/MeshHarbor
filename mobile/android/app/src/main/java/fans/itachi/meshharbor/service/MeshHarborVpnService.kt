package fans.itachi.meshharbor.service

import android.app.Notification
import android.app.NotificationManager
import android.app.PendingIntent
import android.content.Context
import android.content.Intent
import android.content.pm.PackageManager
import android.content.pm.ServiceInfo
import android.net.ConnectivityManager
import android.net.Network
import android.net.NetworkCapabilities
import android.net.NetworkRequest
import android.net.VpnService
import android.os.Build
import android.os.ParcelFileDescriptor
import android.os.PowerManager
import android.util.Log
import androidx.core.app.NotificationCompat
import androidx.core.content.ContextCompat
import fans.itachi.meshharbor.MainActivity
import fans.itachi.meshharbor.MeshHarborApplication
import fans.itachi.meshharbor.R
import fans.itachi.meshharbor.core.EngineStatus
import fans.itachi.meshharbor.core.Ipv6Policy
import fans.itachi.meshharbor.core.PerAppVpnMode
import fans.itachi.meshharbor.core.PerAppVpnRoutingPlan
import fans.itachi.meshharbor.core.RouteMode
import fans.itachi.meshharbor.core.VpnConfig
import fans.itachi.meshharbor.core.evaluatePerAppVpnRouting
import fans.itachi.meshharbor.core.formatFriendlyOutboundDisplay
import fans.itachi.meshharbor.core.formatRate
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.NonCancellable
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.collectLatest
import kotlinx.coroutines.flow.distinctUntilChanged
import kotlinx.coroutines.flow.map
import kotlinx.coroutines.launch
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import kotlinx.coroutines.withContext
import java.net.Inet4Address
import java.net.InetAddress
import java.util.concurrent.atomic.AtomicLong

/**
 * Dedicated Android 16 / API 36 compliant VpnService (`foregroundServiceType="systemExempted"`).
 * Strictly separated from `RemoteHostService` (`mediaProjection`).
 * Wires fail-closed `VpnService.protect(fd)` directly into `MeshHarborCore`.
 */
class MeshHarborVpnService : VpnService() {

    companion object {
        private const val TAG = "MeshHarborVpnService"
        private const val VPN_MTU = 1400
        private const val VIRTUAL_DNS = "198.18.0.2"
        private const val FAKE_TUN_IPV4 = "198.18.0.1"
        private const val FALLBACK_OVERLAY_IPV4 = "100.64.0.1"
        private const val FALLBACK_OVERLAY_IPV6 = "fd7a:115c:a1e0::1"

        const val ACTION_START = "fans.itachi.meshharbor.vpn.START"
        const val ACTION_STOP = "fans.itachi.meshharbor.vpn.STOP"
        const val ACTION_RECONFIGURE = "fans.itachi.meshharbor.vpn.RECONFIGURE"

        fun start(context: Context) {
            val intent = Intent(context, MeshHarborVpnService::class.java).apply {
                action = ACTION_START
            }
            ContextCompat.startForegroundService(context, intent)
        }

        fun stop(context: Context) {
            val intent = Intent(context, MeshHarborVpnService::class.java).apply {
                action = ACTION_STOP
            }
            context.startService(intent)
        }

        fun reconfigureIfRunning(context: Context) {
            if (!MeshHarborApplication.instance.core.isVpnActive()) return
            val intent = Intent(context, MeshHarborVpnService::class.java).apply {
                action = ACTION_RECONFIGURE
            }
            ContextCompat.startForegroundService(context, intent)
        }
    }

    private data class NotificationSnapshot(
        val connected: Boolean,
        val routeMode: RouteMode,
        val selfOverlayIp: String?,
        val activeExitOrProxy: String?,
        val txRateLabel: String,
        val rxRateLabel: String,
        val isZh: Boolean,
    )

    private val core get() = MeshHarborApplication.instance.core
    private val serviceScope = CoroutineScope(SupervisorJob() + Dispatchers.IO)

    private var tunInterface: ParcelFileDescriptor? = null
    private var networkCallback: ConnectivityManager.NetworkCallback? = null
    private var notifJob: Job? = null
    private var clipboardSyncJob: Job? = null
    private var overlayIpWatchJob: Job? = null
    private var overlayIpWatchGen: Long = 0L
    private var rebindDebounceJob: Job? = null
    private val tunMutex = Mutex()
    private val lifecycleGen = AtomicLong(0L)

    @Volatile
    private var stopping: Boolean = false

    @Volatile
    private var latestStartId: Int = -1

    @Volatile
    private var boundOverlayIpv4: String? = null

    @Volatile
    private var lastNetworkFingerprint: String? = null

    @Volatile
    private var lastNotifiedSnapshot: NotificationSnapshot? = null

    private val openAppPendingIntent: PendingIntent by lazy {
        PendingIntent.getActivity(
            this,
            10,
            Intent(this, MainActivity::class.java).apply {
                flags = Intent.FLAG_ACTIVITY_SINGLE_TOP or Intent.FLAG_ACTIVITY_CLEAR_TOP
            },
            PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE,
        )
    }

    private val stopVpnPendingIntent: PendingIntent by lazy {
        PendingIntent.getService(
            this,
            11,
            Intent(this, MeshHarborVpnService::class.java).apply { action = ACTION_STOP },
            PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE,
        )
    }

    override fun onCreate() {
        super.onCreate()
        Notifications.ensureChannels(this)
    }

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        latestStartId = startId
        when (intent?.action) {
            ACTION_STOP -> {
                stopVpnAndSelf()
                return START_NOT_STICKY
            }
            ACTION_RECONFIGURE -> {
                stopping = false
                val gen = lifecycleGen.incrementAndGet()
                enterForeground(core.engineStatus.value)
                serviceScope.launch {
                    val started = tunMutex.withLock {
                        if (stopping || lifecycleGen.get() != gen) return@withLock true
                        tearDownTunOnly(disconnectIdleOverlay = false)
                        startVpnSessionLocked(gen)
                    }
                    if (!started) {
                        finishServiceIfCurrent(gen)
                    }
                }
                return START_STICKY
            }
            else -> {
                // Avoid advancing lifecycleGen for a genuinely redundant START while active.
                if (!stopping && tunInterface != null && core.isVpnActive()) {
                    enterForeground(core.engineStatus.value)
                    core.appendLog("DEBUG", TAG, "VPN already active")
                    return START_STICKY
                }
                stopping = false
                val gen = lifecycleGen.incrementAndGet()
                enterForeground(core.engineStatus.value)
                serviceScope.launch {
                    val started = tunMutex.withLock {
                        if (stopping || lifecycleGen.get() != gen) return@withLock true
                        if (tunInterface != null && core.isVpnActive()) {
                            startOverlayIpWatcher(gen)
                            core.appendLog("DEBUG", TAG, "VPN already active")
                            return@withLock true
                        }
                        startVpnSessionLocked(gen)
                    }
                    if (!started) {
                        finishServiceIfCurrent(gen)
                    }
                }
                return START_STICKY
            }
        }
    }

    override fun onRevoke() {
        core.appendLog("WARN", TAG, "VPN permission revoked by system or another VPN app")
        stopVpnAndSelf()
        super.onRevoke()
    }

    override fun onDestroy() {
        stopping = true
        lifecycleGen.incrementAndGet()
        cancelBackgroundJobs()
        runBlocking {
            tunMutex.withLock {
                tearDownAllLocked()
            }
        }
        serviceScope.cancel()
        super.onDestroy()
    }

    private fun enterForeground(status: EngineStatus) {
        val snap = snapshotForNotification(status)
        lastNotifiedSnapshot = snap
        val notification = buildNotification(snap)
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.UPSIDE_DOWN_CAKE) {
            startForeground(
                Notifications.NOTIF_ID_VPN,
                notification,
                ServiceInfo.FOREGROUND_SERVICE_TYPE_SYSTEM_EXEMPTED,
            )
        } else {
            startForeground(Notifications.NOTIF_ID_VPN, notification)
        }
    }

    /**
     * Establish TUN and start native VPN while holding `tunMutex`.
     * Returns `true` if running (or superseded cleanly by a newer generation), or `false`
     * if startup failed and the caller should finish the service AFTER releasing `tunMutex`
     * (never hop to Main inside `tunMutex`, since `onDestroy()` acquires `tunMutex` on Main).
     */
    private fun startVpnSessionLocked(expectedGen: Long): Boolean {
        if (stopping || lifecycleGen.get() != expectedGen) {
            return true
        }
        val prefs = core.preferences.value
        val config = prefs.vpnConfig

        // Register fail-closed socket protector BEFORE establishing TUN or invoking native core.
        core.registerVpnProtector(active = true) { fd ->
            try {
                this.protect(fd)
            } catch (t: Throwable) {
                Log.e(TAG, "VpnService.protect($fd) failed", t)
                false
            }
        }

        val pfd = try {
            buildVpnInterface(config, prefs.perAppMode, prefs.perAppPackages)
        } catch (t: Throwable) {
            core.appendLog("ERROR", TAG, "Failed to build TUN interface: ${t.message}")
            tearDownAllLocked()
            return false
        }

        if (pfd == null) {
            core.appendLog("ERROR", TAG, "VpnService.Builder.establish() returned null (consent missing?)")
            tearDownAllLocked()
            return false
        }

        if (stopping || lifecycleGen.get() != expectedGen) {
            runCatching { pfd.close() }
            tearDownAllLocked()
            return true
        }

        tunInterface = pfd
        val rc = core.vpnStartFd(pfd.fd, VPN_MTU, config)
        if (rc != 0) {
            core.appendLog("ERROR", TAG, "Native vpnStartFd failed with rc=$rc")
            tearDownAllLocked()
            return false
        }

        if (stopping || lifecycleGen.get() != expectedGen) {
            tearDownAllLocked()
            return true
        }

        registerNetworkCallback()
        startNotificationUpdater()
        startClipboardSyncCollector()
        startOverlayIpWatcher(expectedGen)
        QuickSettingsTileService.requestUpdate(this)
        ClipboardSyncTileService.requestUpdate(this)
        return true
    }

    private fun buildVpnInterface(
        config: VpnConfig,
        perAppMode: PerAppVpnMode,
        selectedPackages: Set<String>,
    ): ParcelFileDescriptor? {
        val builder = Builder()
            .setSession("MeshHarbor")
            .setMtu(VPN_MTU)
            .addDnsServer(VIRTUAL_DNS)

        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
            builder.setMetered(false)
        }

        // Virtual interface addresses: Fake-IP gateway + assigned Overlay IPv4
        builder.addAddress(FAKE_TUN_IPV4, 32)
        val overlayIp = core.preferredSelfOverlayIp()?.takeIf { isValidIpv4(it) }
        val effectiveOverlayIp = overlayIp ?: FALLBACK_OVERLAY_IPV4
        builder.addAddress(effectiveOverlayIp, 32)
        boundOverlayIpv4 = effectiveOverlayIp
        core.appendLog("INFO", TAG, "Building TUN with overlay IPv4=$effectiveOverlayIp/32")

        // Always route MeshHarbor CGNAT overlay (100.64.0.0/10) & Fake-IP/DNS (198.18.0.0/15)
        builder.addRoute("100.64.0.0", 10)
        builder.addRoute("198.18.0.0", 15)

        // Capture full IPv4 default route in RULE and GLOBAL modes; stay split-only in DIRECT mode
        if (config.routeMode != RouteMode.DIRECT) {
            builder.addRoute("0.0.0.0", 0)
            if (config.ipv6Policy != Ipv6Policy.ALLOW_DIRECT) {
                // Capture IPv6 default route into TUN so Rust blocks/proxies it cleanly with zero leak
                builder.addAddress(FALLBACK_OVERLAY_IPV6, 128)
                builder.addRoute("::", 0)
            }
        }

        // Per-App VPN routing — ALWAYS exclude MeshHarbor itself to guarantee zero routing loop!
        applyPerAppRules(builder, perAppMode, selectedPackages)

        return builder.establish()
    }

    private fun applyPerAppRules(
        builder: Builder,
        mode: PerAppVpnMode,
        selectedPackages: Set<String>,
    ) {
        val selfPkg = packageName
        val plan = evaluatePerAppVpnRouting(
            mode = mode,
            selfPackage = selfPkg,
            selectedPackages = selectedPackages,
            isPackageInstalled = { pkg ->
                runCatching {
                    packageManager.getApplicationInfo(pkg, 0)
                    true
                }.getOrDefault(false)
            },
        )
        when (plan) {
            is PerAppVpnRoutingPlan.DisallowList -> {
                for (pkg in plan.disallowedPackages) {
                    safeDisallow(builder, pkg)
                }
            }
            is PerAppVpnRoutingPlan.AllowList -> {
                var addedAny = false
                for (pkg in plan.allowedPackages) {
                    try {
                        builder.addAllowedApplication(pkg)
                        addedAny = true
                    } catch (_: PackageManager.NameNotFoundException) {
                        // Package uninstalled between check and addAllowedApplication
                    }
                }
                if (!addedAny) {
                    // Fail closed (P1-03): NEVER fall back to routing ALL apps when ONLY_SELECTED has no eligible app!
                    val isZh = core.preferences.value.language.wire == "zh"
                    core.emitToast(
                        if (isZh) "「仅代理选中应用」无可用已安装应用，已拒绝启动 VPN" else "Only-Selected VPN refused: no selected apps are installed",
                    )
                    throw IllegalStateException("None of the selected per-app VPN applications are currently installed")
                }
            }
            is PerAppVpnRoutingPlan.RefuseEmptyAllowList -> {
                // Fail closed (P1-03): NEVER fall back to addDisallowedApplication(self) alone!
                val isZh = core.preferences.value.language.wire == "zh"
                core.emitToast(
                    if (isZh) "「仅代理选中应用」至少需要选择一个已安装应用，已拒绝启动 VPN" else plan.reason,
                )
                throw IllegalStateException(plan.reason)
            }
        }
    }

    private fun safeDisallow(builder: Builder, pkg: String) {
        try {
            builder.addDisallowedApplication(pkg)
        } catch (_: PackageManager.NameNotFoundException) {
            // Package uninstalled
        }
    }

    private fun isValidIpv4(ip: String): Boolean = try {
        InetAddress.getByName(ip) is Inet4Address
    } catch (_: Throwable) {
        false
    }

    private fun registerNetworkCallback() {
        unregisterNetworkCallback()
        val cm = getSystemService(ConnectivityManager::class.java) ?: return
        val request = NetworkRequest.Builder()
            .addCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET)
            .addCapability(NetworkCapabilities.NET_CAPABILITY_NOT_VPN)
            .build()

        val callback = object : ConnectivityManager.NetworkCallback() {
            override fun onAvailable(network: Network) {
                val prefix = "$network|"
                if (lastNetworkFingerprint?.startsWith(prefix) != true) {
                    lastNetworkFingerprint = prefix
                    scheduleRebind("available")
                }
            }

            override fun onLost(network: Network) {
                if (lastNetworkFingerprint?.startsWith("$network|") == true) {
                    lastNetworkFingerprint = null
                }
                scheduleRebind("lost")
            }

            override fun onCapabilitiesChanged(network: Network, caps: NetworkCapabilities) {
                // Ignore RSSI / bandwidth-only capability updates on the same physical network.
                val fp = buildString {
                    append(network)
                    append("|w=").append(caps.hasTransport(NetworkCapabilities.TRANSPORT_WIFI))
                    append("|c=").append(caps.hasTransport(NetworkCapabilities.TRANSPORT_CELLULAR))
                    append("|e=").append(caps.hasTransport(NetworkCapabilities.TRANSPORT_ETHERNET))
                    append("|v=").append(caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_VALIDATED))
                }
                if (fp == lastNetworkFingerprint) return
                lastNetworkFingerprint = fp
                scheduleRebind("capabilities_changed")
            }
        }

        try {
            cm.registerNetworkCallback(request, callback)
            networkCallback = callback
        } catch (t: Throwable) {
            core.appendLog("WARN", TAG, "Failed to register NetworkCallback: ${t.message}")
        }
    }

    private fun scheduleRebind(reason: String) {
        rebindDebounceJob?.cancel()
        rebindDebounceJob = serviceScope.launch {
            delay(250L)
            if (!core.isVpnActive()) return@launch
            val pm = getSystemService(PowerManager::class.java)
            val lowPower = pm?.isPowerSaveMode == true
            core.appendLog("DEBUG", TAG, "Network change ($reason) -> vpnRebindNetwork(lowPower=$lowPower)")
            core.vpnRebindNetwork(lowPower)
        }
    }

    private fun unregisterNetworkCallback() {
        lastNetworkFingerprint = null
        val cb = networkCallback ?: return
        networkCallback = null
        val cm = getSystemService(ConnectivityManager::class.java) ?: return
        runCatching { cm.unregisterNetworkCallback(cb) }
    }

    private fun snapshotForNotification(status: EngineStatus): NotificationSnapshot {
        val prefs = core.preferences.value
        val friendlyExit = formatFriendlyOutboundDisplay(
            rawOutbound = prefs.vpnConfig.activeOutbound,
            statusActiveExit = status.activeExitOrProxy,
            fallbackGroup = prefs.vpnConfig.activeGroup,
            topology = core.vpnTopology.value,
            nativeGroups = core.nativeTemplateGroups.value,
            selectedPaths = core.selectedPaths.value,
            activePath = status.activePath ?: core.activeSmartPath.value,
        ).takeIf { it.isNotBlank() }
        return NotificationSnapshot(
            connected = status.connected,
            routeMode = status.routeMode,
            selfOverlayIp = status.selfOverlayIp,
            activeExitOrProxy = friendlyExit,
            txRateLabel = formatRate(status.txBps),
            rxRateLabel = formatRate(status.rxBps),
            isZh = prefs.language.wire == "zh",
        )
    }

    private fun startNotificationUpdater() {
        notifJob?.cancel()
        notifJob = serviceScope.launch {
            val pm = getSystemService(PowerManager::class.java)
            core.engineStatus
                .map { snapshotForNotification(it) }
                .distinctUntilChanged()
                .collectLatest { snap ->
                    val prev = lastNotifiedSnapshot
                    if (snap == prev) return@collectLatest
                    // Avoid Binder IPC churn while screen is off unless state/mode changed.
                    val screenOn = pm?.isInteractive != false
                    if (!screenOn && prev != null && prev.connected == snap.connected && prev.routeMode == snap.routeMode) {
                        return@collectLatest
                    }
                    lastNotifiedSnapshot = snap
                    val nm = getSystemService(NotificationManager::class.java) ?: return@collectLatest
                    nm.notify(Notifications.NOTIF_ID_VPN, buildNotification(snap))
                }
        }
    }

    private fun buildNotification(snap: NotificationSnapshot): Notification {
        val isZh = snap.isZh
        val modeLabel = when (snap.routeMode) {
            RouteMode.RULE -> if (isZh) "规则" else "Rule"
            RouteMode.GLOBAL -> if (isZh) "全局" else "Global"
            RouteMode.DIRECT -> if (isZh) "直连" else "Direct"
        }
        val title = if (snap.connected) {
            if (isZh) "MeshHarbor 已连接 · $modeLabel" else "MeshHarbor Connected · $modeLabel"
        } else {
            if (isZh) "MeshHarbor 正在连接…" else "MeshHarbor Connecting…"
        }
        val speedLine = "↑ ${snap.txRateLabel}  ↓ ${snap.rxRateLabel}"
        val detail = listOfNotNull(
            snap.selfOverlayIp,
            snap.activeExitOrProxy,
            speedLine,
        ).joinToString(" · ")

        return NotificationCompat.Builder(this, Notifications.CHANNEL_VPN)
            .setSmallIcon(R.drawable.ic_tile_meshharbor)
            .setContentTitle(title)
            .setContentText(detail)
            .setOngoing(true)
            .setOnlyAlertOnce(true)
            .setCategory(NotificationCompat.CATEGORY_SERVICE)
            .setContentIntent(openAppPendingIntent)
            .addAction(
                0,
                if (isZh) "断开连接" else "Disconnect",
                stopVpnPendingIntent,
            )
            .build()
    }

    /**
     * Watch assigned `selfOverlayIp` from `rc:overlay.netmap` / `vpn.status`.
     * If `tun0` initially started with fallback `100.64.0.1/32` (or an old IP) and netmap
     * delivers a different valid IPv4 (e.g. `100.65.0.6/32`), rebuild `tun0` cleanly once
     * without tearing down the live overlay WS/WireGuard sessions.
     */
    private fun startOverlayIpWatcher(expectedGen: Long) {
        if (overlayIpWatchJob?.isActive == true && overlayIpWatchGen == expectedGen) return
        overlayIpWatchJob?.cancel()
        overlayIpWatchGen = expectedGen
        overlayIpWatchJob = serviceScope.launch {
            core.engineStatus
                .map { it.selfOverlayIp }
                .distinctUntilChanged()
                .collectLatest { assignedIp ->
                    if (stopping || lifecycleGen.get() != expectedGen) return@collectLatest
                    if (assignedIp.isNullOrBlank() || !isValidIpv4(assignedIp)) return@collectLatest
                    if (!core.isVpnActive() || tunInterface == null) return@collectLatest
                    val currentBound = boundOverlayIpv4
                    if (currentBound == assignedIp) return@collectLatest
                    core.appendLog(
                        "INFO",
                        TAG,
                        "Netmap delivered assigned overlay IP $assignedIp (TUN bound to $currentBound) — rebuilding TUN cleanly",
                    )
                    val started = tunMutex.withLock {
                        if (
                            stopping ||
                            lifecycleGen.get() != expectedGen ||
                            !core.isVpnActive() ||
                            tunInterface == null ||
                            boundOverlayIpv4 == assignedIp
                        ) {
                            return@withLock true
                        }
                        tearDownTunOnly(disconnectIdleOverlay = false)
                        startVpnSessionLocked(expectedGen)
                    }
                    if (!started) {
                        finishServiceIfCurrent(expectedGen)
                    }
                }
        }
    }

    /**
     * PC -> Android Universal Clipboard listener (K-04):
     * While `MeshHarborVpnService` is active in the foreground, automatically writes incoming
     * non-concealed `clipboard_synced` text from `mobile-core` into Android `ClipboardManager`,
     * guarded by single-toggle config and SHA-256 loop-guard.
     */
    private fun startClipboardSyncCollector() {
        clipboardSyncJob?.cancel()
        clipboardSyncJob = serviceScope.launch {
            core.clipboardEvents.collect { event ->
                if (stopping || !core.isVpnActive()) return@collect
                core.applyRemoteClipboardToAndroid(this@MeshHarborVpnService, event)
            }
        }
    }

    private fun cancelBackgroundJobs() {
        notifJob?.cancel()
        notifJob = null
        clipboardSyncJob?.cancel()
        clipboardSyncJob = null
        overlayIpWatchJob?.cancel()
        overlayIpWatchJob = null
        overlayIpWatchGen = 0L
        rebindDebounceJob?.cancel()
        rebindDebounceJob = null
    }

    /**
     * MUST only be called AFTER releasing `tunMutex`.
     * Runs on `Dispatchers.Main` (serialized with `onStartCommand`) and uses `latestStartId`
     * so neither redundant STARTs nor concurrent newer STARTs can be terminated or leaked.
     */
    private suspend fun finishServiceIfCurrent(expectedGen: Long) {
        // Use `NonCancellable` so a watcher-triggered rebuild failure whose own
        // `overlayIpWatchJob` was cancelled by `tearDownAllLocked()` still finishes
        // foreground removal and `stopSelfResult` on Main without CancellationException.
        withContext(NonCancellable + Dispatchers.Main) {
            if (lifecycleGen.get() != expectedGen) return@withContext
            stopForeground(STOP_FOREGROUND_REMOVE)
            val sid = latestStartId
            if (sid >= 0) {
                stopSelfResult(sid)
            } else {
                stopSelf()
            }
        }
    }

    private fun tearDownTunOnly(disconnectIdleOverlay: Boolean = true) {
        core.vpnStop(disconnectIdleOverlay = disconnectIdleOverlay)
        boundOverlayIpv4 = null
        val pfd = tunInterface
        tunInterface = null
        if (pfd != null) {
            runCatching { pfd.close() }
        }
    }

    private fun tearDownAllLocked() {
        cancelBackgroundJobs()
        unregisterNetworkCallback()
        tearDownTunOnly(disconnectIdleOverlay = true)
        core.registerVpnProtector(active = false, protector = null)
        QuickSettingsTileService.requestUpdate(this)
        ClipboardSyncTileService.requestUpdate(this)
    }

    private fun stopVpnAndSelf() {
        stopping = true
        val stopGen = lifecycleGen.incrementAndGet()
        cancelBackgroundJobs()
        serviceScope.launch {
            tunMutex.withLock {
                if (lifecycleGen.get() != stopGen) return@withLock
                tearDownAllLocked()
            }
            finishServiceIfCurrent(stopGen)
        }
    }
}
