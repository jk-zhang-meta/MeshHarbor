package fans.itachi.meshharbor

import android.Manifest
import android.app.Activity
import android.content.ComponentName
import android.content.Intent
import android.content.pm.PackageManager
import android.media.projection.MediaProjectionManager
import android.net.VpnService
import android.os.Build
import android.os.Bundle
import android.provider.Settings
import androidx.activity.ComponentActivity
import androidx.activity.compose.setContent
import androidx.activity.enableEdgeToEdge
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.padding
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.rounded.Devices
import androidx.compose.material.icons.rounded.Home
import androidx.compose.material.icons.rounded.Public
import androidx.compose.material.icons.rounded.Settings
import androidx.compose.material.icons.rounded.SwapHoriz
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.NavigationBar
import androidx.compose.material3.NavigationBarItem
import androidx.compose.material3.Scaffold
import androidx.compose.material3.SnackbarHost
import androidx.compose.material3.SnackbarHostState
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.CompositionLocalProvider
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.getValue
import androidx.compose.runtime.remember
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.vector.ImageVector
import androidx.core.content.ContextCompat
import androidx.lifecycle.lifecycleScope
import androidx.navigation.NavGraph.Companion.findStartDestination
import androidx.navigation.NavType
import androidx.navigation.compose.NavHost
import androidx.navigation.compose.composable
import androidx.navigation.compose.currentBackStackEntryAsState
import androidx.navigation.compose.rememberNavController
import androidx.navigation.navArgument
import fans.itachi.meshharbor.core.FleetDevice
import fans.itachi.meshharbor.core.RpcResult
import fans.itachi.meshharbor.service.MeshHarborAccessibilityService
import fans.itachi.meshharbor.service.MeshHarborVpnService
import fans.itachi.meshharbor.service.RemoteHostService
import fans.itachi.meshharbor.ui.components.stageContentUriToCache
import fans.itachi.meshharbor.ui.i18n.LocalStrings
import fans.itachi.meshharbor.ui.i18n.stringsFor
import fans.itachi.meshharbor.ui.screens.DevicesScreen
import fans.itachi.meshharbor.ui.screens.HomeScreen
import fans.itachi.meshharbor.ui.screens.ProxyScreen
import fans.itachi.meshharbor.ui.screens.ScreenViewerScreen
import fans.itachi.meshharbor.ui.screens.SettingsScreen
import fans.itachi.meshharbor.ui.screens.SharingScreen
import fans.itachi.meshharbor.ui.screens.TerminalScreen
import fans.itachi.meshharbor.ui.screens.TransferScreen
import fans.itachi.meshharbor.ui.theme.MeshHarborTheme
import kotlinx.coroutines.channels.Channel
import kotlinx.coroutines.flow.receiveAsFlow
import kotlinx.coroutines.launch
import java.net.URLDecoder
import java.net.URLEncoder

class MainActivity : ComponentActivity() {

    companion object {
        const val EXTRA_REQUEST_VPN_CONNECT = "extra_request_vpn_connect"

        private const val ROUTE_OVERVIEW = "overview"
        private const val ROUTE_PROXIES = "proxies"
        private const val ROUTE_DEVICES = "devices"
        private const val ROUTE_TRANSFER = "transfer"
        private const val ROUTE_SETTINGS = "settings"
        private const val ROUTE_SHARING = "sharing"
        private const val ROUTE_VIEWER = "viewer/{agentId}/{deviceName}?shareGrantId={shareGrantId}"
        private const val ROUTE_TERMINAL = "terminal/{agentId}/{deviceName}"
    }

    private sealed class NavEvent {
        data class SwitchTab(val route: String) : NavEvent()
        data object OpenSharing : NavEvent()
        data class OpenViewer(
            val agentId: String,
            val deviceName: String,
            val shareGrantId: String? = null,
        ) : NavEvent()
        data class OpenTerminal(val agentId: String, val deviceName: String) : NavEvent()
        data object PopBack : NavEvent()
    }

    private val core get() = MeshHarborApplication.instance.core
    private val navEvents = Channel<NavEvent>(capacity = Channel.BUFFERED)

    private var pendingHostAllowInput: Boolean = false
    private var pendingUploadDevice: FleetDevice? = null

    private val notifPermissionLauncher = registerForActivityResult(
        ActivityResultContracts.RequestPermission(),
    ) { /* Notification permission is optional; foreground services still run */ }

    private val vpnConsentLauncher = registerForActivityResult(
        ActivityResultContracts.StartActivityForResult(),
    ) { result ->
        if (result.resultCode == Activity.RESULT_OK) {
            MeshHarborVpnService.start(this)
        } else {
            core.emitToast(
                if (core.preferences.value.language.wire == "zh") "未授予 VPN 权限" else "VPN permission denied",
            )
        }
    }

    /**
     * Fresh per-session MediaProjection consent launcher — token is forwarded straight to
     * `RemoteHostService` and NEVER stored or reused across sessions (Android 14/15/16 invariant).
     */
    private val mediaProjectionLauncher = registerForActivityResult(
        ActivityResultContracts.StartActivityForResult(),
    ) { result ->
        val data = result.data
        if (result.resultCode == Activity.RESULT_OK && data != null) {
            RemoteHostService.start(
                context = this,
                resultCode = result.resultCode,
                resultData = data,
                allowInput = pendingHostAllowInput,
            )
        } else {
            core.emitToast(
                if (core.preferences.value.language.wire == "zh") "已取消屏幕共享授权" else "Screen sharing permission cancelled",
            )
        }
    }

    private val deviceFilePickerLauncher = registerForActivityResult(
        ActivityResultContracts.OpenDocument(),
    ) { uri ->
        val device = pendingUploadDevice
        pendingUploadDevice = null
        if (uri == null || device == null) return@registerForActivityResult
        lifecycleScope.launch {
            val staged = stageContentUriToCache(this@MainActivity, uri) ?: return@launch
            try {
                when (
                    val res = core.sftpUpload(
                        agentId = device.agentId,
                        peerName = device.name,
                        localPath = staged.file.absolutePath,
                        remoteName = staged.displayName,
                        sizeBytes = staged.sizeBytes,
                    )
                ) {
                    is RpcResult.Ok -> core.emitToast(
                        if (core.preferences.value.language.wire == "zh") {
                            "已发送 ${staged.displayName} 到 ${device.name}"
                        } else {
                            "Sent ${staged.displayName} to ${device.name}"
                        },
                    )
                    is RpcResult.Err -> core.emitToast(res.message)
                }
            } finally {
                runCatching { staged.file.delete() }
                runCatching { staged.file.parentFile?.delete() }
            }
        }
    }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        enableEdgeToEdge()
        requestNotificationPermissionIfNeeded()

        if (intent?.getBooleanExtra(EXTRA_REQUEST_VPN_CONNECT, false) == true) {
            toggleVpn(forceConnect = true)
        }

        setContent {
            val prefs by core.preferences.collectAsState()
            val strings = remember(prefs.language) { stringsFor(prefs.language) }

            MeshHarborTheme(themeMode = prefs.themeMode) {
                CompositionLocalProvider(LocalStrings provides strings) {
                    MeshHarborAppShell()
                }
            }
        }
    }

    override fun onNewIntent(intent: Intent) {
        super.onNewIntent(intent)
        if (intent.getBooleanExtra(EXTRA_REQUEST_VPN_CONNECT, false)) {
            toggleVpn(forceConnect = true)
        }
    }

    override fun onResume() {
        super.onResume()
        refreshAccessibilityEnabledState()
        core.retryPendingQuickDropWorkerIfNeeded("activity_resume")
        if (hasWindowFocus()) {
            lifecycleScope.launch {
                core.onWindowFocusAcquired(this@MainActivity)
            }
        }
    }

    override fun onWindowFocusChanged(hasFocus: Boolean) {
        super.onWindowFocusChanged(hasFocus)
        if (hasFocus) {
            // Android 10+ grants primary clipboard read once the Activity gains window focus (K-04, P1-09, P1-12).
            lifecycleScope.launch {
                core.onWindowFocusAcquired(this@MainActivity)
            }
        }
    }

    private fun requestNotificationPermissionIfNeeded() {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
            val granted = ContextCompat.checkSelfPermission(this, Manifest.permission.POST_NOTIFICATIONS) ==
                PackageManager.PERMISSION_GRANTED
            if (!granted) {
                notifPermissionLauncher.launch(Manifest.permission.POST_NOTIFICATIONS)
            }
        }
    }

    private fun refreshAccessibilityEnabledState() {
        val expected = ComponentName(this, MeshHarborAccessibilityService::class.java).flattenToString()
        val enabledServices = Settings.Secure.getString(
            contentResolver,
            Settings.Secure.ENABLED_ACCESSIBILITY_SERVICES,
        ).orEmpty()
        val isEnabled = enabledServices.split(':').any {
            it.equals(expected, ignoreCase = true) ||
                it.endsWith("/${MeshHarborAccessibilityService::class.java.name}", ignoreCase = true)
        }
        core.setAccessibilityConnected(isEnabled)
    }

    private fun toggleVpn(forceConnect: Boolean = false) {
        if (!forceConnect && (core.isVpnActive() || core.engineStatus.value.connected)) {
            MeshHarborVpnService.stop(this)
            return
        }
        val prepareIntent = VpnService.prepare(this)
        if (prepareIntent != null) {
            vpnConsentLauncher.launch(prepareIntent)
        } else {
            MeshHarborVpnService.start(this)
        }
    }

    private fun requestStartRemoteHost(allowInput: Boolean) {
        pendingHostAllowInput = allowInput
        val mpm = getSystemService(MediaProjectionManager::class.java)
        if (mpm == null) {
            core.emitToast("MediaProjection unavailable on this device")
            return
        }
        mediaProjectionLauncher.launch(mpm.createScreenCaptureIntent())
    }

    private fun requestSendFileToDevice(device: FleetDevice) {
        pendingUploadDevice = device
        deviceFilePickerLauncher.launch(arrayOf("*/*"))
    }

    private data class BottomTab(
        val route: String,
        val label: String,
        val icon: ImageVector,
    )

    @Composable
    private fun MeshHarborAppShell() {
        val strings = LocalStrings.current
        val navController = rememberNavController()
        val snackbarHostState = remember { SnackbarHostState() }

        val tabs = remember(strings) {
            listOf(
                BottomTab(ROUTE_OVERVIEW, strings.tabOverview, Icons.Rounded.Home),
                BottomTab(ROUTE_PROXIES, strings.tabProxies, Icons.Rounded.Public),
                BottomTab(ROUTE_DEVICES, strings.tabDevices, Icons.Rounded.Devices),
                BottomTab(ROUTE_TRANSFER, strings.tabTransfer, Icons.Rounded.SwapHoriz),
                BottomTab(ROUTE_SETTINGS, strings.tabSettings, Icons.Rounded.Settings),
            )
        }

        // Channel-based navigation consumer (clean single-shot event handling)
        LaunchedEffect(Unit) {
            navEvents.receiveAsFlow().collect { ev ->
                when (ev) {
                    is NavEvent.SwitchTab -> {
                        navController.navigate(ev.route) {
                            popUpTo(navController.graph.findStartDestination().id) {
                                saveState = true
                            }
                            launchSingleTop = true
                            restoreState = true
                        }
                    }
                    is NavEvent.OpenSharing -> {
                        navController.navigate(ROUTE_SHARING) {
                            launchSingleTop = true
                        }
                    }
                    is NavEvent.OpenViewer -> {
                        val encId = URLEncoder.encode(ev.agentId, "UTF-8")
                        val encName = URLEncoder.encode(ev.deviceName, "UTF-8")
                        val encGrant = ev.shareGrantId?.takeIf { it.isNotBlank() }?.let { URLEncoder.encode(it, "UTF-8") }.orEmpty()
                        navController.navigate("viewer/$encId/$encName?shareGrantId=$encGrant") {
                            launchSingleTop = true
                        }
                    }
                    is NavEvent.OpenTerminal -> {
                        val encId = URLEncoder.encode(ev.agentId, "UTF-8")
                        val encName = URLEncoder.encode(ev.deviceName, "UTF-8")
                        navController.navigate("terminal/$encId/$encName") {
                            launchSingleTop = true
                        }
                    }
                    NavEvent.PopBack -> {
                        navController.popBackStack()
                    }
                }
            }
        }

        LaunchedEffect(Unit) {
            core.toastEvents.collect { msg ->
                snackbarHostState.showSnackbar(msg)
            }
        }

        val backStackEntry by navController.currentBackStackEntryAsState()
        val currentRoute = backStackEntry?.destination?.route
        val isFullScreenRoute = currentRoute?.startsWith("viewer/") == true ||
            currentRoute?.startsWith("terminal/") == true ||
            currentRoute == ROUTE_SHARING

        Scaffold(
            snackbarHost = { SnackbarHost(snackbarHostState) },
            bottomBar = {
                if (!isFullScreenRoute) {
                    NavigationBar(containerColor = MaterialTheme.colorScheme.surface) {
                        tabs.forEach { tab ->
                            NavigationBarItem(
                                selected = currentRoute == tab.route,
                                onClick = { navEvents.trySend(NavEvent.SwitchTab(tab.route)) },
                                icon = { Icon(tab.icon, contentDescription = tab.label) },
                                label = { Text(tab.label, maxLines = 1) },
                            )
                        }
                    }
                }
            },
        ) { innerPadding ->
            Box(
                modifier = if (isFullScreenRoute) {
                    Modifier.fillMaxSize()
                } else {
                    Modifier
                        .fillMaxSize()
                        .padding(innerPadding)
                },
            ) {
                NavHost(
                    navController = navController,
                    startDestination = ROUTE_OVERVIEW,
                ) {
                    composable(ROUTE_OVERVIEW) {
                        HomeScreen(
                            core = core,
                            onToggleVpn = { toggleVpn() },
                            onRequestStartRemoteHost = { allowInput -> requestStartRemoteHost(allowInput) },
                            onNavigateToSettings = { navEvents.trySend(NavEvent.SwitchTab(ROUTE_SETTINGS)) },
                            onNavigateToProxies = { navEvents.trySend(NavEvent.SwitchTab(ROUTE_PROXIES)) },
                            onOpenSharing = { navEvents.trySend(NavEvent.OpenSharing) },
                        )
                    }
                    composable(ROUTE_PROXIES) {
                        ProxyScreen(core = core)
                    }
                    composable(ROUTE_DEVICES) {
                        DevicesScreen(
                            core = core,
                            onOpenScreenViewer = { agentId, name, shareGrantId ->
                                navEvents.trySend(NavEvent.OpenViewer(agentId, name, shareGrantId))
                            },
                            onOpenTerminal = { agentId, name ->
                                navEvents.trySend(NavEvent.OpenTerminal(agentId, name))
                            },
                            onRequestSendFileToDevice = { dev ->
                                requestSendFileToDevice(dev)
                            },
                            onOpenSharing = { navEvents.trySend(NavEvent.OpenSharing) },
                        )
                    }
                    composable(ROUTE_TRANSFER) {
                        TransferScreen(core = core)
                    }
                    composable(ROUTE_SETTINGS) {
                        SettingsScreen(
                            core = core,
                            onOpenSharing = { navEvents.trySend(NavEvent.OpenSharing) },
                        )
                    }
                    composable(ROUTE_SHARING) {
                        SharingScreen(
                            core = core,
                            onClose = { navEvents.trySend(NavEvent.PopBack) },
                            onOpenSharedViewer = { agentId, name, grantId ->
                                navEvents.trySend(NavEvent.OpenViewer(agentId, name, grantId))
                            },
                        )
                    }
                    composable(
                        route = ROUTE_VIEWER,
                        arguments = listOf(
                            navArgument("agentId") { type = NavType.StringType },
                            navArgument("deviceName") { type = NavType.StringType },
                            navArgument("shareGrantId") {
                                type = NavType.StringType
                                defaultValue = ""
                            },
                        ),
                    ) { entry ->
                        val agentId = URLDecoder.decode(entry.arguments?.getString("agentId").orEmpty(), "UTF-8")
                        val deviceName = URLDecoder.decode(entry.arguments?.getString("deviceName").orEmpty(), "UTF-8")
                        val rawGrant = entry.arguments?.getString("shareGrantId").orEmpty()
                        val shareGrantId = if (rawGrant.isNotBlank()) URLDecoder.decode(rawGrant, "UTF-8") else null
                        ScreenViewerScreen(
                            core = core,
                            agentId = agentId,
                            deviceName = deviceName,
                            shareGrantId = shareGrantId,
                            onClose = { navEvents.trySend(NavEvent.PopBack) },
                        )
                    }
                    composable(
                        route = ROUTE_TERMINAL,
                        arguments = listOf(
                            navArgument("agentId") { type = NavType.StringType },
                            navArgument("deviceName") { type = NavType.StringType },
                        ),
                    ) { entry ->
                        val agentId = URLDecoder.decode(entry.arguments?.getString("agentId").orEmpty(), "UTF-8")
                        val deviceName = URLDecoder.decode(entry.arguments?.getString("deviceName").orEmpty(), "UTF-8")
                        TerminalScreen(
                            core = core,
                            agentId = agentId,
                            deviceName = deviceName,
                            onClose = { navEvents.trySend(NavEvent.PopBack) },
                        )
                    }
                }
            }
        }
    }
}
