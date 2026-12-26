package fans.itachi.meshharbor.ui.screens

import android.content.Intent
import android.provider.Settings
import androidx.compose.animation.animateColorAsState
import androidx.compose.animation.core.tween
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.rounded.ScreenShare
import androidx.compose.material.icons.rounded.AccountCircle
import androidx.compose.material.icons.rounded.Check
import androidx.compose.material.icons.rounded.ChevronRight
import androidx.compose.material.icons.rounded.ContentCopy
import androidx.compose.material.icons.rounded.ContentPaste
import androidx.compose.material.icons.rounded.Devices
import androidx.compose.material.icons.rounded.PowerSettingsNew
import androidx.compose.material.icons.rounded.Public
import androidx.compose.material.icons.rounded.Share
import androidx.compose.material.icons.rounded.StopCircle
import androidx.compose.material.icons.rounded.WarningAmber
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.ModalBottomSheet
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.Surface
import androidx.compose.material3.Switch
import androidx.compose.material3.Text
import androidx.compose.material3.rememberModalBottomSheetState
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableLongStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import fans.itachi.meshharbor.core.MeshHarborCore
import fans.itachi.meshharbor.core.RouteMode
import fans.itachi.meshharbor.core.formatBytes
import fans.itachi.meshharbor.core.formatFriendlyOutboundDisplay
import fans.itachi.meshharbor.core.formatRate
import fans.itachi.meshharbor.core.resolveActiveSmartPath
import fans.itachi.meshharbor.service.ClipboardSyncTileService
import fans.itachi.meshharbor.service.MeshHarborVpnService
import fans.itachi.meshharbor.service.RemoteHostService
import fans.itachi.meshharbor.ui.components.GroupedCard
import fans.itachi.meshharbor.ui.components.RttPill
import fans.itachi.meshharbor.ui.components.SectionHeader
import fans.itachi.meshharbor.ui.components.SegmentedControl
import fans.itachi.meshharbor.ui.components.StatusPill
import fans.itachi.meshharbor.ui.components.copyToClipboard
import fans.itachi.meshharbor.ui.i18n.LocalStrings
import fans.itachi.meshharbor.ui.theme.MeshHarborAmber
import fans.itachi.meshharbor.ui.theme.MeshHarborGreen
import fans.itachi.meshharbor.ui.theme.MeshHarborRed
import kotlinx.coroutines.delay
import kotlinx.coroutines.launch

@Composable
fun HomeScreen(
    core: MeshHarborCore,
    onToggleVpn: () -> Unit,
    onRequestStartRemoteHost: (allowInput: Boolean) -> Unit,
    onNavigateToSettings: () -> Unit,
    onNavigateToProxies: () -> Unit,
    onOpenSharing: () -> Unit,
) {
    val strings = LocalStrings.current
    val context = LocalContext.current
    val scope = rememberCoroutineScope()

    val status by core.engineStatus.collectAsState()
    val prefs by core.preferences.collectAsState()
    val account by core.activeAccount.collectAsState()
    val remoteHost by core.remoteHostState.collectAsState()
    val a11yEnabled by core.accessibilityEnabled.collectAsState()
    val exitNodes by core.exitNodes.collectAsState()
    val proxyGroups by core.proxyGroups.collectAsState()
    val nativeTemplateGroups by core.nativeTemplateGroups.collectAsState()
    val vpnTopology by core.vpnTopology.collectAsState()
    val activeSmartPath by core.activeSmartPath.collectAsState()
    val selectedPaths by core.selectedPaths.collectAsState()
    val nativeErr by core.nativeLoadError.collectAsState()
    val clipboardConfig by core.clipboardConfig.collectAsState()

    var allowInputChecked by remember(a11yEnabled) { mutableStateOf(a11yEnabled) }
    var showQuickExitSheet by remember { mutableStateOf(false) }
    var elapsedSec by remember { mutableLongStateOf(0L) }

    LaunchedEffect(remoteHost.active, remoteHost.startedAtMs) {
        while (remoteHost.active && remoteHost.startedAtMs > 0L) {
            elapsedSec = ((System.currentTimeMillis() - remoteHost.startedAtMs) / 1000L).coerceAtLeast(0L)
            delay(1000L)
        }
    }

    val isConnected = status.connected
    val isConnecting = status.phase == "connecting"
    val powerColor by animateColorAsState(
        targetValue = when {
            isConnected -> MeshHarborGreen
            isConnecting -> MeshHarborAmber
            else -> MaterialTheme.colorScheme.primary
        },
        animationSpec = tween(260),
        label = "powerColor",
    )

    LazyColumn(
        modifier = Modifier
            .fillMaxSize()
            .background(MaterialTheme.colorScheme.background),
        contentPadding = PaddingValues(horizontal = 16.dp, vertical = 14.dp),
        verticalArrangement = Arrangement.spacedBy(14.dp),
    ) {
        // Header bar
        item {
            Row(
                modifier = Modifier.fillMaxWidth(),
                verticalAlignment = Alignment.CenterVertically,
                horizontalArrangement = Arrangement.SpaceBetween,
            ) {
                Column {
                    Text(
                        text = "MeshHarbor",
                        style = MaterialTheme.typography.headlineMedium,
                        fontWeight = FontWeight.Bold,
                    )
                    Text(
                        text = account?.serverUrl?.removePrefix("https://")?.removePrefix("http://")
                            ?: prefs.defaultServerUrl.removePrefix("https://"),
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                    )
                }
                Surface(
                    shape = RoundedCornerShape(999.dp),
                    color = MaterialTheme.colorScheme.surface,
                    modifier = Modifier
                        .clip(RoundedCornerShape(999.dp))
                        .clickable(onClick = onNavigateToSettings),
                ) {
                    Row(
                        modifier = Modifier.padding(horizontal = 12.dp, vertical = 8.dp),
                        verticalAlignment = Alignment.CenterVertically,
                        horizontalArrangement = Arrangement.spacedBy(6.dp),
                    ) {
                        Icon(
                            imageVector = Icons.Rounded.AccountCircle,
                            contentDescription = null,
                            tint = if (account != null) MaterialTheme.colorScheme.primary else MaterialTheme.colorScheme.onSurfaceVariant,
                            modifier = Modifier.size(18.dp),
                        )
                        Text(
                            text = account?.label ?: if (strings.isZh) "未登录" else "Sign In",
                            style = MaterialTheme.typography.labelLarge,
                            maxLines = 1,
                            overflow = TextOverflow.Ellipsis,
                        )
                    }
                }
            }
        }

        // Optional diagnostic notice if .so isn't packaged yet
        if (nativeErr != null) {
            item {
                Surface(
                    modifier = Modifier.fillMaxWidth(),
                    shape = RoundedCornerShape(14.dp),
                    color = MeshHarborAmber.copy(alpha = 0.14f),
                ) {
                    Row(
                        modifier = Modifier.padding(12.dp),
                        verticalAlignment = Alignment.CenterVertically,
                        horizontalArrangement = Arrangement.spacedBy(10.dp),
                    ) {
                        Icon(Icons.Rounded.WarningAmber, contentDescription = null, tint = MeshHarborAmber)
                        Text(
                            text = nativeErr ?: "",
                            style = MaterialTheme.typography.bodySmall,
                            color = MaterialTheme.colorScheme.onSurface,
                        )
                    }
                }
            }
        }

        // Hero Connect / Disconnect Card
        item {
            GroupedCard {
                Column(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalAlignment = Alignment.CenterHorizontally,
                ) {
                    Box(
                        modifier = Modifier
                            .size(116.dp)
                            .clip(CircleShape)
                            .background(powerColor.copy(alpha = 0.12f))
                            .border(2.dp, powerColor.copy(alpha = 0.45f), CircleShape)
                            .clickable(onClick = onToggleVpn),
                        contentAlignment = Alignment.Center,
                    ) {
                        Box(
                            modifier = Modifier
                                .size(86.dp)
                                .clip(CircleShape)
                                .background(powerColor),
                            contentAlignment = Alignment.Center,
                        ) {
                            Icon(
                                imageVector = Icons.Rounded.PowerSettingsNew,
                                contentDescription = if (isConnected) strings.disconnect else strings.connect,
                                tint = Color.White,
                                modifier = Modifier.size(40.dp),
                            )
                        }
                    }

                    Spacer(Modifier.height(14.dp))

                    Text(
                        text = when {
                            isConnected -> strings.connected
                            isConnecting -> strings.connecting
                            else -> strings.disconnected
                        },
                        style = MaterialTheme.typography.titleLarge,
                        fontWeight = FontWeight.Bold,
                    )

                    Spacer(Modifier.height(6.dp))

                    // Mesh IP + DERP/Direct badge row
                    Row(
                        horizontalArrangement = Arrangement.spacedBy(8.dp),
                        verticalAlignment = Alignment.CenterVertically,
                    ) {
                        val ip = status.selfOverlayIp
                        if (ip != null) {
                            Surface(
                                shape = RoundedCornerShape(999.dp),
                                color = MaterialTheme.colorScheme.surfaceVariant,
                                modifier = Modifier
                                    .clip(RoundedCornerShape(999.dp))
                                    .clickable {
                                        copyToClipboard(context, core, "MeshIP", ip, "${strings.copied}: $ip")
                                    },
                            ) {
                                Row(
                                    modifier = Modifier.padding(horizontal = 10.dp, vertical = 4.dp),
                                    verticalAlignment = Alignment.CenterVertically,
                                    horizontalArrangement = Arrangement.spacedBy(4.dp),
                                ) {
                                    Text(
                                        text = ip,
                                        fontFamily = FontFamily.Monospace,
                                        style = MaterialTheme.typography.labelSmall,
                                        fontWeight = FontWeight.SemiBold,
                                    )
                                    Icon(Icons.Rounded.ContentCopy, contentDescription = null, modifier = Modifier.size(12.dp))
                                }
                            }
                        }

                        if (isConnected) {
                            StatusPill(
                                text = if (status.derpConnected) strings.derpRelay else strings.directPath,
                                color = if (status.derpConnected) MeshHarborAmber else MeshHarborGreen,
                            )
                            StatusPill(
                                text = "${strings.peersOnline}: ${status.meshPeersOnline}",
                                color = MaterialTheme.colorScheme.primary,
                            )
                        }
                    }

                    // Crisp subtle Active Smart Path pill (Zero-Subscription Smart Mesh VPN)
                    val signedInAccount = account
                    val topo = vpnTopology
                    val effectiveSmartPath = resolveActiveSmartPath(
                        statusPath = status.activePath,
                        cachedActivePath = activeSmartPath,
                        selectedPaths = selectedPaths,
                        topology = topo,
                        nativeGroups = nativeTemplateGroups,
                        statusActiveRaw = status.activeExitOrProxy,
                    )
                    if (signedInAccount != null && !signedInAccount.isInviteOnly && topo != null && effectiveSmartPath != null) {
                        val exitName = topo.exits
                            .firstOrNull { it.nodeId == effectiveSmartPath.exitId }
                            ?.name
                            ?: status.activeExitOrProxy?.removePrefix("📍 ")
                            ?: effectiveSmartPath.exitId
                        val smartPillText = effectiveSmartPath.formatPillLabel(exitName, strings.isZh)
                        Spacer(Modifier.height(8.dp))
                        Surface(
                            shape = RoundedCornerShape(12.dp),
                            color = MaterialTheme.colorScheme.primary.copy(alpha = 0.11f),
                            modifier = Modifier
                                .clip(RoundedCornerShape(12.dp))
                                .clickable(onClick = onNavigateToProxies),
                        ) {
                            Text(
                                text = smartPillText,
                                style = MaterialTheme.typography.labelMedium,
                                fontWeight = FontWeight.Medium,
                                color = MaterialTheme.colorScheme.primary,
                                maxLines = 2,
                                overflow = TextOverflow.Ellipsis,
                                modifier = Modifier.padding(horizontal = 12.dp, vertical = 6.dp),
                            )
                        }
                    }

                    if (status.lastError != null) {
                        Spacer(Modifier.height(8.dp))
                        Text(
                            text = status.lastError ?: "",
                            style = MaterialTheme.typography.bodySmall,
                            color = MeshHarborRed,
                        )
                    }

                    Spacer(Modifier.height(16.dp))
                    HorizontalDivider(color = MaterialTheme.colorScheme.outlineVariant)
                    Spacer(Modifier.height(12.dp))

                    // Live TX / RX telemetry strip
                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        horizontalArrangement = Arrangement.SpaceEvenly,
                    ) {
                        TrafficMetricColumn(
                            label = if (strings.isZh) "上传速率" else "Upload",
                            rate = "↑ ${formatRate(status.txBps)}",
                            total = formatBytes(status.txBytes),
                        )
                        TrafficMetricColumn(
                            label = if (strings.isZh) "下载速率" else "Download",
                            rate = "↓ ${formatRate(status.rxBps)}",
                            total = formatBytes(status.rxBytes),
                        )
                        TrafficMetricColumn(
                            label = if (strings.isZh) "活跃流" else "Flows",
                            rate = "${status.activeTcpFlows + status.activeUdpFlows}",
                            total = "TCP ${status.activeTcpFlows} · UDP ${status.activeUdpFlows}",
                        )
                    }
                }
            }
        }

        // Route Mode Segmented Control + Quick Exit Node Picker
        item {
            GroupedCard {
                Text(
                    text = strings.routeModeTitle,
                    style = MaterialTheme.typography.labelLarge,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                )
                Spacer(Modifier.height(10.dp))
                SegmentedControl(
                    options = listOf(
                        RouteMode.RULE to strings.modeRule,
                        RouteMode.GLOBAL to strings.modeGlobal,
                        RouteMode.DIRECT to strings.modeDirect,
                    ),
                    selected = prefs.vpnConfig.routeMode,
                    onSelected = { mode ->
                        val prevMode = prefs.vpnConfig.routeMode
                        scope.launch {
                            core.updateVpnConfig { it.copy(routeMode = mode) }
                            // Rebuilding TUN routes is needed when crossing between DIRECT and RULE/GLOBAL
                            if ((prevMode == RouteMode.DIRECT) != (mode == RouteMode.DIRECT)) {
                                MeshHarborVpnService.reconfigureIfRunning(context)
                            }
                        }
                    },
                )

                Spacer(Modifier.height(14.dp))
                HorizontalDivider(color = MaterialTheme.colorScheme.outlineVariant)
                Spacer(Modifier.height(10.dp))

                Row(
                    modifier = Modifier
                        .fillMaxWidth()
                        .heightIn(min = 48.dp)
                        .clip(RoundedCornerShape(12.dp))
                        .clickable { showQuickExitSheet = true }
                        .padding(vertical = 4.dp),
                    verticalAlignment = Alignment.CenterVertically,
                ) {
                    Box(
                        modifier = Modifier
                            .size(38.dp)
                            .clip(RoundedCornerShape(10.dp))
                            .background(MaterialTheme.colorScheme.primaryContainer),
                        contentAlignment = Alignment.Center,
                    ) {
                        Icon(
                            imageVector = Icons.Rounded.Public,
                            contentDescription = null,
                            tint = MaterialTheme.colorScheme.primary,
                            modifier = Modifier.size(20.dp),
                        )
                    }
                    Spacer(Modifier.width(12.dp))
                    Column(modifier = Modifier.weight(1f)) {
                        Text(
                            text = strings.activeExitOrGroup,
                            style = MaterialTheme.typography.bodySmall,
                            color = MaterialTheme.colorScheme.onSurfaceVariant,
                        )
                        val activeDisplayLabel = formatFriendlyOutboundDisplay(
                            rawOutbound = prefs.vpnConfig.activeOutbound,
                            statusActiveExit = status.activeExitOrProxy,
                            fallbackGroup = prefs.vpnConfig.activeGroup,
                            topology = vpnTopology,
                            nativeGroups = nativeTemplateGroups,
                            selectedPaths = selectedPaths,
                            activePath = status.activePath ?: activeSmartPath,
                        )
                        Text(
                            text = activeDisplayLabel,
                            style = MaterialTheme.typography.titleMedium,
                            maxLines = 1,
                            overflow = TextOverflow.Ellipsis,
                        )
                    }
                    Icon(
                        imageVector = Icons.Rounded.ChevronRight,
                        contentDescription = null,
                        tint = MaterialTheme.colorScheme.onSurfaceVariant,
                    )
                }
            }
        }

        // Attended Remote Control Host Card ("允许电脑远控此手机")
        item {
            SectionHeader(title = strings.remoteControlCardTitle)
            GroupedCard {
                if (remoteHost.active) {
                    Surface(
                        modifier = Modifier.fillMaxWidth(),
                        shape = RoundedCornerShape(14.dp),
                        color = MeshHarborRed.copy(alpha = 0.13f),
                    ) {
                        Column(modifier = Modifier.padding(14.dp)) {
                            Row(
                                verticalAlignment = Alignment.CenterVertically,
                                horizontalArrangement = Arrangement.spacedBy(8.dp),
                            ) {
                                Icon(Icons.AutoMirrored.Rounded.ScreenShare, contentDescription = null, tint = MeshHarborRed)
                                Text(
                                    text = if (remoteHost.allowInput) strings.sharingActiveBanner else strings.viewOnlySharingBanner,
                                    style = MaterialTheme.typography.titleMedium,
                                    color = MeshHarborRed,
                                    fontWeight = FontWeight.Bold,
                                )
                            }
                            Spacer(Modifier.height(6.dp))
                            val mins = elapsedSec / 60
                            val secs = elapsedSec % 60
                            val timeStr = String.format("%02d:%02d", mins, secs)
                            Text(
                                text = "${remoteHost.widthPx}×${remoteHost.heightPx} · $timeStr · ${remoteHost.framesSent} frames" +
                                    (remoteHost.connectedViewer?.let { " · $it" } ?: ""),
                                style = MaterialTheme.typography.bodySmall,
                                color = MaterialTheme.colorScheme.onSurfaceVariant,
                            )
                            Spacer(Modifier.height(12.dp))
                            Button(
                                onClick = { RemoteHostService.stop(context) },
                                modifier = Modifier
                                    .fillMaxWidth()
                                    .heightIn(min = 48.dp),
                                colors = ButtonDefaults.buttonColors(containerColor = MeshHarborRed),
                                shape = RoundedCornerShape(12.dp),
                            ) {
                                Icon(Icons.Rounded.StopCircle, contentDescription = null, modifier = Modifier.size(20.dp))
                                Spacer(Modifier.width(8.dp))
                                Text(strings.stopSharingNow, fontWeight = FontWeight.SemiBold)
                            }
                        }
                    }
                } else {
                    Text(
                        text = strings.remoteControlCardSubtitle,
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                    )
                    Spacer(Modifier.height(12.dp))

                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        verticalAlignment = Alignment.CenterVertically,
                        horizontalArrangement = Arrangement.SpaceBetween,
                    ) {
                        StatusPill(
                            text = if (a11yEnabled) strings.accessibilityReady else strings.accessibilityNeeded,
                            color = if (a11yEnabled) MeshHarborGreen else MeshHarborAmber,
                        )
                        if (!a11yEnabled) {
                            OutlinedButton(
                                onClick = {
                                    context.startActivity(
                                        Intent(Settings.ACTION_ACCESSIBILITY_SETTINGS).addFlags(Intent.FLAG_ACTIVITY_NEW_TASK),
                                    )
                                },
                                contentPadding = PaddingValues(horizontal = 12.dp, vertical = 6.dp),
                                shape = RoundedCornerShape(10.dp),
                            ) {
                                Text(strings.openAccessibilitySettings, style = MaterialTheme.typography.labelLarge)
                            }
                        }
                    }

                    Spacer(Modifier.height(10.dp))

                    Row(
                        modifier = Modifier
                            .fillMaxWidth()
                            .heightIn(min = 44.dp),
                        verticalAlignment = Alignment.CenterVertically,
                        horizontalArrangement = Arrangement.SpaceBetween,
                    ) {
                        Text(
                            text = strings.allowRemoteInputToggle,
                            style = MaterialTheme.typography.bodyMedium,
                            color = if (a11yEnabled) MaterialTheme.colorScheme.onSurface else MaterialTheme.colorScheme.onSurfaceVariant,
                        )
                        Switch(
                            checked = allowInputChecked && a11yEnabled,
                            onCheckedChange = { allowInputChecked = it },
                            enabled = a11yEnabled,
                        )
                    }

                    Spacer(Modifier.height(12.dp))

                    Button(
                        onClick = { onRequestStartRemoteHost(allowInputChecked && a11yEnabled) },
                        modifier = Modifier
                            .fillMaxWidth()
                            .heightIn(min = 48.dp),
                        shape = RoundedCornerShape(12.dp),
                    ) {
                        Icon(Icons.AutoMirrored.Rounded.ScreenShare, contentDescription = null, modifier = Modifier.size(20.dp))
                        Spacer(Modifier.width(8.dp))
                        Text(strings.startSharing, fontWeight = FontWeight.SemiBold)
                    }
                }
            }
        }

        // Single-Toggle Universal Clipboard & Standalone Sharing Shortcuts (K-02 / K-04)
        item {
            GroupedCard {
                Row(
                    modifier = Modifier
                        .fillMaxWidth()
                        .heightIn(min = 48.dp),
                    verticalAlignment = Alignment.CenterVertically,
                ) {
                    Box(
                        modifier = Modifier
                            .size(36.dp)
                            .clip(RoundedCornerShape(10.dp))
                            .background(MaterialTheme.colorScheme.primaryContainer),
                        contentAlignment = Alignment.Center,
                    ) {
                        Icon(Icons.Rounded.ContentPaste, contentDescription = null, tint = MaterialTheme.colorScheme.primary, modifier = Modifier.size(19.dp))
                    }
                    Spacer(Modifier.width(12.dp))
                    Column(modifier = Modifier.weight(1f)) {
                        Text(strings.universalClipboardTitle, style = MaterialTheme.typography.bodyLarge, fontWeight = FontWeight.Medium)
                        Text(
                            text = strings.universalClipboardSubtitle,
                            style = MaterialTheme.typography.bodySmall,
                            color = MaterialTheme.colorScheme.onSurfaceVariant,
                            maxLines = 2,
                            overflow = TextOverflow.Ellipsis,
                        )
                    }
                    Spacer(Modifier.width(8.dp))
                    Switch(
                        checked = clipboardConfig.enabled,
                        onCheckedChange = { enabled ->
                            scope.launch {
                                core.setClipboardConfig(enabled = enabled)
                                ClipboardSyncTileService.requestUpdate(context)
                            }
                        },
                    )
                }

                Spacer(Modifier.height(10.dp))
                HorizontalDivider(color = MaterialTheme.colorScheme.outlineVariant)
                Spacer(Modifier.height(10.dp))

                Row(
                    modifier = Modifier
                        .fillMaxWidth()
                        .heightIn(min = 44.dp)
                        .clip(RoundedCornerShape(10.dp))
                        .clickable(onClick = onOpenSharing)
                        .padding(vertical = 4.dp),
                    verticalAlignment = Alignment.CenterVertically,
                ) {
                    Box(
                        modifier = Modifier
                            .size(36.dp)
                            .clip(RoundedCornerShape(10.dp))
                            .background(MaterialTheme.colorScheme.secondaryContainer),
                        contentAlignment = Alignment.Center,
                    ) {
                        Icon(Icons.Rounded.Share, contentDescription = null, tint = MaterialTheme.colorScheme.secondary, modifier = Modifier.size(19.dp))
                    }
                    Spacer(Modifier.width(12.dp))
                    Column(modifier = Modifier.weight(1f)) {
                        Text(strings.sharingTitle, style = MaterialTheme.typography.bodyLarge, fontWeight = FontWeight.Medium)
                        Text(
                            text = "${strings.sharingTabShares} · ${strings.sharingTabInvites}",
                            style = MaterialTheme.typography.bodySmall,
                            color = MaterialTheme.colorScheme.onSurfaceVariant,
                        )
                    }
                    Icon(Icons.Rounded.ChevronRight, contentDescription = null, tint = MaterialTheme.colorScheme.onSurfaceVariant)
                }
            }
        }
    }

    if (showQuickExitSheet) {
        val sheetState = rememberModalBottomSheetState(skipPartiallyExpanded = true)
        ModalBottomSheet(
            onDismissRequest = { showQuickExitSheet = false },
            sheetState = sheetState,
        ) {
            Column(
                modifier = Modifier
                    .fillMaxWidth()
                    .padding(horizontal = 20.dp)
                    .padding(bottom = 28.dp),
                verticalArrangement = Arrangement.spacedBy(10.dp),
            ) {
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    verticalAlignment = Alignment.CenterVertically,
                    horizontalArrangement = Arrangement.SpaceBetween,
                ) {
                    Text(
                        text = strings.activeExitOrGroup,
                        style = MaterialTheme.typography.titleMedium,
                        fontWeight = FontWeight.Bold,
                    )
                    OutlinedButton(
                        onClick = {
                            showQuickExitSheet = false
                            onNavigateToProxies()
                        },
                        contentPadding = PaddingValues(horizontal = 12.dp, vertical = 4.dp),
                    ) {
                        Text(strings.tabProxies)
                    }
                }

                val currentTopo = vpnTopology
                if (currentTopo != null && currentTopo.exits.isNotEmpty()) {
                    SectionHeader(title = strings.visibleRegionsExitsTitle)
                    val sheetEffectivePath = resolveActiveSmartPath(
                        statusPath = status.activePath,
                        cachedActivePath = activeSmartPath,
                        selectedPaths = selectedPaths,
                        topology = currentTopo,
                        nativeGroups = nativeTemplateGroups,
                        statusActiveRaw = status.activeExitOrProxy,
                    )
                    val mainSelectedTarget = nativeTemplateGroups
                        .firstOrNull { it.name == "🚀 节点选择" }
                        ?.activeNode
                        ?: currentTopo.profile.groupSelections["🚀 节点选择"]
                    LazyColumn(
                        modifier = Modifier.heightIn(max = 220.dp),
                        verticalArrangement = Arrangement.spacedBy(6.dp),
                    ) {
                        items(currentTopo.exits, key = { it.nodeId }) { exitNode ->
                            val nodeTarget = exitNode.displayName
                            val selected = mainSelectedTarget == nodeTarget ||
                                sheetEffectivePath?.exitId == exitNode.nodeId
                            val pathHint = selectedPaths.firstOrNull { it.exitId == exitNode.nodeId }
                            Surface(
                                shape = RoundedCornerShape(12.dp),
                                color = if (selected) MaterialTheme.colorScheme.primaryContainer else MaterialTheme.colorScheme.surfaceVariant.copy(alpha = 0.5f),
                                modifier = Modifier
                                    .fillMaxWidth()
                                    .clip(RoundedCornerShape(12.dp))
                                    .clickable {
                                        scope.launch {
                                            core.selectTemplateGroup("🚀 节点选择", nodeTarget)
                                        }
                                        showQuickExitSheet = false
                                    },
                            ) {
                                Row(
                                    modifier = Modifier
                                        .fillMaxWidth()
                                        .padding(horizontal = 14.dp, vertical = 12.dp),
                                    verticalAlignment = Alignment.CenterVertically,
                                ) {
                                    Column(modifier = Modifier.weight(1f)) {
                                        Text(nodeTarget, style = MaterialTheme.typography.bodyLarge, fontWeight = FontWeight.Medium)
                                        val sub = listOfNotNull(
                                            exitNode.regionLabel ?: exitNode.region.takeIf { it.isNotBlank() },
                                            pathHint?.formatCompactHint(strings.isZh),
                                        ).joinToString(" · ")
                                        if (sub.isNotBlank()) {
                                            Text(sub, style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
                                        }
                                    }
                                    RttPill(rttMs = pathHint?.rttMs, alive = exitNode.online)
                                    if (selected) {
                                        Spacer(Modifier.width(8.dp))
                                        Icon(Icons.Rounded.Check, contentDescription = null, tint = MaterialTheme.colorScheme.primary)
                                    }
                                }
                            }
                        }
                    }
                }

                if (exitNodes.isEmpty() && proxyGroups.isEmpty() && (currentTopo == null || currentTopo.exits.isEmpty())) {
                    Text(
                        text = if (strings.isZh) "暂无可用出口节点或订阅，请前往「代理」页添加。" else "No exit nodes or proxy groups yet. Add subscriptions in Proxies.",
                        style = MaterialTheme.typography.bodyMedium,
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                        modifier = Modifier.padding(vertical = 12.dp),
                    )
                }

                if (exitNodes.isNotEmpty()) {
                    SectionHeader(title = strings.exitNodesGroupTitle)
                    LazyColumn(
                        modifier = Modifier.heightIn(max = 200.dp),
                        verticalArrangement = Arrangement.spacedBy(6.dp),
                    ) {
                        items(exitNodes, key = { it.nodeId }) { node ->
                            val selected = prefs.vpnConfig.activeOutbound == node.name || prefs.vpnConfig.activeOutbound == node.nodeId
                            Surface(
                                shape = RoundedCornerShape(12.dp),
                                color = if (selected) MaterialTheme.colorScheme.primaryContainer else MaterialTheme.colorScheme.surfaceVariant.copy(alpha = 0.5f),
                                modifier = Modifier
                                    .fillMaxWidth()
                                    .clip(RoundedCornerShape(12.dp))
                                    .clickable {
                                        scope.launch {
                                            core.selectGroupMemberLocal(
                                                group = "MeshHarbor Exit",
                                                member = node.name,
                                                activateGroup = true,
                                            )
                                        }
                                        showQuickExitSheet = false
                                    },
                            ) {
                                Row(
                                    modifier = Modifier
                                        .fillMaxWidth()
                                        .padding(horizontal = 14.dp, vertical = 12.dp),
                                    verticalAlignment = Alignment.CenterVertically,
                                ) {
                                    Icon(Icons.Rounded.Devices, contentDescription = null, modifier = Modifier.size(18.dp))
                                    Spacer(Modifier.width(10.dp))
                                    Column(modifier = Modifier.weight(1f)) {
                                        Text(node.name, style = MaterialTheme.typography.bodyLarge, fontWeight = FontWeight.Medium)
                                        Text(node.overlayIp, style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
                                    }
                                    RttPill(rttMs = node.rttMs, alive = node.online)
                                    if (selected) {
                                        Spacer(Modifier.width(8.dp))
                                        Icon(Icons.Rounded.Check, contentDescription = null, tint = MaterialTheme.colorScheme.primary)
                                    }
                                }
                            }
                        }
                    }
                }

                if (proxyGroups.isNotEmpty()) {
                    SectionHeader(title = strings.proxiesTabNodes)
                    proxyGroups.forEach { group ->
                        val selected = prefs.vpnConfig.activeGroup == group.name
                        Surface(
                            shape = RoundedCornerShape(12.dp),
                            color = if (selected) MaterialTheme.colorScheme.primaryContainer else MaterialTheme.colorScheme.surfaceVariant.copy(alpha = 0.5f),
                            modifier = Modifier
                                .fillMaxWidth()
                                .clip(RoundedCornerShape(12.dp))
                                .clickable {
                                    scope.launch {
                                        val member = group.activeNode ?: group.nodes.firstOrNull()?.name
                                        if (!member.isNullOrBlank()) {
                                            core.selectGroupMemberLocal(
                                                group = group.name,
                                                member = member,
                                                activateGroup = true,
                                            )
                                        } else {
                                            core.updateVpnConfig {
                                                it.copy(activeGroup = group.name, activeOutbound = null)
                                            }
                                        }
                                    }
                                    showQuickExitSheet = false
                                },
                        ) {
                            Row(
                                modifier = Modifier
                                    .fillMaxWidth()
                                    .padding(horizontal = 14.dp, vertical = 12.dp),
                                verticalAlignment = Alignment.CenterVertically,
                                horizontalArrangement = Arrangement.SpaceBetween,
                            ) {
                                Column {
                                    Text(group.name, style = MaterialTheme.typography.bodyLarge, fontWeight = FontWeight.Medium)
                                    Text(
                                        text = group.activeNode ?: "${group.nodes.size} nodes",
                                        style = MaterialTheme.typography.bodySmall,
                                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                                    )
                                }
                                if (selected) {
                                    Icon(Icons.Rounded.Check, contentDescription = null, tint = MaterialTheme.colorScheme.primary)
                                }
                            }
                        }
                    }
                }
            }
        }
    }
}

@Composable
private fun TrafficMetricColumn(
    label: String,
    rate: String,
    total: String,
) {
    Column(horizontalAlignment = Alignment.CenterHorizontally) {
        Text(
            text = label,
            style = MaterialTheme.typography.labelSmall,
            color = MaterialTheme.colorScheme.onSurfaceVariant,
        )
        Spacer(Modifier.height(2.dp))
        Text(
            text = rate,
            style = MaterialTheme.typography.bodyMedium,
            fontWeight = FontWeight.SemiBold,
            fontFamily = FontFamily.Monospace,
        )
        Text(
            text = total,
            style = MaterialTheme.typography.labelSmall,
            color = MaterialTheme.colorScheme.onSurfaceVariant,
        )
    }
}
