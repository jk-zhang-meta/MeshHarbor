package fans.itachi.meshharbor.ui.screens

import android.content.ClipboardManager
import android.content.pm.ApplicationInfo
import android.content.pm.PackageManager
import androidx.compose.foundation.background
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.ExperimentalLayoutApi
import androidx.compose.foundation.layout.FlowRow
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
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.rounded.Add
import androidx.compose.material.icons.rounded.Check
import androidx.compose.material.icons.rounded.ChevronRight
import androidx.compose.material.icons.rounded.ContentPaste
import androidx.compose.material.icons.rounded.DeleteOutline
import androidx.compose.material.icons.rounded.ExpandLess
import androidx.compose.material.icons.rounded.ExpandMore
import androidx.compose.material.icons.rounded.Public
import androidx.compose.material.icons.rounded.Refresh
import androidx.compose.material.icons.rounded.Router
import androidx.compose.material.icons.rounded.Search
import androidx.compose.material.icons.rounded.Speed
import androidx.compose.material.icons.rounded.SportsEsports
import androidx.compose.material.icons.rounded.Sync
import androidx.compose.material3.AssistChip
import androidx.compose.material3.Button
import androidx.compose.material3.Checkbox
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.FilterChip
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.ModalBottomSheet
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Surface
import androidx.compose.material3.Switch
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.material3.rememberModalBottomSheetState
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import fans.itachi.meshharbor.core.FEATURED_NATIVE_TEMPLATE_GROUPS
import fans.itachi.meshharbor.core.GameBoostConfig
import fans.itachi.meshharbor.core.GatewayApplyState
import fans.itachi.meshharbor.core.GatewayMode
import fans.itachi.meshharbor.core.GatewayProbeResult
import fans.itachi.meshharbor.core.InstalledAppInfo
import fans.itachi.meshharbor.core.Ipv6Policy
import fans.itachi.meshharbor.core.MeshHarborCore
import fans.itachi.meshharbor.core.OFFICIAL_AUTO_SUBSCRIPTION_ID
import fans.itachi.meshharbor.core.PerAppVpnMode
import fans.itachi.meshharbor.core.ProxyGroup
import fans.itachi.meshharbor.core.RouteMode
import fans.itachi.meshharbor.core.RpcResult
import fans.itachi.meshharbor.core.TemplatePreset
import fans.itachi.meshharbor.core.VpnGatewayStatus
import fans.itachi.meshharbor.core.VpnSmartTopology
import fans.itachi.meshharbor.core.formatBytes
import fans.itachi.meshharbor.core.formatVpnProtocolLabel
import fans.itachi.meshharbor.core.normalizeSubscriptionProfileId
import fans.itachi.meshharbor.core.resolveActiveSmartPath
import fans.itachi.meshharbor.service.MeshHarborVpnService
import fans.itachi.meshharbor.ui.components.GroupedCard
import fans.itachi.meshharbor.ui.components.RttPill
import fans.itachi.meshharbor.ui.components.SectionHeader
import fans.itachi.meshharbor.ui.components.SegmentedControl
import fans.itachi.meshharbor.ui.components.StatusPill
import fans.itachi.meshharbor.ui.i18n.AppStrings
import fans.itachi.meshharbor.ui.i18n.LocalStrings
import fans.itachi.meshharbor.ui.theme.MeshHarborAmber
import fans.itachi.meshharbor.ui.theme.MeshHarborGreen
import fans.itachi.meshharbor.ui.theme.MeshHarborRed
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import java.net.HttpURLConnection
import java.net.URL
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale

private enum class ProxySubTab {
    NODES,
    GAME_BOOST,
    SUBSCRIPTIONS,
    RULES_DNS,
    PER_APP,
}

@OptIn(ExperimentalLayoutApi::class)
@Composable
fun ProxyScreen(core: MeshHarborCore) {
    val strings = LocalStrings.current
    val context = LocalContext.current
    val scope = rememberCoroutineScope()

    val prefs by core.preferences.collectAsState()
    val account by core.activeAccount.collectAsState()
    val status by core.engineStatus.collectAsState()
    val exitNodes by core.exitNodes.collectAsState()
    val proxyGroups by core.proxyGroups.collectAsState()
    val vpnTopology by core.vpnTopology.collectAsState()
    val nativeTemplateGroups by core.nativeTemplateGroups.collectAsState()
    val selectedPaths by core.selectedPaths.collectAsState()
    val activeSmartPath by core.activeSmartPath.collectAsState()
    val isSyncingTopology by core.isSyncingTopology.collectAsState()
    val subscriptionsView by core.subscriptionsView.collectAsState()
    val gameBoost by core.gameBoostConfig.collectAsState()
    val allDevices by core.devices.collectAsState()

    var subTab by remember { mutableStateOf(ProxySubTab.NODES) }
    var probingGroup by remember { mutableStateOf<String?>(null) }
    var showImportSheet by remember { mutableStateOf(false) }
    var showCustomUrlSheet by remember { mutableStateOf(false) }
    var syncingSubId by remember { mutableStateOf<String?>(null) }
    var expandAllTemplates by remember { mutableStateOf(false) }
    var templateSearchQuery by remember { mutableStateOf("") }
    var pickingTemplateGroup by remember { mutableStateOf<ProxyGroup?>(null) }
    var managingGatewayAgentId by remember { mutableStateOf<String?>(null) }

    // Rules/DNS editor state
    var domesticDnsInput by remember(prefs.vpnConfig.domesticDns) {
        mutableStateOf(prefs.vpnConfig.domesticDns.joinToString(", "))
    }
    var remoteDnsInput by remember(prefs.vpnConfig.remoteDns) {
        mutableStateOf(prefs.vpnConfig.remoteDns.joinToString(", "))
    }
    var newRuleText by remember { mutableStateOf("") }

    // Per-App VPN installed apps
    var installedApps by remember { mutableStateOf<List<InstalledAppInfo>>(emptyList()) }
    var loadingApps by remember { mutableStateOf(false) }
    var appQuery by remember { mutableStateOf("") }
    var showSystemApps by remember { mutableStateOf(false) }

    LaunchedEffect(Unit) {
        core.refreshSubscriptions()
        core.refreshGameBoost()
    }

    LaunchedEffect(subTab) {
        if (subTab == ProxySubTab.PER_APP && installedApps.isEmpty()) {
            loadingApps = true
            installedApps = loadInstalledApps(context.packageManager, context.packageName)
            loadingApps = false
        } else if (subTab == ProxySubTab.GAME_BOOST) {
            core.refreshGameBoost()
        } else if (subTab == ProxySubTab.SUBSCRIPTIONS) {
            core.refreshSubscriptions()
        }
    }

    Column(
        modifier = Modifier
            .fillMaxSize()
            .background(MaterialTheme.colorScheme.background),
    ) {
        Column(
            modifier = Modifier
                .fillMaxWidth()
                .padding(horizontal = 16.dp, vertical = 12.dp),
            verticalArrangement = Arrangement.spacedBy(10.dp),
        ) {
            Row(
                modifier = Modifier.fillMaxWidth(),
                verticalAlignment = Alignment.CenterVertically,
                horizontalArrangement = Arrangement.SpaceBetween,
            ) {
                Text(
                    text = strings.tabProxies,
                    style = MaterialTheme.typography.headlineMedium,
                    fontWeight = FontWeight.Bold,
                )
                IconButton(
                    onClick = {
                        scope.launch {
                            val acc = account
                            if (acc != null && !acc.isInviteOnly) {
                                core.syncVpnTopology()
                                core.refreshSubscriptions()
                                core.refreshGameBoost()
                            }
                            core.refreshProxies()
                            core.refreshFleet()
                        }
                    },
                ) {
                    Icon(Icons.Rounded.Refresh, contentDescription = strings.refresh)
                }
            }
            SegmentedControl(
                options = listOf(
                    ProxySubTab.NODES to strings.proxiesTabNodes,
                    ProxySubTab.GAME_BOOST to strings.proxiesTabGameBoost,
                    ProxySubTab.SUBSCRIPTIONS to strings.proxiesTabSubs,
                    ProxySubTab.RULES_DNS to strings.proxiesTabRules,
                    ProxySubTab.PER_APP to strings.proxiesTabPerApp,
                ),
                selected = subTab,
                onSelected = { subTab = it },
            )
        }

        when (subTab) {
            ProxySubTab.NODES -> {
                val signedInAccount = account
                val isSignedInUser = signedInAccount != null && !signedInAccount.isInviteOnly
                val topo = vpnTopology
                val hasExternalSub = core.hasActiveExternalSubscription ||
                    prefs.subscriptions.isNotEmpty() ||
                    !prefs.vpnConfig.compiledProfileJson.isNullOrBlank()
                val nativeGroupNames = remember(nativeTemplateGroups) {
                    nativeTemplateGroups.mapTo(hashSetOf()) { it.name }
                }
                val externalOnlyGroups = remember(proxyGroups, nativeGroupNames, isSignedInUser, topo, hasExternalSub) {
                    if (isSignedInUser && topo != null && !hasExternalSub) {
                        proxyGroups.filterNot { it.name in nativeGroupNames || it.name == "MeshHarbor Exit" }
                    } else {
                        proxyGroups
                    }
                }

                LazyColumn(
                    modifier = Modifier.fillMaxSize(),
                    contentPadding = PaddingValues(horizontal = 16.dp, vertical = 6.dp),
                    verticalArrangement = Arrangement.spacedBy(14.dp),
                ) {
                    // 1. Native Smart Mesh VPN — Zero Subscription (top section when signed in)
                    if (isSignedInUser) {
                        item(key = "native-smart-vpn-header") {
                            GroupedCard {
                                Row(
                                    modifier = Modifier.fillMaxWidth(),
                                    verticalAlignment = Alignment.CenterVertically,
                                    horizontalArrangement = Arrangement.SpaceBetween,
                                ) {
                                    Column(modifier = Modifier.weight(1f)) {
                                        Text(
                                            text = strings.nativeSmartVpnTitle,
                                            style = MaterialTheme.typography.titleMedium,
                                            fontWeight = FontWeight.SemiBold,
                                        )
                                        Spacer(Modifier.height(4.dp))
                                        StatusPill(
                                            text = strings.nativeSmartVpnBadge,
                                            color = MaterialTheme.colorScheme.primary,
                                        )
                                    }
                                    OutlinedButton(
                                        onClick = {
                                            scope.launch {
                                                when (val res = core.syncVpnTopology()) {
                                                    is RpcResult.Err -> core.emitToast(res.message)
                                                    is RpcResult.Ok -> Unit
                                                }
                                            }
                                        },
                                        enabled = !isSyncingTopology,
                                        contentPadding = PaddingValues(horizontal = 12.dp, vertical = 6.dp),
                                        shape = RoundedCornerShape(10.dp),
                                    ) {
                                        if (isSyncingTopology) {
                                            CircularProgressIndicator(modifier = Modifier.size(14.dp), strokeWidth = 2.dp)
                                            Spacer(Modifier.width(6.dp))
                                            Text(strings.syncingTopology, style = MaterialTheme.typography.labelLarge)
                                        } else {
                                            Icon(Icons.Rounded.Sync, contentDescription = null, modifier = Modifier.size(16.dp))
                                            Spacer(Modifier.width(5.dp))
                                            Text(strings.syncTopology, style = MaterialTheme.typography.labelLarge)
                                        }
                                    }
                                }

                                val effectivePath = resolveActiveSmartPath(
                                    statusPath = status.activePath,
                                    cachedActivePath = activeSmartPath,
                                    selectedPaths = selectedPaths,
                                    topology = topo,
                                    nativeGroups = nativeTemplateGroups,
                                    statusActiveRaw = status.activeExitOrProxy,
                                )
                                if (topo != null && effectivePath != null) {
                                    val exitName = topo.exits
                                        .firstOrNull { it.nodeId == effectivePath.exitId }
                                        ?.name
                                        ?: status.activeExitOrProxy?.removePrefix("📍 ")
                                        ?: effectivePath.exitId
                                    Spacer(Modifier.height(10.dp))
                                    Surface(
                                        shape = RoundedCornerShape(12.dp),
                                        color = MaterialTheme.colorScheme.primary.copy(alpha = 0.11f),
                                    ) {
                                        Text(
                                            text = effectivePath.formatPillLabel(exitName, strings.isZh),
                                            style = MaterialTheme.typography.labelMedium,
                                            fontWeight = FontWeight.Medium,
                                            color = MaterialTheme.colorScheme.primary,
                                            maxLines = 2,
                                            overflow = TextOverflow.Ellipsis,
                                            modifier = Modifier.padding(horizontal = 12.dp, vertical = 6.dp),
                                        )
                                    }
                                }

                                if (topo != null) {
                                    Spacer(Modifier.height(12.dp))
                                    Text(
                                        text = strings.templatePresetLabel,
                                        style = MaterialTheme.typography.labelMedium,
                                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                                    )
                                    Spacer(Modifier.height(6.dp))
                                    SegmentedControl(
                                        options = listOf(
                                            TemplatePreset.FULL to strings.presetFull,
                                            TemplatePreset.ESSENTIAL to strings.presetEssential,
                                            TemplatePreset.MINIMAL to strings.presetMinimal,
                                        ),
                                        selected = topo.profile.templatePreset,
                                        onSelected = { preset ->
                                            scope.launch {
                                                // When an external subscription is active, Rust `vpn.set_template_preset`
                                                // persists preset metadata only without replacing the active subscription.
                                                when (val res = core.setTemplatePreset(preset)) {
                                                    is RpcResult.Err -> core.emitToast(res.message)
                                                    is RpcResult.Ok -> if (hasExternalSub) {
                                                        core.emitToast(
                                                            if (strings.isZh) {
                                                                "已保存原生模板预设（外部订阅保持生效）"
                                                            } else {
                                                                "Saved native preset (external subscription kept active)"
                                                            },
                                                        )
                                                    }
                                                }
                                            }
                                        },
                                    )
                                    if (hasExternalSub) {
                                        Spacer(Modifier.height(6.dp))
                                        Text(
                                            text = if (strings.isZh) {
                                                "当前正在使用外部订阅；切换预设仅保存到云端，不会覆盖活动订阅。"
                                            } else {
                                                "External subscription is active; preset changes persist metadata only without replacing your subscription."
                                            },
                                            style = MaterialTheme.typography.bodySmall,
                                            color = MaterialTheme.colorScheme.onSurfaceVariant,
                                        )
                                    }
                                }
                            }
                        }

                        // Visible Regions & Exit Nodes strictly from RBAC-filtered topology
                        if (topo != null) {
                            item(key = "native-regions-exits") {
                                GroupedCard {
                                    Row(
                                        modifier = Modifier.fillMaxWidth(),
                                        verticalAlignment = Alignment.CenterVertically,
                                        horizontalArrangement = Arrangement.SpaceBetween,
                                    ) {
                                        Row(
                                            verticalAlignment = Alignment.CenterVertically,
                                            horizontalArrangement = Arrangement.spacedBy(8.dp),
                                            modifier = Modifier.weight(1f),
                                        ) {
                                            Text(
                                                text = strings.visibleRegionsExitsTitle,
                                                style = MaterialTheme.typography.titleMedium,
                                                fontWeight = FontWeight.SemiBold,
                                                maxLines = 1,
                                                overflow = TextOverflow.Ellipsis,
                                            )
                                            StatusPill(
                                                text = "${topo.exits.count { it.online }}/${topo.exits.size}",
                                                color = if (topo.exits.any { it.online }) MeshHarborGreen else MaterialTheme.colorScheme.onSurfaceVariant,
                                            )
                                        }
                                        if (topo.exits.isNotEmpty()) {
                                            OutlinedButton(
                                                onClick = {
                                                    if (probingGroup == null) {
                                                        probingGroup = "🚀 节点选择"
                                                        scope.launch {
                                                            when (val res = core.probeGroup("🚀 节点选择")) {
                                                                is RpcResult.Err -> core.emitToast(res.message)
                                                                is RpcResult.Ok -> Unit
                                                            }
                                                            probingGroup = null
                                                        }
                                                    }
                                                },
                                                enabled = probingGroup == null,
                                                contentPadding = PaddingValues(horizontal = 10.dp, vertical = 4.dp),
                                                shape = RoundedCornerShape(10.dp),
                                            ) {
                                                if (probingGroup == "🚀 节点选择") {
                                                    CircularProgressIndicator(modifier = Modifier.size(14.dp), strokeWidth = 2.dp)
                                                    Spacer(Modifier.width(5.dp))
                                                    Text(strings.testing, style = MaterialTheme.typography.labelMedium)
                                                } else {
                                                    Icon(Icons.Rounded.Speed, contentDescription = null, modifier = Modifier.size(15.dp))
                                                    Spacer(Modifier.width(4.dp))
                                                    Text(strings.urlTest, style = MaterialTheme.typography.labelMedium)
                                                }
                                            }
                                        }
                                    }
                                    Spacer(Modifier.height(10.dp))

                                    if (topo.exits.isEmpty()) {
                                        Text(
                                            text = strings.noGrantedExitsHint,
                                            style = MaterialTheme.typography.bodySmall,
                                            color = MaterialTheme.colorScheme.onSurfaceVariant,
                                        )
                                    } else {
                                        val mainSelected = nativeTemplateGroups
                                            .firstOrNull { it.name == "🚀 节点选择" }
                                            ?.activeNode
                                            ?: topo.profile.groupSelections["🚀 节点选择"]

                                        if (topo.regions.isNotEmpty()) {
                                            FlowRow(
                                                horizontalArrangement = Arrangement.spacedBy(8.dp),
                                                verticalArrangement = Arrangement.spacedBy(6.dp),
                                            ) {
                                                topo.regions.forEach { reg ->
                                                    val regGroupName = nativeTemplateGroups
                                                        .firstOrNull { it.name == reg.label || it.name.contains(reg.label) }
                                                        ?.name ?: reg.label
                                                    val isSel = mainSelected == regGroupName
                                                    FilterChip(
                                                        selected = isSel,
                                                        onClick = {
                                                            scope.launch {
                                                                when (val res = core.selectTemplateGroup("🚀 节点选择", regGroupName, activateGroup = true)) {
                                                                    is RpcResult.Err -> core.emitToast(res.message)
                                                                    is RpcResult.Ok -> Unit
                                                                }
                                                            }
                                                        },
                                                        label = {
                                                            Text(
                                                                text = "$regGroupName (${reg.onlineCount})",
                                                                style = MaterialTheme.typography.labelMedium,
                                                            )
                                                        },
                                                    )
                                                }
                                            }
                                            Spacer(Modifier.height(10.dp))
                                        }

                                        val mainNativeGroup = nativeTemplateGroups
                                            .firstOrNull { it.name == "🚀 节点选择" }
                                        Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                                            topo.exits.forEach { exitNode ->
                                                val target = exitNode.displayName
                                                val isSel = mainSelected == target
                                                val smartPath = selectedPaths.firstOrNull { it.exitId == exitNode.nodeId }
                                                val probedRtt = smartPath?.rttMs
                                                    ?: mainNativeGroup?.nodes?.firstOrNull {
                                                        it.name == target || it.name == exitNode.name
                                                    }?.rttMs
                                                val regionDisplay = exitNode.regionLabel ?: exitNode.region
                                                val subtitle = listOfNotNull(
                                                    regionDisplay.takeIf { it.isNotBlank() },
                                                    smartPath?.formatHopLabel(strings.isZh),
                                                ).joinToString(" · ")
                                                ProxyNodeRow(
                                                    name = target,
                                                    subtitle = subtitle,
                                                    protocol = smartPath?.let { formatVpnProtocolLabel(it.protocol) } ?: "MESH",
                                                    rttMs = probedRtt,
                                                    alive = exitNode.online,
                                                    selected = isSel,
                                                    onClick = {
                                                        scope.launch {
                                                            when (val res = core.selectTemplateGroup("🚀 节点选择", target, activateGroup = true)) {
                                                                is RpcResult.Err -> core.emitToast(res.message)
                                                                is RpcResult.Ok -> Unit
                                                            }
                                                        }
                                                    },
                                                )
                                            }
                                        }
                                    }
                                }
                            }
                        }

                        // Built-in Template Policy Groups (Featured 10 + Expandable 40+ Catalog)
                        if (nativeTemplateGroups.isNotEmpty()) {
                            item(key = "native-template-groups") {
                                val selectGroups = remember(nativeTemplateGroups) {
                                    nativeTemplateGroups.filter { it.type == "select" && it.name != "MeshHarbor Exit" }
                                }
                                val featuredGroups = remember(selectGroups) {
                                    val byName = selectGroups.associateBy { it.name }
                                    FEATURED_NATIVE_TEMPLATE_GROUPS.mapNotNull { byName[it] }
                                }
                                val extraGroups = remember(selectGroups) {
                                    val featuredSet = FEATURED_NATIVE_TEMPLATE_GROUPS.toSet()
                                    selectGroups.filterNot { it.name in featuredSet }
                                }
                                val visibleGroups = remember(featuredGroups, extraGroups, expandAllTemplates, templateSearchQuery) {
                                    val base = if (expandAllTemplates) featuredGroups + extraGroups else featuredGroups
                                    val q = templateSearchQuery.trim().lowercase()
                                    if (!expandAllTemplates || q.isEmpty()) {
                                        base
                                    } else {
                                        base.filter {
                                            it.name.lowercase().contains(q) ||
                                                (it.activeNode?.lowercase()?.contains(q) == true)
                                        }
                                    }
                                }

                                GroupedCard {
                                    Row(
                                        modifier = Modifier.fillMaxWidth(),
                                        verticalAlignment = Alignment.CenterVertically,
                                        horizontalArrangement = Arrangement.SpaceBetween,
                                    ) {
                                        Column(modifier = Modifier.weight(1f)) {
                                            Text(
                                                text = strings.builtInTemplateGroupsTitle,
                                                style = MaterialTheme.typography.titleMedium,
                                                fontWeight = FontWeight.SemiBold,
                                            )
                                            Text(
                                                text = "${selectGroups.size} ${if (strings.isZh) "个策略组" else "groups"}",
                                                style = MaterialTheme.typography.bodySmall,
                                                color = MaterialTheme.colorScheme.onSurfaceVariant,
                                            )
                                        }
                                        if (extraGroups.isNotEmpty()) {
                                            TextButton(
                                                onClick = {
                                                    expandAllTemplates = !expandAllTemplates
                                                    if (!expandAllTemplates) templateSearchQuery = ""
                                                },
                                            ) {
                                                Text(
                                                    text = if (expandAllTemplates) strings.collapseTemplates else "${strings.expandAllTemplates} (${selectGroups.size})",
                                                    style = MaterialTheme.typography.labelLarge,
                                                )
                                                Icon(
                                                    imageVector = if (expandAllTemplates) Icons.Rounded.ExpandLess else Icons.Rounded.ExpandMore,
                                                    contentDescription = null,
                                                    modifier = Modifier.size(18.dp),
                                                )
                                            }
                                        }
                                    }

                                    if (expandAllTemplates) {
                                        Spacer(Modifier.height(8.dp))
                                        OutlinedTextField(
                                            value = templateSearchQuery,
                                            onValueChange = { templateSearchQuery = it },
                                            placeholder = { Text(strings.searchTemplatesHint) },
                                            leadingIcon = { Icon(Icons.Rounded.Search, contentDescription = null) },
                                            modifier = Modifier.fillMaxWidth(),
                                            singleLine = true,
                                            shape = RoundedCornerShape(12.dp),
                                        )
                                    }

                                    Spacer(Modifier.height(10.dp))
                                    Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                                        visibleGroups.forEach { group ->
                                            val activeSelection = group.activeNode ?: group.nodes.firstOrNull()?.name ?: "DIRECT"
                                            val activeRtt = group.nodes.firstOrNull { it.name == activeSelection }?.rttMs
                                            Surface(
                                                shape = RoundedCornerShape(12.dp),
                                                color = MaterialTheme.colorScheme.surfaceVariant.copy(alpha = 0.48f),
                                                modifier = Modifier
                                                    .fillMaxWidth()
                                                    .clip(RoundedCornerShape(12.dp))
                                                    .clickable { pickingTemplateGroup = group },
                                            ) {
                                                Row(
                                                    modifier = Modifier
                                                        .fillMaxWidth()
                                                        .padding(horizontal = 12.dp, vertical = 10.dp),
                                                    verticalAlignment = Alignment.CenterVertically,
                                                ) {
                                                    Column(modifier = Modifier.weight(1f)) {
                                                        Text(
                                                            text = group.name,
                                                            style = MaterialTheme.typography.bodyMedium,
                                                            fontWeight = FontWeight.Medium,
                                                            maxLines = 1,
                                                            overflow = TextOverflow.Ellipsis,
                                                        )
                                                        Text(
                                                            text = activeSelection,
                                                            style = MaterialTheme.typography.labelSmall,
                                                            color = MaterialTheme.colorScheme.primary,
                                                            maxLines = 1,
                                                            overflow = TextOverflow.Ellipsis,
                                                        )
                                                    }
                                                    if (activeRtt != null) {
                                                        RttPill(rttMs = activeRtt, alive = true)
                                                        Spacer(Modifier.width(4.dp))
                                                    }
                                                    IconButton(
                                                        onClick = {
                                                            if (probingGroup == null) {
                                                                probingGroup = group.name
                                                                scope.launch {
                                                                    when (val res = core.probeGroup(group.name)) {
                                                                        is RpcResult.Err -> core.emitToast(res.message)
                                                                        is RpcResult.Ok -> Unit
                                                                    }
                                                                    probingGroup = null
                                                                }
                                                            }
                                                        },
                                                        enabled = probingGroup == null,
                                                        modifier = Modifier.size(34.dp),
                                                    ) {
                                                        if (probingGroup == group.name) {
                                                            CircularProgressIndicator(modifier = Modifier.size(16.dp), strokeWidth = 2.dp)
                                                        } else {
                                                            Icon(
                                                                imageVector = Icons.Rounded.Speed,
                                                                contentDescription = strings.urlTest,
                                                                modifier = Modifier.size(18.dp),
                                                                tint = MaterialTheme.colorScheme.onSurfaceVariant,
                                                            )
                                                        }
                                                    }
                                                    Icon(
                                                        imageVector = Icons.Rounded.ChevronRight,
                                                        contentDescription = null,
                                                        tint = MaterialTheme.colorScheme.onSurfaceVariant,
                                                        modifier = Modifier.size(18.dp),
                                                    )
                                                }
                                            }
                                        }
                                    }
                                }
                            }
                        }

                        // Remote Router Gateways Section (whenever manageable_gateways is non-empty)
                        if (topo != null && topo.manageableGateways.isNotEmpty()) {
                            item(key = "native-router-gateways") {
                                GroupedCard {
                                    Row(
                                        modifier = Modifier.fillMaxWidth(),
                                        verticalAlignment = Alignment.CenterVertically,
                                        horizontalArrangement = Arrangement.SpaceBetween,
                                    ) {
                                        Row(
                                            verticalAlignment = Alignment.CenterVertically,
                                            horizontalArrangement = Arrangement.spacedBy(8.dp),
                                        ) {
                                            Icon(
                                                imageVector = Icons.Rounded.Router,
                                                contentDescription = null,
                                                tint = MaterialTheme.colorScheme.primary,
                                                modifier = Modifier.size(20.dp),
                                            )
                                            Text(
                                                text = strings.routerGatewaysTitle,
                                                style = MaterialTheme.typography.titleMedium,
                                                fontWeight = FontWeight.SemiBold,
                                            )
                                        }
                                        StatusPill(
                                            text = "${topo.manageableGateways.size}",
                                            color = MaterialTheme.colorScheme.primary,
                                        )
                                    }
                                    Spacer(Modifier.height(10.dp))
                                    Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                                        topo.manageableGateways.forEach { gw ->
                                            val (stateLabel, stateColor) = gatewayApplyStateBadge(gw.applyState, strings)
                                            Surface(
                                                shape = RoundedCornerShape(12.dp),
                                                color = MaterialTheme.colorScheme.surfaceVariant.copy(alpha = 0.48f),
                                                modifier = Modifier
                                                    .fillMaxWidth()
                                                    .clip(RoundedCornerShape(12.dp))
                                                    .clickable { managingGatewayAgentId = gw.agentId },
                                            ) {
                                                Row(
                                                    modifier = Modifier
                                                        .fillMaxWidth()
                                                        .padding(horizontal = 12.dp, vertical = 12.dp),
                                                    verticalAlignment = Alignment.CenterVertically,
                                                ) {
                                                    Column(modifier = Modifier.weight(1f)) {
                                                        Text(
                                                            text = gw.name,
                                                            style = MaterialTheme.typography.bodyLarge,
                                                            fontWeight = FontWeight.Medium,
                                                            maxLines = 1,
                                                            overflow = TextOverflow.Ellipsis,
                                                        )
                                                        val modeLabel = gatewayModeLabel(gw.gatewayMode, strings)
                                                        val onlineLabel = if (gw.online) {
                                                            if (strings.isZh) "在线" else "Online"
                                                        } else {
                                                            if (strings.isZh) "离线" else "Offline"
                                                        }
                                                        Text(
                                                            text = "$onlineLabel · $modeLabel · rev ${gw.appliedRev}/${gw.desiredRev}",
                                                            style = MaterialTheme.typography.labelSmall,
                                                            color = MaterialTheme.colorScheme.onSurfaceVariant,
                                                        )
                                                    }
                                                    StatusPill(text = stateLabel, color = stateColor)
                                                    Spacer(Modifier.width(6.dp))
                                                    Icon(
                                                        imageVector = Icons.Rounded.ChevronRight,
                                                        contentDescription = null,
                                                        tint = MaterialTheme.colorScheme.onSurfaceVariant,
                                                        modifier = Modifier.size(18.dp),
                                                    )
                                                }
                                            }
                                        }
                                    }
                                }
                            }
                        }
                    }

                    // 2. Fallback MeshHarbor Exit Nodes card (when native topology is not active)
                    if (!isSignedInUser || topo == null) {
                        item(key = "legacy-mesh-exits") {
                            GroupedCard {
                                Row(
                                    modifier = Modifier.fillMaxWidth(),
                                    verticalAlignment = Alignment.CenterVertically,
                                    horizontalArrangement = Arrangement.SpaceBetween,
                                ) {
                                    Column {
                                        Text(
                                            text = strings.exitNodesGroupTitle,
                                            style = MaterialTheme.typography.titleMedium,
                                            fontWeight = FontWeight.SemiBold,
                                        )
                                        Text(
                                            text = "${exitNodes.size} nodes · MeshHarbor WireGuard",
                                            style = MaterialTheme.typography.bodySmall,
                                            color = MaterialTheme.colorScheme.onSurfaceVariant,
                                        )
                                    }
                                    StatusPill(text = "Exit", color = MaterialTheme.colorScheme.primary)
                                }
                                Spacer(Modifier.height(10.dp))
                                if (exitNodes.isEmpty()) {
                                    Text(
                                        text = if (strings.isZh) "暂无已批准的出口节点" else "No approved exit nodes available",
                                        style = MaterialTheme.typography.bodySmall,
                                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                                    )
                                } else {
                                    Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                                        exitNodes.forEach { node ->
                                            val isSelected = prefs.vpnConfig.activeOutbound == node.name
                                            ProxyNodeRow(
                                                name = node.name,
                                                subtitle = node.overlayIp,
                                                protocol = "WG-EXIT",
                                                rttMs = node.rttMs,
                                                alive = node.online,
                                                selected = isSelected,
                                                onClick = {
                                                    scope.launch {
                                                        when (val res = core.selectGroupMemberLocal("MeshHarbor Exit", node.name, activateGroup = true)) {
                                                            is RpcResult.Err -> core.emitToast(res.message)
                                                            is RpcResult.Ok -> Unit
                                                        }
                                                    }
                                                },
                                            )
                                        }
                                    }
                                }
                            }
                        }
                    }

                    // 3. External Clash / Shadowrocket Policy Groups (100% preserved)
                    if (externalOnlyGroups.isNotEmpty()) {
                        item(key = "external-groups-header") {
                            SectionHeader(title = strings.externalSubscriptionsTitle)
                        }
                    }
                    items(externalOnlyGroups, key = { "ext-${it.name}" }) { group ->
                        GroupedCard {
                            Row(
                                modifier = Modifier.fillMaxWidth(),
                                verticalAlignment = Alignment.CenterVertically,
                                horizontalArrangement = Arrangement.SpaceBetween,
                            ) {
                                Column(modifier = Modifier.weight(1f)) {
                                    Text(
                                        text = group.name,
                                        style = MaterialTheme.typography.titleMedium,
                                        fontWeight = FontWeight.SemiBold,
                                    )
                                    Text(
                                        text = "${group.type.uppercase()} · ${group.nodes.size} nodes",
                                        style = MaterialTheme.typography.bodySmall,
                                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                                    )
                                }
                                OutlinedButton(
                                    onClick = {
                                        if (probingGroup == null) {
                                            probingGroup = group.name
                                            scope.launch {
                                                when (val res = core.probeGroup(group.name)) {
                                                    is RpcResult.Err -> core.emitToast(res.message)
                                                    is RpcResult.Ok -> Unit
                                                }
                                                probingGroup = null
                                            }
                                        }
                                    },
                                    enabled = probingGroup == null,
                                    contentPadding = PaddingValues(horizontal = 12.dp, vertical = 6.dp),
                                    shape = RoundedCornerShape(10.dp),
                                ) {
                                    if (probingGroup == group.name) {
                                        CircularProgressIndicator(modifier = Modifier.size(14.dp), strokeWidth = 2.dp)
                                        Spacer(Modifier.width(6.dp))
                                        Text(strings.testing, style = MaterialTheme.typography.labelLarge)
                                    } else {
                                        Icon(Icons.Rounded.Speed, contentDescription = null, modifier = Modifier.size(16.dp))
                                        Spacer(Modifier.width(5.dp))
                                        Text(strings.urlTest, style = MaterialTheme.typography.labelLarge)
                                    }
                                }
                            }

                            Spacer(Modifier.height(10.dp))

                            Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                                group.nodes.forEach { node ->
                                    val selected = prefs.vpnConfig.activeGroup == group.name &&
                                        (prefs.vpnConfig.activeOutbound == node.name || group.activeNode == node.name)
                                    ProxyNodeRow(
                                        name = node.name,
                                        subtitle = node.server ?: "",
                                        protocol = node.protocol.uppercase(),
                                        rttMs = node.rttMs,
                                        alive = node.alive,
                                        selected = selected,
                                        onClick = {
                                            scope.launch {
                                                when (val res = core.selectGroupMemberLocal(group.name, node.name, activateGroup = true)) {
                                                    is RpcResult.Err -> core.emitToast(res.message)
                                                    is RpcResult.Ok -> Unit
                                                }
                                            }
                                        },
                                    )
                                }
                            }
                        }
                    }

                    if (externalOnlyGroups.isEmpty() && (!isSignedInUser || nativeTemplateGroups.isEmpty())) {
                        item(key = "empty-subscriptions-cta") {
                            GroupedCard {
                                Column(
                                    modifier = Modifier.fillMaxWidth(),
                                    horizontalAlignment = Alignment.CenterHorizontally,
                                    verticalArrangement = Arrangement.spacedBy(10.dp),
                                ) {
                                    Text(
                                        text = if (strings.isZh) {
                                            "尚未导入 Clash / Shadowrocket 代理订阅"
                                        } else {
                                            "No Clash / Shadowrocket subscriptions imported yet"
                                        },
                                        style = MaterialTheme.typography.bodyMedium,
                                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                                    )
                                    Button(
                                        onClick = { showImportSheet = true },
                                        shape = RoundedCornerShape(12.dp),
                                    ) {
                                        Icon(Icons.Rounded.Add, contentDescription = null, modifier = Modifier.size(18.dp))
                                        Spacer(Modifier.width(6.dp))
                                        Text(strings.addSubscription)
                                    }
                                }
                            }
                        }
                    }
                }
            }

            ProxySubTab.GAME_BOOST -> {
                val topo = vpnTopology
                val entryCandidates = remember(allDevices) {
                    allDevices.filter {
                        it.vpnRole == "entry" || it.vpnRole == "both" || it.isRelay
                    }
                }
                val regions = topo?.regions.orEmpty()
                val exits = remember(topo, gameBoost.exitRegion) {
                    val allExits = topo?.exits.orEmpty()
                    val filterReg = gameBoost.exitRegion?.trim().orEmpty()
                    if (filterReg.isEmpty() || filterReg.equals("auto", ignoreCase = true)) {
                        allExits
                    } else {
                        allExits.filter {
                            it.region.equals(filterReg, ignoreCase = true) ||
                                it.regionLabel?.equals(filterReg, ignoreCase = true) == true
                        }.ifEmpty { allExits }
                    }
                }

                fun updateBoost(transform: (GameBoostConfig) -> GameBoostConfig) {
                    val next = transform(gameBoost)
                    scope.launch {
                        when (val res = core.setGameBoost(next)) {
                            is RpcResult.Err -> core.emitToast(res.message)
                            is RpcResult.Ok -> Unit
                        }
                    }
                }

                LazyColumn(
                    modifier = Modifier.fillMaxSize(),
                    contentPadding = PaddingValues(horizontal = 16.dp, vertical = 6.dp),
                    verticalArrangement = Arrangement.spacedBy(12.dp),
                ) {
                    item {
                        GroupedCard {
                            Row(
                                modifier = Modifier.fillMaxWidth(),
                                verticalAlignment = Alignment.CenterVertically,
                                horizontalArrangement = Arrangement.SpaceBetween,
                            ) {
                                Row(
                                    verticalAlignment = Alignment.CenterVertically,
                                    horizontalArrangement = Arrangement.spacedBy(10.dp),
                                    modifier = Modifier.weight(1f),
                                ) {
                                    Icon(
                                        imageVector = Icons.Rounded.SportsEsports,
                                        contentDescription = null,
                                        tint = MaterialTheme.colorScheme.primary,
                                        modifier = Modifier.size(24.dp),
                                    )
                                    Column {
                                        Text(strings.gameBoostTitle, style = MaterialTheme.typography.titleMedium, fontWeight = FontWeight.SemiBold)
                                        Text(
                                            text = strings.gameBoostSubtitle,
                                            style = MaterialTheme.typography.bodySmall,
                                            color = MaterialTheme.colorScheme.onSurfaceVariant,
                                        )
                                    }
                                }
                                Spacer(Modifier.width(8.dp))
                                Switch(
                                    checked = gameBoost.enabled,
                                    onCheckedChange = { enabled -> updateBoost { it.copy(enabled = enabled) } },
                                )
                            }

                            val telem = gameBoost.telemetry
                            if (telem != null) {
                                Spacer(Modifier.height(10.dp))
                                HorizontalDivider(color = MaterialTheme.colorScheme.outlineVariant)
                                Spacer(Modifier.height(8.dp))
                                Text(strings.gameBoostTelemetryTitle, style = MaterialTheme.typography.labelMedium, color = MaterialTheme.colorScheme.onSurfaceVariant)
                                Spacer(Modifier.height(6.dp))
                                FlowRow(
                                    horizontalArrangement = Arrangement.spacedBy(8.dp),
                                    verticalArrangement = Arrangement.spacedBy(6.dp),
                                ) {
                                    telem.rttMs?.let { RttPill(rttMs = it, alive = true) }
                                    telem.jitterMs?.let { StatusPill(text = "Jitter ${it}ms", color = MaterialTheme.colorScheme.primary) }
                                    telem.lossPct?.let {
                                        StatusPill(
                                            text = String.format("Loss %.1f%%", it),
                                            color = if (it > 2.0) MeshHarborRed else MeshHarborGreen,
                                        )
                                    }
                                    if (telem.failoverActive) {
                                        StatusPill(text = "Backup Entry Active", color = MeshHarborAmber)
                                    }
                                }
                            }
                        }
                    }

                    // Independent Game Entry (Primary + Backup)
                    item {
                        SectionHeader(title = strings.gameBoostEntrySection)
                        GroupedCard {
                            SegmentedControl(
                                options = listOf(
                                    "auto" to strings.gameBoostEntryModeAuto,
                                    "manual" to strings.gameBoostEntryModeManual,
                                ),
                                selected = gameBoost.entryMode,
                                onSelected = { mode -> updateBoost { it.copy(entryMode = mode) } },
                            )
                            Spacer(Modifier.height(12.dp))
                            Text(strings.gameBoostPrimaryEntry, style = MaterialTheme.typography.labelLarge, color = MaterialTheme.colorScheme.onSurfaceVariant)
                            Spacer(Modifier.height(6.dp))
                            FlowRow(
                                horizontalArrangement = Arrangement.spacedBy(8.dp),
                                verticalArrangement = Arrangement.spacedBy(6.dp),
                            ) {
                                FilterChip(
                                    selected = gameBoost.primaryEntryId.isNullOrBlank(),
                                    onClick = { updateBoost { it.copy(primaryEntryId = null) } },
                                    label = { Text(strings.gameBoostEntryModeAuto) },
                                )
                                entryCandidates.forEach { entry ->
                                    FilterChip(
                                        selected = gameBoost.primaryEntryId == entry.agentId,
                                        onClick = {
                                            updateBoost {
                                                it.copy(
                                                    entryMode = "manual",
                                                    primaryEntryId = entry.agentId,
                                                    backupEntryId = if (it.backupEntryId == entry.agentId) null else it.backupEntryId,
                                                )
                                            }
                                        },
                                        label = { Text(entry.name) },
                                    )
                                }
                            }
                            Spacer(Modifier.height(12.dp))
                            Text(strings.gameBoostBackupEntry, style = MaterialTheme.typography.labelLarge, color = MaterialTheme.colorScheme.onSurfaceVariant)
                            Spacer(Modifier.height(6.dp))
                            FlowRow(
                                horizontalArrangement = Arrangement.spacedBy(8.dp),
                                verticalArrangement = Arrangement.spacedBy(6.dp),
                            ) {
                                FilterChip(
                                    selected = gameBoost.backupEntryId.isNullOrBlank(),
                                    onClick = { updateBoost { it.copy(backupEntryId = null) } },
                                    label = { Text(if (strings.isZh) "无" else "None") },
                                )
                                entryCandidates.filter { it.agentId != gameBoost.primaryEntryId }.forEach { entry ->
                                    FilterChip(
                                        selected = gameBoost.backupEntryId == entry.agentId,
                                        onClick = { updateBoost { it.copy(backupEntryId = entry.agentId) } },
                                        label = { Text(entry.name) },
                                    )
                                }
                            }
                        }
                    }

                    // Independent Game Exit (Region / Node) — Decoupled from normal VPN!
                    item {
                        SectionHeader(title = strings.gameBoostExitSection)
                        GroupedCard {
                            if (regions.isNotEmpty()) {
                                Text(strings.gameBoostExitRegion, style = MaterialTheme.typography.labelLarge, color = MaterialTheme.colorScheme.onSurfaceVariant)
                                Spacer(Modifier.height(6.dp))
                                val isAllRegions = gameBoost.exitRegion.isNullOrBlank() ||
                                    gameBoost.exitRegion.equals("auto", ignoreCase = true)
                                FlowRow(
                                    horizontalArrangement = Arrangement.spacedBy(8.dp),
                                    verticalArrangement = Arrangement.spacedBy(6.dp),
                                ) {
                                    FilterChip(
                                        selected = isAllRegions,
                                        onClick = { updateBoost { it.copy(exitRegion = "auto", exitNodeId = null) } },
                                        label = { Text(strings.filterAll) },
                                    )
                                    regions.forEach { reg ->
                                        FilterChip(
                                            selected = !isAllRegions && gameBoost.exitRegion.equals(reg.region, ignoreCase = true),
                                            onClick = { updateBoost { it.copy(exitRegion = reg.region) } },
                                            label = { Text("${reg.label} (${reg.onlineCount})") },
                                        )
                                    }
                                }
                                Spacer(Modifier.height(12.dp))
                            }
                            Text(strings.gameBoostExitNode, style = MaterialTheme.typography.labelLarge, color = MaterialTheme.colorScheme.onSurfaceVariant)
                            Spacer(Modifier.height(6.dp))
                            if (exits.isEmpty()) {
                                Text(strings.noGrantedExitsHint, style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
                            } else {
                                Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                                    exits.forEach { exitNode ->
                                        val selected = gameBoost.exitNodeId == exitNode.nodeId
                                        val smartPath = selectedPaths.firstOrNull { it.exitId == exitNode.nodeId }
                                        ProxyNodeRow(
                                            name = exitNode.displayName,
                                            subtitle = exitNode.regionLabel ?: exitNode.region,
                                            protocol = if (exitNode.supportsUdp) "UDP" else "TCP",
                                            rttMs = smartPath?.rttMs,
                                            alive = exitNode.online,
                                            selected = selected,
                                            onClick = {
                                                updateBoost {
                                                    it.copy(
                                                        exitNodeId = exitNode.nodeId,
                                                        exitRegion = exitNode.region.ifBlank { it.exitRegion },
                                                    )
                                                }
                                            },
                                        )
                                    }
                                }
                            }
                        }
                    }

                    // FEC / UDP Passthrough / Fake-IP Bypass
                    item {
                        SectionHeader(title = strings.gameBoostAdvancedSection)
                        GroupedCard {
                            Row(
                                modifier = Modifier
                                    .fillMaxWidth()
                                    .heightIn(min = 44.dp),
                                verticalAlignment = Alignment.CenterVertically,
                                horizontalArrangement = Arrangement.SpaceBetween,
                            ) {
                                Text(strings.gameBoostUdpPassthrough, style = MaterialTheme.typography.bodyMedium)
                                Switch(
                                    checked = gameBoost.udpPassthrough,
                                    onCheckedChange = { v -> updateBoost { it.copy(udpPassthrough = v) } },
                                )
                            }
                            HorizontalDivider(color = MaterialTheme.colorScheme.outlineVariant)
                            Row(
                                modifier = Modifier
                                    .fillMaxWidth()
                                    .heightIn(min = 44.dp),
                                verticalAlignment = Alignment.CenterVertically,
                                horizontalArrangement = Arrangement.SpaceBetween,
                            ) {
                                Text(strings.gameBoostBypassFakeIp, style = MaterialTheme.typography.bodyMedium)
                                Switch(
                                    checked = gameBoost.bypassFakeIp,
                                    onCheckedChange = { v -> updateBoost { it.copy(bypassFakeIp = v) } },
                                )
                            }
                            HorizontalDivider(color = MaterialTheme.colorScheme.outlineVariant)
                            Spacer(Modifier.height(10.dp))
                            Text(strings.gameBoostFecLabel, style = MaterialTheme.typography.labelLarge, color = MaterialTheme.colorScheme.onSurfaceVariant)
                            Spacer(Modifier.height(6.dp))
                            SegmentedControl(
                                options = listOf(
                                    "off" to "Off",
                                    "adaptive" to "Auto",
                                    "xor_parity" to "XOR",
                                    "dual_duplicate" to "Dual",
                                ),
                                selected = GameBoostConfig.fecUiSelection(gameBoost.fecPolicy),
                                onSelected = { fec -> updateBoost { it.copy(fecPolicy = fec) } },
                            )
                        }
                    }
                }
            }

            ProxySubTab.SUBSCRIPTIONS -> {
                LazyColumn(
                    modifier = Modifier.fillMaxSize(),
                    contentPadding = PaddingValues(horizontal = 16.dp, vertical = 6.dp),
                    verticalArrangement = Arrangement.spacedBy(12.dp),
                ) {
                    // 1-Account-1-Subscription Official Auto-Synced Card (K-02, P1-01)
                    item(key = "official-auto-subscription") {
                        val autoSub = subscriptionsView.autoProfile
                        // Official active check, sync, and select ALWAYS use canonical "auto",
                        // NEVER the server metadata UUID (`serverSubscriptionId`, P1-01).
                        val canonicalAutoId = autoSub?.canonicalSelectionId ?: OFFICIAL_AUTO_SUBSCRIPTION_ID
                        val isOfficialActive = subscriptionsView.isOfficialActive
                        GroupedCard {
                            Row(
                                modifier = Modifier.fillMaxWidth(),
                                verticalAlignment = Alignment.CenterVertically,
                                horizontalArrangement = Arrangement.SpaceBetween,
                            ) {
                                Column(modifier = Modifier.weight(1f)) {
                                    Row(
                                        verticalAlignment = Alignment.CenterVertically,
                                        horizontalArrangement = Arrangement.spacedBy(8.dp),
                                    ) {
                                        Text(
                                            text = autoSub?.name ?: strings.officialSubTitle,
                                            style = MaterialTheme.typography.titleMedium,
                                            fontWeight = FontWeight.SemiBold,
                                        )
                                        if (isOfficialActive) {
                                            StatusPill(text = strings.activeBadge, color = MeshHarborGreen)
                                        }
                                        if (autoSub != null && !autoSub.allowed) {
                                            StatusPill(
                                                text = autoSub.denyReason?.ifBlank { null } ?: if (strings.isZh) "已停用" else "Disabled",
                                                color = MeshHarborRed,
                                            )
                                        }
                                    }
                                    Spacer(Modifier.height(4.dp))
                                    Text(
                                        text = strings.officialSubAutoSynced,
                                        style = MaterialTheme.typography.bodySmall,
                                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                                    )
                                    val quotaLine = buildList {
                                        if (autoSub != null && autoSub.nodeCount > 0) add("${autoSub.nodeCount} nodes")
                                        if (autoSub?.trafficQuotaBytes != null && autoSub.trafficQuotaBytes > 0L) {
                                            add("${formatBytes(autoSub.trafficUsedBytes)} / ${formatBytes(autoSub.trafficQuotaBytes)}")
                                        }
                                        autoSub?.updatedAtMs?.let { ts ->
                                            add(SimpleDateFormat("MM-dd HH:mm", Locale.US).format(Date(ts)))
                                        }
                                    }.joinToString(" · ")
                                    if (quotaLine.isNotEmpty()) {
                                        Text(
                                            text = quotaLine,
                                            style = MaterialTheme.typography.labelSmall,
                                            color = MaterialTheme.colorScheme.onSurfaceVariant,
                                        )
                                    }
                                    if (!subscriptionsView.lastSyncError.isNullOrBlank()) {
                                        Text(
                                            text = subscriptionsView.lastSyncError!!,
                                            style = MaterialTheme.typography.labelSmall,
                                            color = MeshHarborRed,
                                        )
                                    }
                                }
                            }
                            Spacer(Modifier.height(10.dp))
                            Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                                OutlinedButton(
                                    onClick = {
                                        syncingSubId = canonicalAutoId
                                        scope.launch {
                                            when (val res = core.syncSubscriptions(canonicalAutoId)) {
                                                is RpcResult.Ok -> core.emitToast(if (strings.isZh) "官方订阅已同步" else "Official subscription synced")
                                                is RpcResult.Err -> core.emitToast(res.message)
                                            }
                                            syncingSubId = null
                                        }
                                    },
                                    enabled = syncingSubId == null,
                                    shape = RoundedCornerShape(10.dp),
                                ) {
                                    if (syncingSubId == canonicalAutoId) {
                                        CircularProgressIndicator(modifier = Modifier.size(14.dp), strokeWidth = 2.dp)
                                        Spacer(Modifier.width(6.dp))
                                    } else {
                                        Icon(Icons.Rounded.Sync, contentDescription = null, modifier = Modifier.size(16.dp))
                                        Spacer(Modifier.width(5.dp))
                                    }
                                    Text(strings.syncNow)
                                }
                                if (!isOfficialActive) {
                                    Button(
                                        onClick = {
                                            scope.launch {
                                                when (val res = core.selectSubscription(canonicalAutoId)) {
                                                    is RpcResult.Ok -> core.emitToast(strings.activeBadge)
                                                    is RpcResult.Err -> core.emitToast(res.message)
                                                }
                                            }
                                        },
                                        shape = RoundedCornerShape(10.dp),
                                    ) {
                                        Text(strings.activateProfile)
                                    }
                                }
                            }
                        }
                    }

                    // External Custom Clash URL Subscriptions Section (K-02)
                    item(key = "custom-subs-header") {
                        SectionHeader(title = strings.customSubTitle)
                        Row(
                            modifier = Modifier.fillMaxWidth(),
                            horizontalArrangement = Arrangement.spacedBy(10.dp),
                        ) {
                            Button(
                                onClick = { showCustomUrlSheet = true },
                                modifier = Modifier
                                    .weight(1f)
                                    .heightIn(min = 46.dp),
                                shape = RoundedCornerShape(12.dp),
                            ) {
                                Icon(Icons.Rounded.Add, contentDescription = null, modifier = Modifier.size(18.dp))
                                Spacer(Modifier.width(6.dp))
                                Text(strings.addSubscription, maxLines = 1, overflow = TextOverflow.Ellipsis)
                            }
                            OutlinedButton(
                                onClick = {
                                    val cm = context.getSystemService(ClipboardManager::class.java)
                                    val clip = cm?.primaryClip?.getItemAt(0)?.coerceToText(context)?.toString()?.trim().orEmpty()
                                    if (clip.isEmpty()) {
                                        core.emitToast(if (strings.isZh) "剪贴板为空" else "Clipboard is empty")
                                    } else {
                                        scope.launch {
                                            val isUrl = clip.startsWith("http://") || clip.startsWith("https://")
                                            if (isUrl) {
                                                val res = core.upsertCustomSubscription(
                                                    name = "Clash ${SimpleDateFormat("HH:mm", Locale.US).format(Date())}",
                                                    url = clip,
                                                )
                                                when (res) {
                                                    is RpcResult.Ok -> core.emitToast(if (strings.isZh) "已添加外部 Clash 订阅" else "Added Clash subscription")
                                                    is RpcResult.Err -> core.emitToast(res.message)
                                                }
                                            } else {
                                                val res = core.importSubscription(
                                                    name = "Clipboard ${SimpleDateFormat("HH:mm", Locale.US).format(Date())}",
                                                    url = null,
                                                    content = clip,
                                                )
                                                when (res) {
                                                    is RpcResult.Ok -> core.emitToast(
                                                        if (strings.isZh) "已导入 ${res.value} 个节点" else "Imported ${res.value} nodes",
                                                    )
                                                    is RpcResult.Err -> core.emitToast(res.message)
                                                }
                                            }
                                        }
                                    }
                                },
                                modifier = Modifier.heightIn(min = 46.dp),
                                shape = RoundedCornerShape(12.dp),
                            ) {
                                Icon(Icons.Rounded.ContentPaste, contentDescription = null, modifier = Modifier.size(18.dp))
                                Spacer(Modifier.width(5.dp))
                                Text(strings.importFromClipboard)
                            }
                        }
                    }

                    // Server/Core-managed Custom Clash URL subscriptions (`vpn.subscriptions_*`)
                    items(subscriptionsView.customSubscriptions, key = { "csub-${it.id}" }) { sub ->
                        val isActive = subscriptionsView.activeSubscriptionId == sub.id
                        GroupedCard {
                            Row(
                                modifier = Modifier.fillMaxWidth(),
                                verticalAlignment = Alignment.CenterVertically,
                            ) {
                                Column(modifier = Modifier.weight(1f)) {
                                    Row(
                                        verticalAlignment = Alignment.CenterVertically,
                                        horizontalArrangement = Arrangement.spacedBy(6.dp),
                                    ) {
                                        Text(sub.name, style = MaterialTheme.typography.titleMedium, fontWeight = FontWeight.SemiBold)
                                        if (isActive) {
                                            StatusPill(text = strings.activeBadge, color = MeshHarborGreen)
                                        }
                                    }
                                    Text(
                                        text = sub.url,
                                        style = MaterialTheme.typography.bodySmall,
                                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                                        maxLines = 1,
                                        overflow = TextOverflow.Ellipsis,
                                    )
                                    val meta = buildList {
                                        if (sub.nodeCount > 0) add("${sub.nodeCount} nodes")
                                        add("every ${sub.updateIntervalHours}h")
                                        sub.updatedAtMs?.let { add(SimpleDateFormat("MM-dd HH:mm", Locale.US).format(Date(it))) }
                                    }.joinToString(" · ")
                                    Text(meta, style = MaterialTheme.typography.labelSmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
                                    if (!sub.lastError.isNullOrBlank()) {
                                        Text(sub.lastError, style = MaterialTheme.typography.labelSmall, color = MeshHarborRed)
                                    }
                                }
                                if (!isActive) {
                                    TextButton(
                                        onClick = {
                                            scope.launch {
                                                when (val res = core.selectSubscription(sub.id)) {
                                                    is RpcResult.Ok -> core.emitToast("${strings.activeBadge}: ${sub.name}")
                                                    is RpcResult.Err -> core.emitToast(res.message)
                                                }
                                            }
                                        },
                                    ) {
                                        Text(strings.activateProfile)
                                    }
                                }
                                IconButton(
                                    onClick = {
                                        syncingSubId = sub.id
                                        scope.launch {
                                            when (val res = core.syncSubscriptions(sub.id)) {
                                                is RpcResult.Ok -> core.emitToast(if (strings.isZh) "已同步 ${sub.name}" else "Synced ${sub.name}")
                                                is RpcResult.Err -> core.emitToast(res.message)
                                            }
                                            syncingSubId = null
                                        }
                                    },
                                    enabled = syncingSubId == null,
                                ) {
                                    if (syncingSubId == sub.id) {
                                        CircularProgressIndicator(modifier = Modifier.size(16.dp), strokeWidth = 2.dp)
                                    } else {
                                        Icon(Icons.Rounded.Refresh, contentDescription = strings.refresh)
                                    }
                                }
                                IconButton(
                                    onClick = {
                                        scope.launch {
                                            when (val res = core.removeCustomSubscription(sub.id)) {
                                                is RpcResult.Ok -> core.emitToast(strings.delete)
                                                is RpcResult.Err -> core.emitToast(res.message)
                                            }
                                        }
                                    },
                                ) {
                                    Icon(Icons.Rounded.DeleteOutline, contentDescription = strings.delete)
                                }
                            }
                        }
                    }

                    // Local manual YAML / URI imports (preserved for backward compatibility)
                    items(prefs.subscriptions, key = { it.id }) { sub ->
                        GroupedCard {
                            Row(
                                modifier = Modifier.fillMaxWidth(),
                                verticalAlignment = Alignment.CenterVertically,
                            ) {
                                Column(modifier = Modifier.weight(1f)) {
                                    Text(sub.name, style = MaterialTheme.typography.titleMedium, fontWeight = FontWeight.SemiBold)
                                    if (!sub.url.isNullOrBlank()) {
                                        Text(
                                            text = sub.url,
                                            style = MaterialTheme.typography.bodySmall,
                                            color = MaterialTheme.colorScheme.onSurfaceVariant,
                                            maxLines = 1,
                                            overflow = TextOverflow.Ellipsis,
                                        )
                                    }
                                    val updatedStr = SimpleDateFormat("yyyy-MM-dd HH:mm", Locale.US).format(Date(sub.updatedAtMs))
                                    Text(
                                        text = "${sub.nodeCount} nodes · $updatedStr",
                                        style = MaterialTheme.typography.labelSmall,
                                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                                    )
                                }
                                if (!sub.url.isNullOrBlank()) {
                                    IconButton(
                                        onClick = {
                                            scope.launch {
                                                val fetched = fetchUrlContent(sub.url) ?: ""
                                                when (val res = core.importSubscription(sub.name, sub.url, fetched)) {
                                                    is RpcResult.Ok -> core.emitToast(
                                                        if (strings.isZh) "已更新 ${res.value} 个节点" else "Updated ${res.value} nodes",
                                                    )
                                                    is RpcResult.Err -> core.emitToast(res.message)
                                                }
                                            }
                                        },
                                    ) {
                                        Icon(Icons.Rounded.Refresh, contentDescription = strings.refresh)
                                    }
                                }
                                IconButton(onClick = { core.removeSubscription(sub.id) }) {
                                    Icon(Icons.Rounded.DeleteOutline, contentDescription = strings.delete)
                                }
                            }
                        }
                    }
                }
            }

            ProxySubTab.RULES_DNS -> {
                LazyColumn(
                    modifier = Modifier.fillMaxSize(),
                    contentPadding = PaddingValues(horizontal = 16.dp, vertical = 6.dp),
                    verticalArrangement = Arrangement.spacedBy(14.dp),
                ) {
                    // DNS, Fake-IP, AdBlock, IPv6
                    item {
                        GroupedCard {
                            Row(
                                modifier = Modifier
                                    .fillMaxWidth()
                                    .heightIn(min = 46.dp),
                                verticalAlignment = Alignment.CenterVertically,
                                horizontalArrangement = Arrangement.SpaceBetween,
                            ) {
                                Text(strings.fakeIpLabel, style = MaterialTheme.typography.bodyMedium)
                                Switch(
                                    checked = prefs.vpnConfig.enableFakeIp,
                                    onCheckedChange = { enabled ->
                                        scope.launch { core.updateVpnConfig { it.copy(enableFakeIp = enabled) } }
                                    },
                                )
                            }
                            HorizontalDivider(color = MaterialTheme.colorScheme.outlineVariant)
                            Row(
                                modifier = Modifier
                                    .fillMaxWidth()
                                    .heightIn(min = 46.dp),
                                verticalAlignment = Alignment.CenterVertically,
                                horizontalArrangement = Arrangement.SpaceBetween,
                            ) {
                                Text(strings.adblockLabel, style = MaterialTheme.typography.bodyMedium)
                                Switch(
                                    checked = prefs.vpnConfig.enableAdblock,
                                    onCheckedChange = { enabled ->
                                        scope.launch { core.updateVpnConfig { it.copy(enableAdblock = enabled) } }
                                    },
                                )
                            }
                            HorizontalDivider(color = MaterialTheme.colorScheme.outlineVariant)
                            Spacer(Modifier.height(10.dp))
                            Text(
                                text = strings.ipv6PolicyLabel,
                                style = MaterialTheme.typography.labelLarge,
                                color = MaterialTheme.colorScheme.onSurfaceVariant,
                            )
                            Spacer(Modifier.height(8.dp))
                            SegmentedControl(
                                options = listOf(
                                    Ipv6Policy.BLOCK_ON_V4_ONLY to if (strings.isZh) "防泄漏阻止" else "Block",
                                    Ipv6Policy.ALLOW_DIRECT to if (strings.isZh) "直连" else "Direct",
                                    Ipv6Policy.PROXY to if (strings.isZh) "代理" else "Proxy",
                                ),
                                selected = prefs.vpnConfig.ipv6Policy,
                                onSelected = { pol ->
                                    scope.launch {
                                        core.updateVpnConfig { it.copy(ipv6Policy = pol) }
                                        MeshHarborVpnService.reconfigureIfRunning(context)
                                    }
                                },
                            )
                        }
                    }

                    // Domestic & Remote DNS
                    item {
                        GroupedCard {
                            OutlinedTextField(
                                value = domesticDnsInput,
                                onValueChange = { domesticDnsInput = it },
                                label = { Text(strings.domesticDnsLabel) },
                                modifier = Modifier.fillMaxWidth(),
                                singleLine = true,
                            )
                            Spacer(Modifier.height(10.dp))
                            OutlinedTextField(
                                value = remoteDnsInput,
                                onValueChange = { remoteDnsInput = it },
                                label = { Text(strings.remoteDnsLabel) },
                                modifier = Modifier.fillMaxWidth(),
                                singleLine = true,
                            )
                            Spacer(Modifier.height(10.dp))
                            Button(
                                onClick = {
                                    val dom = domesticDnsInput.split(',').map { it.trim() }.filter { it.isNotEmpty() }
                                    val rem = remoteDnsInput.split(',').map { it.trim() }.filter { it.isNotEmpty() }
                                    scope.launch {
                                        core.updateVpnConfig {
                                            it.copy(
                                                domesticDns = dom.ifEmpty { it.domesticDns },
                                                remoteDns = rem.ifEmpty { it.remoteDns },
                                            )
                                        }
                                        core.emitToast(strings.save)
                                    }
                                },
                                modifier = Modifier.align(Alignment.End),
                                shape = RoundedCornerShape(10.dp),
                            ) {
                                Text(strings.save)
                            }
                        }
                    }

                    // Custom Rules Editor
                    item {
                        SectionHeader(title = strings.customRulesTitle)
                        GroupedCard {
                            Row(
                                modifier = Modifier.fillMaxWidth(),
                                verticalAlignment = Alignment.CenterVertically,
                                horizontalArrangement = Arrangement.spacedBy(8.dp),
                            ) {
                                OutlinedTextField(
                                    value = newRuleText,
                                    onValueChange = { newRuleText = it },
                                    placeholder = { Text(strings.addRulePlaceholder, maxLines = 1, overflow = TextOverflow.Ellipsis) },
                                    modifier = Modifier.weight(1f),
                                    singleLine = true,
                                )
                                Button(
                                    onClick = {
                                        val rule = newRuleText.trim()
                                        if (rule.isNotEmpty()) {
                                            newRuleText = ""
                                            scope.launch {
                                                core.updateVpnConfig { it.copy(customRules = listOf(rule) + it.customRules) }
                                            }
                                        }
                                    },
                                    shape = RoundedCornerShape(10.dp),
                                ) {
                                    Icon(Icons.Rounded.Add, contentDescription = null)
                                }
                            }

                            Spacer(Modifier.height(8.dp))
                            FlowRow(horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                                listOf(
                                    "DOMAIN-SUFFIX,openai.com,Proxy",
                                    "DOMAIN-SUFFIX,github.com,Proxy",
                                    "IP-CIDR,192.168.0.0/16,DIRECT",
                                ).forEach { preset ->
                                    AssistChip(
                                        onClick = { newRuleText = preset },
                                        label = { Text(preset, style = MaterialTheme.typography.labelSmall) },
                                    )
                                }
                            }

                            if (prefs.vpnConfig.customRules.isNotEmpty()) {
                                Spacer(Modifier.height(8.dp))
                                HorizontalDivider(color = MaterialTheme.colorScheme.outlineVariant)
                                prefs.vpnConfig.customRules.forEachIndexed { idx, rule ->
                                    Row(
                                        modifier = Modifier
                                            .fillMaxWidth()
                                            .padding(vertical = 6.dp),
                                        verticalAlignment = Alignment.CenterVertically,
                                    ) {
                                        Text(
                                            text = rule,
                                            fontFamily = FontFamily.Monospace,
                                            style = MaterialTheme.typography.bodySmall,
                                            modifier = Modifier.weight(1f),
                                        )
                                        IconButton(
                                            onClick = {
                                                scope.launch {
                                                    core.updateVpnConfig { cfg ->
                                                        cfg.copy(customRules = cfg.customRules.filterIndexed { i, _ -> i != idx })
                                                    }
                                                }
                                            },
                                        ) {
                                            Icon(Icons.Rounded.DeleteOutline, contentDescription = strings.delete, modifier = Modifier.size(18.dp))
                                        }
                                    }
                                    if (idx < prefs.vpnConfig.customRules.lastIndex) {
                                        HorizontalDivider(color = MaterialTheme.colorScheme.outlineVariant)
                                    }
                                }
                            }
                        }
                    }
                }
            }

            ProxySubTab.PER_APP -> {
                val filteredApps = remember(installedApps, appQuery, showSystemApps) {
                    val q = appQuery.trim().lowercase()
                    installedApps.filter { app ->
                        (showSystemApps || !app.isSystemApp) &&
                            (q.isEmpty() || app.label.lowercase().contains(q) || app.packageName.lowercase().contains(q))
                    }
                }

                Column(
                    modifier = Modifier
                        .fillMaxSize()
                        .padding(horizontal = 16.dp),
                    verticalArrangement = Arrangement.spacedBy(10.dp),
                ) {
                    SegmentedControl(
                        options = listOf(
                            PerAppVpnMode.ALL to strings.perAppAll,
                            PerAppVpnMode.BYPASS_SELECTED to strings.perAppBypass,
                            PerAppVpnMode.ONLY_SELECTED to strings.perAppOnly,
                        ),
                        selected = prefs.perAppMode,
                        onSelected = { mode ->
                            core.updatePreferences { it.copy(perAppMode = mode) }
                            MeshHarborVpnService.reconfigureIfRunning(context)
                        },
                    )

                    Text(
                        text = strings.perAppSelfExcludedHint,
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                    )

                    if (prefs.perAppMode == PerAppVpnMode.ONLY_SELECTED &&
                        prefs.perAppPackages.none { it.isNotBlank() && it != context.packageName }
                    ) {
                        Surface(
                            shape = RoundedCornerShape(12.dp),
                            color = MeshHarborAmber.copy(alpha = 0.14f),
                            modifier = Modifier.fillMaxWidth(),
                        ) {
                            Text(
                                text = strings.perAppOnlyEmptyWarning,
                                style = MaterialTheme.typography.bodySmall,
                                color = MeshHarborAmber,
                                modifier = Modifier.padding(horizontal = 12.dp, vertical = 10.dp),
                            )
                        }
                    }

                    if (prefs.perAppMode != PerAppVpnMode.ALL) {
                        OutlinedTextField(
                            value = appQuery,
                            onValueChange = { appQuery = it },
                            placeholder = { Text(strings.searchApps) },
                            leadingIcon = { Icon(Icons.Rounded.Search, contentDescription = null) },
                            modifier = Modifier.fillMaxWidth(),
                            singleLine = true,
                            shape = RoundedCornerShape(12.dp),
                        )

                        Row(
                            modifier = Modifier.fillMaxWidth(),
                            verticalAlignment = Alignment.CenterVertically,
                            horizontalArrangement = Arrangement.SpaceBetween,
                        ) {
                            Text(
                                text = "${strings.showSystemApps} (${prefs.perAppPackages.size} selected)",
                                style = MaterialTheme.typography.bodySmall,
                                color = MaterialTheme.colorScheme.onSurfaceVariant,
                            )
                            Switch(checked = showSystemApps, onCheckedChange = { showSystemApps = it })
                        }

                        if (loadingApps) {
                            Row(
                                modifier = Modifier
                                    .fillMaxWidth()
                                    .padding(24.dp),
                                horizontalArrangement = Arrangement.Center,
                            ) {
                                CircularProgressIndicator(modifier = Modifier.size(24.dp))
                            }
                        } else {
                            LazyColumn(
                                modifier = Modifier.weight(1f),
                                verticalArrangement = Arrangement.spacedBy(6.dp),
                                contentPadding = PaddingValues(bottom = 16.dp),
                            ) {
                                items(filteredApps, key = { it.packageName }) { app ->
                                    val checked = prefs.perAppPackages.contains(app.packageName)
                                    Surface(
                                        shape = RoundedCornerShape(12.dp),
                                        color = MaterialTheme.colorScheme.surface,
                                        modifier = Modifier
                                            .fillMaxWidth()
                                            .clip(RoundedCornerShape(12.dp))
                                            .clickable {
                                                core.updatePreferences { p ->
                                                    val next = if (checked) {
                                                        p.perAppPackages - app.packageName
                                                    } else {
                                                        p.perAppPackages + app.packageName
                                                    }
                                                    p.copy(perAppPackages = next)
                                                }
                                                MeshHarborVpnService.reconfigureIfRunning(context)
                                            },
                                    ) {
                                        Row(
                                            modifier = Modifier
                                                .fillMaxWidth()
                                                .padding(horizontal = 12.dp, vertical = 8.dp),
                                            verticalAlignment = Alignment.CenterVertically,
                                        ) {
                                            Checkbox(checked = checked, onCheckedChange = null)
                                            Spacer(Modifier.width(8.dp))
                                            Column(modifier = Modifier.weight(1f)) {
                                                Text(app.label, style = MaterialTheme.typography.bodyMedium, fontWeight = FontWeight.Medium)
                                                Text(
                                                    text = app.packageName,
                                                    style = MaterialTheme.typography.labelSmall,
                                                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                                                    maxLines = 1,
                                                    overflow = TextOverflow.Ellipsis,
                                                )
                                            }
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }
    }

    // 1-Tap Template Group Target Picker Sheet
    val activePickGroup = pickingTemplateGroup
    if (activePickGroup != null) {
        val liveGroup = nativeTemplateGroups.firstOrNull { it.name == activePickGroup.name } ?: activePickGroup
        val sheetState = rememberModalBottomSheetState(skipPartiallyExpanded = true)
        ModalBottomSheet(
            onDismissRequest = { pickingTemplateGroup = null },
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
                    Column(modifier = Modifier.weight(1f)) {
                        Text(
                            text = liveGroup.name,
                            style = MaterialTheme.typography.titleMedium,
                            fontWeight = FontWeight.Bold,
                        )
                        Text(
                            text = strings.pickTargetTitle,
                            style = MaterialTheme.typography.bodySmall,
                            color = MaterialTheme.colorScheme.onSurfaceVariant,
                        )
                    }
                    OutlinedButton(
                        onClick = {
                            if (probingGroup == null) {
                                probingGroup = liveGroup.name
                                scope.launch {
                                    when (val res = core.probeGroup(liveGroup.name)) {
                                        is RpcResult.Err -> core.emitToast(res.message)
                                        is RpcResult.Ok -> Unit
                                    }
                                    probingGroup = null
                                }
                            }
                        },
                        enabled = probingGroup == null,
                        contentPadding = PaddingValues(horizontal = 12.dp, vertical = 6.dp),
                        shape = RoundedCornerShape(10.dp),
                    ) {
                        if (probingGroup == liveGroup.name) {
                            CircularProgressIndicator(modifier = Modifier.size(14.dp), strokeWidth = 2.dp)
                            Spacer(Modifier.width(6.dp))
                            Text(strings.testing, style = MaterialTheme.typography.labelLarge)
                        } else {
                            Icon(Icons.Rounded.Speed, contentDescription = null, modifier = Modifier.size(16.dp))
                            Spacer(Modifier.width(5.dp))
                            Text(strings.urlTest, style = MaterialTheme.typography.labelLarge)
                        }
                    }
                }

                LazyColumn(
                    modifier = Modifier.heightIn(max = 360.dp),
                    verticalArrangement = Arrangement.spacedBy(8.dp),
                ) {
                    items(liveGroup.nodes, key = { it.name }) { member ->
                        val isSelected = liveGroup.activeNode == member.name
                        Surface(
                            shape = RoundedCornerShape(12.dp),
                            color = if (isSelected) {
                                MaterialTheme.colorScheme.primaryContainer
                            } else {
                                MaterialTheme.colorScheme.surfaceVariant.copy(alpha = 0.5f)
                            },
                            modifier = Modifier
                                .fillMaxWidth()
                                .clip(RoundedCornerShape(12.dp))
                                .clickable {
                                    scope.launch {
                                        when (val res = core.selectTemplateGroup(liveGroup.name, member.name)) {
                                            is RpcResult.Err -> core.emitToast(res.message)
                                            is RpcResult.Ok -> pickingTemplateGroup = null
                                        }
                                    }
                                },
                        ) {
                            Row(
                                modifier = Modifier
                                    .fillMaxWidth()
                                    .padding(horizontal = 14.dp, vertical = 12.dp),
                                verticalAlignment = Alignment.CenterVertically,
                            ) {
                                Icon(
                                    imageVector = Icons.Rounded.Public,
                                    contentDescription = null,
                                    tint = if (isSelected) MaterialTheme.colorScheme.primary else MaterialTheme.colorScheme.onSurfaceVariant,
                                    modifier = Modifier.size(18.dp),
                                )
                                Spacer(Modifier.width(10.dp))
                                Text(
                                    text = member.name,
                                    style = MaterialTheme.typography.bodyLarge,
                                    fontWeight = if (isSelected) FontWeight.SemiBold else FontWeight.Normal,
                                    modifier = Modifier.weight(1f),
                                )
                                if (member.rttMs != null || !member.alive) {
                                    RttPill(rttMs = member.rttMs, alive = member.alive)
                                }
                                if (isSelected) {
                                    Spacer(Modifier.width(8.dp))
                                    Icon(Icons.Rounded.Check, contentDescription = null, tint = MaterialTheme.colorScheme.primary)
                                }
                            }
                        }
                    }
                }
            }
        }
    }

    // Remote Router Gateway Management Sheet (e.g., home-router)
    val gwAgentId = managingGatewayAgentId
    if (gwAgentId != null) {
        RouterGatewaySheet(
            core = core,
            agentId = gwAgentId,
            topology = vpnTopology,
            strings = strings,
            onDismiss = { managingGatewayAgentId = null },
        )
    }

    // External Custom Clash URL Upsert Sheet (`vpn.subscriptions_upsert`) + Manual YAML fallback
    if (showCustomUrlSheet) {
        val sheetState = rememberModalBottomSheetState(skipPartiallyExpanded = true)
        var subName by remember { mutableStateOf("") }
        var subUrl by remember { mutableStateOf("") }
        var intervalHours by remember { mutableStateOf("24") }
        var saving by remember { mutableStateOf(false) }

        ModalBottomSheet(
            onDismissRequest = { if (!saving) showCustomUrlSheet = false },
            sheetState = sheetState,
        ) {
            Column(
                modifier = Modifier
                    .fillMaxWidth()
                    .padding(horizontal = 20.dp)
                    .padding(bottom = 28.dp),
                verticalArrangement = Arrangement.spacedBy(10.dp),
            ) {
                Text(strings.customSubTitle, style = MaterialTheme.typography.titleMedium, fontWeight = FontWeight.Bold)
                OutlinedTextField(
                    value = subName,
                    onValueChange = { subName = it },
                    label = { Text(strings.subscriptionName) },
                    modifier = Modifier.fillMaxWidth(),
                    singleLine = true,
                )
                OutlinedTextField(
                    value = subUrl,
                    onValueChange = { subUrl = it },
                    label = { Text("Clash URL (https://…)") },
                    modifier = Modifier.fillMaxWidth(),
                    singleLine = true,
                )
                OutlinedTextField(
                    value = intervalHours,
                    onValueChange = { intervalHours = it.filter { ch -> ch.isDigit() }.take(3) },
                    label = { Text(if (strings.isZh) "自动更新间隔（小时）" else "Update Interval (hours)") },
                    modifier = Modifier.fillMaxWidth(),
                    singleLine = true,
                )
                Button(
                    onClick = {
                        saving = true
                        scope.launch {
                            val hrs = intervalHours.toIntOrNull()?.coerceIn(1, 720) ?: 24
                            when (
                                val res = core.upsertCustomSubscription(
                                    name = subName.trim().ifBlank { "Custom Clash" },
                                    url = subUrl.trim(),
                                    enabled = true,
                                    updateIntervalHours = hrs,
                                )
                            ) {
                                is RpcResult.Ok -> {
                                    core.emitToast(if (strings.isZh) "外部订阅已保存并同步" else "Subscription saved")
                                    showCustomUrlSheet = false
                                }
                                is RpcResult.Err -> core.emitToast(res.message)
                            }
                            saving = false
                        }
                    },
                    enabled = !saving && (subUrl.trim().startsWith("https://") || subUrl.trim().startsWith("http://")),
                    modifier = Modifier
                        .fillMaxWidth()
                        .heightIn(min = 48.dp),
                    shape = RoundedCornerShape(12.dp),
                ) {
                    if (saving) {
                        CircularProgressIndicator(modifier = Modifier.size(18.dp), strokeWidth = 2.dp)
                    } else {
                        Text(strings.save, fontWeight = FontWeight.SemiBold)
                    }
                }
                TextButton(
                    onClick = {
                        showCustomUrlSheet = false
                        showImportSheet = true
                    },
                    modifier = Modifier.align(Alignment.End),
                ) {
                    Text(if (strings.isZh) "手动粘贴 YAML / 节点链接…" else "Paste raw YAML / node URIs…")
                }
            }
        }
    }

    // Add Subscription / Clash YAML / Shadowrocket URI Modal Sheet
    if (showImportSheet) {
        val sheetState = rememberModalBottomSheetState(skipPartiallyExpanded = true)
        var subName by remember { mutableStateOf("") }
        var subUrl by remember { mutableStateOf("") }
        var subContent by remember { mutableStateOf("") }
        var importing by remember { mutableStateOf(false) }

        ModalBottomSheet(
            onDismissRequest = { if (!importing) showImportSheet = false },
            sheetState = sheetState,
        ) {
            Column(
                modifier = Modifier
                    .fillMaxWidth()
                    .padding(horizontal = 20.dp)
                    .padding(bottom = 28.dp),
                verticalArrangement = Arrangement.spacedBy(10.dp),
            ) {
                Text(strings.addSubscription, style = MaterialTheme.typography.titleMedium, fontWeight = FontWeight.Bold)
                OutlinedTextField(
                    value = subName,
                    onValueChange = { subName = it },
                    label = { Text(strings.subscriptionName) },
                    modifier = Modifier.fillMaxWidth(),
                    singleLine = true,
                )
                OutlinedTextField(
                    value = subUrl,
                    onValueChange = { subUrl = it },
                    label = { Text(strings.subscriptionUrlOptional) },
                    modifier = Modifier.fillMaxWidth(),
                    singleLine = true,
                )
                OutlinedTextField(
                    value = subContent,
                    onValueChange = { subContent = it },
                    label = { Text(strings.subscriptionContentHint) },
                    modifier = Modifier
                        .fillMaxWidth()
                        .heightIn(min = 120.dp, max = 220.dp),
                    maxLines = 8,
                )
                Button(
                    onClick = {
                        importing = true
                        scope.launch {
                            val finalUrl = subUrl.trim().ifBlank { null }
                            val rawBody = if (subContent.isBlank() && finalUrl != null) {
                                fetchUrlContent(finalUrl) ?: ""
                            } else {
                                subContent.trim()
                            }
                            when (val res = core.importSubscription(subName.ifBlank { "Subscription" }, finalUrl, rawBody)) {
                                is RpcResult.Ok -> {
                                    core.emitToast(
                                        if (strings.isZh) "导入成功 (${res.value} 个节点)" else "Imported ${res.value} nodes",
                                    )
                                    showImportSheet = false
                                }
                                is RpcResult.Err -> core.emitToast(res.message)
                            }
                            importing = false
                        }
                    },
                    enabled = !importing && (subUrl.isNotBlank() || subContent.isNotBlank()),
                    modifier = Modifier
                        .fillMaxWidth()
                        .heightIn(min = 48.dp),
                    shape = RoundedCornerShape(12.dp),
                ) {
                    if (importing) {
                        CircularProgressIndicator(modifier = Modifier.size(18.dp), strokeWidth = 2.dp)
                    } else {
                        Text(strings.importNow, fontWeight = FontWeight.SemiBold)
                    }
                }
            }
        }
    }
}

@Composable
private fun ProxyNodeRow(
    name: String,
    subtitle: String,
    protocol: String,
    rttMs: Int?,
    alive: Boolean,
    selected: Boolean,
    onClick: () -> Unit,
) {
    Surface(
        shape = RoundedCornerShape(12.dp),
        color = if (selected) {
            MaterialTheme.colorScheme.primaryContainer
        } else {
            MaterialTheme.colorScheme.surfaceVariant.copy(alpha = 0.48f)
        },
        modifier = Modifier
            .fillMaxWidth()
            .heightIn(min = 52.dp)
            .clip(RoundedCornerShape(12.dp))
            .clickable(onClick = onClick),
    ) {
        Row(
            modifier = Modifier
                .fillMaxWidth()
                .padding(horizontal = 12.dp, vertical = 10.dp),
            verticalAlignment = Alignment.CenterVertically,
        ) {
            Column(modifier = Modifier.weight(1f)) {
                Text(
                    text = name,
                    style = MaterialTheme.typography.bodyMedium,
                    fontWeight = if (selected) FontWeight.SemiBold else FontWeight.Medium,
                    maxLines = 1,
                    overflow = TextOverflow.Ellipsis,
                )
                Row(horizontalArrangement = Arrangement.spacedBy(6.dp), verticalAlignment = Alignment.CenterVertically) {
                    Text(
                        text = protocol,
                        style = MaterialTheme.typography.labelSmall,
                        color = MaterialTheme.colorScheme.primary,
                        fontWeight = FontWeight.SemiBold,
                    )
                    if (subtitle.isNotBlank()) {
                        Text(
                            text = subtitle,
                            style = MaterialTheme.typography.labelSmall,
                            color = MaterialTheme.colorScheme.onSurfaceVariant,
                            maxLines = 1,
                            overflow = TextOverflow.Ellipsis,
                        )
                    }
                }
            }
            RttPill(rttMs = rttMs, alive = alive)
            if (selected) {
                Spacer(Modifier.width(8.dp))
                Icon(Icons.Rounded.Check, contentDescription = null, tint = MaterialTheme.colorScheme.primary, modifier = Modifier.size(18.dp))
            }
        }
    }
}

private suspend fun loadInstalledApps(pm: PackageManager, selfPackage: String): List<InstalledAppInfo> =
    withContext(Dispatchers.IO) {
        val apps = pm.getInstalledApplications(PackageManager.GET_META_DATA)
        apps.asSequence()
            .filter { it.packageName != selfPackage }
            .map { info ->
                val isSystem = (info.flags and ApplicationInfo.FLAG_SYSTEM) != 0 &&
                    (info.flags and ApplicationInfo.FLAG_UPDATED_SYSTEM_APP) == 0
                InstalledAppInfo(
                    packageName = info.packageName,
                    label = pm.getApplicationLabel(info).toString().ifBlank { info.packageName },
                    isSystemApp = isSystem,
                )
            }
            .sortedBy { it.label.lowercase() }
            .toList()
    }

private suspend fun fetchUrlContent(rawUrl: String): String? = withContext(Dispatchers.IO) {
    runCatching {
        val conn = (URL(rawUrl).openConnection() as HttpURLConnection).apply {
            connectTimeout = 10_000
            readTimeout = 15_000
            requestMethod = "GET"
            setRequestProperty("User-Agent", "MeshHarbor-Android/8.0.0 Clash")
        }
        try {
            conn.inputStream.bufferedReader(Charsets.UTF_8).use { it.readText() }
        } finally {
            conn.disconnect()
        }
    }.getOrNull()
}

private fun gatewayModeLabel(mode: GatewayMode, strings: AppStrings): String = when (mode) {
    GatewayMode.OFF -> strings.gatewayModeOff
    GatewayMode.PROXY -> strings.gatewayModeProxy
    GatewayMode.TUN -> strings.gatewayModeTun
    GatewayMode.ROUTER_MIX -> strings.gatewayModeRouterMix
}

private fun gatewayApplyStateBadge(
    state: GatewayApplyState,
    strings: AppStrings,
): Pair<String, androidx.compose.ui.graphics.Color> = when (state) {
    GatewayApplyState.APPLIED -> strings.gatewayStateApplied to MeshHarborGreen
    GatewayApplyState.PENDING -> strings.gatewayStatePending to MeshHarborAmber
    GatewayApplyState.FAILED -> strings.gatewayStateFailed to MeshHarborRed
}

@Composable
private fun RouterGatewaySheet(
    core: MeshHarborCore,
    agentId: String,
    topology: VpnSmartTopology?,
    strings: AppStrings,
    onDismiss: () -> Unit,
) {
    val scope = rememberCoroutineScope()
    val sheetState = rememberModalBottomSheetState(skipPartiallyExpanded = true)

    var gateway by remember(agentId) { mutableStateOf<VpnGatewayStatus?>(null) }
    var loading by remember(agentId) { mutableStateOf(true) }
    var saving by remember(agentId) { mutableStateOf(false) }
    var probing by remember(agentId) { mutableStateOf(false) }
    var probeResult by remember(agentId) { mutableStateOf<GatewayProbeResult?>(null) }
    var pickingGroup by remember(agentId) { mutableStateOf<String?>(null) }

    LaunchedEffect(agentId) {
        loading = true
        when (val res = core.getGatewayStatus(agentId)) {
            is RpcResult.Ok -> gateway = res.value
            is RpcResult.Err -> core.emitToast(res.message)
        }
        loading = false
    }

    fun applyGatewayMutation(transform: (VpnGatewayStatus) -> VpnGatewayStatus) {
        val current = gateway ?: return
        if (saving) return
        saving = true
        val next = transform(current)
        scope.launch {
            when (val res = core.updateGatewayConfig(next)) {
                is RpcResult.Ok -> gateway = res.value
                is RpcResult.Err -> core.emitToast(res.message)
            }
            saving = false
        }
    }

    val routerSelectableTargets = remember(topology) {
        buildList {
            add("🚀 节点选择")
            add("♻️ 自动选择")
            topology?.regions?.forEach { reg ->
                if (!contains(reg.label)) add(reg.label)
            }
            topology?.exits?.forEach { exit ->
                if (!contains(exit.displayName)) add(exit.displayName)
            }
            add("DIRECT")
            add("REJECT")
        }
    }

    ModalBottomSheet(
        onDismissRequest = onDismiss,
        sheetState = sheetState,
    ) {
        val gw = gateway
        LazyColumn(
            modifier = Modifier
                .fillMaxWidth()
                .heightIn(max = 560.dp)
                .padding(horizontal = 20.dp),
            contentPadding = PaddingValues(bottom = 28.dp),
            verticalArrangement = Arrangement.spacedBy(12.dp),
        ) {
            item {
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    verticalAlignment = Alignment.CenterVertically,
                    horizontalArrangement = Arrangement.SpaceBetween,
                ) {
                    Column(modifier = Modifier.weight(1f)) {
                        Text(
                            text = gw?.agentName ?: topology?.manageableGateways?.firstOrNull { it.agentId == agentId }?.name ?: agentId,
                            style = MaterialTheme.typography.titleMedium,
                            fontWeight = FontWeight.Bold,
                        )
                        if (gw != null) {
                            Text(
                                text = "rev ${gw.appliedRev}/${gw.desiredRev}",
                                style = MaterialTheme.typography.bodySmall,
                                color = MaterialTheme.colorScheme.onSurfaceVariant,
                            )
                        }
                    }
                    if (gw != null) {
                        val (lbl, col) = gatewayApplyStateBadge(gw.applyState, strings)
                        StatusPill(text = lbl, color = col)
                    }
                    IconButton(
                        onClick = {
                            scope.launch {
                                loading = true
                                when (val res = core.getGatewayStatus(agentId)) {
                                    is RpcResult.Ok -> gateway = res.value
                                    is RpcResult.Err -> core.emitToast(res.message)
                                }
                                loading = false
                            }
                        },
                        enabled = !loading && !saving,
                    ) {
                        Icon(Icons.Rounded.Refresh, contentDescription = strings.refresh)
                    }
                }
            }

            if (loading && gw == null) {
                item {
                    Row(
                        modifier = Modifier
                            .fillMaxWidth()
                            .padding(vertical = 24.dp),
                        horizontalArrangement = Arrangement.Center,
                    ) {
                        CircularProgressIndicator(modifier = Modifier.size(24.dp))
                    }
                }
            } else if (gw != null) {
                if (!gw.applyError.isNullOrBlank()) {
                    item {
                        Surface(
                            shape = RoundedCornerShape(12.dp),
                            color = MeshHarborRed.copy(alpha = 0.12f),
                            modifier = Modifier.fillMaxWidth(),
                        ) {
                            Text(
                                text = gw.applyError,
                                style = MaterialTheme.typography.bodySmall,
                                color = MeshHarborRed,
                                modifier = Modifier.padding(12.dp),
                            )
                        }
                    }
                }

                // Enable switch + Gateway Mode + Route Mode + Preset
                item {
                    GroupedCard {
                        Row(
                            modifier = Modifier
                                .fillMaxWidth()
                                .heightIn(min = 44.dp),
                            verticalAlignment = Alignment.CenterVertically,
                            horizontalArrangement = Arrangement.SpaceBetween,
                        ) {
                            Text(strings.gatewayEnabledLabel, style = MaterialTheme.typography.bodyMedium, fontWeight = FontWeight.Medium)
                            Switch(
                                checked = gw.enabled,
                                enabled = !saving,
                                onCheckedChange = { enabled ->
                                    val nextMode = if (enabled && gw.gatewayMode == GatewayMode.OFF) {
                                        GatewayMode.ROUTER_MIX
                                    } else {
                                        gw.gatewayMode
                                    }
                                    applyGatewayMutation { it.copy(enabled = enabled, gatewayMode = nextMode) }
                                },
                            )
                        }

                        Spacer(Modifier.height(10.dp))
                        Text(strings.gatewayModeLabel, style = MaterialTheme.typography.labelMedium, color = MaterialTheme.colorScheme.onSurfaceVariant)
                        Spacer(Modifier.height(6.dp))
                        val modeOptions = remember(gw.supportedGatewayModes, strings) {
                            val allowed = gw.supportedGatewayModes
                                .map { GatewayMode.fromWire(it) }
                                .distinct()
                                .ifEmpty { listOf(GatewayMode.OFF, GatewayMode.PROXY, GatewayMode.TUN, GatewayMode.ROUTER_MIX) }
                            allowed.map { m -> m to gatewayModeLabel(m, strings) }
                        }
                        SegmentedControl(
                            options = modeOptions,
                            selected = gw.gatewayMode,
                            onSelected = { mode ->
                                applyGatewayMutation {
                                    it.copy(gatewayMode = mode, enabled = mode != GatewayMode.OFF)
                                }
                            },
                        )

                        Spacer(Modifier.height(12.dp))
                        Text(strings.routeModeTitle, style = MaterialTheme.typography.labelMedium, color = MaterialTheme.colorScheme.onSurfaceVariant)
                        Spacer(Modifier.height(6.dp))
                        SegmentedControl(
                            options = listOf(
                                RouteMode.RULE to strings.modeRule,
                                RouteMode.GLOBAL to strings.modeGlobal,
                                RouteMode.DIRECT to strings.modeDirect,
                            ),
                            selected = gw.routeMode,
                            onSelected = { rm -> applyGatewayMutation { it.copy(routeMode = rm) } },
                        )

                        Spacer(Modifier.height(12.dp))
                        Text(strings.templatePresetLabel, style = MaterialTheme.typography.labelMedium, color = MaterialTheme.colorScheme.onSurfaceVariant)
                        Spacer(Modifier.height(6.dp))
                        SegmentedControl(
                            options = listOf(
                                TemplatePreset.FULL to strings.presetFull,
                                TemplatePreset.ESSENTIAL to strings.presetEssential,
                                TemplatePreset.MINIMAL to strings.presetMinimal,
                            ),
                            selected = gw.templatePreset,
                            onSelected = { p -> applyGatewayMutation { it.copy(templatePreset = p) } },
                        )
                    }
                }

                // Router Template Groups
                item {
                    SectionHeader(title = strings.gatewayPolicyGroupsTitle)
                    GroupedCard {
                        val groupKeys = remember(gw.groupSelections) {
                            (FEATURED_NATIVE_TEMPLATE_GROUPS + gw.groupSelections.keys).distinct()
                        }
                        Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                            groupKeys.forEach { gName ->
                                val currentTarget = gw.groupSelections[gName] ?: when (gName) {
                                    "🧭 国内优先" -> "DIRECT"
                                    "🛡 广告拦截" -> "REJECT"
                                    else -> "🚀 节点选择"
                                }
                                Surface(
                                    shape = RoundedCornerShape(10.dp),
                                    color = MaterialTheme.colorScheme.surfaceVariant.copy(alpha = 0.45f),
                                    modifier = Modifier
                                        .fillMaxWidth()
                                        .clip(RoundedCornerShape(10.dp))
                                        .clickable(enabled = !saving) {
                                            pickingGroup = if (pickingGroup == gName) null else gName
                                        },
                                ) {
                                    Column(modifier = Modifier.padding(horizontal = 12.dp, vertical = 10.dp)) {
                                        Row(
                                            modifier = Modifier.fillMaxWidth(),
                                            verticalAlignment = Alignment.CenterVertically,
                                            horizontalArrangement = Arrangement.SpaceBetween,
                                        ) {
                                            Text(gName, style = MaterialTheme.typography.bodyMedium, fontWeight = FontWeight.Medium)
                                            Text(currentTarget, style = MaterialTheme.typography.labelMedium, color = MaterialTheme.colorScheme.primary)
                                        }
                                        if (pickingGroup == gName) {
                                            Spacer(Modifier.height(8.dp))
                                            @OptIn(ExperimentalLayoutApi::class)
                                            FlowRow(
                                                horizontalArrangement = Arrangement.spacedBy(6.dp),
                                                verticalArrangement = Arrangement.spacedBy(4.dp),
                                            ) {
                                                val options = if (gName == "🚀 节点选择") {
                                                    routerSelectableTargets.filterNot { it == "🚀 节点选择" || it == "REJECT" }
                                                } else {
                                                    routerSelectableTargets
                                                }
                                                options.forEach { target ->
                                                    FilterChip(
                                                        selected = currentTarget == target,
                                                        onClick = {
                                                            pickingGroup = null
                                                            applyGatewayMutation { prev ->
                                                                val nextMap = prev.groupSelections.toMutableMap()
                                                                nextMap[gName] = target
                                                                prev.copy(groupSelections = nextMap)
                                                            }
                                                        },
                                                        label = { Text(target, style = MaterialTheme.typography.labelSmall) },
                                                    )
                                                }
                                            }
                                        }
                                    }
                                }
                            }
                        }
                    }
                }

                // Live Gateway Latency Probe
                item {
                    Button(
                        onClick = {
                            if (!probing) {
                                probing = true
                                scope.launch {
                                    when (val res = core.probeGateway(agentId)) {
                                        is RpcResult.Ok -> probeResult = res.value
                                        is RpcResult.Err -> core.emitToast(res.message)
                                    }
                                    probing = false
                                }
                            }
                        },
                        enabled = !probing && gw.online,
                        modifier = Modifier
                            .fillMaxWidth()
                            .heightIn(min = 46.dp),
                        shape = RoundedCornerShape(12.dp),
                    ) {
                        if (probing) {
                            CircularProgressIndicator(modifier = Modifier.size(16.dp), strokeWidth = 2.dp)
                            Spacer(Modifier.width(8.dp))
                            Text(strings.gatewayProbing, fontWeight = FontWeight.SemiBold)
                        } else {
                            Icon(Icons.Rounded.Speed, contentDescription = null, modifier = Modifier.size(18.dp))
                            Spacer(Modifier.width(8.dp))
                            Text(strings.gatewayRunProbe, fontWeight = FontWeight.SemiBold)
                        }
                    }
                }

                val pr = probeResult
                if (pr != null) {
                    item {
                        GroupedCard {
                            if (!pr.error.isNullOrBlank()) {
                                Text(pr.error, style = MaterialTheme.typography.bodySmall, color = MeshHarborRed)
                            }
                            Column(verticalArrangement = Arrangement.spacedBy(6.dp)) {
                                pr.results.forEach { item ->
                                    val exitLabel = topology?.exits
                                        ?.firstOrNull { it.nodeId == item.targetId }
                                        ?.name
                                        ?: item.targetId
                                    val proto = item.transport?.let { formatVpnProtocolLabel(it) } ?: ""
                                    Row(
                                        modifier = Modifier.fillMaxWidth(),
                                        verticalAlignment = Alignment.CenterVertically,
                                        horizontalArrangement = Arrangement.SpaceBetween,
                                    ) {
                                        Column(modifier = Modifier.weight(1f)) {
                                            Text("📍 $exitLabel", style = MaterialTheme.typography.bodyMedium, fontWeight = FontWeight.Medium)
                                            if (proto.isNotBlank() || !item.error.isNullOrBlank()) {
                                                Text(
                                                    text = item.error ?: proto,
                                                    style = MaterialTheme.typography.labelSmall,
                                                    color = if (item.ok) MaterialTheme.colorScheme.onSurfaceVariant else MeshHarborRed,
                                                )
                                            }
                                        }
                                        RttPill(rttMs = item.rttMs, alive = item.ok)
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }
    }
}
