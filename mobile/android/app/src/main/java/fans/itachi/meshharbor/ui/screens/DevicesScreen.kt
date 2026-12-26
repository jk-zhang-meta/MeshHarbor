package fans.itachi.meshharbor.ui.screens

import androidx.compose.foundation.background
import androidx.compose.foundation.clickable
import androidx.compose.foundation.horizontalScroll
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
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
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.rounded.Close
import androidx.compose.material.icons.rounded.Computer
import androidx.compose.material.icons.rounded.ContentCopy
import androidx.compose.material.icons.rounded.DesktopMac
import androidx.compose.material.icons.rounded.Dns
import androidx.compose.material.icons.rounded.FilterList
import androidx.compose.material.icons.rounded.Lock
import androidx.compose.material.icons.rounded.Memory
import androidx.compose.material.icons.rounded.ModeNight
import androidx.compose.material.icons.rounded.OpenInBrowser
import androidx.compose.material.icons.rounded.PhoneAndroid
import androidx.compose.material.icons.rounded.PowerSettingsNew
import androidx.compose.material.icons.rounded.Public
import androidx.compose.material.icons.rounded.Refresh
import androidx.compose.material.icons.rounded.RestartAlt
import androidx.compose.material.icons.rounded.Router
import androidx.compose.material.icons.rounded.Search
import androidx.compose.material.icons.rounded.Share
import androidx.compose.material.icons.rounded.Terminal
import androidx.compose.material.icons.rounded.UploadFile
import androidx.compose.material.icons.rounded.Visibility
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.AssistChip
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.FilterChip
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.LinearProgressIndicator
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.ModalBottomSheet
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Surface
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
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.vector.ImageVector
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import fans.itachi.meshharbor.core.DeviceClass
import fans.itachi.meshharbor.core.DeviceFilterState
import fans.itachi.meshharbor.core.DeviceListFacets
import fans.itachi.meshharbor.core.DeviceOwnerFacet
import fans.itachi.meshharbor.core.DevicePowerAction
import fans.itachi.meshharbor.core.FleetDevice
import fans.itachi.meshharbor.core.MeshHarborCore
import fans.itachi.meshharbor.core.RpcResult
import fans.itachi.meshharbor.ui.components.GroupedCard
import fans.itachi.meshharbor.ui.components.RttPill
import fans.itachi.meshharbor.ui.components.SectionHeader
import fans.itachi.meshharbor.ui.components.StatusPill
import fans.itachi.meshharbor.ui.components.copyToClipboard
import fans.itachi.meshharbor.ui.components.openCustomTab
import fans.itachi.meshharbor.ui.i18n.LocalStrings
import fans.itachi.meshharbor.ui.theme.MeshHarborAmber
import fans.itachi.meshharbor.ui.theme.MeshHarborGreen
import fans.itachi.meshharbor.ui.theme.MeshHarborPurple
import fans.itachi.meshharbor.ui.theme.MeshHarborRed
import kotlinx.coroutines.delay
import kotlinx.coroutines.launch

@OptIn(ExperimentalLayoutApi::class)
@Composable
fun DevicesScreen(
    core: MeshHarborCore,
    onOpenScreenViewer: (agentId: String, deviceName: String, shareGrantId: String?) -> Unit,
    onOpenTerminal: (agentId: String, deviceName: String) -> Unit,
    onRequestSendFileToDevice: (FleetDevice) -> Unit,
    onOpenSharing: () -> Unit,
) {
    val strings = LocalStrings.current
    val context = LocalContext.current
    val scope = rememberCoroutineScope()

    val allDevices by core.devices.collectAsState()
    val serverFilteredDevices by core.filteredDevices.collectAsState()
    val serverOwners by core.deviceOwners.collectAsState()
    val serverFacets by core.deviceFacets.collectAsState()
    val services by core.services.collectAsState()
    val gpus by core.gpuFleet.collectAsState()
    val vpnTopology by core.vpnTopology.collectAsState()

    var searchQuery by remember { mutableStateOf("") }
    var filterState by remember { mutableStateOf(DeviceFilterState()) }
    var showMoreFiltersSheet by remember { mutableStateOf(false) }
    var selectedDevice by remember { mutableStateOf<FleetDevice?>(null) }
    var pendingPowerConfirm by remember { mutableStateOf<Pair<FleetDevice, DevicePowerAction>?>(null) }

    val availableTags = remember(allDevices) {
        allDevices.flatMap { it.tags }.map { it.trim() }.filter { it.isNotEmpty() }.distinct().sorted()
    }

    // Initial full fleet refresh.
    LaunchedEffect(Unit) {
        core.refreshFleet()
    }

    // Server-side query param sync whenever structured filter dimensions or search query change
    // (preserving unfiltered base facets/owners and fencing stale async responses).
    LaunchedEffect(filterState, searchQuery) {
        val trimmedQuery = searchQuery.trim()
        if (filterState.isEmpty && trimmedQuery.isEmpty()) {
            core.clearDeviceFilters()
            return@LaunchedEffect
        }
        if (trimmedQuery.isNotEmpty()) {
            delay(250L)
        }
        core.refreshDevices(filterState, trimmedQuery)
    }

    // Live facet counts: prefer authoritative server facets, fall back to local counts.
    val facets = remember(allDevices, serverFacets) {
        serverFacets ?: DeviceListFacets.computeLocally(allDevices)
    }

    // Distinct owner facets (Platform Admin multi-account filter): prefer server `owners`,
    // fall back to distinct `ownerUserId` / `ownerEmail` entries from loaded devices.
    val ownerFacets = remember(allDevices, serverOwners) {
        if (serverOwners.isNotEmpty()) {
            serverOwners
        } else {
            allDevices
                .filter { !it.ownerUserId.isNullOrBlank() }
                .groupBy { it.ownerUserId!! }
                .map { (uid, list) ->
                    val first = list.first()
                    DeviceOwnerFacet(
                        userId = uid,
                        email = first.ownerEmail,
                        displayName = first.ownerDisplayName,
                        username = first.ownerUsername,
                        count = list.size,
                    )
                }
                .sortedByDescending { it.count }
        }
    }
    val showAccountFilter = (vpnTopology?.isAdmin == true && ownerFacets.isNotEmpty()) ||
        ownerFacets.size > 1 ||
        filterState.ownerUserId != null

    val filteredDevices = remember(allDevices, serverFilteredDevices, filterState, searchQuery) {
        val base = if ((!filterState.isEmpty || searchQuery.isNotBlank()) && serverFilteredDevices != null) {
            serverFilteredDevices!!
        } else {
            allDevices
        }
        base
            .filter { filterState.matches(it, searchQuery) }
            .sortedWith(compareByDescending<FleetDevice> { it.online }.thenBy { it.name.lowercase() })
    }

    LazyColumn(
        modifier = Modifier
            .fillMaxSize()
            .background(MaterialTheme.colorScheme.background),
        contentPadding = PaddingValues(horizontal = 16.dp, vertical = 12.dp),
        verticalArrangement = Arrangement.spacedBy(12.dp),
    ) {
        item {
            Row(
                modifier = Modifier.fillMaxWidth(),
                verticalAlignment = Alignment.CenterVertically,
                horizontalArrangement = Arrangement.SpaceBetween,
            ) {
                Text(
                    text = strings.tabDevices,
                    style = MaterialTheme.typography.headlineMedium,
                    fontWeight = FontWeight.Bold,
                )
                Row(verticalAlignment = Alignment.CenterVertically) {
                    OutlinedButton(
                        onClick = onOpenSharing,
                        contentPadding = PaddingValues(horizontal = 10.dp, vertical = 4.dp),
                        shape = RoundedCornerShape(10.dp),
                    ) {
                        Icon(Icons.Rounded.Share, contentDescription = strings.sharingTitle, modifier = Modifier.size(16.dp))
                        Spacer(Modifier.width(4.dp))
                        Text(strings.sharingTabShares, style = MaterialTheme.typography.labelLarge)
                    }
                    IconButton(
                        onClick = {
                            scope.launch {
                                core.refreshFleet()
                                if (!filterState.isEmpty || searchQuery.isNotBlank()) {
                                    core.refreshDevices(filterState, searchQuery.trim())
                                }
                            }
                        },
                    ) {
                        Icon(Icons.Rounded.Refresh, contentDescription = strings.refresh)
                    }
                }
            }
            Spacer(Modifier.height(6.dp))
            OutlinedTextField(
                value = searchQuery,
                onValueChange = { searchQuery = it },
                placeholder = { Text(strings.searchDevices) },
                leadingIcon = { Icon(Icons.Rounded.Search, contentDescription = null) },
                trailingIcon = if (searchQuery.isNotEmpty()) {
                    {
                        IconButton(onClick = { searchQuery = "" }) {
                            Icon(Icons.Rounded.Close, contentDescription = strings.filterReset)
                        }
                    }
                } else {
                    null
                },
                modifier = Modifier.fillMaxWidth(),
                singleLine = true,
                shape = RoundedCornerShape(14.dp),
            )

            Spacer(Modifier.height(10.dp))

            // Tier 1: Horizontal scrollable common filter chip strip + "More Filters" trigger
            Row(
                modifier = Modifier
                    .fillMaxWidth()
                    .horizontalScroll(rememberScrollState()),
                horizontalArrangement = Arrangement.spacedBy(8.dp),
                verticalAlignment = Alignment.CenterVertically,
            ) {
                FilterChip(
                    selected = filterState.isEmpty,
                    onClick = { filterState = DeviceFilterState() },
                    label = {
                        Text("${strings.filterAll} (${facets.total})", style = MaterialTheme.typography.labelMedium)
                    },
                )
                FilterChip(
                    selected = filterState.presence == "online",
                    onClick = {
                        filterState = filterState.copy(
                            presence = if (filterState.presence == "online") null else "online",
                        )
                    },
                    label = {
                        Text("${strings.filterOnline} (${facets.online})", style = MaterialTheme.typography.labelMedium)
                    },
                )
                FilterChip(
                    selected = filterState.presence == "offline",
                    onClick = {
                        filterState = filterState.copy(
                            presence = if (filterState.presence == "offline") null else "offline",
                        )
                    },
                    label = {
                        Text("${strings.filterOffline} (${facets.offline})", style = MaterialTheme.typography.labelMedium)
                    },
                )
                FilterChip(
                    selected = filterState.access == "owned",
                    onClick = {
                        filterState = filterState.copy(
                            access = if (filterState.access == "owned") null else "owned",
                        )
                    },
                    label = {
                        Text("${strings.filterOwned} (${facets.owned})", style = MaterialTheme.typography.labelMedium)
                    },
                )
                FilterChip(
                    selected = filterState.access == "invited",
                    onClick = {
                        filterState = filterState.copy(
                            access = if (filterState.access == "invited") null else "invited",
                        )
                    },
                    label = {
                        Text("${strings.filterInvited} (${facets.invited})", style = MaterialTheme.typography.labelMedium)
                    },
                )
                if (facets.ephemeral > 0 || filterState.access == "ephemeral") {
                    FilterChip(
                        selected = filterState.access == "ephemeral",
                        onClick = {
                            filterState = filterState.copy(
                                access = if (filterState.access == "ephemeral") null else "ephemeral",
                            )
                        },
                        label = {
                            Text("${strings.filterEphemeral} (${facets.ephemeral})", style = MaterialTheme.typography.labelMedium)
                        },
                    )
                }

                val advCount = filterState.activeAdvancedFilterCount
                FilterChip(
                    selected = advCount > 0,
                    onClick = { showMoreFiltersSheet = true },
                    leadingIcon = {
                        Icon(
                            imageVector = Icons.Rounded.FilterList,
                            contentDescription = null,
                            modifier = Modifier.size(16.dp),
                        )
                    },
                    label = {
                        val label = if (advCount > 0) "${strings.filterMore} ($advCount)" else strings.filterMore
                        Text(label, style = MaterialTheme.typography.labelMedium)
                    },
                )

                if (!filterState.isEmpty || searchQuery.isNotBlank()) {
                    AssistChip(
                        onClick = {
                            filterState = DeviceFilterState()
                            searchQuery = ""
                        },
                        label = {
                            Text(strings.filterReset, style = MaterialTheme.typography.labelMedium)
                        },
                    )
                }
            }

            // Device Class & Custom Tags quick filter row (K-02)
            Spacer(Modifier.height(6.dp))
            Row(
                modifier = Modifier
                    .fillMaxWidth()
                    .horizontalScroll(rememberScrollState()),
                horizontalArrangement = Arrangement.spacedBy(8.dp),
                verticalAlignment = Alignment.CenterVertically,
            ) {
                val classChips = listOf(
                    DeviceClass.DESKTOP to strings.classDesktop,
                    DeviceClass.SERVER to strings.classServer,
                    DeviceClass.ROUTER to strings.classRouter,
                    DeviceClass.GPU to strings.classGpu,
                    DeviceClass.MOBILE to strings.classMobile,
                )
                classChips.forEach { (cls, label) ->
                    FilterChip(
                        selected = filterState.deviceClass == cls,
                        onClick = {
                            filterState = filterState.copy(
                                deviceClass = if (filterState.deviceClass == cls) null else cls,
                            )
                        },
                        label = { Text(label, style = MaterialTheme.typography.labelMedium) },
                    )
                }
                availableTags.forEach { tag ->
                    FilterChip(
                        selected = filterState.tag.equals(tag, ignoreCase = true),
                        onClick = {
                            filterState = filterState.copy(
                                tag = if (filterState.tag.equals(tag, ignoreCase = true)) null else tag,
                            )
                        },
                        label = { Text("#$tag", style = MaterialTheme.typography.labelMedium) },
                    )
                }
            }
        }

        // Mesh Devices Section
        item {
            SectionHeader(title = "${strings.onlineDevices} (${filteredDevices.count { it.online }}/${filteredDevices.size})")
        }

        if (filteredDevices.isEmpty()) {
            item {
                GroupedCard {
                    Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                        Text(
                            text = if (allDevices.isEmpty()) strings.noDevicesYet else strings.noMatchingDevices,
                            style = MaterialTheme.typography.bodyMedium,
                            color = MaterialTheme.colorScheme.onSurfaceVariant,
                        )
                        if (!filterState.isEmpty || searchQuery.isNotBlank()) {
                            OutlinedButton(
                                onClick = {
                                    filterState = DeviceFilterState()
                                    searchQuery = ""
                                },
                                contentPadding = PaddingValues(horizontal = 12.dp, vertical = 6.dp),
                                shape = RoundedCornerShape(10.dp),
                            ) {
                                Text(strings.filterReset, style = MaterialTheme.typography.labelLarge)
                            }
                        }
                    }
                }
            }
        } else {
            items(filteredDevices, key = { it.agentId.ifEmpty { it.name } }) { device ->
                GroupedCard(
                    modifier = Modifier
                        .clip(RoundedCornerShape(16.dp))
                        .clickable { selectedDevice = device },
                ) {
                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        verticalAlignment = Alignment.CenterVertically,
                    ) {
                        Box(
                            modifier = Modifier
                                .size(42.dp)
                                .clip(RoundedCornerShape(12.dp))
                                .background(
                                    if (device.online) {
                                        MaterialTheme.colorScheme.primaryContainer
                                    } else {
                                        MaterialTheme.colorScheme.surfaceVariant
                                    },
                                ),
                            contentAlignment = Alignment.Center,
                        ) {
                            Icon(
                                imageVector = iconForOs(device.os),
                                contentDescription = device.os,
                                tint = if (device.online) MaterialTheme.colorScheme.primary else MaterialTheme.colorScheme.onSurfaceVariant,
                                modifier = Modifier.size(22.dp),
                            )
                            Box(
                                modifier = Modifier
                                    .align(Alignment.BottomEnd)
                                    .size(10.dp)
                                    .clip(CircleShape)
                                    .background(if (device.online) MeshHarborGreen else Color.Gray),
                            )
                        }

                        Spacer(Modifier.width(12.dp))

                        Column(modifier = Modifier.weight(1f)) {
                            Row(
                                verticalAlignment = Alignment.CenterVertically,
                                horizontalArrangement = Arrangement.spacedBy(6.dp),
                            ) {
                                Text(
                                    text = device.name,
                                    style = MaterialTheme.typography.titleMedium,
                                    fontWeight = FontWeight.SemiBold,
                                    maxLines = 1,
                                    overflow = TextOverflow.Ellipsis,
                                    modifier = Modifier.weight(1f, fill = false),
                                )
                                if (device.isSelf) {
                                    StatusPill(text = strings.thisDeviceBadge, color = MaterialTheme.colorScheme.primary)
                                }
                                if (device.isExitNode) {
                                    StatusPill(text = "Exit", color = MeshHarborPurple)
                                } else if (!device.vpnRole.isNullOrBlank()) {
                                    StatusPill(text = "VPN", color = MeshHarborPurple)
                                }
                                if (device.gpuServer) {
                                    StatusPill(text = "GPU", color = MeshHarborGreen)
                                }
                                if (device.isRelay) {
                                    StatusPill(text = "Relay", color = MeshHarborAmber)
                                }
                                if (device.isInvited) {
                                    StatusPill(text = strings.filterInvited, color = MeshHarborAmber)
                                }
                                StatusPill(
                                    text = deviceClassLabel(device.deviceClass, strings),
                                    color = MaterialTheme.colorScheme.secondary,
                                )
                            }
                            if (device.tags.isNotEmpty()) {
                                Spacer(Modifier.height(4.dp))
                                FlowRow(
                                    horizontalArrangement = Arrangement.spacedBy(4.dp),
                                    verticalArrangement = Arrangement.spacedBy(4.dp),
                                ) {
                                    device.tags.take(4).forEach { tag ->
                                        StatusPill(text = "#$tag", color = MaterialTheme.colorScheme.onSurfaceVariant)
                                    }
                                }
                            }
                            Spacer(Modifier.height(2.dp))
                            Row(
                                verticalAlignment = Alignment.CenterVertically,
                                horizontalArrangement = Arrangement.spacedBy(6.dp),
                            ) {
                                if (!device.overlayIp.isNullOrBlank()) {
                                    Text(
                                        text = device.overlayIp,
                                        fontFamily = FontFamily.Monospace,
                                        style = MaterialTheme.typography.bodySmall,
                                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                                    )
                                }
                                if (device.online) {
                                    Text(
                                        text = if (device.connectionType == "direct") strings.directPath else strings.derpRelay,
                                        style = MaterialTheme.typography.labelSmall,
                                        color = if (device.connectionType == "direct") MeshHarborGreen else MeshHarborAmber,
                                    )
                                }
                            }
                            if (showAccountFilter && !device.ownerLabel.isNullOrBlank()) {
                                Text(
                                    text = device.ownerLabel!!,
                                    style = MaterialTheme.typography.labelSmall,
                                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                                    maxLines = 1,
                                    overflow = TextOverflow.Ellipsis,
                                )
                            }
                        }

                        if (device.online) {
                            RttPill(rttMs = device.rttMs, alive = true)
                        } else if (!device.isSelf) {
                            OutlinedButton(
                                onClick = {
                                    scope.launch {
                                        when (val res = core.wakeDeviceOnLan(device.agentId, device.macAddress)) {
                                            is RpcResult.Ok -> core.emitToast(
                                                res.value.message ?: if (strings.isZh) "已发送网络唤醒包到 ${device.name}" else "Wake-on-LAN sent to ${device.name}",
                                            )
                                            is RpcResult.Err -> core.emitToast(res.message)
                                        }
                                    }
                                },
                                contentPadding = PaddingValues(horizontal = 10.dp, vertical = 4.dp),
                                shape = RoundedCornerShape(10.dp),
                            ) {
                                Icon(Icons.Rounded.PowerSettingsNew, contentDescription = strings.actionWakeOnLan, modifier = Modifier.size(15.dp))
                                Spacer(Modifier.width(4.dp))
                                Text("WoL", style = MaterialTheme.typography.labelMedium)
                            }
                        }
                        if (!device.overlayIp.isNullOrBlank()) {
                            IconButton(
                                onClick = {
                                    copyToClipboard(
                                        context,
                                        core,
                                        "MeshIP",
                                        device.overlayIp,
                                        "${strings.copied}: ${device.overlayIp}",
                                    )
                                },
                            ) {
                                Icon(Icons.Rounded.ContentCopy, contentDescription = strings.actionCopyMeshIp, modifier = Modifier.size(18.dp))
                            }
                        }
                    }
                }
            }
        }

        // Exposed Services (`mh expose`)
        if (services.isNotEmpty()) {
            item {
                SectionHeader(title = strings.exposedServices)
            }
            items(services, key = { it.id }) { svc ->
                GroupedCard {
                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        verticalAlignment = Alignment.CenterVertically,
                    ) {
                        Box(
                            modifier = Modifier
                                .size(38.dp)
                                .clip(RoundedCornerShape(10.dp))
                                .background(MaterialTheme.colorScheme.secondaryContainer),
                            contentAlignment = Alignment.Center,
                        ) {
                            Icon(Icons.Rounded.Dns, contentDescription = null, tint = MaterialTheme.colorScheme.secondary, modifier = Modifier.size(20.dp))
                        }
                        Spacer(Modifier.width(12.dp))
                        Column(modifier = Modifier.weight(1f)) {
                            Text(svc.name, style = MaterialTheme.typography.titleMedium, fontWeight = FontWeight.SemiBold)
                            Text(
                                text = "${svc.targetDevice} · ${svc.url}",
                                style = MaterialTheme.typography.bodySmall,
                                color = MaterialTheme.colorScheme.onSurfaceVariant,
                                maxLines = 1,
                                overflow = TextOverflow.Ellipsis,
                            )
                        }
                        OutlinedButton(
                            onClick = { if (svc.url.isNotBlank()) openCustomTab(context, svc.url) },
                            contentPadding = PaddingValues(horizontal = 12.dp, vertical = 6.dp),
                            shape = RoundedCornerShape(10.dp),
                        ) {
                            Icon(Icons.Rounded.OpenInBrowser, contentDescription = null, modifier = Modifier.size(16.dp))
                            Spacer(Modifier.width(4.dp))
                            Text(strings.openInBrowser, style = MaterialTheme.typography.labelLarge)
                        }
                    }
                }
            }
        }

        // GPU Fleet Telemetry
        if (gpus.isNotEmpty()) {
            item {
                SectionHeader(title = strings.gpuTelemetry)
            }
            items(gpus, key = { "${it.agentId}-${it.gpuName}" }) { gpu ->
                GroupedCard {
                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        verticalAlignment = Alignment.CenterVertically,
                        horizontalArrangement = Arrangement.SpaceBetween,
                    ) {
                        Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                            Icon(Icons.Rounded.Memory, contentDescription = null, tint = MaterialTheme.colorScheme.primary)
                            Column {
                                Text(gpu.gpuName, style = MaterialTheme.typography.titleMedium, fontWeight = FontWeight.SemiBold)
                                Text(gpu.deviceName, style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
                            }
                        }
                        gpu.temperatureC?.let { temp ->
                            StatusPill(
                                text = "${temp}°C",
                                color = when {
                                    temp >= 82 -> MeshHarborRed
                                    temp >= 68 -> MeshHarborAmber
                                    else -> MeshHarborGreen
                                },
                            )
                        }
                    }
                    Spacer(Modifier.height(10.dp))
                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        horizontalArrangement = Arrangement.SpaceBetween,
                    ) {
                        Text("GPU ${gpu.utilizationPct}%", style = MaterialTheme.typography.labelSmall)
                        val usedGb = gpu.memoryUsedMb / 1024.0
                        val totalGb = (gpu.memoryTotalMb.coerceAtLeast(1L)) / 1024.0
                        Text(
                            text = String.format("VRAM %.1f / %.1f GB", usedGb, totalGb),
                            style = MaterialTheme.typography.labelSmall,
                            color = MaterialTheme.colorScheme.onSurfaceVariant,
                        )
                    }
                    Spacer(Modifier.height(6.dp))
                    LinearProgressIndicator(
                        progress = { (gpu.utilizationPct / 100f).coerceIn(0f, 1f) },
                        modifier = Modifier
                            .fillMaxWidth()
                            .height(6.dp)
                            .clip(RoundedCornerShape(999.dp)),
                    )
                }
            }
        }
    }

    // Tier 2: Compact "More Filters" ModalBottomSheet (OS, Role, Account Filter)
    if (showMoreFiltersSheet) {
        val sheetState = rememberModalBottomSheetState(skipPartiallyExpanded = true)
        ModalBottomSheet(
            onDismissRequest = { showMoreFiltersSheet = false },
            sheetState = sheetState,
        ) {
            Column(
                modifier = Modifier
                    .fillMaxWidth()
                    .padding(horizontal = 20.dp)
                    .padding(bottom = 28.dp),
                verticalArrangement = Arrangement.spacedBy(14.dp),
            ) {
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    verticalAlignment = Alignment.CenterVertically,
                    horizontalArrangement = Arrangement.SpaceBetween,
                ) {
                    Text(
                        text = strings.filterSheetTitle,
                        style = MaterialTheme.typography.titleLarge,
                        fontWeight = FontWeight.Bold,
                    )
                    if (!filterState.isEmpty) {
                        TextButton(onClick = { filterState = DeviceFilterState() }) {
                            Text(strings.filterReset)
                        }
                    }
                }

                // Device Class Dimension (K-02)
                Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                    Text(
                        text = strings.filterDeviceClassLabel,
                        style = MaterialTheme.typography.labelLarge,
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                    )
                    val classOptions = listOf(
                        null to strings.filterAll,
                        DeviceClass.DESKTOP to strings.classDesktop,
                        DeviceClass.SERVER to strings.classServer,
                        DeviceClass.ROUTER to strings.classRouter,
                        DeviceClass.GPU to strings.classGpu,
                        DeviceClass.MOBILE to strings.classMobile,
                    )
                    FlowRow(
                        horizontalArrangement = Arrangement.spacedBy(8.dp),
                        verticalArrangement = Arrangement.spacedBy(6.dp),
                    ) {
                        classOptions.forEach { (cls, label) ->
                            FilterChip(
                                selected = filterState.deviceClass == cls,
                                onClick = { filterState = filterState.copy(deviceClass = cls) },
                                label = { Text(label, style = MaterialTheme.typography.labelMedium) },
                            )
                        }
                    }
                }

                // Custom Tags Dimension (K-02)
                if (availableTags.isNotEmpty()) {
                    Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                        Text(
                            text = strings.filterTagLabel,
                            style = MaterialTheme.typography.labelLarge,
                            color = MaterialTheme.colorScheme.onSurfaceVariant,
                        )
                        FlowRow(
                            horizontalArrangement = Arrangement.spacedBy(8.dp),
                            verticalArrangement = Arrangement.spacedBy(6.dp),
                        ) {
                            FilterChip(
                                selected = filterState.tag == null,
                                onClick = { filterState = filterState.copy(tag = null) },
                                label = { Text(strings.filterAll, style = MaterialTheme.typography.labelMedium) },
                            )
                            availableTags.forEach { tag ->
                                FilterChip(
                                    selected = filterState.tag.equals(tag, ignoreCase = true),
                                    onClick = {
                                        filterState = filterState.copy(
                                            tag = if (filterState.tag.equals(tag, ignoreCase = true)) null else tag,
                                        )
                                    },
                                    label = { Text("#$tag", style = MaterialTheme.typography.labelMedium) },
                                )
                            }
                        }
                    }
                }

                // OS Dimension
                Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                    Text(
                        text = strings.filterOsLabel,
                        style = MaterialTheme.typography.labelLarge,
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                    )
                    val osOptions = listOf(
                        null to strings.filterAll,
                        "linux" to "Linux",
                        "windows" to "Windows",
                        "macos" to "macOS",
                        "android" to "Android",
                        "ios" to "iOS",
                    )
                    FlowRow(
                        horizontalArrangement = Arrangement.spacedBy(8.dp),
                        verticalArrangement = Arrangement.spacedBy(6.dp),
                    ) {
                        osOptions.forEach { (key, label) ->
                            val count = if (key == null) facets.total else (facets.osCounts[key] ?: 0)
                            FilterChip(
                                selected = filterState.os == key,
                                onClick = { filterState = filterState.copy(os = key) },
                                label = {
                                    Text(
                                        text = if (key == null || count > 0) "$label ($count)" else label,
                                        style = MaterialTheme.typography.labelMedium,
                                    )
                                },
                            )
                        }
                    }
                }

                // Role Dimension
                Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                    Text(
                        text = strings.filterRoleLabel,
                        style = MaterialTheme.typography.labelLarge,
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                    )
                    val roleOptions = listOf(
                        Triple(null, strings.filterAll, facets.total),
                        Triple("vpn", "VPN", facets.vpnNodes),
                        Triple("gpu", "GPU", facets.gpuServers),
                        Triple("relay", "Relay", facets.relayNodes),
                    )
                    FlowRow(
                        horizontalArrangement = Arrangement.spacedBy(8.dp),
                        verticalArrangement = Arrangement.spacedBy(6.dp),
                    ) {
                        roleOptions.forEach { (key, label, count) ->
                            FilterChip(
                                selected = filterState.role == key,
                                onClick = { filterState = filterState.copy(role = key) },
                                label = {
                                    Text(
                                        text = "$label ($count)",
                                        style = MaterialTheme.typography.labelMedium,
                                    )
                                },
                            )
                        }
                    }
                }

                // Account Filter (Platform Admins / multi-owner fleets)
                if (showAccountFilter) {
                    Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                        Text(
                            text = strings.filterAccountLabel,
                            style = MaterialTheme.typography.labelLarge,
                            color = MaterialTheme.colorScheme.onSurfaceVariant,
                        )
                        FlowRow(
                            horizontalArrangement = Arrangement.spacedBy(8.dp),
                            verticalArrangement = Arrangement.spacedBy(6.dp),
                        ) {
                            val totalOwnersCount = ownerFacets.sumOf { it.count }.takeIf { it > 0 } ?: facets.total
                            FilterChip(
                                selected = filterState.ownerUserId == null,
                                onClick = { filterState = filterState.copy(ownerUserId = null) },
                                label = {
                                    Text(
                                        text = "${strings.filterAllAccounts} ($totalOwnersCount)",
                                        style = MaterialTheme.typography.labelMedium,
                                    )
                                },
                            )
                            ownerFacets.forEach { owner ->
                                FilterChip(
                                    selected = filterState.ownerUserId == owner.userId,
                                    onClick = {
                                        filterState = filterState.copy(
                                            ownerUserId = if (filterState.ownerUserId == owner.userId) null else owner.userId,
                                        )
                                    },
                                    label = {
                                        Text(
                                            text = "${owner.label} (${owner.count})",
                                            style = MaterialTheme.typography.labelMedium,
                                            maxLines = 1,
                                            overflow = TextOverflow.Ellipsis,
                                        )
                                    },
                                )
                            }
                        }
                    }
                }

                Button(
                    onClick = { showMoreFiltersSheet = false },
                    modifier = Modifier
                        .fillMaxWidth()
                        .heightIn(min = 48.dp),
                    shape = RoundedCornerShape(12.dp),
                ) {
                    Text(strings.filterDone, fontWeight = FontWeight.SemiBold)
                }
            }
        }
    }

    // Device Action Bottom Sheet
    val device = selectedDevice
    if (device != null) {
        val sheetState = rememberModalBottomSheetState(skipPartiallyExpanded = true)
        ModalBottomSheet(
            onDismissRequest = { selectedDevice = null },
            sheetState = sheetState,
        ) {
            Column(
                modifier = Modifier
                    .fillMaxWidth()
                    .padding(horizontal = 20.dp)
                    .padding(bottom = 28.dp),
                verticalArrangement = Arrangement.spacedBy(8.dp),
            ) {
                Row(
                    verticalAlignment = Alignment.CenterVertically,
                    horizontalArrangement = Arrangement.spacedBy(8.dp),
                ) {
                    Text(device.name, style = MaterialTheme.typography.titleLarge, fontWeight = FontWeight.Bold)
                    if (device.isSelf) {
                        StatusPill(text = strings.thisDeviceBadge, color = MaterialTheme.colorScheme.primary)
                    }
                }
                Text(
                    text = listOfNotNull(
                        device.os.uppercase(),
                        device.overlayIp,
                        device.rttMs?.let { "${it}ms" },
                        device.ownerLabel?.takeIf { showAccountFilter },
                    ).joinToString(" · "),
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                )
                Spacer(Modifier.height(6.dp))
                HorizontalDivider(color = MaterialTheme.colorScheme.outlineVariant)
                Spacer(Modifier.height(4.dp))

                if (!device.isSelf) {
                    if (!device.online) {
                        DeviceActionRow(
                            icon = Icons.Rounded.PowerSettingsNew,
                            title = strings.actionWakeOnLan,
                            subtitle = device.macAddress ?: strings.actionWakeOnLanDesc,
                            tint = MeshHarborGreen,
                            enabled = true,
                            onClick = {
                                scope.launch {
                                    when (val res = core.wakeDeviceOnLan(device.agentId, device.macAddress)) {
                                        is RpcResult.Ok -> core.emitToast(
                                            res.value.message ?: if (strings.isZh) "已发送网络唤醒包" else "Wake-on-LAN packet sent",
                                        )
                                        is RpcResult.Err -> core.emitToast(res.message)
                                    }
                                }
                                selectedDevice = null
                            },
                        )
                    }
                    DeviceActionRow(
                        icon = Icons.Rounded.Visibility,
                        title = strings.actionViewScreen,
                        subtitle = strings.actionViewScreenDesc,
                        tint = MaterialTheme.colorScheme.primary,
                        enabled = device.online,
                        onClick = {
                            selectedDevice = null
                            onOpenScreenViewer(device.agentId, device.name, device.shareGrantId)
                        },
                    )
                    DeviceActionRow(
                        icon = Icons.Rounded.Terminal,
                        title = strings.actionSshTerminal,
                        subtitle = "russh · ${device.overlayIp ?: device.agentId}",
                        tint = MeshHarborGreen,
                        enabled = device.online,
                        onClick = {
                            selectedDevice = null
                            onOpenTerminal(device.agentId, device.name)
                        },
                    )
                    DeviceActionRow(
                        icon = Icons.Rounded.UploadFile,
                        title = strings.actionSendFile,
                        subtitle = "SFTP direct transfer",
                        tint = MeshHarborAmber,
                        enabled = device.online,
                        onClick = {
                            selectedDevice = null
                            onRequestSendFileToDevice(device)
                        },
                    )
                }
                if (device.isExitNode && !device.isSelf) {
                    DeviceActionRow(
                        icon = Icons.Rounded.Public,
                        title = strings.actionSetExitNode,
                        subtitle = device.overlayIp ?: "",
                        tint = MeshHarborPurple,
                        enabled = device.online,
                        onClick = {
                            scope.launch {
                                val matchedSmartExit = if (!core.hasActiveExternalSubscription) {
                                    vpnTopology?.exits?.firstOrNull {
                                        it.agentId == device.agentId || it.nodeId == device.agentId || it.name == device.name
                                    }
                                } else {
                                    null
                                }
                                val res = if (matchedSmartExit != null) {
                                    core.selectTemplateGroup(
                                        group = "🚀 节点选择",
                                        member = matchedSmartExit.displayName,
                                        activateGroup = true,
                                    )
                                } else {
                                    core.selectGroupMemberLocal(
                                        group = "MeshHarbor Exit",
                                        member = device.name,
                                        activateGroup = true,
                                    )
                                }
                                when (res) {
                                    is RpcResult.Ok -> core.emitToast("${strings.actionSetExitNode}: ${device.name}")
                                    is RpcResult.Err -> core.emitToast(res.message)
                                }
                            }
                            selectedDevice = null
                        },
                    )
                }
                if (device.online && device.isOwned && !device.isSelf) {
                    Spacer(Modifier.height(4.dp))
                    Text(
                        text = strings.actionPowerControlTitle,
                        style = MaterialTheme.typography.labelLarge,
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                    )
                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        horizontalArrangement = Arrangement.spacedBy(8.dp),
                    ) {
                        OutlinedButton(
                            onClick = {
                                selectedDevice = null
                                pendingPowerConfirm = device to DevicePowerAction.LOCK
                            },
                            modifier = Modifier.weight(1f),
                            shape = RoundedCornerShape(12.dp),
                        ) {
                            Icon(Icons.Rounded.Lock, contentDescription = null, modifier = Modifier.size(16.dp))
                            Spacer(Modifier.width(4.dp))
                            Text(strings.powerLock, maxLines = 1)
                        }
                        OutlinedButton(
                            onClick = {
                                selectedDevice = null
                                pendingPowerConfirm = device to DevicePowerAction.SLEEP
                            },
                            modifier = Modifier.weight(1f),
                            shape = RoundedCornerShape(12.dp),
                        ) {
                            Icon(Icons.Rounded.ModeNight, contentDescription = null, modifier = Modifier.size(16.dp))
                            Spacer(Modifier.width(4.dp))
                            Text(strings.powerSleep, maxLines = 1)
                        }
                        OutlinedButton(
                            onClick = {
                                selectedDevice = null
                                pendingPowerConfirm = device to DevicePowerAction.REBOOT
                            },
                            modifier = Modifier.weight(1f),
                            colors = ButtonDefaults.outlinedButtonColors(contentColor = MeshHarborRed),
                            shape = RoundedCornerShape(12.dp),
                        ) {
                            Icon(Icons.Rounded.RestartAlt, contentDescription = null, modifier = Modifier.size(16.dp))
                            Spacer(Modifier.width(4.dp))
                            Text(strings.powerReboot, maxLines = 1)
                        }
                    }
                }
                if (!device.overlayIp.isNullOrBlank()) {
                    DeviceActionRow(
                        icon = Icons.Rounded.ContentCopy,
                        title = strings.actionCopyMeshIp,
                        subtitle = device.overlayIp,
                        tint = MaterialTheme.colorScheme.onSurfaceVariant,
                        enabled = true,
                        onClick = {
                            copyToClipboard(context, core, "MeshIP", device.overlayIp, "${strings.copied}: ${device.overlayIp}")
                            selectedDevice = null
                        },
                    )
                }
            }
        }
    }

    // Mandatory Safe Power Confirmation Dialog (K-02 / M16)
    val powerReq = pendingPowerConfirm
    if (powerReq != null) {
        val (targetDev, action) = powerReq
        val actionLabel = when (action) {
            DevicePowerAction.LOCK -> strings.powerLock
            DevicePowerAction.SLEEP -> strings.powerSleep
            DevicePowerAction.REBOOT -> strings.powerReboot
        }
        AlertDialog(
            onDismissRequest = { pendingPowerConfirm = null },
            title = { Text(strings.powerConfirmTitle) },
            text = {
                Text(
                    if (strings.isZh) {
                        "确认对在线设备「${targetDev.name}」执行「$actionLabel」操作？"
                    } else {
                        "Are you sure you want to $actionLabel \"${targetDev.name}\"?"
                    },
                )
            },
            confirmButton = {
                TextButton(
                    onClick = {
                        pendingPowerConfirm = null
                        scope.launch {
                            when (val res = core.controlDevicePower(targetDev.agentId, action, confirm = true)) {
                                is RpcResult.Ok -> core.emitToast(
                                    res.value.message ?: if (strings.isZh) "已向 ${targetDev.name} 发送 $actionLabel 指令" else "Sent $actionLabel to ${targetDev.name}",
                                )
                                is RpcResult.Err -> core.emitToast(res.message)
                            }
                        }
                    },
                ) {
                    Text(
                        strings.powerConfirmAction,
                        color = if (action == DevicePowerAction.REBOOT) MeshHarborRed else MaterialTheme.colorScheme.primary,
                    )
                }
            },
            dismissButton = {
                TextButton(onClick = { pendingPowerConfirm = null }) {
                    Text(strings.cancel)
                }
            },
        )
    }
}

@Composable
private fun DeviceActionRow(
    icon: ImageVector,
    title: String,
    subtitle: String,
    tint: Color,
    enabled: Boolean,
    onClick: () -> Unit,
) {
    Surface(
        shape = RoundedCornerShape(14.dp),
        color = MaterialTheme.colorScheme.surfaceVariant.copy(alpha = if (enabled) 0.55f else 0.25f),
        modifier = Modifier
            .fillMaxWidth()
            .heightIn(min = 56.dp)
            .clip(RoundedCornerShape(14.dp))
            .clickable(enabled = enabled, onClick = onClick),
    ) {
        Row(
            modifier = Modifier
                .fillMaxWidth()
                .padding(horizontal = 14.dp, vertical = 12.dp),
            verticalAlignment = Alignment.CenterVertically,
        ) {
            Box(
                modifier = Modifier
                    .size(36.dp)
                    .clip(RoundedCornerShape(10.dp))
                    .background(tint.copy(alpha = 0.14f)),
                contentAlignment = Alignment.Center,
            ) {
                Icon(icon, contentDescription = null, tint = tint, modifier = Modifier.size(20.dp))
            }
            Spacer(Modifier.width(12.dp))
            Column(modifier = Modifier.weight(1f)) {
                Text(title, style = MaterialTheme.typography.bodyLarge, fontWeight = FontWeight.SemiBold)
                if (subtitle.isNotBlank()) {
                    Text(
                        text = subtitle,
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                        maxLines = 1,
                        overflow = TextOverflow.Ellipsis,
                    )
                }
            }
        }
    }
}

private fun deviceClassLabel(cls: DeviceClass, strings: fans.itachi.meshharbor.ui.i18n.AppStrings): String = when (cls) {
    DeviceClass.DESKTOP -> strings.classDesktop
    DeviceClass.SERVER -> strings.classServer
    DeviceClass.ROUTER -> strings.classRouter
    DeviceClass.GPU -> strings.classGpu
    DeviceClass.MOBILE -> strings.classMobile
}

private fun iconForOs(os: String): ImageVector = when (os.lowercase()) {
    "android", "ios" -> Icons.Rounded.PhoneAndroid
    "macos", "darwin" -> Icons.Rounded.DesktopMac
    else -> Icons.Rounded.Computer
}
