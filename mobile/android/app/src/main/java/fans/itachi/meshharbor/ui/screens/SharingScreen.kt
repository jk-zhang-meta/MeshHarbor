package fans.itachi.meshharbor.ui.screens

import androidx.compose.foundation.background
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
import androidx.compose.material.icons.automirrored.rounded.ArrowBack
import androidx.compose.material.icons.rounded.Add
import androidx.compose.material.icons.rounded.ContentCopy
import androidx.compose.material.icons.rounded.DeleteOutline
import androidx.compose.material.icons.rounded.Link
import androidx.compose.material.icons.rounded.Refresh
import androidx.compose.material.icons.rounded.Visibility
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.FilterChip
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.ModalBottomSheet
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Switch
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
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
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import fans.itachi.meshharbor.core.DeviceShareGrant
import fans.itachi.meshharbor.core.MeshHarborCore
import fans.itachi.meshharbor.core.RpcResult
import fans.itachi.meshharbor.core.SharePermissions
import fans.itachi.meshharbor.core.TemporaryInviteRecord
import fans.itachi.meshharbor.ui.components.GroupedCard
import fans.itachi.meshharbor.ui.components.SectionHeader
import fans.itachi.meshharbor.ui.components.SegmentedControl
import fans.itachi.meshharbor.ui.components.StatusPill
import fans.itachi.meshharbor.ui.components.copyToClipboard
import fans.itachi.meshharbor.ui.i18n.LocalStrings
import fans.itachi.meshharbor.ui.theme.MeshHarborGreen
import fans.itachi.meshharbor.ui.theme.MeshHarborRed
import kotlinx.coroutines.launch
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale

private enum class SharingTab {
    SHARES,
    INVITES,
}

/**
 * Standalone Sharing & Invitations screen (K-02 / M3), keeping the Devices screen strictly pure:
 * - Tab 1: Shared with Me / Shared by Me with fine-grained permissions, direct View Screen
 *   carrying `share_grant_id`, and Revoke.
 * - Tab 2: Temporary Invitations with Create, Copy Code/Link, and Revoke.
 */
@OptIn(ExperimentalLayoutApi::class)
@Composable
fun SharingScreen(
    core: MeshHarborCore,
    onClose: () -> Unit,
    onOpenSharedViewer: (agentId: String, deviceName: String, shareGrantId: String) -> Unit,
) {
    val strings = LocalStrings.current
    val context = LocalContext.current
    val scope = rememberCoroutineScope()

    val shares by core.sharesList.collectAsState()
    val invites by core.temporaryInvites.collectAsState()
    val devices by core.devices.collectAsState()
    val ownedDevices = remember(devices) { devices.filter { it.isOwned && !it.isSelf } }

    var activeTab by remember { mutableStateOf(SharingTab.SHARES) }
    var showCreateShareSheet by remember { mutableStateOf(false) }
    var showCreateInviteSheet by remember { mutableStateOf(false) }
    var pendingRevokeShare by remember { mutableStateOf<DeviceShareGrant?>(null) }
    var pendingRevokeInvite by remember { mutableStateOf<TemporaryInviteRecord?>(null) }

    LaunchedEffect(Unit) {
        core.refreshShares()
        core.refreshTemporaryInvites()
        if (devices.isEmpty()) {
            core.refreshFleet()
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
            ) {
                IconButton(onClick = onClose) {
                    Icon(Icons.AutoMirrored.Rounded.ArrowBack, contentDescription = strings.close)
                }
                Text(
                    text = strings.sharingTitle,
                    style = MaterialTheme.typography.headlineSmall,
                    fontWeight = FontWeight.Bold,
                    modifier = Modifier.weight(1f),
                    maxLines = 1,
                    overflow = TextOverflow.Ellipsis,
                )
                IconButton(
                    onClick = {
                        scope.launch {
                            core.refreshShares()
                            core.refreshTemporaryInvites()
                        }
                    },
                ) {
                    Icon(Icons.Rounded.Refresh, contentDescription = strings.refresh)
                }
            }

            SegmentedControl(
                options = listOf(
                    SharingTab.SHARES to strings.sharingTabShares,
                    SharingTab.INVITES to strings.sharingTabInvites,
                ),
                selected = activeTab,
                onSelected = { activeTab = it },
            )
        }

        when (activeTab) {
            SharingTab.SHARES -> {
                LazyColumn(
                    modifier = Modifier.fillMaxSize(),
                    contentPadding = PaddingValues(horizontal = 16.dp, vertical = 6.dp),
                    verticalArrangement = Arrangement.spacedBy(12.dp),
                ) {
                    item {
                        Button(
                            onClick = { showCreateShareSheet = true },
                            enabled = ownedDevices.isNotEmpty(),
                            modifier = Modifier
                                .fillMaxWidth()
                                .heightIn(min = 46.dp),
                            shape = RoundedCornerShape(12.dp),
                        ) {
                            Icon(Icons.Rounded.Add, contentDescription = null, modifier = Modifier.size(18.dp))
                            Spacer(Modifier.width(6.dp))
                            Text(strings.createShare, fontWeight = FontWeight.SemiBold)
                        }
                    }

                    // Shared with Me
                    item {
                        SectionHeader(title = "${strings.sharedWithMeTitle} (${shares.sharedWithMe.size})")
                    }
                    if (shares.sharedWithMe.isEmpty()) {
                        item {
                            GroupedCard {
                                Text(
                                    text = strings.noSharedWithMe,
                                    style = MaterialTheme.typography.bodyMedium,
                                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                                )
                            }
                        }
                    } else {
                        items(shares.sharedWithMe, key = { "with-${it.shareId}" }) { grant ->
                            GroupedCard {
                                Row(
                                    modifier = Modifier.fillMaxWidth(),
                                    verticalAlignment = Alignment.CenterVertically,
                                    horizontalArrangement = Arrangement.SpaceBetween,
                                ) {
                                    Column(modifier = Modifier.weight(1f)) {
                                        Text(
                                            text = grant.deviceName,
                                            style = MaterialTheme.typography.titleMedium,
                                            fontWeight = FontWeight.SemiBold,
                                            maxLines = 1,
                                            overflow = TextOverflow.Ellipsis,
                                        )
                                        Text(
                                            text = listOfNotNull(
                                                grant.ownerEmail,
                                                grant.expiresAtMs?.let { formatExpiryShort(it, strings.isZh) },
                                            ).joinToString(" · "),
                                            style = MaterialTheme.typography.bodySmall,
                                            color = MaterialTheme.colorScheme.onSurfaceVariant,
                                        )
                                    }
                                    StatusPill(
                                        text = if (grant.deviceOnline) strings.filterOnline else strings.filterOffline,
                                        color = if (grant.deviceOnline) MeshHarborGreen else MaterialTheme.colorScheme.onSurfaceVariant,
                                    )
                                }
                                Spacer(Modifier.height(8.dp))
                                FlowRow(
                                    horizontalArrangement = Arrangement.spacedBy(6.dp),
                                    verticalArrangement = Arrangement.spacedBy(4.dp),
                                ) {
                                    grant.permissions.activeLabels(strings.isZh).forEach { permLabel ->
                                        StatusPill(text = permLabel, color = MaterialTheme.colorScheme.primary)
                                    }
                                }
                                if (grant.permissions.view) {
                                    Spacer(Modifier.height(10.dp))
                                    OutlinedButton(
                                        onClick = {
                                            onOpenSharedViewer(grant.agentId, grant.deviceName, grant.shareId)
                                        },
                                        enabled = grant.deviceOnline,
                                        shape = RoundedCornerShape(10.dp),
                                    ) {
                                        Icon(Icons.Rounded.Visibility, contentDescription = null, modifier = Modifier.size(16.dp))
                                        Spacer(Modifier.width(6.dp))
                                        Text(strings.actionViewScreen)
                                    }
                                }
                            }
                        }
                    }

                    // Shared by Me
                    item {
                        SectionHeader(title = "${strings.sharedByMeTitle} (${shares.sharedByMe.size})")
                    }
                    if (shares.sharedByMe.isEmpty()) {
                        item {
                            GroupedCard {
                                Text(
                                    text = strings.noSharedByMe,
                                    style = MaterialTheme.typography.bodyMedium,
                                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                                )
                            }
                        }
                    } else {
                        items(shares.sharedByMe, key = { "by-${it.shareId}" }) { grant ->
                            GroupedCard {
                                Row(
                                    modifier = Modifier.fillMaxWidth(),
                                    verticalAlignment = Alignment.CenterVertically,
                                    horizontalArrangement = Arrangement.SpaceBetween,
                                ) {
                                    Column(modifier = Modifier.weight(1f)) {
                                        Text(
                                            text = grant.deviceName,
                                            style = MaterialTheme.typography.titleMedium,
                                            fontWeight = FontWeight.SemiBold,
                                        )
                                        Text(
                                            text = listOfNotNull(
                                                grant.targetEmail,
                                                grant.expiresAtMs?.let { formatExpiryShort(it, strings.isZh) },
                                            ).joinToString(" · "),
                                            style = MaterialTheme.typography.bodySmall,
                                            color = MaterialTheme.colorScheme.onSurfaceVariant,
                                        )
                                    }
                                    OutlinedButton(
                                        onClick = { pendingRevokeShare = grant },
                                        colors = ButtonDefaults.outlinedButtonColors(contentColor = MeshHarborRed),
                                        contentPadding = PaddingValues(horizontal = 10.dp, vertical = 4.dp),
                                        shape = RoundedCornerShape(10.dp),
                                    ) {
                                        Icon(Icons.Rounded.DeleteOutline, contentDescription = null, modifier = Modifier.size(16.dp))
                                        Spacer(Modifier.width(4.dp))
                                        Text(strings.revoke, style = MaterialTheme.typography.labelLarge)
                                    }
                                }
                                Spacer(Modifier.height(8.dp))
                                FlowRow(
                                    horizontalArrangement = Arrangement.spacedBy(6.dp),
                                    verticalArrangement = Arrangement.spacedBy(4.dp),
                                ) {
                                    grant.permissions.activeLabels(strings.isZh).forEach { permLabel ->
                                        StatusPill(text = permLabel, color = MaterialTheme.colorScheme.primary)
                                    }
                                }
                            }
                        }
                    }
                }
            }

            SharingTab.INVITES -> {
                LazyColumn(
                    modifier = Modifier.fillMaxSize(),
                    contentPadding = PaddingValues(horizontal = 16.dp, vertical = 6.dp),
                    verticalArrangement = Arrangement.spacedBy(12.dp),
                ) {
                    item {
                        Button(
                            onClick = { showCreateInviteSheet = true },
                            enabled = ownedDevices.isNotEmpty(),
                            modifier = Modifier
                                .fillMaxWidth()
                                .heightIn(min = 46.dp),
                            shape = RoundedCornerShape(12.dp),
                        ) {
                            Icon(Icons.Rounded.Link, contentDescription = null, modifier = Modifier.size(18.dp))
                            Spacer(Modifier.width(6.dp))
                            Text(strings.createInvite, fontWeight = FontWeight.SemiBold)
                        }
                    }

                    if (invites.isEmpty()) {
                        item {
                            GroupedCard {
                                Text(
                                    text = strings.noInvitesYet,
                                    style = MaterialTheme.typography.bodyMedium,
                                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                                )
                            }
                        }
                    } else {
                        items(invites, key = { it.inviteId.ifEmpty { it.code } }) { inv ->
                            GroupedCard {
                                Row(
                                    modifier = Modifier.fillMaxWidth(),
                                    verticalAlignment = Alignment.CenterVertically,
                                    horizontalArrangement = Arrangement.SpaceBetween,
                                ) {
                                    Column(modifier = Modifier.weight(1f)) {
                                        Text(
                                            text = inv.deviceName ?: inv.agentId ?: inv.inviteId,
                                            style = MaterialTheme.typography.titleMedium,
                                            fontWeight = FontWeight.SemiBold,
                                        )
                                        Text(
                                            text = inv.code,
                                            fontFamily = FontFamily.Monospace,
                                            style = MaterialTheme.typography.titleSmall,
                                            color = MaterialTheme.colorScheme.primary,
                                            fontWeight = FontWeight.Bold,
                                        )
                                        inv.expiresAtMs?.let { exp ->
                                            Text(
                                                text = formatExpiryShort(exp, strings.isZh),
                                                style = MaterialTheme.typography.labelSmall,
                                                color = MaterialTheme.colorScheme.onSurfaceVariant,
                                            )
                                        }
                                    }
                                    OutlinedButton(
                                        onClick = { pendingRevokeInvite = inv },
                                        colors = ButtonDefaults.outlinedButtonColors(contentColor = MeshHarborRed),
                                        contentPadding = PaddingValues(horizontal = 10.dp, vertical = 4.dp),
                                        shape = RoundedCornerShape(10.dp),
                                    ) {
                                        Text(strings.revoke, style = MaterialTheme.typography.labelLarge)
                                    }
                                }
                                Spacer(Modifier.height(8.dp))
                                FlowRow(
                                    horizontalArrangement = Arrangement.spacedBy(6.dp),
                                    verticalArrangement = Arrangement.spacedBy(4.dp),
                                ) {
                                    inv.permissions.activeLabels(strings.isZh).forEach { permLabel ->
                                        StatusPill(text = permLabel, color = MaterialTheme.colorScheme.primary)
                                    }
                                }
                                Spacer(Modifier.height(10.dp))
                                Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                                    if (!inv.link.isNullOrBlank()) {
                                        OutlinedButton(
                                            onClick = {
                                                copyToClipboard(context, core, "InviteLink", inv.link, "${strings.copied}: ${inv.link}")
                                            },
                                            shape = RoundedCornerShape(10.dp),
                                        ) {
                                            Icon(Icons.Rounded.ContentCopy, contentDescription = null, modifier = Modifier.size(16.dp))
                                            Spacer(Modifier.width(5.dp))
                                            Text(strings.copyLink)
                                        }
                                    }
                                    if (inv.code.isNotBlank()) {
                                        OutlinedButton(
                                            onClick = {
                                                copyToClipboard(context, core, "InviteCode", inv.code, "${strings.copied}: ${inv.code}")
                                            },
                                            shape = RoundedCornerShape(10.dp),
                                        ) {
                                            Icon(Icons.Rounded.ContentCopy, contentDescription = null, modifier = Modifier.size(16.dp))
                                            Spacer(Modifier.width(5.dp))
                                            Text(strings.copyCode)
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

    // Create Device Share Modal Sheet
    if (showCreateShareSheet) {
        val sheetState = rememberModalBottomSheetState(skipPartiallyExpanded = true)
        var selectedAgentId by remember { mutableStateOf(ownedDevices.firstOrNull()?.agentId.orEmpty()) }
        var targetEmail by remember { mutableStateOf("") }
        var sshAccount by remember { mutableStateOf("") }
        var perms by remember { mutableStateOf(SharePermissions(view = true)) }
        var expiryHours by remember { mutableLongStateOf(24L) } // 0 = never
        var busy by remember { mutableStateOf(false) }

        ModalBottomSheet(
            onDismissRequest = { if (!busy) showCreateShareSheet = false },
            sheetState = sheetState,
        ) {
            Column(
                modifier = Modifier
                    .fillMaxWidth()
                    .padding(horizontal = 20.dp)
                    .padding(bottom = 28.dp),
                verticalArrangement = Arrangement.spacedBy(10.dp),
            ) {
                Text(strings.createShare, style = MaterialTheme.typography.titleLarge, fontWeight = FontWeight.Bold)
                FlowRow(horizontalArrangement = Arrangement.spacedBy(8.dp), verticalArrangement = Arrangement.spacedBy(6.dp)) {
                    ownedDevices.forEach { dev ->
                        FilterChip(
                            selected = selectedAgentId == dev.agentId,
                            onClick = { selectedAgentId = dev.agentId },
                            label = { Text(dev.name, maxLines = 1, overflow = TextOverflow.Ellipsis) },
                        )
                    }
                }
                OutlinedTextField(
                    value = targetEmail,
                    onValueChange = { targetEmail = it },
                    label = { Text(strings.targetEmailLabel) },
                    modifier = Modifier.fillMaxWidth(),
                    singleLine = true,
                )
                Text(strings.permissionsLabel, style = MaterialTheme.typography.labelLarge, color = MaterialTheme.colorScheme.onSurfaceVariant)
                FlowRow(horizontalArrangement = Arrangement.spacedBy(8.dp), verticalArrangement = Arrangement.spacedBy(6.dp)) {
                    FilterChip(selected = perms.view, onClick = { perms = perms.copy(view = !perms.view) }, label = { Text(if (strings.isZh) "查看" else "View") })
                    FilterChip(selected = perms.control, onClick = { perms = perms.copy(control = !perms.control) }, label = { Text(if (strings.isZh) "控制" else "Control") })
                    FilterChip(selected = perms.clipboard, onClick = { perms = perms.copy(clipboard = !perms.clipboard) }, label = { Text(if (strings.isZh) "剪贴板" else "Clipboard") })
                    FilterChip(selected = perms.files, onClick = { perms = perms.copy(files = !perms.files) }, label = { Text(if (strings.isZh) "文件" else "Files") })
                    FilterChip(selected = perms.ssh, onClick = { perms = perms.copy(ssh = !perms.ssh) }, label = { Text("SSH") })
                    FilterChip(selected = perms.vpn, onClick = { perms = perms.copy(vpn = !perms.vpn) }, label = { Text("VPN") })
                }
                if (perms.ssh || perms.files) {
                    OutlinedTextField(
                        value = sshAccount,
                        onValueChange = { sshAccount = it },
                        label = { Text(strings.sshAccountOptionalLabel) },
                        placeholder = { Text(strings.sshAccountPlaceholder) },
                        modifier = Modifier.fillMaxWidth(),
                        singleLine = true,
                    )
                }
                FlowRow(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    listOf(1L to "1h", 24L to "24h", 168L to "7d", 0L to if (strings.isZh) "永久" else "Never").forEach { (h, lbl) ->
                        FilterChip(selected = expiryHours == h, onClick = { expiryHours = h }, label = { Text(lbl) })
                    }
                }
                Button(
                    onClick = {
                        busy = true
                        val expiresAtMs = if (expiryHours > 0L) System.currentTimeMillis() + expiryHours * 3600_000L else null
                        val effectiveSshAccount = if (perms.ssh || perms.files) sshAccount.trim().takeIf { it.isNotEmpty() } else null
                        scope.launch {
                            when (
                                val res = core.createShare(
                                    agentId = selectedAgentId,
                                    targetEmail = targetEmail,
                                    permissions = perms,
                                    expiresAtMs = expiresAtMs,
                                    sshAccount = effectiveSshAccount,
                                )
                            ) {
                                is RpcResult.Ok -> {
                                    core.emitToast(if (strings.isZh) "已创建设备共享" else "Share created")
                                    showCreateShareSheet = false
                                }
                                is RpcResult.Err -> core.emitToast(res.message)
                            }
                            busy = false
                        }
                    },
                    enabled = !busy && selectedAgentId.isNotBlank() && targetEmail.contains("@"),
                    modifier = Modifier
                        .fillMaxWidth()
                        .heightIn(min = 48.dp),
                    shape = RoundedCornerShape(12.dp),
                ) {
                    Text(strings.createShare, fontWeight = FontWeight.SemiBold)
                }
            }
        }
    }

    // Create Temporary Invitation Modal Sheet
    if (showCreateInviteSheet) {
        val sheetState = rememberModalBottomSheetState(skipPartiallyExpanded = true)
        var selectedAgentId by remember { mutableStateOf(ownedDevices.firstOrNull()?.agentId.orEmpty()) }
        var perms by remember { mutableStateOf(SharePermissions(view = true)) }
        var ttlSecs by remember { mutableLongStateOf(3600L) }
        var busy by remember { mutableStateOf(false) }

        ModalBottomSheet(
            onDismissRequest = { if (!busy) showCreateInviteSheet = false },
            sheetState = sheetState,
        ) {
            Column(
                modifier = Modifier
                    .fillMaxWidth()
                    .padding(horizontal = 20.dp)
                    .padding(bottom = 28.dp),
                verticalArrangement = Arrangement.spacedBy(10.dp),
            ) {
                Text(strings.createInvite, style = MaterialTheme.typography.titleLarge, fontWeight = FontWeight.Bold)
                FlowRow(horizontalArrangement = Arrangement.spacedBy(8.dp), verticalArrangement = Arrangement.spacedBy(6.dp)) {
                    ownedDevices.forEach { dev ->
                        FilterChip(
                            selected = selectedAgentId == dev.agentId,
                            onClick = { selectedAgentId = dev.agentId },
                            label = { Text(dev.name, maxLines = 1, overflow = TextOverflow.Ellipsis) },
                        )
                    }
                }
                Text(strings.permissionsLabel, style = MaterialTheme.typography.labelLarge, color = MaterialTheme.colorScheme.onSurfaceVariant)
                FlowRow(horizontalArrangement = Arrangement.spacedBy(8.dp), verticalArrangement = Arrangement.spacedBy(6.dp)) {
                    FilterChip(selected = perms.view, onClick = { perms = perms.copy(view = !perms.view) }, label = { Text(if (strings.isZh) "查看" else "View") })
                    FilterChip(selected = perms.control, onClick = { perms = perms.copy(control = !perms.control) }, label = { Text(if (strings.isZh) "控制" else "Control") })
                    FilterChip(selected = perms.clipboard, onClick = { perms = perms.copy(clipboard = !perms.clipboard) }, label = { Text(if (strings.isZh) "剪贴板" else "Clipboard") })
                    FilterChip(selected = perms.files, onClick = { perms = perms.copy(files = !perms.files) }, label = { Text(if (strings.isZh) "文件" else "Files") })
                }
                FlowRow(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    listOf(3600L to "1h", 21600L to "6h", 86400L to "24h", 604800L to "7d").forEach { (sec, lbl) ->
                        FilterChip(selected = ttlSecs == sec, onClick = { ttlSecs = sec }, label = { Text(lbl) })
                    }
                }
                Button(
                    onClick = {
                        busy = true
                        scope.launch {
                            when (val res = core.createTemporaryInvite(selectedAgentId, perms, ttlSecs)) {
                                is RpcResult.Ok -> {
                                    val copyTarget = res.value.link?.takeIf { it.isNotBlank() } ?: res.value.code
                                    if (copyTarget.isNotBlank()) {
                                        copyToClipboard(context, core, "Invite", copyTarget, "${strings.copied}: $copyTarget")
                                    }
                                    showCreateInviteSheet = false
                                }
                                is RpcResult.Err -> core.emitToast(res.message)
                            }
                            busy = false
                        }
                    },
                    enabled = !busy && selectedAgentId.isNotBlank(),
                    modifier = Modifier
                        .fillMaxWidth()
                        .heightIn(min = 48.dp),
                    shape = RoundedCornerShape(12.dp),
                ) {
                    Text(strings.createInvite, fontWeight = FontWeight.SemiBold)
                }
            }
        }
    }

    // Revoke Share Confirmation Dialog
    val revokeShareTarget = pendingRevokeShare
    if (revokeShareTarget != null) {
        AlertDialog(
            onDismissRequest = { pendingRevokeShare = null },
            title = { Text(strings.revoke) },
            text = {
                Text(
                    if (strings.isZh) {
                        "确认撤销 ${revokeShareTarget.targetEmail ?: ""} 对 ${revokeShareTarget.deviceName} 的访问权限？"
                    } else {
                        "Revoke ${revokeShareTarget.targetEmail ?: "recipient"}'s access to ${revokeShareTarget.deviceName}?"
                    },
                )
            },
            confirmButton = {
                TextButton(
                    onClick = {
                        val id = revokeShareTarget.shareId
                        pendingRevokeShare = null
                        scope.launch {
                            when (val res = core.revokeShare(id)) {
                                is RpcResult.Ok -> core.emitToast(if (strings.isZh) "已撤销共享" else "Share revoked")
                                is RpcResult.Err -> core.emitToast(res.message)
                            }
                        }
                    },
                ) {
                    Text(strings.revoke, color = MeshHarborRed)
                }
            },
            dismissButton = {
                TextButton(onClick = { pendingRevokeShare = null }) {
                    Text(strings.cancel)
                }
            },
        )
    }

    // Revoke Invite Confirmation Dialog
    val revokeInviteTarget = pendingRevokeInvite
    if (revokeInviteTarget != null) {
        AlertDialog(
            onDismissRequest = { pendingRevokeInvite = null },
            title = { Text(strings.revoke) },
            text = {
                Text(
                    if (strings.isZh) {
                        "确认撤销邀请码 ${revokeInviteTarget.code}？"
                    } else {
                        "Revoke temporary invitation ${revokeInviteTarget.code}?"
                    },
                )
            },
            confirmButton = {
                TextButton(
                    onClick = {
                        val id = revokeInviteTarget.inviteId
                        pendingRevokeInvite = null
                        scope.launch {
                            when (val res = core.revokeTemporaryInvite(id)) {
                                is RpcResult.Ok -> core.emitToast(if (strings.isZh) "已撤销邀请" else "Invite revoked")
                                is RpcResult.Err -> core.emitToast(res.message)
                            }
                        }
                    },
                ) {
                    Text(strings.revoke, color = MeshHarborRed)
                }
            },
            dismissButton = {
                TextButton(onClick = { pendingRevokeInvite = null }) {
                    Text(strings.cancel)
                }
            },
        )
    }
}

private fun formatExpiryShort(expiresAtMs: Long, isZh: Boolean): String {
    val fmt = SimpleDateFormat("MM-dd HH:mm", Locale.US).format(Date(expiresAtMs))
    return if (isZh) "有效期至 $fmt" else "Expires $fmt"
}
