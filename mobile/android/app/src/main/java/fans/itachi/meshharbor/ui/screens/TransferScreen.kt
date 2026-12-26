package fans.itachi.meshharbor.ui.screens

import android.net.Uri
import android.os.Environment
import android.provider.OpenableColumns
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.background
import androidx.compose.foundation.clickable
import androidx.compose.foundation.horizontalScroll
import androidx.compose.foundation.layout.Arrangement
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
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.rounded.ArrowBack
import androidx.compose.material.icons.automirrored.rounded.InsertDriveFile
import androidx.compose.material.icons.automirrored.rounded.Send
import androidx.compose.material.icons.rounded.Cancel
import androidx.compose.material.icons.rounded.CheckCircle
import androidx.compose.material.icons.rounded.ContentCopy
import androidx.compose.material.icons.rounded.DeleteOutline
import androidx.compose.material.icons.rounded.DeleteSweep
import androidx.compose.material.icons.rounded.Download
import androidx.compose.material.icons.rounded.ErrorOutline
import androidx.compose.material.icons.rounded.Folder
import androidx.compose.material.icons.rounded.Refresh
import androidx.compose.material.icons.rounded.Replay
import androidx.compose.material.icons.rounded.UploadFile
import androidx.compose.material3.Button
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.FilterChip
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.LinearProgressIndicator
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Switch
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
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
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import fans.itachi.meshharbor.core.ClipboardSyncEvent
import fans.itachi.meshharbor.core.MeshHarborCore
import fans.itachi.meshharbor.core.QuickDropJobStatus
import fans.itachi.meshharbor.core.QuickDropQueueStore
import fans.itachi.meshharbor.core.RemoteFileEntry
import fans.itachi.meshharbor.core.RpcResult
import fans.itachi.meshharbor.core.TransferDirection
import fans.itachi.meshharbor.core.TransferState
import fans.itachi.meshharbor.core.formatBytes
import fans.itachi.meshharbor.service.ClipboardSyncTileService
import fans.itachi.meshharbor.service.QuickDropTransferService
import fans.itachi.meshharbor.ui.components.GroupedCard
import fans.itachi.meshharbor.ui.components.SectionHeader
import fans.itachi.meshharbor.ui.components.copyToClipboard
import fans.itachi.meshharbor.ui.i18n.LocalStrings
import fans.itachi.meshharbor.ui.theme.MeshHarborAmber
import fans.itachi.meshharbor.ui.theme.MeshHarborGreen
import fans.itachi.meshharbor.ui.theme.MeshHarborRed
import kotlinx.coroutines.launch
import java.io.File

@Composable
fun TransferScreen(core: MeshHarborCore) {
    val strings = LocalStrings.current
    val context = LocalContext.current
    val scope = rememberCoroutineScope()

    val devices by core.devices.collectAsState()
    val transfers by core.transfers.collectAsState()
    val quickDropConfig by core.quickDropConfig.collectAsState()
    val quickDropJobs by core.quickDropJobs.collectAsState()
    val incomingQuickDrops by core.incomingQuickDrops.collectAsState()
    val clipboardConfig by core.clipboardConfig.collectAsState()
    val clipboardHistory by core.clipboardHistory.collectAsState()

    val onlinePeers = remember(devices) { devices.filter { it.online && !it.isSelf } }
    var selectedAgentId by remember(onlinePeers) {
        mutableStateOf(onlinePeers.firstOrNull()?.agentId)
    }
    val selectedPeer = onlinePeers.find { it.agentId == selectedAgentId }

    var quickDropText by remember { mutableStateOf("") }
    var remotePath by remember { mutableStateOf(".") }
    var remoteEntries by remember { mutableStateOf<List<RemoteFileEntry>>(emptyList()) }
    var loadingDir by remember { mutableStateOf(false) }

    // Durable Application-scoped NonCancellable Quick Drop multi-file staging & scheduling (K-03, P1-09).
    val multiFilePicker = rememberLauncherForActivityResult(
        contract = ActivityResultContracts.OpenMultipleDocuments(),
    ) { uris ->
        val target = selectedPeer ?: return@rememberLauncherForActivityResult
        if (uris.isEmpty()) return@rememberLauncherForActivityResult
        val appCtx = context.applicationContext
        val isZh = strings.isZh
        val items = uris.map { uri -> uri to resolveUriDisplayName(appCtx, uri) }
        core.stageAndEnqueueUrisAsync(
            targetDeviceId = target.agentId,
            targetDeviceName = target.name,
            items = items,
            onComplete = { ids ->
                if (ids.isNotEmpty()) {
                    core.emitToast(
                        if (isZh) "已加入后台快传队列 (${ids.size} 个文件)" else "Queued ${ids.size} file(s) in Quick Drop",
                    )
                }
            },
        )
    }

    fun loadDirectory(path: String) {
        val peer = selectedPeer ?: return
        loadingDir = true
        scope.launch {
            when (val res = core.sftpListDir(peer.agentId, path)) {
                is RpcResult.Ok -> {
                    remotePath = path
                    remoteEntries = res.value
                }
                is RpcResult.Err -> core.emitToast(res.message)
            }
            loadingDir = false
        }
    }

    LaunchedEffect(Unit) {
        core.refreshFleet()
        core.refreshQuickDropConfig()
        core.refreshClipboardConfig()
        core.refreshClipboardHistory()
    }

    LazyColumn(
        modifier = Modifier
            .fillMaxSize()
            .background(MaterialTheme.colorScheme.background),
        contentPadding = PaddingValues(horizontal = 16.dp, vertical = 12.dp),
        verticalArrangement = Arrangement.spacedBy(14.dp),
    ) {
        item {
            Row(
                modifier = Modifier.fillMaxWidth(),
                verticalAlignment = Alignment.CenterVertically,
                horizontalArrangement = Arrangement.SpaceBetween,
            ) {
                Text(
                    text = strings.tabTransfer,
                    style = MaterialTheme.typography.headlineMedium,
                    fontWeight = FontWeight.Bold,
                )
                IconButton(
                    onClick = {
                        scope.launch {
                            core.refreshFleet()
                            core.refreshQuickDropConfig()
                            core.refreshClipboardConfig()
                            core.refreshClipboardHistory()
                        }
                    },
                ) {
                    Icon(Icons.Rounded.Refresh, contentDescription = strings.refresh)
                }
            }
        }

        // Universal Clipboard (Single Toggle, K-04)
        item {
            SectionHeader(title = strings.universalClipboardTitle)
            GroupedCard {
                Row(
                    modifier = Modifier
                        .fillMaxWidth()
                        .heightIn(min = 44.dp),
                    verticalAlignment = Alignment.CenterVertically,
                    horizontalArrangement = Arrangement.SpaceBetween,
                ) {
                    Column(modifier = Modifier.weight(1f)) {
                        Text(strings.universalClipboardEnabled, style = MaterialTheme.typography.bodyMedium, fontWeight = FontWeight.Medium)
                        Text(
                            text = strings.universalClipboardSubtitle,
                            style = MaterialTheme.typography.bodySmall,
                            color = MaterialTheme.colorScheme.onSurfaceVariant,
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
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.spacedBy(8.dp),
                ) {
                    OutlinedButton(
                        onClick = {
                            scope.launch {
                                when (val res = core.syncLocalClipboardToMesh(context, forcePush = true)) {
                                    is RpcResult.Ok -> {
                                        if (res.value != null) {
                                            core.emitToast(if (strings.isZh) "已推送本机剪贴板" else "Pushed local clipboard")
                                            core.refreshClipboardHistory()
                                        } else {
                                            core.emitToast(if (strings.isZh) "剪贴板为空或为敏感内容已跳过" else "Clipboard empty or sensitive (skipped)")
                                        }
                                    }
                                    is RpcResult.Err -> core.emitToast(res.message)
                                }
                            }
                        },
                        modifier = Modifier.weight(1f),
                        shape = RoundedCornerShape(10.dp),
                    ) {
                        Text(strings.universalClipboardSyncNow, maxLines = 1, overflow = TextOverflow.Ellipsis)
                    }
                    OutlinedButton(
                        onClick = {
                            scope.launch {
                                val capturedEpoch = core.currentAccountEpoch()
                                when (val res = core.pullLatestClipboard()) {
                                    is RpcResult.Ok -> {
                                        val item = res.value
                                        if (item != null && !item.text.isNullOrEmpty()) {
                                            val applied = core.applyRemoteClipboardToAndroid(
                                                context,
                                                ClipboardSyncEvent(
                                                    itemId = item.id,
                                                    contentType = item.contentType,
                                                    text = item.text,
                                                    sha256 = item.sha256,
                                                    sourceDeviceId = item.sourceDeviceId,
                                                    sourceDeviceName = item.sourceDeviceName,
                                                    concealed = item.concealed,
                                                    accountEpoch = capturedEpoch,
                                                ),
                                            )
                                            core.emitToast(
                                                if (applied) strings.copied else if (strings.isZh) "已是最新" else "Already up to date",
                                            )
                                            core.refreshClipboardHistory()
                                        } else {
                                            core.emitToast(strings.universalClipboardEmpty)
                                        }
                                    }
                                    is RpcResult.Err -> core.emitToast(res.message)
                                }
                            }
                        },
                        modifier = Modifier.weight(1f),
                        shape = RoundedCornerShape(10.dp),
                    ) {
                        Text(strings.universalClipboardPullLatest, maxLines = 1, overflow = TextOverflow.Ellipsis)
                    }
                    IconButton(
                        onClick = {
                            scope.launch {
                                when (val res = core.clearClipboardHistory()) {
                                    is RpcResult.Ok -> core.emitToast(strings.universalClipboardClear)
                                    is RpcResult.Err -> core.emitToast(res.message)
                                }
                            }
                        },
                    ) {
                        Icon(Icons.Rounded.DeleteSweep, contentDescription = strings.universalClipboardClear)
                    }
                }

                if (clipboardHistory.isNotEmpty()) {
                    Spacer(Modifier.height(10.dp))
                    HorizontalDivider(color = MaterialTheme.colorScheme.outlineVariant)
                    clipboardHistory.take(5).forEachIndexed { idx, item ->
                        Row(
                            modifier = Modifier
                                .fillMaxWidth()
                                .clickable {
                                    val copyText = item.text ?: item.textPreview
                                    if (copyText.isNotBlank()) {
                                        copyToClipboard(
                                            context = context,
                                            core = core,
                                            label = "MeshHarbor Clipboard",
                                            text = copyText,
                                            toastMessage = strings.copied,
                                            concealed = item.concealed,
                                        )
                                    }
                                }
                                .padding(vertical = 8.dp),
                            verticalAlignment = Alignment.CenterVertically,
                        ) {
                            Column(modifier = Modifier.weight(1f)) {
                                Text(
                                    text = item.textPreview.ifBlank { item.text.orEmpty() },
                                    style = MaterialTheme.typography.bodySmall,
                                    maxLines = 2,
                                    overflow = TextOverflow.Ellipsis,
                                )
                                Text(
                                    text = listOfNotNull(
                                        item.sourceDeviceName.takeIf { it.isNotBlank() },
                                        formatBytes(item.sizeBytes),
                                    ).joinToString(" · "),
                                    style = MaterialTheme.typography.labelSmall,
                                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                                )
                            }
                            Icon(Icons.Rounded.ContentCopy, contentDescription = strings.copied, modifier = Modifier.size(16.dp), tint = MaterialTheme.colorScheme.onSurfaceVariant)
                        }
                        if (idx < clipboardHistory.take(5).lastIndex) {
                            HorizontalDivider(color = MaterialTheme.colorScheme.outlineVariant)
                        }
                    }
                }
            }
        }

        // Peer Selector + Quick Drop Send Card (K-03)
        item {
            SectionHeader(title = strings.quickSendTitle)
            GroupedCard {
                Text(
                    text = strings.selectDevice,
                    style = MaterialTheme.typography.labelLarge,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                )
                Spacer(Modifier.height(8.dp))
                if (onlinePeers.isEmpty()) {
                    Text(
                        text = if (strings.isZh) "暂无在线设备" else "No online peers available",
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                    )
                } else {
                    Row(
                        modifier = Modifier
                            .fillMaxWidth()
                            .horizontalScroll(rememberScrollState()),
                        horizontalArrangement = Arrangement.spacedBy(8.dp),
                    ) {
                        onlinePeers.forEach { peer ->
                            FilterChip(
                                selected = peer.agentId == selectedAgentId,
                                onClick = { selectedAgentId = peer.agentId },
                                label = { Text(peer.name) },
                            )
                        }
                    }
                }
                Spacer(Modifier.height(12.dp))
                Button(
                    onClick = { multiFilePicker.launch(arrayOf("*/*")) },
                    enabled = selectedPeer != null,
                    modifier = Modifier
                        .fillMaxWidth()
                        .heightIn(min = 48.dp),
                    shape = RoundedCornerShape(12.dp),
                ) {
                    Icon(Icons.Rounded.UploadFile, contentDescription = null, modifier = Modifier.size(20.dp))
                    Spacer(Modifier.width(8.dp))
                    Text(strings.pickFilesToSend, fontWeight = FontWeight.SemiBold)
                }
                Spacer(Modifier.height(10.dp))
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    verticalAlignment = Alignment.CenterVertically,
                    horizontalArrangement = Arrangement.spacedBy(8.dp),
                ) {
                    OutlinedTextField(
                        value = quickDropText,
                        onValueChange = { quickDropText = it },
                        placeholder = { Text(strings.quickDropSendTextHint, maxLines = 1, overflow = TextOverflow.Ellipsis) },
                        modifier = Modifier.weight(1f),
                        singleLine = true,
                    )
                    OutlinedButton(
                        onClick = {
                            val target = selectedPeer ?: return@OutlinedButton
                            val text = quickDropText.trim()
                            if (text.isEmpty()) return@OutlinedButton
                            quickDropText = ""
                            core.enqueueQuickDropText(
                                targetDeviceId = target.agentId,
                                targetDeviceName = target.name,
                                text = text,
                                displayName = text.lineSequence().firstOrNull()?.take(32) ?: "Text",
                            )
                        },
                        enabled = selectedPeer != null && quickDropText.isNotBlank(),
                        shape = RoundedCornerShape(10.dp),
                    ) {
                        Icon(Icons.AutoMirrored.Rounded.Send, contentDescription = strings.quickDropSendText, modifier = Modifier.size(18.dp))
                    }
                }
                Spacer(Modifier.height(8.dp))
                HorizontalDivider(color = MaterialTheme.colorScheme.outlineVariant)
                Row(
                    modifier = Modifier
                        .fillMaxWidth()
                        .heightIn(min = 44.dp)
                        .padding(top = 4.dp),
                    verticalAlignment = Alignment.CenterVertically,
                    horizontalArrangement = Arrangement.SpaceBetween,
                ) {
                    Text(strings.quickDropAutoAcceptOwn, style = MaterialTheme.typography.bodySmall, modifier = Modifier.weight(1f))
                    Switch(
                        checked = quickDropConfig.autoAcceptOwnDevices,
                        onCheckedChange = { auto ->
                            scope.launch { core.updateQuickDropConfig(autoAcceptOwnDevices = auto) }
                        },
                    )
                }
            }
        }

        // Incoming Quick Drop Requests
        if (quickDropConfig.pendingRequests.isNotEmpty()) {
            item {
                SectionHeader(title = strings.quickDropIncomingTitle)
            }
            items(
                quickDropConfig.pendingRequests,
                key = { "in-${it.originAccountId}-${it.originAccountEpoch}-${it.transferId}" },
            ) { req ->
                GroupedCard {
                    Text(
                        text = req.filename ?: req.textPreview ?: req.transferId,
                        style = MaterialTheme.typography.titleMedium,
                        fontWeight = FontWeight.SemiBold,
                        maxLines = 1,
                        overflow = TextOverflow.Ellipsis,
                    )
                    Text(
                        text = "${req.senderDeviceName} · ${formatBytes(req.sizeBytes)}",
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                    )
                    Spacer(Modifier.height(8.dp))
                    Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                        Button(
                            onClick = {
                                scope.launch {
                                    when (
                                        val res = core.quickDropRespond(
                                            transferId = req.transferId,
                                            accept = true,
                                            expectedAccountId = req.originAccountId,
                                            expectedEpoch = req.originAccountEpoch,
                                            targetDeviceId = req.senderDeviceId,
                                            kind = req.kind,
                                        )
                                    ) {
                                        is RpcResult.Ok -> {
                                            val verified = res.value.isVerifiedIncomingCompletion()
                                            core.emitToast(
                                                if (verified) {
                                                    if (strings.isZh) "已接收完成" else "Transfer received"
                                                } else {
                                                    if (strings.isZh) "已同意接收，等待传输完成…" else "Accepted — receiving transfer…"
                                                },
                                            )
                                        }
                                        is RpcResult.Err -> core.emitToast(res.message)
                                    }
                                }
                            },
                            shape = RoundedCornerShape(10.dp),
                        ) {
                            Text(strings.quickDropAccept)
                        }
                        OutlinedButton(
                            onClick = {
                                scope.launch {
                                    when (
                                        val res = core.quickDropRespond(
                                            transferId = req.transferId,
                                            accept = false,
                                            expectedAccountId = req.originAccountId,
                                            expectedEpoch = req.originAccountEpoch,
                                            targetDeviceId = req.senderDeviceId,
                                            kind = req.kind,
                                        )
                                    ) {
                                        is RpcResult.Ok -> core.emitToast(strings.quickDropDecline)
                                        is RpcResult.Err -> core.emitToast(res.message)
                                    }
                                }
                            },
                            shape = RoundedCornerShape(10.dp),
                        ) {
                            Text(strings.quickDropDecline)
                        }
                    }
                }
            }
        }

        // Verified Incoming Quick Drop Status (P1-07: never displays completed without verified payload/path)
        if (incomingQuickDrops.isNotEmpty()) {
            item {
                SectionHeader(title = if (strings.isZh) "快传接收记录" else "Received Quick Drops")
            }
            items(incomingQuickDrops, key = { "in-rec-${it.transferId}" }) { rec ->
                GroupedCard {
                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        verticalAlignment = Alignment.CenterVertically,
                    ) {
                        Icon(
                            imageVector = Icons.Rounded.Download,
                            contentDescription = null,
                            tint = if (rec.verifiedCompleted) MeshHarborGreen else MaterialTheme.colorScheme.primary,
                            modifier = Modifier.size(22.dp),
                        )
                        Spacer(Modifier.width(10.dp))
                        Column(modifier = Modifier.weight(1f)) {
                            Text(
                                text = rec.displayName,
                                style = MaterialTheme.typography.bodyMedium,
                                fontWeight = FontWeight.Medium,
                                maxLines = 1,
                                overflow = TextOverflow.Ellipsis,
                            )
                            val detail = buildList {
                                if (rec.senderDeviceName.isNotBlank()) add(rec.senderDeviceName)
                                if (rec.bytesTotal > 0L) add(formatBytes(rec.bytesTotal))
                                if (rec.verifiedCompleted) {
                                    add(
                                        rec.savedPath
                                            ?: rec.text?.lineSequence()?.firstOrNull()?.take(80)?.ifBlank { null }
                                            ?: if (strings.isZh) "已送达" else "Delivered",
                                    )
                                } else {
                                    add(if (strings.isZh) "接收中 (${rec.status})" else "Receiving (${rec.status})")
                                }
                            }.joinToString(" · ")
                            Text(
                                text = detail,
                                style = MaterialTheme.typography.labelSmall,
                                color = MaterialTheme.colorScheme.onSurfaceVariant,
                                maxLines = 2,
                                overflow = TextOverflow.Ellipsis,
                            )
                        }
                        if (rec.verifiedCompleted) {
                            Icon(Icons.Rounded.CheckCircle, contentDescription = null, tint = MeshHarborGreen, modifier = Modifier.size(20.dp))
                        } else if (rec.status in setOf("failed", "error", "cancelled", "rejected")) {
                            Icon(Icons.Rounded.ErrorOutline, contentDescription = null, tint = MeshHarborRed, modifier = Modifier.size(20.dp))
                        } else {
                            CircularProgressIndicator(modifier = Modifier.size(18.dp), strokeWidth = 2.dp)
                        }
                    }
                }
            }
        }

        // Durable Quick Drop Queue (Real Byte-Stream Progress + Cancel/Retry/Discard, K-03, P1-08)
        if (quickDropJobs.isNotEmpty()) {
            item {
                SectionHeader(
                    title = "${strings.quickDropQueueTitle} (${quickDropJobs.size})",
                    trailing = {
                        if (quickDropJobs.any { QuickDropQueueStore.isClearableFinishedJob(it) }) {
                            TextButton(
                                onClick = { core.clearCompletedQuickDropJobs() },
                            ) {
                                Text(strings.quickDropClearHistory, style = MaterialTheme.typography.labelMedium)
                            }
                        }
                    },
                )
            }
            items(quickDropJobs, key = { "qd-${it.jobId}" }) { job ->
                GroupedCard {
                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        verticalAlignment = Alignment.CenterVertically,
                    ) {
                        Icon(
                            imageVector = Icons.Rounded.UploadFile,
                            contentDescription = null,
                            tint = MaterialTheme.colorScheme.primary,
                            modifier = Modifier.size(22.dp),
                        )
                        Spacer(Modifier.width(10.dp))
                        Column(modifier = Modifier.weight(1f)) {
                            Text(
                                text = job.displayName,
                                style = MaterialTheme.typography.bodyMedium,
                                fontWeight = FontWeight.Medium,
                                maxLines = 1,
                                overflow = TextOverflow.Ellipsis,
                            )
                            val statusHint = if (job.status == QuickDropJobStatus.AWAITING_ACCEPT) {
                                if (strings.isZh) "等待对方确认" else "Awaiting acceptance"
                            } else {
                                null
                            }
                            Text(
                                text = listOfNotNull(
                                    job.targetDeviceName,
                                    "${formatBytes(job.bytesSent)} / ${formatBytes(job.sizeBytes)}",
                                    statusHint,
                                    job.error,
                                ).joinToString(" · "),
                                style = MaterialTheme.typography.labelSmall,
                                color = if (job.status == QuickDropJobStatus.FAILED) MeshHarborRed else MaterialTheme.colorScheme.onSurfaceVariant,
                                maxLines = 2,
                                overflow = TextOverflow.Ellipsis,
                            )
                        }
                        when (job.status) {
                            QuickDropJobStatus.QUEUED, QuickDropJobStatus.AWAITING_ACCEPT, QuickDropJobStatus.SENDING -> {
                                IconButton(onClick = { QuickDropTransferService.cancelJob(context, job.jobId) }) {
                                    Icon(Icons.Rounded.Cancel, contentDescription = strings.cancel, tint = MeshHarborRed)
                                }
                            }
                            QuickDropJobStatus.COMPLETED -> {
                                Icon(Icons.Rounded.CheckCircle, contentDescription = null, tint = MeshHarborGreen, modifier = Modifier.size(20.dp))
                            }
                            QuickDropJobStatus.FAILED -> {
                                Row {
                                    if (job.hasRetryablePayload) {
                                        IconButton(onClick = { QuickDropTransferService.retryJob(context, job.jobId) }) {
                                            Icon(Icons.Rounded.Replay, contentDescription = strings.quickDropRetry, tint = MaterialTheme.colorScheme.primary)
                                        }
                                    }
                                    IconButton(onClick = { core.discardQuickDropJob(job.jobId) }) {
                                        Icon(Icons.Rounded.DeleteOutline, contentDescription = strings.delete, tint = MaterialTheme.colorScheme.onSurfaceVariant)
                                    }
                                }
                            }
                            // Terminal CANCELLED jobs MUST NOT expose Retry (P1-05).
                            QuickDropJobStatus.CANCELLED -> {
                                IconButton(onClick = { core.discardQuickDropJob(job.jobId) }) {
                                    Icon(Icons.Rounded.DeleteOutline, contentDescription = strings.delete, tint = MaterialTheme.colorScheme.onSurfaceVariant)
                                }
                            }
                        }
                    }
                    if (!job.status.isTerminal) {
                        Spacer(Modifier.height(8.dp))
                        LinearProgressIndicator(
                            progress = { job.progressFraction },
                            modifier = Modifier.fillMaxWidth(),
                        )
                    }
                }
            }
        }

        // Remote File Browser Card
        item {
            SectionHeader(title = strings.remoteBrowserTitle)
            GroupedCard {
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    verticalAlignment = Alignment.CenterVertically,
                    horizontalArrangement = Arrangement.spacedBy(8.dp),
                ) {
                    IconButton(
                        onClick = {
                            val parent = remotePath.trimEnd('/').substringBeforeLast('/', missingDelimiterValue = "/")
                                .ifBlank { "/" }
                            loadDirectory(parent)
                        },
                        enabled = selectedPeer != null && !loadingDir && remotePath != "/" && remotePath != ".",
                    ) {
                        Icon(Icons.AutoMirrored.Rounded.ArrowBack, contentDescription = "Up")
                    }
                    OutlinedTextField(
                        value = remotePath,
                        onValueChange = { remotePath = it },
                        modifier = Modifier.weight(1f),
                        singleLine = true,
                        textStyle = MaterialTheme.typography.bodySmall.copy(fontFamily = FontFamily.Monospace),
                    )
                    OutlinedButton(
                        onClick = { loadDirectory(remotePath) },
                        enabled = selectedPeer != null && !loadingDir,
                        shape = RoundedCornerShape(10.dp),
                    ) {
                        if (loadingDir) {
                            CircularProgressIndicator(modifier = Modifier.size(16.dp), strokeWidth = 2.dp)
                        } else {
                            Text(strings.loadRemoteDir)
                        }
                    }
                }

                if (remoteEntries.isNotEmpty()) {
                    Spacer(Modifier.height(10.dp))
                    HorizontalDivider(color = MaterialTheme.colorScheme.outlineVariant)
                    remoteEntries.forEachIndexed { idx, entry ->
                        Row(
                            modifier = Modifier
                                .fillMaxWidth()
                                .heightIn(min = 48.dp)
                                .clickable {
                                    if (entry.isDir) {
                                        loadDirectory(entry.path)
                                    } else {
                                        val peer = selectedPeer ?: return@clickable
                                        val dlDir = context.getExternalFilesDir(Environment.DIRECTORY_DOWNLOADS)
                                            ?: File(context.filesDir, "downloads")
                                        dlDir.mkdirs()
                                        val dst = File(dlDir, entry.name)
                                        scope.launch {
                                            when (
                                                val res = core.sftpDownload(
                                                    agentId = peer.agentId,
                                                    peerName = peer.name,
                                                    remotePath = entry.path,
                                                    fileName = entry.name,
                                                    localPath = dst.absolutePath,
                                                    sizeBytes = entry.sizeBytes,
                                                )
                                            ) {
                                                is RpcResult.Ok -> core.emitToast(
                                                    if (strings.isZh) "已下载: ${entry.name}" else "Downloaded: ${entry.name}",
                                                )
                                                is RpcResult.Err -> core.emitToast(res.message)
                                            }
                                        }
                                    }
                                }
                                .padding(vertical = 8.dp),
                            verticalAlignment = Alignment.CenterVertically,
                        ) {
                            Icon(
                                imageVector = if (entry.isDir) Icons.Rounded.Folder else Icons.AutoMirrored.Rounded.InsertDriveFile,
                                contentDescription = null,
                                tint = if (entry.isDir) MeshHarborAmber else MaterialTheme.colorScheme.primary,
                                modifier = Modifier.size(20.dp),
                            )
                            Spacer(Modifier.width(10.dp))
                            Column(modifier = Modifier.weight(1f)) {
                                Text(entry.name, style = MaterialTheme.typography.bodyMedium, maxLines = 1, overflow = TextOverflow.Ellipsis)
                                if (!entry.isDir) {
                                    Text(
                                        text = formatBytes(entry.sizeBytes),
                                        style = MaterialTheme.typography.labelSmall,
                                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                                    )
                                }
                            }
                            if (!entry.isDir) {
                                Icon(Icons.Rounded.Download, contentDescription = "Download", tint = MaterialTheme.colorScheme.primary, modifier = Modifier.size(18.dp))
                            }
                        }
                        if (idx < remoteEntries.lastIndex) {
                            HorizontalDivider(color = MaterialTheme.colorScheme.outlineVariant)
                        }
                    }
                }
            }
        }

        // SFTP Transfer History
        item {
            SectionHeader(title = strings.transferHistory)
        }
        if (transfers.isEmpty()) {
            item {
                GroupedCard {
                    Text(
                        text = strings.noTransfersYet,
                        style = MaterialTheme.typography.bodyMedium,
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                    )
                }
            }
        } else {
            items(transfers, key = { it.id }) { rec ->
                GroupedCard {
                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        verticalAlignment = Alignment.CenterVertically,
                    ) {
                        Icon(
                            imageVector = if (rec.direction == TransferDirection.UPLOAD) Icons.Rounded.UploadFile else Icons.Rounded.Download,
                            contentDescription = null,
                            tint = MaterialTheme.colorScheme.primary,
                            modifier = Modifier.size(22.dp),
                        )
                        Spacer(Modifier.width(10.dp))
                        Column(modifier = Modifier.weight(1f)) {
                            Text(rec.fileName, style = MaterialTheme.typography.bodyMedium, fontWeight = FontWeight.Medium, maxLines = 1, overflow = TextOverflow.Ellipsis)
                            Text(
                                text = "${rec.peerName} · ${formatBytes(rec.sizeBytes)}" + (rec.error?.let { " · $it" } ?: ""),
                                style = MaterialTheme.typography.labelSmall,
                                color = if (rec.state == TransferState.FAILED) MeshHarborRed else MaterialTheme.colorScheme.onSurfaceVariant,
                                maxLines = 2,
                                overflow = TextOverflow.Ellipsis,
                            )
                        }
                        when (rec.state) {
                            TransferState.IN_PROGRESS -> CircularProgressIndicator(modifier = Modifier.size(18.dp), strokeWidth = 2.dp)
                            TransferState.COMPLETED -> Icon(Icons.Rounded.CheckCircle, contentDescription = null, tint = MeshHarborGreen, modifier = Modifier.size(20.dp))
                            TransferState.FAILED -> Icon(Icons.Rounded.ErrorOutline, contentDescription = null, tint = MeshHarborRed, modifier = Modifier.size(20.dp))
                        }
                    }
                }
            }
        }
    }
}

private fun resolveUriDisplayName(context: android.content.Context, uri: Uri): String {
    runCatching {
        context.contentResolver.query(uri, arrayOf(OpenableColumns.DISPLAY_NAME), null, null, null)?.use { c ->
            if (c.moveToFirst()) {
                val idx = c.getColumnIndex(OpenableColumns.DISPLAY_NAME)
                if (idx >= 0) {
                    val v = c.getString(idx)
                    if (!v.isNullOrBlank()) return v
                }
            }
        }
    }
    return uri.lastPathSegment?.substringAfterLast('/') ?: "file-${System.currentTimeMillis()}"
}
