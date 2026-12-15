package fans.itachi.meshharbor.ui.screens

import android.os.Environment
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
import androidx.compose.material.icons.rounded.CheckCircle
import androidx.compose.material.icons.rounded.Download
import androidx.compose.material.icons.rounded.ErrorOutline
import androidx.compose.material.icons.rounded.Folder
import androidx.compose.material.icons.rounded.Refresh
import androidx.compose.material.icons.rounded.UploadFile
import androidx.compose.material3.Button
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.FilterChip
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Text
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
import fans.itachi.meshharbor.core.MeshHarborCore
import fans.itachi.meshharbor.core.RemoteFileEntry
import fans.itachi.meshharbor.core.RpcResult
import fans.itachi.meshharbor.core.TransferDirection
import fans.itachi.meshharbor.core.TransferState
import fans.itachi.meshharbor.core.formatBytes
import fans.itachi.meshharbor.ui.components.GroupedCard
import fans.itachi.meshharbor.ui.components.SectionHeader
import fans.itachi.meshharbor.ui.components.stageContentUriToCache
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

    val onlinePeers = remember(devices) { devices.filter { it.online && !it.isSelf } }
    var selectedAgentId by remember(onlinePeers) {
        mutableStateOf(onlinePeers.firstOrNull()?.agentId)
    }
    val selectedPeer = onlinePeers.find { it.agentId == selectedAgentId }

    var remotePath by remember { mutableStateOf(".") }
    var remoteEntries by remember { mutableStateOf<List<RemoteFileEntry>>(emptyList()) }
    var loadingDir by remember { mutableStateOf(false) }

    val multiFilePicker = rememberLauncherForActivityResult(
        contract = ActivityResultContracts.OpenMultipleDocuments(),
    ) { uris ->
        val target = selectedPeer ?: return@rememberLauncherForActivityResult
        if (uris.isEmpty()) return@rememberLauncherForActivityResult
        scope.launch {
            var uploaded = 0
            for (uri in uris) {
                val staged = stageContentUriToCache(context, uri) ?: continue
                try {
                    when (
                        val res = core.sftpUpload(
                            agentId = target.agentId,
                            peerName = target.name,
                            localPath = staged.file.absolutePath,
                            remoteName = staged.displayName,
                            sizeBytes = staged.sizeBytes,
                        )
                    ) {
                        is RpcResult.Ok -> uploaded++
                        is RpcResult.Err -> core.emitToast(res.message)
                    }
                } finally {
                    runCatching { staged.file.delete() }
                    runCatching { staged.file.parentFile?.delete() }
                }
            }
            if (uploaded > 0) {
                core.emitToast(
                    if (strings.isZh) "已发送 $uploaded 个文件到 ${target.name}" else "Sent $uploaded file(s) to ${target.name}",
                )
            }
        }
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
                IconButton(onClick = { scope.launch { core.refreshFleet() } }) {
                    Icon(Icons.Rounded.Refresh, contentDescription = strings.refresh)
                }
            }
        }

        // Peer Selector + Quick Send Card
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

        // Transfer History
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
