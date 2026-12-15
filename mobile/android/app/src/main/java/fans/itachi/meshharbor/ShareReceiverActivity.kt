package fans.itachi.meshharbor

import android.content.Intent
import android.net.Uri
import android.os.Build
import android.os.Bundle
import android.provider.OpenableColumns
import androidx.activity.ComponentActivity
import androidx.activity.compose.setContent
import androidx.compose.foundation.background
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.navigationBarsPadding
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.rounded.CheckCircle
import androidx.compose.material.icons.rounded.Close
import androidx.compose.material.icons.rounded.Computer
import androidx.compose.material.icons.rounded.ErrorOutline
import androidx.compose.material.icons.rounded.PhoneAndroid
import androidx.compose.material.icons.rounded.UploadFile
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.LinearProgressIndicator
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import fans.itachi.meshharbor.core.FleetDevice
import fans.itachi.meshharbor.core.RpcResult
import fans.itachi.meshharbor.core.formatBytes
import fans.itachi.meshharbor.ui.theme.MeshHarborGreen
import fans.itachi.meshharbor.ui.theme.MeshHarborRed
import fans.itachi.meshharbor.ui.theme.MeshHarborTheme
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import java.io.File
import java.util.UUID

/**
 * Handles Android `ACTION_SEND` and `ACTION_SEND_MULTIPLE` share intents from Gallery, WeChat,
 * Files, etc. Copies content URIs cleanly into app cache, displays a sleek bottom-sheet peer
 * picker, and uploads to the chosen online MeshHarbor device via `sftp.upload`.
 */
class ShareReceiverActivity : ComponentActivity() {

    private data class StagedFile(
        val file: File,
        val displayName: String,
        val sizeBytes: Long,
    )

    private val core get() = MeshHarborApplication.instance.core
    private val stagedFiles = mutableListOf<StagedFile>()

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)

        setContent {
            val prefs by core.preferences.collectAsState()
            val devices by core.devices.collectAsState()
            val isZh = prefs.language.wire == "zh"

            MeshHarborTheme(themeMode = prefs.themeMode) {
                SharePickerSheet(
                    isZh = isZh,
                    devices = devices.filter { it.online && !it.isSelf },
                    onLoadFiles = { stageIncomingIntent(intent) },
                    onRefreshDevices = { core.refreshFleet() },
                    onUpload = { device, files, onProgress ->
                        var okCount = 0
                        var lastErr: String? = null
                        files.forEachIndexed { index, item ->
                            onProgress(index, files.size, item.displayName)
                            when (
                                val res = core.sftpUpload(
                                    agentId = device.agentId,
                                    peerName = device.name,
                                    localPath = item.file.absolutePath,
                                    remoteName = item.displayName,
                                    sizeBytes = item.sizeBytes,
                                )
                            ) {
                                is RpcResult.Ok -> okCount++
                                is RpcResult.Err -> lastErr = res.message
                            }
                        }
                        okCount to lastErr
                    },
                    onDismiss = { finish() },
                )
            }
        }
    }

    override fun onDestroy() {
        cleanupStagedFiles()
        super.onDestroy()
    }

    private suspend fun stageIncomingIntent(incoming: Intent?): List<StagedFile> = withContext(Dispatchers.IO) {
        if (incoming == null) return@withContext emptyList()
        val stagingDir = File(cacheDir, "share-staging").apply { mkdirs() }
        val result = mutableListOf<StagedFile>()

        val uris = mutableListOf<Uri>()
        when (incoming.action) {
            Intent.ACTION_SEND -> {
                val uri = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
                    incoming.getParcelableExtra(Intent.EXTRA_STREAM, Uri::class.java)
                } else {
                    @Suppress("DEPRECATION")
                    incoming.getParcelableExtra(Intent.EXTRA_STREAM)
                }
                if (uri != null) {
                    uris.add(uri)
                } else {
                    val sharedText = incoming.getStringExtra(Intent.EXTRA_TEXT)
                    if (!sharedText.isNullOrBlank()) {
                        val name = "shared-${System.currentTimeMillis()}.txt"
                        val batchDir = File(stagingDir, UUID.randomUUID().toString()).apply { mkdirs() }
                        val dst = File(batchDir, name)
                        dst.writeText(sharedText)
                        result.add(StagedFile(dst, name, dst.length()))
                    }
                }
            }
            Intent.ACTION_SEND_MULTIPLE -> {
                val list = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
                    incoming.getParcelableArrayListExtra(Intent.EXTRA_STREAM, Uri::class.java)
                } else {
                    @Suppress("DEPRECATION")
                    incoming.getParcelableArrayListExtra(Intent.EXTRA_STREAM)
                }
                if (list != null) uris.addAll(list)
            }
        }

        for (uri in uris) {
            val displayName = resolveDisplayName(uri) ?: "file-${System.currentTimeMillis()}"
            val safeName = displayName.replace(Regex("[^a-zA-Z0-9._\\-\\u4e00-\\u9fa5]"), "_")
            val batchDir = File(stagingDir, UUID.randomUUID().toString()).apply { mkdirs() }
            val dst = File(batchDir, safeName)
            try {
                contentResolver.openInputStream(uri)?.use { input ->
                    dst.outputStream().use { output ->
                        input.copyTo(output, bufferSize = 64 * 1024)
                    }
                }
                if (dst.exists()) {
                    result.add(StagedFile(dst, displayName, dst.length()))
                }
            } catch (t: Throwable) {
                core.appendLog("WARN", "ShareReceiver", "Failed staging URI $uri: ${t.message}")
            }
        }

        stagedFiles.clear()
        stagedFiles.addAll(result)
        result
    }

    private fun resolveDisplayName(uri: Uri): String? {
        runCatching {
            contentResolver.query(uri, arrayOf(OpenableColumns.DISPLAY_NAME), null, null, null)?.use { cursor ->
                if (cursor.moveToFirst()) {
                    val idx = cursor.getColumnIndex(OpenableColumns.DISPLAY_NAME)
                    if (idx >= 0) return cursor.getString(idx)
                }
            }
        }
        return uri.lastPathSegment?.substringAfterLast('/')
    }

    private fun cleanupStagedFiles() {
        stagedFiles.forEach {
            runCatching { it.file.delete() }
            runCatching { it.file.parentFile?.delete() }
        }
        stagedFiles.clear()
    }

    @Composable
    private fun SharePickerSheet(
        isZh: Boolean,
        devices: List<FleetDevice>,
        onLoadFiles: suspend () -> List<StagedFile>,
        onRefreshDevices: suspend () -> Unit,
        onUpload: suspend (FleetDevice, List<StagedFile>, (Int, Int, String) -> Unit) -> Pair<Int, String?>,
        onDismiss: () -> Unit,
    ) {
        val scope = rememberCoroutineScope()
        var files by remember { mutableStateOf<List<StagedFile>>(emptyList()) }
        var loading by remember { mutableStateOf(true) }
        var uploading by remember { mutableStateOf(false) }
        var progressIndex by remember { mutableIntStateOf(0) }
        var currentFileName by remember { mutableStateOf("") }
        var doneSummary by remember { mutableStateOf<Pair<Boolean, String>?>(null) }

        LaunchedEffect(Unit) {
            launch { onRefreshDevices() }
            files = onLoadFiles()
            loading = false
        }

        Box(
            modifier = Modifier
                .fillMaxSize()
                .background(Color.Black.copy(alpha = 0.45f))
                .clickable(enabled = !uploading, onClick = onDismiss),
            contentAlignment = Alignment.BottomCenter,
        ) {
            Surface(
                modifier = Modifier
                    .fillMaxWidth()
                    .clickable(enabled = false) {},
                shape = RoundedCornerShape(topStart = 24.dp, topEnd = 24.dp),
                color = MaterialTheme.colorScheme.surface,
                tonalElevation = 6.dp,
            ) {
                Column(
                    modifier = Modifier
                        .fillMaxWidth()
                        .navigationBarsPadding()
                        .padding(horizontal = 20.dp, vertical = 16.dp),
                ) {
                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        verticalAlignment = Alignment.CenterVertically,
                        horizontalArrangement = Arrangement.SpaceBetween,
                    ) {
                        Row(verticalAlignment = Alignment.CenterVertically) {
                            Icon(
                                imageVector = Icons.Rounded.UploadFile,
                                contentDescription = null,
                                tint = MaterialTheme.colorScheme.primary,
                                modifier = Modifier.size(24.dp),
                            )
                            Spacer(Modifier.width(10.dp))
                            Column {
                                Text(
                                    text = if (isZh) "通过 MeshHarbor 发送" else "Send via MeshHarbor",
                                    style = MaterialTheme.typography.titleMedium,
                                    fontWeight = FontWeight.SemiBold,
                                )
                                val totalBytes = files.sumOf { it.sizeBytes }
                                Text(
                                    text = if (isZh) {
                                        "${files.size} 个文件 · ${formatBytes(totalBytes)}"
                                    } else {
                                        "${files.size} file(s) · ${formatBytes(totalBytes)}"
                                    },
                                    style = MaterialTheme.typography.bodySmall,
                                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                                )
                            }
                        }
                        IconButton(onClick = onDismiss, enabled = !uploading) {
                            Icon(Icons.Rounded.Close, contentDescription = "Close")
                        }
                    }

                    Spacer(Modifier.height(12.dp))
                    HorizontalDivider(color = MaterialTheme.colorScheme.outlineVariant)
                    Spacer(Modifier.height(12.dp))

                    when {
                        loading -> {
                            Row(
                                modifier = Modifier
                                    .fillMaxWidth()
                                    .padding(vertical = 28.dp),
                                horizontalArrangement = Arrangement.Center,
                                verticalAlignment = Alignment.CenterVertically,
                            ) {
                                CircularProgressIndicator(modifier = Modifier.size(22.dp), strokeWidth = 2.5.dp)
                                Spacer(Modifier.width(12.dp))
                                Text(if (isZh) "正在准备文件…" else "Preparing shared files…")
                            }
                        }
                        doneSummary != null -> {
                            val (ok, msg) = doneSummary!!
                            Column(
                                modifier = Modifier
                                    .fillMaxWidth()
                                    .padding(vertical = 24.dp),
                                horizontalAlignment = Alignment.CenterHorizontally,
                            ) {
                                Icon(
                                    imageVector = if (ok) Icons.Rounded.CheckCircle else Icons.Rounded.ErrorOutline,
                                    contentDescription = null,
                                    tint = if (ok) MeshHarborGreen else MeshHarborRed,
                                    modifier = Modifier.size(44.dp),
                                )
                                Spacer(Modifier.height(10.dp))
                                Text(msg, style = MaterialTheme.typography.bodyLarge, fontWeight = FontWeight.Medium)
                                Spacer(Modifier.height(14.dp))
                                TextButton(onClick = onDismiss) {
                                    Text(if (isZh) "完成" else "Done")
                                }
                            }
                        }
                        uploading -> {
                            Column(
                                modifier = Modifier
                                    .fillMaxWidth()
                                    .padding(vertical = 20.dp),
                            ) {
                                Text(
                                    text = if (isZh) {
                                        "正在发送 (${progressIndex + 1}/${files.size}): $currentFileName"
                                    } else {
                                        "Sending (${progressIndex + 1}/${files.size}): $currentFileName"
                                    },
                                    maxLines = 1,
                                    overflow = TextOverflow.Ellipsis,
                                    style = MaterialTheme.typography.bodyMedium,
                                )
                                Spacer(Modifier.height(10.dp))
                                LinearProgressIndicator(
                                    progress = {
                                        if (files.isEmpty()) 0f else (progressIndex + 1f) / files.size.toFloat()
                                    },
                                    modifier = Modifier.fillMaxWidth(),
                                )
                            }
                        }
                        files.isEmpty() -> {
                            Text(
                                text = if (isZh) "未找到可发送的文件" else "No shareable files found",
                                modifier = Modifier.padding(vertical = 24.dp),
                                color = MaterialTheme.colorScheme.onSurfaceVariant,
                            )
                        }
                        devices.isEmpty() -> {
                            Text(
                                text = if (isZh) {
                                    "当前没有在线的 MeshHarbor 设备。请先打开应用连接网络。"
                                } else {
                                    "No online MeshHarbor peers found. Open MeshHarbor and connect first."
                                },
                                modifier = Modifier.padding(vertical = 24.dp),
                                color = MaterialTheme.colorScheme.onSurfaceVariant,
                            )
                        }
                        else -> {
                            Text(
                                text = if (isZh) "选择接收设备" else "Select recipient device",
                                style = MaterialTheme.typography.labelLarge,
                                color = MaterialTheme.colorScheme.onSurfaceVariant,
                                modifier = Modifier.padding(bottom = 8.dp),
                            )
                            LazyColumn(
                                modifier = Modifier
                                    .fillMaxWidth()
                                    .heightIn(max = 320.dp),
                                verticalArrangement = Arrangement.spacedBy(8.dp),
                            ) {
                                items(devices, key = { it.agentId }) { device ->
                                    Surface(
                                        modifier = Modifier
                                            .fillMaxWidth()
                                            .clip(RoundedCornerShape(14.dp))
                                            .clickable {
                                                uploading = true
                                                scope.launch {
                                                    val (okCount, err) = onUpload(device, files) { idx, _, fname ->
                                                        progressIndex = idx
                                                        currentFileName = fname
                                                    }
                                                    uploading = false
                                                    doneSummary = if (err == null && okCount == files.size) {
                                                        true to if (isZh) {
                                                            "已发送 $okCount 个文件到 ${device.name}"
                                                        } else {
                                                            "Sent $okCount file(s) to ${device.name}"
                                                        }
                                                    } else {
                                                        false to (err ?: "Upload failed ($okCount/${files.size})")
                                                    }
                                                }
                                            },
                                        color = MaterialTheme.colorScheme.surfaceVariant.copy(alpha = 0.55f),
                                        shape = RoundedCornerShape(14.dp),
                                    ) {
                                        Row(
                                            modifier = Modifier
                                                .fillMaxWidth()
                                                .padding(horizontal = 14.dp, vertical = 12.dp),
                                            verticalAlignment = Alignment.CenterVertically,
                                        ) {
                                            Box(
                                                modifier = Modifier
                                                    .size(38.dp)
                                                    .clip(CircleShape)
                                                    .background(MaterialTheme.colorScheme.primary.copy(alpha = 0.14f)),
                                                contentAlignment = Alignment.Center,
                                            ) {
                                                val isMobile = device.os.lowercase() in setOf("android", "ios")
                                                Icon(
                                                    imageVector = if (isMobile) Icons.Rounded.PhoneAndroid else Icons.Rounded.Computer,
                                                    contentDescription = null,
                                                    tint = MaterialTheme.colorScheme.primary,
                                                    modifier = Modifier.size(20.dp),
                                                )
                                            }
                                            Spacer(Modifier.width(12.dp))
                                            Column(modifier = Modifier.weight(1f)) {
                                                Text(
                                                    text = device.name,
                                                    style = MaterialTheme.typography.bodyLarge,
                                                    fontWeight = FontWeight.Medium,
                                                    maxLines = 1,
                                                    overflow = TextOverflow.Ellipsis,
                                                )
                                                Text(
                                                    text = listOfNotNull(
                                                        device.overlayIp,
                                                        device.rttMs?.let { "${it}ms" },
                                                    ).joinToString(" · "),
                                                    style = MaterialTheme.typography.bodySmall,
                                                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                                                )
                                            }
                                            Box(
                                                modifier = Modifier
                                                    .size(8.dp)
                                                    .clip(CircleShape)
                                                    .background(MeshHarborGreen),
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
