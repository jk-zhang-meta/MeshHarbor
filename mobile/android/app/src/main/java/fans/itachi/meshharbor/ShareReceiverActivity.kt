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
import androidx.compose.material.icons.rounded.ContentPaste
import androidx.compose.material.icons.rounded.ErrorOutline
import androidx.compose.material.icons.rounded.PhoneAndroid
import androidx.compose.material.icons.rounded.UploadFile
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.LinearProgressIndicator
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.Surface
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
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import fans.itachi.meshharbor.core.FleetDevice
import fans.itachi.meshharbor.core.QuickDropJob
import fans.itachi.meshharbor.core.QuickDropJobStatus
import fans.itachi.meshharbor.core.RpcResult
import fans.itachi.meshharbor.core.formatBytes
import fans.itachi.meshharbor.service.QuickDropTransferService
import fans.itachi.meshharbor.ui.theme.MeshHarborGreen
import fans.itachi.meshharbor.ui.theme.MeshHarborRed
import fans.itachi.meshharbor.ui.theme.MeshHarborTheme
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext

/**
 * Handles Android `ACTION_SEND` and `ACTION_SEND_MULTIPLE` share intents from Gallery, WeChat,
 * Files, Browser, etc.
 *
 * Hard K-03 Ownership Invariant:
 * - NEVER deletes staging files in `onDestroy()`!
 * - Incoming items are staged directly into `core.quickDropQueueStore` (`filesDir/quickdrop_queue/`)
 *   and handed to `QuickDropTransferService` (ForegroundService), which owns file cleanup strictly
 *   after terminal `COMPLETED` / `FAILED` / `CANCELLED` confirmation.
 * - Also offers one-tap "Send to MeshHarbor Clipboard" whenever shared text is present (K-04).
 */
class ShareReceiverActivity : ComponentActivity() {

    private data class IncomingSharePayload(
        val uris: List<Pair<Uri, Pair<String, Long>>>,
        val sharedText: String?,
        val isSensitive: Boolean = false,
    ) {
        val itemCount: Int
            get() = uris.size + if (!sharedText.isNullOrBlank() && uris.isEmpty()) 1 else 0

        val totalSizeBytes: Long
            get() = if (uris.isNotEmpty()) {
                uris.sumOf { it.second.second }
            } else {
                sharedText?.toByteArray(Charsets.UTF_8)?.size?.toLong() ?: 0L
            }
    }

    private val core get() = MeshHarborApplication.instance.core

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)

        setContent {
            val prefs by core.preferences.collectAsState()
            val devices by core.devices.collectAsState()
            val allJobs by core.quickDropJobs.collectAsState()
            val isZh = prefs.language.wire == "zh"

            MeshHarborTheme(themeMode = prefs.themeMode) {
                SharePickerSheet(
                    isZh = isZh,
                    devices = devices.filter { it.online && !it.isSelf },
                    allJobs = allJobs,
                    onInspectIntent = { inspectIncomingIntent(intent) },
                    onRefreshDevices = { core.refreshFleet() },
                    onSendToClipboard = { text, isSensitive ->
                        val capturedEpoch = core.currentAccountEpoch()
                        val capturedAccountId = core.activeAccount.value?.id
                        val decision = core.universalClipboard.evaluateLocalPush(
                            config = core.clipboardConfig.value,
                            text = text,
                            isSensitive = isSensitive,
                            forcePush = true,
                            expectedEpoch = capturedEpoch,
                            fromSystemClipboard = false,
                        )
                        if (!decision.shouldPush) {
                            val msg = when (decision.skipReason) {
                                "sensitive_skipped" -> if (isZh) "已跳过敏感剪贴板内容" else "Skipped sensitive clipboard content"
                                "exceeds_max_bytes" -> if (isZh) "剪贴板文本超过大小限制" else "Clipboard text exceeds size limit"
                                "stale_account_epoch" -> if (isZh) "账号已切换，请重试" else "Account changed, please retry"
                                else -> if (isZh) "没有可发送的文本内容" else "No text to send to clipboard"
                            }
                            false to msg
                        } else {
                            when (
                                val res = core.pushClipboardText(
                                    text = text,
                                    concealed = isSensitive,
                                    sha256 = decision.sha256,
                                    expectedEpoch = capturedEpoch,
                                    expectedAccountId = capturedAccountId,
                                    replacesSystemClipboard = false,
                                )
                            ) {
                                is RpcResult.Ok -> {
                                    if (res.value.skippedConcealed) {
                                        false to if (isZh) "已跳过敏感剪贴板内容" else "Skipped sensitive clipboard content"
                                    } else {
                                        true to if (isZh) "已发送到 MeshHarbor 剪贴板" else "Sent to MeshHarbor Clipboard"
                                    }
                                }
                                is RpcResult.Err -> false to res.message
                            }
                        }
                    },
                    onEnqueueToDevice = { device, payload ->
                        enqueuePayloadForService(device, payload)
                    },
                    onCancelJob = { jobId ->
                        QuickDropTransferService.cancelJob(this@ShareReceiverActivity, jobId)
                    },
                    onDismiss = { finish() },
                )
            }
        }
    }

    // Intentionally NO staging file deletion in onDestroy(): `QuickDropTransferService` owns
    // all files under `filesDir/quickdrop_queue/` until terminal confirmation!

    private suspend fun inspectIncomingIntent(incoming: Intent?): IncomingSharePayload = withContext(Dispatchers.IO) {
        if (incoming == null) return@withContext IncomingSharePayload(emptyList(), null)
        val uris = mutableListOf<Uri>()
        var text: String? = null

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
                }
                text = incoming.getStringExtra(Intent.EXTRA_TEXT)?.takeIf { it.isNotBlank() }
            }
            Intent.ACTION_SEND_MULTIPLE -> {
                val list = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
                    incoming.getParcelableArrayListExtra(Intent.EXTRA_STREAM, Uri::class.java)
                } else {
                    @Suppress("DEPRECATION")
                    incoming.getParcelableArrayListExtra(Intent.EXTRA_STREAM)
                }
                if (list != null) uris.addAll(list)
                text = incoming.getStringExtra(Intent.EXTRA_TEXT)?.takeIf { it.isNotBlank() }
            }
        }

        val resolved = uris.map { uri ->
            uri to resolveDisplayNameAndSize(uri)
        }
        val sensitive = core.isIntentSensitive(incoming)
        IncomingSharePayload(uris = resolved, sharedText = text, isSensitive = sensitive)
    }

    private suspend fun enqueuePayloadForService(
        device: FleetDevice,
        payload: IncomingSharePayload,
    ): List<String> {
        // Run staging, queue publication, and service start inside Application-scoped NonCancellable
        // execution so Activity dismissal/destruction mid-staging NEVER strands files (P1-09).
        if (payload.uris.isNotEmpty()) {
            val items = payload.uris.map { (uri, meta) -> uri to meta.first }
            return core.stageAndEnqueueUrisAsync(
                targetDeviceId = device.agentId,
                targetDeviceName = device.name,
                items = items,
            ).await()
        }
        if (!payload.sharedText.isNullOrBlank()) {
            val job = core.enqueueQuickDropText(
                targetDeviceId = device.agentId,
                targetDeviceName = device.name,
                text = payload.sharedText,
                displayName = payload.sharedText.lineSequence().firstOrNull()?.take(36)?.ifBlank { "Text" } ?: "Text",
            )
            return if (job != null) listOf(job.jobId) else emptyList()
        }
        return emptyList()
    }

    private fun resolveDisplayNameAndSize(uri: Uri): Pair<String, Long> {
        var name: String? = null
        var size = 0L
        runCatching {
            contentResolver.query(
                uri,
                arrayOf(OpenableColumns.DISPLAY_NAME, OpenableColumns.SIZE),
                null,
                null,
                null,
            )?.use { cursor ->
                if (cursor.moveToFirst()) {
                    val nameIdx = cursor.getColumnIndex(OpenableColumns.DISPLAY_NAME)
                    val sizeIdx = cursor.getColumnIndex(OpenableColumns.SIZE)
                    if (nameIdx >= 0) name = cursor.getString(nameIdx)
                    if (sizeIdx >= 0 && !cursor.isNull(sizeIdx)) size = cursor.getLong(sizeIdx)
                }
            }
        }
        val finalName = name ?: uri.lastPathSegment?.substringAfterLast('/') ?: "file-${System.currentTimeMillis()}"
        return finalName to size
    }

    @Composable
    private fun SharePickerSheet(
        isZh: Boolean,
        devices: List<FleetDevice>,
        allJobs: List<QuickDropJob>,
        onInspectIntent: suspend () -> IncomingSharePayload,
        onRefreshDevices: suspend () -> Unit,
        onSendToClipboard: suspend (String, Boolean) -> Pair<Boolean, String>,
        onEnqueueToDevice: suspend (FleetDevice, IncomingSharePayload) -> List<String>,
        onCancelJob: (String) -> Unit,
        onDismiss: () -> Unit,
    ) {
        val scope = rememberCoroutineScope()
        var payload by remember { mutableStateOf<IncomingSharePayload?>(null) }
        var loading by remember { mutableStateOf(true) }
        var staging by remember { mutableStateOf(false) }
        var trackedJobIds by remember { mutableStateOf<List<String>>(emptyList()) }
        var clipboardDone by remember { mutableStateOf<Pair<Boolean, String>?>(null) }

        LaunchedEffect(Unit) {
            launch { onRefreshDevices() }
            payload = onInspectIntent()
            loading = false
        }

        val trackedJobs = remember(allJobs, trackedJobIds) {
            if (trackedJobIds.isEmpty()) emptyList() else allJobs.filter { it.jobId in trackedJobIds }
        }

        Box(
            modifier = Modifier
                .fillMaxSize()
                .background(Color.Black.copy(alpha = 0.45f))
                .clickable(enabled = !staging, onClick = onDismiss),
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
                                    text = if (isZh) "通过 MeshHarbor 快传" else "Quick Drop via MeshHarbor",
                                    style = MaterialTheme.typography.titleMedium,
                                    fontWeight = FontWeight.SemiBold,
                                )
                                val p = payload
                                val count = p?.itemCount ?: 0
                                val totalBytes = p?.totalSizeBytes ?: 0L
                                Text(
                                    text = if (isZh) {
                                        "$count 项 · ${formatBytes(totalBytes)}"
                                    } else {
                                        "$count item(s) · ${formatBytes(totalBytes)}"
                                    },
                                    style = MaterialTheme.typography.bodySmall,
                                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                                )
                            }
                        }
                        IconButton(onClick = onDismiss, enabled = !staging) {
                            Icon(Icons.Rounded.Close, contentDescription = "Close")
                        }
                    }

                    Spacer(Modifier.height(12.dp))
                    HorizontalDivider(color = MaterialTheme.colorScheme.outlineVariant)
                    Spacer(Modifier.height(12.dp))

                    when {
                        loading || staging -> {
                            Row(
                                modifier = Modifier
                                    .fillMaxWidth()
                                    .padding(vertical = 28.dp),
                                horizontalArrangement = Arrangement.Center,
                                verticalAlignment = Alignment.CenterVertically,
                            ) {
                                CircularProgressIndicator(modifier = Modifier.size(22.dp), strokeWidth = 2.5.dp)
                                Spacer(Modifier.width(12.dp))
                                Text(
                                    if (staging) {
                                        if (isZh) "正在加入后台传输队列…" else "Staging to background queue…"
                                    } else {
                                        if (isZh) "正在读取分享内容…" else "Preparing shared content…"
                                    },
                                )
                            }
                        }
                        clipboardDone != null -> {
                            val (ok, msg) = clipboardDone!!
                            Column(
                                modifier = Modifier
                                    .fillMaxWidth()
                                    .padding(vertical = 20.dp),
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
                                Spacer(Modifier.height(12.dp))
                                TextButton(onClick = onDismiss) {
                                    Text(if (isZh) "完成" else "Done")
                                }
                            }
                        }
                        trackedJobs.isNotEmpty() -> {
                            Column(
                                modifier = Modifier.fillMaxWidth(),
                                verticalArrangement = Arrangement.spacedBy(10.dp),
                            ) {
                                Text(
                                    text = if (isZh) {
                                        "已交由后台服务传输，可随时关闭此窗口"
                                    } else {
                                        "Uploading in background service — safe to close"
                                    },
                                    style = MaterialTheme.typography.bodySmall,
                                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                                )
                                trackedJobs.forEach { job ->
                                    Column(verticalArrangement = Arrangement.spacedBy(4.dp)) {
                                        Row(
                                            modifier = Modifier.fillMaxWidth(),
                                            verticalAlignment = Alignment.CenterVertically,
                                            horizontalArrangement = Arrangement.SpaceBetween,
                                        ) {
                                            Text(
                                                text = job.displayName,
                                                style = MaterialTheme.typography.bodyMedium,
                                                fontWeight = FontWeight.Medium,
                                                maxLines = 1,
                                                overflow = TextOverflow.Ellipsis,
                                                modifier = Modifier.weight(1f),
                                            )
                                            if (!job.status.isTerminal) {
                                                TextButton(onClick = { onCancelJob(job.jobId) }) {
                                                    Text(if (isZh) "取消" else "Cancel", color = MeshHarborRed)
                                                }
                                            } else {
                                                Icon(
                                                    imageVector = if (job.status == QuickDropJobStatus.COMPLETED) {
                                                        Icons.Rounded.CheckCircle
                                                    } else {
                                                        Icons.Rounded.ErrorOutline
                                                    },
                                                    contentDescription = null,
                                                    tint = if (job.status == QuickDropJobStatus.COMPLETED) MeshHarborGreen else MeshHarborRed,
                                                    modifier = Modifier.size(20.dp),
                                                )
                                            }
                                        }
                                        LinearProgressIndicator(
                                            progress = { job.progressFraction },
                                            modifier = Modifier.fillMaxWidth(),
                                        )
                                        Text(
                                            text = "${formatBytes(job.bytesSent)} / ${formatBytes(job.sizeBytes)}" +
                                                (job.error?.let { " · $it" } ?: ""),
                                            style = MaterialTheme.typography.labelSmall,
                                            color = if (job.status == QuickDropJobStatus.FAILED) MeshHarborRed else MaterialTheme.colorScheme.onSurfaceVariant,
                                        )
                                    }
                                }
                                Row(
                                    modifier = Modifier.fillMaxWidth(),
                                    horizontalArrangement = Arrangement.End,
                                ) {
                                    TextButton(onClick = onDismiss) {
                                        Text(if (isZh) "后台继续 / 关闭" else "Run in Background")
                                    }
                                }
                            }
                        }
                        payload == null || payload!!.itemCount == 0 -> {
                            Text(
                                text = if (isZh) "未找到可发送的文件或文本" else "No shareable files or text found",
                                modifier = Modifier.padding(vertical = 24.dp),
                                color = MaterialTheme.colorScheme.onSurfaceVariant,
                            )
                        }
                        else -> {
                            val currentPayload = payload!!
                            // Quick Universal Clipboard action whenever shared text is available (K-04)
                            if (!currentPayload.sharedText.isNullOrBlank()) {
                                OutlinedButton(
                                    onClick = {
                                        scope.launch {
                                            clipboardDone = onSendToClipboard(currentPayload.sharedText, currentPayload.isSensitive)
                                        }
                                    },
                                    modifier = Modifier.fillMaxWidth(),
                                    shape = RoundedCornerShape(12.dp),
                                ) {
                                    Icon(Icons.Rounded.ContentPaste, contentDescription = null, modifier = Modifier.size(18.dp))
                                    Spacer(Modifier.width(8.dp))
                                    Text(
                                        if (isZh) "发送到 MeshHarbor 剪贴板" else "Send to MeshHarbor Clipboard",
                                        fontWeight = FontWeight.Medium,
                                    )
                                }
                                Spacer(Modifier.height(12.dp))
                            }

                            if (devices.isEmpty()) {
                                Text(
                                    text = if (isZh) {
                                        "当前没有在线的 MeshHarbor 设备。请先打开应用连接网络。"
                                    } else {
                                        "No online MeshHarbor peers found. Open MeshHarbor and connect first."
                                    },
                                    modifier = Modifier.padding(vertical = 18.dp),
                                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                                )
                            } else {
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
                                                    staging = true
                                                    scope.launch {
                                                        val ids = onEnqueueToDevice(device, currentPayload)
                                                        staging = false
                                                        if (ids.isEmpty()) {
                                                            clipboardDone = false to if (isZh) "文件准备失败" else "Failed to stage file"
                                                        } else {
                                                            trackedJobIds = ids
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
}
