package fans.itachi.meshharbor.ui.screens

import android.content.ClipData
import android.content.ClipboardManager
import androidx.compose.foundation.background
import androidx.compose.foundation.clickable
import androidx.compose.foundation.horizontalScroll
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.imePadding
import androidx.compose.foundation.layout.navigationBarsPadding
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.statusBarsPadding
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.itemsIndexed
import androidx.compose.foundation.lazy.rememberLazyListState
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.text.BasicTextField
import androidx.compose.foundation.text.KeyboardActions
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.rounded.ArrowBack
import androidx.compose.material.icons.automirrored.rounded.Send
import androidx.compose.material.icons.rounded.Add
import androidx.compose.material.icons.rounded.ContentCopy
import androidx.compose.material.icons.rounded.Remove
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.DisposableEffect
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableFloatStateOf
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.SolidColor
import androidx.compose.ui.layout.onSizeChanged
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.platform.LocalDensity
import androidx.compose.ui.text.AnnotatedString
import androidx.compose.ui.text.TextStyle
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.input.ImeAction
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import fans.itachi.meshharbor.core.MeshHarborCore
import fans.itachi.meshharbor.core.RpcResult
import fans.itachi.meshharbor.terminal.AnsiTerminalBuffer
import fans.itachi.meshharbor.ui.i18n.LocalStrings
import kotlinx.coroutines.launch

/**
 * Built-in passwordless MeshHarbor SSH Terminal.
 * Wired directly to `ssh.connect` / `sshWrite` / `sshResize` / `sshClose` and `NativeCallbacks.onSshData`.
 */
@Composable
fun TerminalScreen(
    core: MeshHarborCore,
    agentId: String,
    deviceName: String,
    onClose: () -> Unit,
) {
    val strings = LocalStrings.current
    val context = LocalContext.current
    val density = LocalDensity.current
    val scope = rememberCoroutineScope()

    val buffer = remember { AnsiTerminalBuffer() }
    var renderedLines by remember { mutableStateOf<List<AnnotatedString>>(emptyList()) }
    var sessionId by remember { mutableStateOf<String?>(null) }
    var statusLabel by remember { mutableStateOf(strings.terminalConnecting) }
    var fontSizeSp by remember { mutableFloatStateOf(13f) }
    var ctrlArmed by remember { mutableStateOf(false) }
    var inputBuffer by remember { mutableStateOf("") }
    var termCols by remember { mutableIntStateOf(80) }
    var termRows by remember { mutableIntStateOf(24) }

    val listState = rememberLazyListState()

    fun refreshRendered() {
        renderedLines = buffer.snapshotAnnotatedLines()
    }

    fun sendBytes(bytes: ByteArray) {
        val sid = sessionId ?: return
        core.sshWrite(sid, bytes)
    }

    fun sendString(text: String) {
        if (text.isEmpty()) return
        if (ctrlArmed && text.length == 1) {
            val ch = text[0].lowercaseChar()
            ctrlArmed = false
            if (ch in 'a'..'z') {
                sendBytes(byteArrayOf((ch.code - 'a'.code + 1).toByte()))
                return
            }
        }
        sendBytes(text.toByteArray(Charsets.UTF_8))
    }

    LaunchedEffect(agentId) {
        buffer.clear()
        buffer.appendText("Connecting to $deviceName via MeshHarbor passwordless SSH...\r\n")
        refreshRendered()

        when (val res = core.sshConnect(agentId, termCols, termRows)) {
            is RpcResult.Ok -> {
                val sid = res.value
                sessionId = sid
                statusLabel = "${termCols}×${termRows}"
                core.registerSshListener(sid) { data ->
                    buffer.append(data)
                    scope.launch {
                        refreshRendered()
                    }
                }
            }
            is RpcResult.Err -> {
                statusLabel = strings.terminalDisconnected
                buffer.appendText("\u001B[31mError: ${res.message}\u001B[0m\r\n")
                refreshRendered()
            }
        }
    }

    DisposableEffect(Unit) {
        onDispose {
            sessionId?.let { core.sshClose(it) }
        }
    }

    LaunchedEffect(renderedLines.size) {
        if (renderedLines.isNotEmpty()) {
            listState.scrollToItem(renderedLines.lastIndex)
        }
    }

    LaunchedEffect(termCols, termRows, sessionId) {
        val sid = sessionId ?: return@LaunchedEffect
        core.sshResize(sid, termCols, termRows)
        statusLabel = "${termCols}×${termRows}"
    }

    Column(
        modifier = Modifier
            .fillMaxSize()
            .background(Color(0xFF0D1117))
            .statusBarsPadding()
            .navigationBarsPadding()
            .imePadding(),
    ) {
        // Top Header Bar
        Row(
            modifier = Modifier
                .fillMaxWidth()
                .background(Color(0xFF161B22))
                .padding(horizontal = 8.dp, vertical = 6.dp),
            verticalAlignment = Alignment.CenterVertically,
        ) {
            IconButton(onClick = onClose) {
                Icon(Icons.AutoMirrored.Rounded.ArrowBack, contentDescription = strings.close, tint = Color(0xFFE6EDF3))
            }
            Column(modifier = Modifier.weight(1f)) {
                Text(
                    text = "SSH · $deviceName",
                    color = Color(0xFFE6EDF3),
                    style = MaterialTheme.typography.titleMedium,
                    maxLines = 1,
                    overflow = TextOverflow.Ellipsis,
                )
                Text(
                    text = statusLabel,
                    color = Color(0xFF8B949E),
                    style = MaterialTheme.typography.labelSmall,
                )
            }
            IconButton(onClick = { fontSizeSp = (fontSizeSp - 1f).coerceAtLeast(10f) }) {
                Icon(Icons.Rounded.Remove, contentDescription = "A-", tint = Color(0xFF8B949E), modifier = Modifier.size(18.dp))
            }
            IconButton(onClick = { fontSizeSp = (fontSizeSp + 1f).coerceAtMost(20f) }) {
                Icon(Icons.Rounded.Add, contentDescription = "A+", tint = Color(0xFF8B949E), modifier = Modifier.size(18.dp))
            }
            IconButton(
                onClick = {
                    val cm = context.getSystemService(ClipboardManager::class.java)
                    cm?.setPrimaryClip(ClipData.newPlainText("MeshHarborSSH", buffer.plainText()))
                    core.emitToast(strings.copied)
                },
            ) {
                Icon(Icons.Rounded.ContentCopy, contentDescription = strings.copyOutput, tint = Color(0xFFE6EDF3), modifier = Modifier.size(18.dp))
            }
        }

        HorizontalDivider(color = Color(0xFF30363D))

        // Terminal Scrollable Output Area
        Box(
            modifier = Modifier
                .weight(1f)
                .fillMaxWidth()
                .onSizeChanged { sz ->
                    val charWidthPx = with(density) { (fontSizeSp * 0.62f).sp.toPx() }.coerceAtLeast(8f)
                    val lineHeightPx = with(density) { (fontSizeSp * 1.35f).sp.toPx() }.coerceAtLeast(14f)
                    val cols = (sz.width / charWidthPx).toInt().coerceIn(32, 240)
                    val rows = (sz.height / lineHeightPx).toInt().coerceIn(10, 120)
                    if (cols != termCols) termCols = cols
                    if (rows != termRows) termRows = rows
                },
        ) {
            LazyColumn(
                state = listState,
                modifier = Modifier
                    .fillMaxSize()
                    .padding(horizontal = 10.dp, vertical = 8.dp),
            ) {
                itemsIndexed(renderedLines) { _, line ->
                    Text(
                        text = line,
                        style = TextStyle(
                            fontFamily = FontFamily.Monospace,
                            fontSize = fontSizeSp.sp,
                            lineHeight = (fontSizeSp * 1.35f).sp,
                            color = AnsiTerminalBuffer.DEFAULT_FG,
                        ),
                    )
                }
            }
        }

        HorizontalDivider(color = Color(0xFF30363D))

        // Direct command / interactive typing strip
        Row(
            modifier = Modifier
                .fillMaxWidth()
                .background(Color(0xFF161B22))
                .padding(horizontal = 10.dp, vertical = 6.dp),
            verticalAlignment = Alignment.CenterVertically,
        ) {
            Text(
                text = "$",
                color = Color(0xFF3FB950),
                fontFamily = FontFamily.Monospace,
                fontWeight = FontWeight.Bold,
                fontSize = 14.sp,
            )
            Spacer(Modifier.width(8.dp))
            BasicTextField(
                value = inputBuffer,
                onValueChange = { next ->
                    if (ctrlArmed && next.length > inputBuffer.length) {
                        val added = next.substring(inputBuffer.length)
                        sendString(added)
                    } else {
                        inputBuffer = next
                    }
                },
                modifier = Modifier.weight(1f),
                singleLine = true,
                textStyle = TextStyle(
                    color = Color(0xFFE6EDF3),
                    fontFamily = FontFamily.Monospace,
                    fontSize = 14.sp,
                ),
                cursorBrush = SolidColor(Color(0xFF58A6FF)),
                keyboardOptions = KeyboardOptions(
                    keyboardType = KeyboardType.Ascii,
                    autoCorrectEnabled = false,
                    imeAction = ImeAction.Send,
                ),
                keyboardActions = KeyboardActions(
                    onSend = {
                        sendString(inputBuffer + "\r")
                        inputBuffer = ""
                    },
                ),
                decorationBox = { inner ->
                    if (inputBuffer.isEmpty()) {
                        Text(
                            text = if (ctrlArmed) "Ctrl + key…" else "Type command or tap keys below…",
                            color = Color(0xFF6E7681),
                            fontFamily = FontFamily.Monospace,
                            fontSize = 13.sp,
                        )
                    }
                    inner()
                },
            )
            IconButton(
                onClick = {
                    sendString(inputBuffer + "\r")
                    inputBuffer = ""
                },
                modifier = Modifier.size(36.dp),
            ) {
                Icon(Icons.AutoMirrored.Rounded.Send, contentDescription = "Send", tint = Color(0xFF58A6FF), modifier = Modifier.size(18.dp))
            }
        }

        // Extra Keys Accessory Bar (Esc, Tab, Ctrl, Arrows, |, /, ~, -, Paste)
        Row(
            modifier = Modifier
                .fillMaxWidth()
                .background(Color(0xFF0D1117))
                .horizontalScroll(rememberScrollState())
                .padding(horizontal = 8.dp, vertical = 6.dp),
            horizontalArrangement = Arrangement.spacedBy(6.dp),
            verticalAlignment = Alignment.CenterVertically,
        ) {
            AccessoryKey("Esc") { sendBytes(byteArrayOf(0x1B)) }
            AccessoryKey("Tab") { sendBytes(byteArrayOf(0x09)) }
            AccessoryKey("Ctrl", active = ctrlArmed) { ctrlArmed = !ctrlArmed }
            AccessoryKey("Ctrl+C") { sendBytes(byteArrayOf(0x03)) }
            AccessoryKey("↑") { sendString("\u001B[A") }
            AccessoryKey("↓") { sendString("\u001B[B") }
            AccessoryKey("←") { sendString("\u001B[D") }
            AccessoryKey("→") { sendString("\u001B[C") }
            AccessoryKey("|") { sendString("|") }
            AccessoryKey("/") { sendString("/") }
            AccessoryKey("~") { sendString("~") }
            AccessoryKey("-") { sendString("-") }
            AccessoryKey("⌫") { sendBytes(byteArrayOf(0x7F)) }
            AccessoryKey(strings.paste) {
                val cm = context.getSystemService(ClipboardManager::class.java)
                val clip = cm?.primaryClip?.getItemAt(0)?.coerceToText(context)?.toString().orEmpty()
                if (clip.isNotEmpty()) sendString(clip)
            }
        }
    }
}

@Composable
private fun AccessoryKey(
    label: String,
    active: Boolean = false,
    onClick: () -> Unit,
) {
    Surface(
        shape = RoundedCornerShape(8.dp),
        color = if (active) Color(0xFF0A84FF) else Color(0xFF21262D),
        modifier = Modifier
            .clip(RoundedCornerShape(8.dp))
            .clickable(onClick = onClick),
    ) {
        Text(
            text = label,
            color = if (active) Color.White else Color(0xFFE6EDF3),
            fontFamily = FontFamily.Monospace,
            fontSize = 12.sp,
            fontWeight = FontWeight.Medium,
            modifier = Modifier.padding(horizontal = 11.dp, vertical = 9.dp),
        )
    }
}
