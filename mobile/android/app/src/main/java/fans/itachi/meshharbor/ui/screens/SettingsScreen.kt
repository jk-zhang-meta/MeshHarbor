package fans.itachi.meshharbor.ui.screens

import android.os.Build
import androidx.compose.foundation.background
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
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.rounded.Login
import androidx.compose.material.icons.automirrored.rounded.Logout
import androidx.compose.material.icons.rounded.AccountCircle
import androidx.compose.material.icons.rounded.Check
import androidx.compose.material.icons.rounded.ChevronRight
import androidx.compose.material.icons.rounded.ContentCopy
import androidx.compose.material.icons.rounded.DeleteSweep
import androidx.compose.material.icons.rounded.OpenInBrowser
import androidx.compose.material.icons.rounded.Share
import androidx.compose.material.icons.rounded.VpnKey
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Surface
import androidx.compose.material3.Switch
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
import androidx.compose.ui.draw.clip
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import fans.itachi.meshharbor.core.AppLanguage
import fans.itachi.meshharbor.core.DeviceLoginStart
import fans.itachi.meshharbor.core.InvitePreview
import fans.itachi.meshharbor.core.Ipv6Policy
import fans.itachi.meshharbor.core.MeshHarborCore
import fans.itachi.meshharbor.core.RpcResult
import fans.itachi.meshharbor.core.ThemeMode
import fans.itachi.meshharbor.service.ClipboardSyncTileService
import fans.itachi.meshharbor.service.MeshHarborVpnService
import fans.itachi.meshharbor.ui.components.GroupedCard
import fans.itachi.meshharbor.ui.components.SectionHeader
import fans.itachi.meshharbor.ui.components.SegmentedControl
import fans.itachi.meshharbor.ui.components.StatusPill
import fans.itachi.meshharbor.ui.components.copyToClipboard
import fans.itachi.meshharbor.ui.components.openCustomTab
import fans.itachi.meshharbor.ui.i18n.LocalStrings
import fans.itachi.meshharbor.ui.theme.MeshHarborAmber
import fans.itachi.meshharbor.ui.theme.MeshHarborGreen
import fans.itachi.meshharbor.ui.theme.MeshHarborRed
import kotlinx.coroutines.delay
import kotlinx.coroutines.launch
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale

@Composable
fun SettingsScreen(
    core: MeshHarborCore,
    onOpenSharing: () -> Unit = {},
) {
    val strings = LocalStrings.current
    val context = LocalContext.current
    val scope = rememberCoroutineScope()

    val prefs by core.preferences.collectAsState()
    val activeAccount by core.activeAccount.collectAsState()
    val accounts by core.accounts.collectAsState()
    val inviteStatus by core.inviteStatus.collectAsState()
    val status by core.engineStatus.collectAsState()
    val logs by core.logs.collectAsState()
    val clipboardConfig by core.clipboardConfig.collectAsState()

    var serverUrl by remember(prefs.defaultServerUrl) { mutableStateOf(prefs.defaultServerUrl) }
    var deviceName by remember { mutableStateOf(core.defaultDeviceName) }
    var loginSession by remember { mutableStateOf<DeviceLoginStart?>(null) }
    var loginBusy by remember { mutableStateOf(false) }

    var inviteCode by remember { mutableStateOf("") }
    var invitePreview by remember { mutableStateOf<InvitePreview?>(null) }
    var inviteBusy by remember { mutableStateOf(false) }

    var logsExpanded by remember { mutableStateOf(false) }

    // Automatic Device Login PKCE polling loop while `loginSession != null`
    LaunchedEffect(loginSession) {
        val sess = loginSession ?: return@LaunchedEffect
        val deadlineMs = System.currentTimeMillis() + sess.expiresInSec * 1000L
        while (System.currentTimeMillis() < deadlineMs && loginSession == sess) {
            delay(sess.intervalSec * 1000L)
            when (val res = core.pollDeviceLogin(sess)) {
                is RpcResult.Ok -> {
                    val (pollStatus, acc) = res.value
                    if (pollStatus == "completed" || pollStatus == "authorized" || acc != null) {
                        loginSession = null
                        core.emitToast(if (strings.isZh) "登录成功" else "Signed in successfully")
                        break
                    } else if (pollStatus == "denied" || pollStatus == "expired") {
                        loginSession = null
                        core.emitToast("Device login $pollStatus")
                        break
                    }
                }
                is RpcResult.Err -> {
                    if (!res.message.contains("pending", ignoreCase = true) && !res.message.contains("slow_down", ignoreCase = true)) {
                        core.emitToast(res.message)
                    }
                }
            }
        }
    }

    LazyColumn(
        modifier = Modifier
            .fillMaxSize()
            .background(MaterialTheme.colorScheme.background),
        contentPadding = PaddingValues(horizontal = 16.dp, vertical = 12.dp),
        verticalArrangement = Arrangement.spacedBy(14.dp),
    ) {
        item {
            Text(
                text = strings.tabSettings,
                style = MaterialTheme.typography.headlineMedium,
                fontWeight = FontWeight.Bold,
            )
        }

        // Account & Dual-Identity Device Login (PKCE)
        item {
            SectionHeader(title = strings.accountSection)
            GroupedCard {
                if (activeAccount != null) {
                    val acc = activeAccount!!
                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        verticalAlignment = Alignment.CenterVertically,
                    ) {
                        Box(
                            modifier = Modifier
                                .size(44.dp)
                                .clip(CircleShape)
                                .background(MaterialTheme.colorScheme.primaryContainer),
                            contentAlignment = Alignment.Center,
                        ) {
                            Icon(Icons.Rounded.AccountCircle, contentDescription = null, tint = MaterialTheme.colorScheme.primary, modifier = Modifier.size(28.dp))
                        }
                        Spacer(Modifier.width(12.dp))
                        Column(modifier = Modifier.weight(1f)) {
                            Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                                Text(acc.label, style = MaterialTheme.typography.titleMedium, fontWeight = FontWeight.SemiBold)
                                if (acc.isInviteOnly) {
                                    StatusPill(text = "Invite", color = MeshHarborAmber)
                                }
                            }
                            Text(
                                text = acc.email ?: acc.serverUrl,
                                style = MaterialTheme.typography.bodySmall,
                                color = MaterialTheme.colorScheme.onSurfaceVariant,
                                maxLines = 1,
                                overflow = TextOverflow.Ellipsis,
                            )
                            if (!acc.agentId.isNullOrBlank()) {
                                Text(
                                    text = "Node: ${acc.deviceName.ifBlank { acc.agentId }}",
                                    style = MaterialTheme.typography.labelSmall,
                                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                                )
                            }
                        }
                        OutlinedButton(
                            onClick = {
                                scope.launch {
                                    when (val res = core.signOut()) {
                                        is RpcResult.Ok -> core.emitToast(strings.signOut)
                                        is RpcResult.Err -> core.emitToast(res.message)
                                    }
                                }
                            },
                            contentPadding = PaddingValues(horizontal = 10.dp, vertical = 6.dp),
                            shape = RoundedCornerShape(10.dp),
                        ) {
                            Icon(Icons.AutoMirrored.Rounded.Logout, contentDescription = null, modifier = Modifier.size(16.dp))
                            Spacer(Modifier.width(4.dp))
                            Text(strings.signOut, style = MaterialTheme.typography.labelLarge)
                        }
                    }

                    if (accounts.size > 1) {
                        Spacer(Modifier.height(12.dp))
                        HorizontalDivider(color = MaterialTheme.colorScheme.outlineVariant)
                        Spacer(Modifier.height(8.dp))
                        Text(
                            text = strings.switchAccount,
                            style = MaterialTheme.typography.labelLarge,
                            color = MaterialTheme.colorScheme.onSurfaceVariant,
                        )
                        Spacer(Modifier.height(6.dp))
                        accounts.forEach { item ->
                            val isCurrent = item.id == acc.id
                            Row(
                                modifier = Modifier
                                    .fillMaxWidth()
                                    .heightIn(min = 44.dp)
                                    .clip(RoundedCornerShape(10.dp))
                                    .clickable(enabled = !isCurrent) {
                                        scope.launch {
                                            when (val res = core.switchAccount(item.id)) {
                                                is RpcResult.Ok -> core.emitToast("${strings.switchAccount}: ${item.label}")
                                                is RpcResult.Err -> core.emitToast(res.message)
                                            }
                                        }
                                    }
                                    .padding(horizontal = 8.dp, vertical = 6.dp),
                                verticalAlignment = Alignment.CenterVertically,
                                horizontalArrangement = Arrangement.SpaceBetween,
                            ) {
                                Column(modifier = Modifier.weight(1f)) {
                                    Text(item.label, style = MaterialTheme.typography.bodyMedium, fontWeight = FontWeight.Medium)
                                    Text(item.serverUrl, style = MaterialTheme.typography.labelSmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
                                }
                                if (isCurrent) {
                                    Icon(Icons.Rounded.Check, contentDescription = null, tint = MaterialTheme.colorScheme.primary)
                                }
                            }
                        }
                    }
                    Spacer(Modifier.height(14.dp))
                    HorizontalDivider(color = MaterialTheme.colorScheme.outlineVariant)
                    Spacer(Modifier.height(12.dp))
                } else {
                    Text(
                        text = strings.notSignedIn,
                        style = MaterialTheme.typography.bodyMedium,
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                    )
                    Spacer(Modifier.height(10.dp))
                }

                // Device Login (PKCE via Custom Tabs)
                val activeSess = loginSession
                if (activeSess != null) {
                    Surface(
                        modifier = Modifier.fillMaxWidth(),
                        shape = RoundedCornerShape(14.dp),
                        color = MaterialTheme.colorScheme.primaryContainer.copy(alpha = 0.65f),
                    ) {
                        Column(
                            modifier = Modifier.padding(14.dp),
                            horizontalAlignment = Alignment.CenterHorizontally,
                            verticalArrangement = Arrangement.spacedBy(8.dp),
                        ) {
                            Text(strings.waitingBrowserApproval, style = MaterialTheme.typography.bodySmall)
                            Text(
                                text = activeSess.userCode,
                                style = MaterialTheme.typography.headlineMedium,
                                fontFamily = FontFamily.Monospace,
                                fontWeight = FontWeight.Bold,
                                color = MaterialTheme.colorScheme.primary,
                            )
                            Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                                Button(
                                    onClick = {
                                        val url = activeSess.verificationUriComplete ?: activeSess.verificationUri
                                        if (url.isNotBlank()) openCustomTab(context, url)
                                    },
                                    shape = RoundedCornerShape(10.dp),
                                ) {
                                    Icon(Icons.Rounded.OpenInBrowser, contentDescription = null, modifier = Modifier.size(16.dp))
                                    Spacer(Modifier.width(6.dp))
                                    Text(strings.openBrowserAgain)
                                }
                                OutlinedButton(
                                    onClick = { loginSession = null },
                                    shape = RoundedCornerShape(10.dp),
                                ) {
                                    Text(strings.cancel)
                                }
                            }
                        }
                    }
                } else {
                    OutlinedTextField(
                        value = serverUrl,
                        onValueChange = { serverUrl = it },
                        label = { Text(strings.serverUrlLabel) },
                        modifier = Modifier.fillMaxWidth(),
                        singleLine = true,
                    )
                    Spacer(Modifier.height(8.dp))
                    OutlinedTextField(
                        value = deviceName,
                        onValueChange = { deviceName = it },
                        label = { Text(strings.deviceNameLabel) },
                        modifier = Modifier.fillMaxWidth(),
                        singleLine = true,
                    )
                    Spacer(Modifier.height(10.dp))
                    Button(
                        onClick = {
                            loginBusy = true
                            scope.launch {
                                when (val res = core.startDeviceLogin(serverUrl, deviceName)) {
                                    is RpcResult.Ok -> {
                                        loginSession = res.value
                                        val uri = res.value.verificationUriComplete ?: res.value.verificationUri
                                        if (uri.isNotBlank()) openCustomTab(context, uri)
                                    }
                                    is RpcResult.Err -> core.emitToast(res.message)
                                }
                                loginBusy = false
                            }
                        },
                        enabled = !loginBusy && serverUrl.isNotBlank(),
                        modifier = Modifier
                            .fillMaxWidth()
                            .heightIn(min = 48.dp),
                        shape = RoundedCornerShape(12.dp),
                    ) {
                        if (loginBusy) {
                            CircularProgressIndicator(modifier = Modifier.size(18.dp), strokeWidth = 2.dp)
                        } else {
                            Icon(Icons.AutoMirrored.Rounded.Login, contentDescription = null, modifier = Modifier.size(18.dp))
                            Spacer(Modifier.width(8.dp))
                            Text(strings.signInWithBrowser, fontWeight = FontWeight.SemiBold)
                        }
                    }
                }
            }
        }

        // 8-Char Invite Join Card
        item {
            SectionHeader(title = strings.inviteSection)
            GroupedCard {
                if (inviteStatus.active && inviteStatus.inviteId != null) {
                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        verticalAlignment = Alignment.CenterVertically,
                        horizontalArrangement = Arrangement.SpaceBetween,
                    ) {
                        Column(modifier = Modifier.weight(1f)) {
                            StatusPill(text = inviteStatus.orgName ?: "Active Invite", color = MeshHarborGreen)
                            inviteStatus.accessUntilMs?.let { until ->
                                Spacer(Modifier.height(4.dp))
                                Text(
                                    text = "Until ${SimpleDateFormat("yyyy-MM-dd HH:mm", Locale.US).format(Date(until))}",
                                    style = MaterialTheme.typography.bodySmall,
                                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                                )
                            }
                        }
                        OutlinedButton(
                            onClick = {
                                scope.launch {
                                    when (val res = core.leaveInvite(inviteStatus.inviteId!!)) {
                                        is RpcResult.Ok -> core.emitToast(strings.leaveInvite)
                                        is RpcResult.Err -> core.emitToast(res.message)
                                    }
                                }
                            },
                            colors = ButtonDefaults.outlinedButtonColors(contentColor = MeshHarborRed),
                        ) {
                            Text(strings.leaveInvite)
                        }
                    }
                    Spacer(Modifier.height(10.dp))
                    HorizontalDivider(color = MaterialTheme.colorScheme.outlineVariant)
                    Spacer(Modifier.height(10.dp))
                }

                Row(
                    modifier = Modifier.fillMaxWidth(),
                    verticalAlignment = Alignment.CenterVertically,
                    horizontalArrangement = Arrangement.spacedBy(8.dp),
                ) {
                    OutlinedTextField(
                        value = inviteCode,
                        onValueChange = { inviteCode = it.uppercase().take(12) },
                        placeholder = { Text(strings.inviteCodePlaceholder) },
                        leadingIcon = { Icon(Icons.Rounded.VpnKey, contentDescription = null) },
                        modifier = Modifier.weight(1f),
                        singleLine = true,
                    )
                    OutlinedButton(
                        onClick = {
                            inviteBusy = true
                            scope.launch {
                                when (val res = core.previewInvite(serverUrl, inviteCode)) {
                                    is RpcResult.Ok -> invitePreview = res.value
                                    is RpcResult.Err -> core.emitToast(res.message)
                                }
                                inviteBusy = false
                            }
                        },
                        enabled = !inviteBusy && inviteCode.trim().length >= 6,
                        shape = RoundedCornerShape(10.dp),
                    ) {
                        Text(strings.previewInvite)
                    }
                }

                val preview = invitePreview
                if (preview != null) {
                    Spacer(Modifier.height(10.dp))
                    Surface(
                        modifier = Modifier.fillMaxWidth(),
                        shape = RoundedCornerShape(12.dp),
                        color = MaterialTheme.colorScheme.surfaceVariant.copy(alpha = 0.55f),
                    ) {
                        Column(modifier = Modifier.padding(12.dp), verticalArrangement = Arrangement.spacedBy(4.dp)) {
                            Text(
                                text = listOfNotNull(preview.orgName, preview.targetDeviceName).joinToString(" · ")
                                    .ifBlank { preview.code },
                                style = MaterialTheme.typography.titleMedium,
                                fontWeight = FontWeight.SemiBold,
                            )
                            preview.inviterName?.let {
                                Text("Inviter: $it", style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
                            }
                            if (preview.permissions.isNotEmpty()) {
                                Text(
                                    text = "Features: ${preview.permissions.joinToString(", ")}",
                                    style = MaterialTheme.typography.labelSmall,
                                    color = MaterialTheme.colorScheme.primary,
                                )
                            }
                            Spacer(Modifier.height(6.dp))
                            Button(
                                onClick = {
                                    inviteBusy = true
                                    scope.launch {
                                        when (val res = core.redeemInvite(preview.serverUrl, preview.code, deviceName)) {
                                            is RpcResult.Ok -> {
                                                invitePreview = null
                                                inviteCode = ""
                                                core.emitToast(if (strings.isZh) "已成功加入网络" else "Joined via invite")
                                            }
                                            is RpcResult.Err -> core.emitToast(res.message)
                                        }
                                        inviteBusy = false
                                    }
                                },
                                enabled = !inviteBusy && preview.valid,
                                modifier = Modifier.fillMaxWidth(),
                                shape = RoundedCornerShape(10.dp),
                            ) {
                                Text(strings.joinInvite, fontWeight = FontWeight.SemiBold)
                            }
                        }
                    }
                }
            }
        }

        // Preferences (Language, Theme, IPv6 Quick Toggle)
        item {
            SectionHeader(title = strings.preferencesSection)
            GroupedCard {
                Text(strings.languageLabel, style = MaterialTheme.typography.labelLarge, color = MaterialTheme.colorScheme.onSurfaceVariant)
                Spacer(Modifier.height(8.dp))
                SegmentedControl(
                    options = listOf(
                        AppLanguage.ZH to "中文",
                        AppLanguage.EN to "English",
                    ),
                    selected = prefs.language,
                    onSelected = { lang -> core.updatePreferences { it.copy(language = lang) } },
                )

                Spacer(Modifier.height(14.dp))
                Text(strings.themeLabel, style = MaterialTheme.typography.labelLarge, color = MaterialTheme.colorScheme.onSurfaceVariant)
                Spacer(Modifier.height(8.dp))
                SegmentedControl(
                    options = listOf(
                        ThemeMode.SYSTEM to strings.themeSystem,
                        ThemeMode.LIGHT to strings.themeLight,
                        ThemeMode.DARK to strings.themeDark,
                    ),
                    selected = prefs.themeMode,
                    onSelected = { tm -> core.updatePreferences { it.copy(themeMode = tm) } },
                )

                Spacer(Modifier.height(14.dp))
                HorizontalDivider(color = MaterialTheme.colorScheme.outlineVariant)
                Row(
                    modifier = Modifier
                        .fillMaxWidth()
                        .heightIn(min = 48.dp)
                        .padding(top = 6.dp),
                    verticalAlignment = Alignment.CenterVertically,
                    horizontalArrangement = Arrangement.SpaceBetween,
                ) {
                    Column(modifier = Modifier.weight(1f)) {
                        Text(strings.universalClipboardTitle, style = MaterialTheme.typography.bodyMedium)
                        Text(
                            text = strings.universalClipboardSubtitle,
                            style = MaterialTheme.typography.bodySmall,
                            color = MaterialTheme.colorScheme.onSurfaceVariant,
                        )
                    }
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

                Spacer(Modifier.height(8.dp))
                HorizontalDivider(color = MaterialTheme.colorScheme.outlineVariant)
                Row(
                    modifier = Modifier
                        .fillMaxWidth()
                        .heightIn(min = 48.dp)
                        .clip(RoundedCornerShape(10.dp))
                        .clickable(onClick = onOpenSharing)
                        .padding(top = 6.dp),
                    verticalAlignment = Alignment.CenterVertically,
                    horizontalArrangement = Arrangement.SpaceBetween,
                ) {
                    Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                        Icon(Icons.Rounded.Share, contentDescription = null, tint = MaterialTheme.colorScheme.primary, modifier = Modifier.size(18.dp))
                        Text(strings.sharingTitle, style = MaterialTheme.typography.bodyMedium, fontWeight = FontWeight.Medium)
                    }
                    Icon(Icons.Rounded.ChevronRight, contentDescription = null, tint = MaterialTheme.colorScheme.onSurfaceVariant)
                }

                Spacer(Modifier.height(8.dp))
                HorizontalDivider(color = MaterialTheme.colorScheme.outlineVariant)
                Row(
                    modifier = Modifier
                        .fillMaxWidth()
                        .heightIn(min = 48.dp)
                        .padding(top = 6.dp),
                    verticalAlignment = Alignment.CenterVertically,
                    horizontalArrangement = Arrangement.SpaceBetween,
                ) {
                    Column(modifier = Modifier.weight(1f)) {
                        Text(strings.ipv6PolicyLabel, style = MaterialTheme.typography.bodyMedium)
                        Text(
                            text = if (prefs.vpnConfig.ipv6Policy == Ipv6Policy.BLOCK_ON_V4_ONLY) strings.ipv6BlockV4Only else strings.ipv6AllowDirect,
                            style = MaterialTheme.typography.bodySmall,
                            color = MaterialTheme.colorScheme.onSurfaceVariant,
                        )
                    }
                    Switch(
                        checked = prefs.vpnConfig.ipv6Policy == Ipv6Policy.BLOCK_ON_V4_ONLY,
                        onCheckedChange = { block ->
                            scope.launch {
                                core.updateVpnConfig {
                                    it.copy(ipv6Policy = if (block) Ipv6Policy.BLOCK_ON_V4_ONLY else Ipv6Policy.ALLOW_DIRECT)
                                }
                                MeshHarborVpnService.reconfigureIfRunning(context)
                            }
                        },
                    )
                }
            }
        }

        // Diagnostics & Live Logs
        item {
            SectionHeader(title = strings.diagnosticsSection)
            GroupedCard {
                val appVersionLabel = remember(context) {
                    val raw = runCatching {
                        context.packageManager.getPackageInfo(context.packageName, 0).versionName
                    }.getOrNull().orEmpty().trim().removePrefix("v").removePrefix("V")
                    when {
                        raw.matches(Regex("^[1-9]\\d*\\.0\\.0$")) -> "MeshHarbor ${raw.substringBefore('.')}"
                        raw.matches(Regex("^[1-9]\\d*\\.[1-9]\\d*\\.0$")) -> "MeshHarbor ${raw.substringBeforeLast('.')}"
                        raw.isNotEmpty() -> "MeshHarbor v$raw"
                        else -> "MeshHarbor 8"
                    }
                }
                Text(
                    text = "$appVersionLabel · Android ${Build.VERSION.RELEASE} (API ${Build.VERSION.SDK_INT}) · ${Build.SUPPORTED_ABIS.firstOrNull() ?: "arm64-v8a"}",
                    style = MaterialTheme.typography.bodySmall,
                    fontFamily = FontFamily.Monospace,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                )
                Text(
                    text = "Phase: ${status.phase} · TCP: ${status.activeTcpFlows} · UDP: ${status.activeUdpFlows}",
                    style = MaterialTheme.typography.bodySmall,
                    fontFamily = FontFamily.Monospace,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                )
                Spacer(Modifier.height(10.dp))
                Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    OutlinedButton(
                        onClick = {
                            copyToClipboard(context, core, "Diagnostics", core.buildDiagnosticsSummary(), strings.copied)
                        },
                        shape = RoundedCornerShape(10.dp),
                    ) {
                        Icon(Icons.Rounded.ContentCopy, contentDescription = null, modifier = Modifier.size(16.dp))
                        Spacer(Modifier.width(5.dp))
                        Text(strings.copyDiagnostics)
                    }
                    OutlinedButton(
                        onClick = { core.clearLogs() },
                        shape = RoundedCornerShape(10.dp),
                    ) {
                        Icon(Icons.Rounded.DeleteSweep, contentDescription = null, modifier = Modifier.size(16.dp))
                        Spacer(Modifier.width(5.dp))
                        Text(strings.clearLogs)
                    }
                }
                Spacer(Modifier.height(10.dp))
                Surface(
                    shape = RoundedCornerShape(10.dp),
                    color = MaterialTheme.colorScheme.surfaceVariant.copy(alpha = 0.65f),
                    modifier = Modifier
                        .fillMaxWidth()
                        .clickable { logsExpanded = !logsExpanded },
                ) {
                    Column(modifier = Modifier.padding(10.dp)) {
                        Text(
                            text = if (logsExpanded) "▼ Logs (${logs.size})" else "▶ Logs (${logs.size})",
                            style = MaterialTheme.typography.labelLarge,
                            fontWeight = FontWeight.SemiBold,
                        )
                        if (logsExpanded) {
                            Spacer(Modifier.height(6.dp))
                            val recent = logs.takeLast(60)
                            if (recent.isEmpty()) {
                                Text("No log entries.", style = MaterialTheme.typography.labelSmall)
                            } else {
                                recent.forEach { entry ->
                                    Text(
                                        text = "[${entry.level}/${entry.tag}] ${entry.message}",
                                        fontFamily = FontFamily.Monospace,
                                        fontSize = 11.sp,
                                        lineHeight = 15.sp,
                                        color = when (entry.level) {
                                            "ERROR" -> MeshHarborRed
                                            "WARN" -> MeshHarborAmber
                                            else -> MaterialTheme.colorScheme.onSurface
                                        },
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
