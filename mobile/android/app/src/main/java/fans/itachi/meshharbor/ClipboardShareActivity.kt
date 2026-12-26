package fans.itachi.meshharbor

import android.content.Intent
import android.os.Bundle
import android.widget.Toast
import androidx.activity.ComponentActivity
import androidx.lifecycle.lifecycleScope
import fans.itachi.meshharbor.core.ClipboardSyncEvent
import fans.itachi.meshharbor.core.RpcResult
import fans.itachi.meshharbor.service.ClipboardSyncTileService
import kotlinx.coroutines.launch

/**
 * Lightweight transparent trampoline handling two Android -> PC Universal Clipboard paths (K-04):
 * 1. System Share action ("Send to MeshHarbor Clipboard"): immediately pushes shared `EXTRA_TEXT`.
 * 2. Quick Settings Tile 1-tap sync (`EXTRA_TILE_SYNC`): once window focus is acquired (required
 *    by Android 10+ for background clipboard reads), pushes local clipboard if changed & non-sensitive,
 *    or pulls the latest PC clipboard item if local clipboard is unchanged.
 */
class ClipboardShareActivity : ComponentActivity() {

    companion object {
        const val EXTRA_TILE_SYNC = "extra_tile_sync"
    }

    private val core get() = MeshHarborApplication.instance.core
    private var handled = false

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)

        val isTileSync = intent?.getBooleanExtra(EXTRA_TILE_SYNC, false) == true
        if (!isTileSync && intent?.action == Intent.ACTION_SEND) {
            handled = true
            val sharedText = intent.getStringExtra(Intent.EXTRA_TEXT)?.trim().orEmpty()
            val isSensitive = core.isIntentSensitive(intent)
            handleDirectShareText(sharedText, isSensitive)
        } else if (!isTileSync) {
            finish()
        }
    }

    override fun onWindowFocusChanged(hasFocus: Boolean) {
        super.onWindowFocusChanged(hasFocus)
        if (!hasFocus || handled) return
        if (intent?.getBooleanExtra(EXTRA_TILE_SYNC, false) == true) {
            handled = true
            handleTileClipboardSync()
        }
    }

    private fun handleDirectShareText(text: String, isSensitive: Boolean) {
        val isZh = core.preferences.value.language.wire == "zh"
        if (text.isBlank()) {
            showShortToast(if (isZh) "没有可发送的文本内容" else "No text to send to clipboard")
            finish()
            return
        }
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
            showShortToast(msg)
            finish()
            return
        }
        lifecycleScope.launch {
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
                    val msg = if (res.value.skippedConcealed) {
                        if (isZh) "已跳过敏感剪贴板内容" else "Skipped sensitive clipboard content"
                    } else {
                        if (isZh) "已发送到 MeshHarbor 剪贴板" else "Sent to MeshHarbor Clipboard"
                    }
                    showShortToast(msg)
                }
                is RpcResult.Err -> showShortToast(res.message)
            }
            ClipboardSyncTileService.requestUpdate(this@ClipboardShareActivity)
            finish()
        }
    }

    private fun handleTileClipboardSync() {
        val isZh = core.preferences.value.language.wire == "zh"
        lifecycleScope.launch {
            // Try pushing local Android clipboard first (respecting EXTRA_IS_SENSITIVE & SHA-256 loop-guard)
            val pushRes = core.syncLocalClipboardToMesh(this@ClipboardShareActivity, forcePush = false)
            val pushed = (pushRes as? RpcResult.Ok)?.value != null
            if (pushed) {
                showShortToast(if (isZh) "已同步本机剪贴板到其他设备" else "Synced Android clipboard to devices")
            } else if (pushRes is RpcResult.Err) {
                showShortToast(pushRes.message)
            } else {
                // Local clipboard unchanged or sensitive -> try pulling latest remote clipboard item
                val pullEpoch = core.currentAccountEpoch()
                when (val pullRes = core.pullLatestClipboard()) {
                    is RpcResult.Ok -> {
                        val item = pullRes.value
                        if (item != null && !item.text.isNullOrEmpty()) {
                            val applied = core.applyRemoteClipboardToAndroid(
                                this@ClipboardShareActivity,
                                ClipboardSyncEvent(
                                    itemId = item.id,
                                    contentType = item.contentType,
                                    text = item.text,
                                    sha256 = item.sha256,
                                    sourceDeviceId = item.sourceDeviceId,
                                    sourceDeviceName = item.sourceDeviceName,
                                    concealed = item.concealed,
                                    accountEpoch = pullEpoch,
                                ),
                            )
                            val msg = if (applied) {
                                if (isZh) "已同步来自 ${item.sourceDeviceName.ifBlank { "电脑" }} 的剪贴板" else "Synced clipboard from ${item.sourceDeviceName.ifBlank { "PC" }}"
                            } else {
                                if (isZh) "剪贴板已是最新" else "Clipboard already up to date"
                            }
                            showShortToast(msg)
                        } else {
                            showShortToast(if (isZh) "剪贴板已是最新" else "Clipboard already up to date")
                        }
                    }
                    is RpcResult.Err -> showShortToast(pullRes.message)
                }
            }
            ClipboardSyncTileService.requestUpdate(this@ClipboardShareActivity)
            finish()
        }
    }

    private fun showShortToast(message: String) {
        runCatching { Toast.makeText(applicationContext, message, Toast.LENGTH_SHORT).show() }
    }
}
