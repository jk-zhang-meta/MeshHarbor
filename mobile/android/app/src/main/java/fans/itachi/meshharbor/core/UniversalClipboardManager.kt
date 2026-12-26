package fans.itachi.meshharbor.core

import java.security.MessageDigest

/**
 * Pure-Kotlin Apple-style Universal Clipboard loop-guard, sensitive-item filter, and monotonic
 * account-epoch tracker (K-04, P1-11, P1-12).
 *
 * Guarantees:
 * - Single toggle (`enabled`) controls both PC -> Android and Android -> PC sync.
 * - SHA-256 digest matching prevents echo loops in both directions:
 *   1. Remote item written to Android records its digest so foreground resume will NOT push it back.
 *   2. Local item pushed to PC records its digest so an echoed `clipboard_synced` event will NOT
 *      overwrite Android's clipboard or trigger a second cycle.
 * - Monotonic `accountEpoch` resets digests on EVERY account switch or logout and rejects stale
 *   async history/pull/event results captured under an earlier epoch (P1-11).
 * - Respects `skipConcealed` (`ClipDescription.EXTRA_IS_SENSITIVE` on Android API 33+, plus legacy
 *   password-manager extras & wire `concealed` flags) across clipboard reads, direct shares, and
 *   incoming remote sync events (P1-12).
 */
class UniversalClipboardManager {

    companion object {
        const val LEGACY_EXTRA_IS_SENSITIVE = "android.content.extra.IS_SENSITIVE"
        const val EXTRA_IS_SENSITIVE_SHORT = "is_sensitive"
        const val EXTRA_CONCEALED = "concealed"

        /**
         * Evaluates sensitivity metadata from Intent extras or `ClipDescription.extras`.
         */
        fun hasSensitiveFlag(lookupBoolean: (String) -> Boolean): Boolean =
            lookupBoolean(LEGACY_EXTRA_IS_SENSITIVE) ||
                lookupBoolean(EXTRA_IS_SENSITIVE_SHORT) ||
                lookupBoolean(EXTRA_CONCEALED)

        fun sha256Hex(text: String): String {
            val bytes = text.toByteArray(Charsets.UTF_8)
            val digest = MessageDigest.getInstance("SHA-256").digest(bytes)
            val sb = StringBuilder(digest.size * 2)
            for (b in digest) {
                sb.append(String.format("%02x", b))
            }
            return sb.toString()
        }
    }

    private val lock = Any()
    private var lastRemoteAppliedSha256: String? = null
    private var lastLocalPushedSha256: String? = null
    private var lastObservedSystemSha256: String? = null
    private val preSwitchBaselineDigests = LinkedHashSet<String>()
    private var pendingSystemBaselineCapture: Boolean = false
    // Monotonic epoch starts at 1L (NEVER 0L) so buffered events from the first restored account
    // can never bypass stale-event rejection via an epoch-0 exemption (P1-11).
    private var accountEpoch: Long = 1L

    data class LocalPushDecision(
        val shouldPush: Boolean,
        val sha256: String? = null,
        val skipReason: String? = null,
    )

    data class RemoteApplyDecision(
        val shouldApply: Boolean,
        val sha256: String? = null,
        val skipReason: String? = null,
    )

    fun currentEpoch(): Long = synchronized(lock) { accountEpoch }

    fun isEpochCurrent(capturedEpoch: Long): Boolean = synchronized(lock) {
        capturedEpoch > 0L && capturedEpoch == accountEpoch
    }

    /**
     * Advances the monotonic account epoch on every account switch or logout while preserving the
     * prior-account / OS clipboard digest baseline (P1-11, P1-12):
     * - Rejects any in-flight history/pull/event/push captured under an earlier epoch (or epoch <= 0).
     * - Clears active account's echo-loop digests so the replacement account can receive remote items.
     * - Preserves pre-switch clipboard digests (and arms first-focus baseline capture when the Android
     *   OS clipboard could not be read while unfocused) so pre-existing Account A content sitting in
     *   Android's OS clipboard is NEVER silently uploaded as fresh content under Account B!
     */
    fun advanceAccountEpoch(currentSystemClipboardSha256: String? = null): Long = synchronized(lock) {
        lastRemoteAppliedSha256?.let { preSwitchBaselineDigests.add(it) }
        lastLocalPushedSha256?.let { preSwitchBaselineDigests.add(it) }
        lastObservedSystemSha256?.let { preSwitchBaselineDigests.add(it) }
        val normCurrent = currentSystemClipboardSha256?.trim()?.lowercase()?.ifEmpty { null }
        if (normCurrent != null) {
            preSwitchBaselineDigests.add(normCurrent)
            lastObservedSystemSha256 = normCurrent
            pendingSystemBaselineCapture = false
        } else {
            pendingSystemBaselineCapture = true
        }
        // Keep baseline set bounded.
        while (preSwitchBaselineDigests.size > 16) {
            val first = preSwitchBaselineDigests.first()
            preSwitchBaselineDigests.remove(first)
        }
        lastRemoteAppliedSha256 = null
        lastLocalPushedSha256 = null
        accountEpoch += 1L
        accountEpoch
    }

    /**
     * Captures the current Android OS clipboard text as the baseline for the active account
     * without uploading it (e.g., right before enabling sync for a replacement account, P1-12).
     */
    fun recordSystemClipboardBaseline(text: String?, expectedEpoch: Long? = null): Boolean = synchronized(lock) {
        if (expectedEpoch != null && (expectedEpoch <= 0L || expectedEpoch != accountEpoch)) return false
        val content = text?.takeIf { it.isNotBlank() }
        if (content != null) {
            val digest = sha256Hex(content)
            preSwitchBaselineDigests.add(digest)
            lastObservedSystemSha256 = digest
        }
        pendingSystemBaselineCapture = false
        true
    }

    /**
     * Evaluate whether an incoming `clipboard_synced` event from PC / another device should be
     * written to Android's `ClipboardManager`.
     */
    fun evaluateRemoteIncoming(
        config: ClipboardSyncConfig,
        text: String?,
        providedSha256: String?,
        concealed: Boolean,
        eventEpoch: Long? = null,
    ): RemoteApplyDecision = synchronized(lock) {
        if (eventEpoch != null && (eventEpoch <= 0L || eventEpoch != accountEpoch)) {
            return RemoteApplyDecision(shouldApply = false, skipReason = "stale_account_epoch")
        }
        if (!config.enabled) {
            return RemoteApplyDecision(shouldApply = false, skipReason = "disabled")
        }
        if (concealed && config.skipConcealed) {
            return RemoteApplyDecision(shouldApply = false, skipReason = "concealed")
        }
        val content = text?.takeIf { it.isNotEmpty() }
            ?: return RemoteApplyDecision(shouldApply = false, skipReason = "empty")
        val contentBytes = content.toByteArray(Charsets.UTF_8).size.toLong()
        if (config.maxItemBytes > 0L && contentBytes > config.maxItemBytes) {
            return RemoteApplyDecision(shouldApply = false, skipReason = "exceeds_max_bytes")
        }

        val digest = providedSha256?.trim()?.lowercase()?.ifEmpty { null } ?: sha256Hex(content)
        if (digest == lastLocalPushedSha256) {
            return RemoteApplyDecision(shouldApply = false, sha256 = digest, skipReason = "loop_guard_self_echo")
        }
        if (digest == lastRemoteAppliedSha256) {
            return RemoteApplyDecision(shouldApply = false, sha256 = digest, skipReason = "already_applied")
        }

        RemoteApplyDecision(shouldApply = true, sha256 = digest)
    }

    /**
     * Record that a remote clipboard item was successfully written into Android `ClipboardManager`.
     * Updates BOTH `lastRemoteAppliedSha256` and `lastLocalPushedSha256` so subsequent foreground
     * reads of the same clipboard content never echo back to PC.
     */
    fun recordRemoteApplied(sha256: String, expectedEpoch: Long? = null): Boolean = synchronized(lock) {
        if (expectedEpoch != null && (expectedEpoch <= 0L || expectedEpoch != accountEpoch)) return false
        val norm = sha256.trim().lowercase()
        lastRemoteAppliedSha256 = norm
        lastLocalPushedSha256 = norm
        lastObservedSystemSha256 = norm
        preSwitchBaselineDigests.clear()
        pendingSystemBaselineCapture = false
        true
    }

    /**
     * Evaluate whether Android's current primary clipboard (or shared text) should be pushed to MeshHarbor.
     *
     * Pass [fromSystemClipboard] = `false` for Share Sheet / direct-share pushes that do NOT read
     * or replace the Android OS clipboard so prior-account OS clipboard baselines are NEVER cleared
     * prematurely (P1-12).
     */
    fun evaluateLocalPush(
        config: ClipboardSyncConfig,
        text: String?,
        isSensitive: Boolean,
        forcePush: Boolean = false,
        expectedEpoch: Long? = null,
        fromSystemClipboard: Boolean = !forcePush,
    ): LocalPushDecision = synchronized(lock) {
        if (expectedEpoch != null && (expectedEpoch <= 0L || expectedEpoch != accountEpoch)) {
            return LocalPushDecision(shouldPush = false, skipReason = "stale_account_epoch")
        }
        if (!config.enabled && !forcePush) {
            return LocalPushDecision(shouldPush = false, skipReason = "disabled")
        }
        if (isSensitive && config.skipConcealed) {
            return LocalPushDecision(shouldPush = false, skipReason = "sensitive_skipped")
        }
        val content = text?.takeIf { it.isNotBlank() }
        if (content == null) {
            if (fromSystemClipboard && !forcePush && pendingSystemBaselineCapture) {
                pendingSystemBaselineCapture = false
            }
            return LocalPushDecision(shouldPush = false, skipReason = "empty")
        }
        val contentBytes = content.toByteArray(Charsets.UTF_8).size.toLong()
        if (config.maxItemBytes > 0L && contentBytes > config.maxItemBytes) {
            return LocalPushDecision(shouldPush = false, skipReason = "exceeds_max_bytes")
        }

        val digest = sha256Hex(content)
        if (fromSystemClipboard) {
            lastObservedSystemSha256 = digest
        }
        if (!forcePush && pendingSystemBaselineCapture) {
            pendingSystemBaselineCapture = false
            preSwitchBaselineDigests.add(digest)
            return LocalPushDecision(shouldPush = false, sha256 = digest, skipReason = "account_switch_baseline")
        }
        if (!forcePush && digest in preSwitchBaselineDigests) {
            return LocalPushDecision(shouldPush = false, sha256 = digest, skipReason = "account_switch_baseline")
        }
        if (!forcePush && digest == lastRemoteAppliedSha256) {
            return LocalPushDecision(shouldPush = false, sha256 = digest, skipReason = "loop_guard_remote_origin")
        }
        if (!forcePush && digest == lastLocalPushedSha256) {
            return LocalPushDecision(shouldPush = false, sha256 = digest, skipReason = "unchanged")
        }

        // Only clear the prior-account OS clipboard baseline when genuinely fresh OS clipboard
        // content is observed under the current account — NEVER when force-pushing shared text
        // that did not replace the Android OS clipboard (P1-12).
        if (fromSystemClipboard && !forcePush) {
            preSwitchBaselineDigests.clear()
            pendingSystemBaselineCapture = false
        }
        LocalPushDecision(shouldPush = true, sha256 = digest)
    }

    fun recordLocalPushed(
        sha256: String,
        expectedEpoch: Long? = null,
        replacesSystemClipboard: Boolean = true,
    ): Boolean = synchronized(lock) {
        if (expectedEpoch != null && (expectedEpoch <= 0L || expectedEpoch != accountEpoch)) return false
        val norm = sha256.trim().lowercase()
        lastLocalPushedSha256 = norm
        if (replacesSystemClipboard) {
            lastObservedSystemSha256 = norm
            preSwitchBaselineDigests.clear()
            pendingSystemBaselineCapture = false
        }
        true
    }

    fun reset() = synchronized(lock) {
        lastRemoteAppliedSha256 = null
        lastLocalPushedSha256 = null
        lastObservedSystemSha256 = null
        preSwitchBaselineDigests.clear()
        pendingSystemBaselineCapture = false
    }
}
