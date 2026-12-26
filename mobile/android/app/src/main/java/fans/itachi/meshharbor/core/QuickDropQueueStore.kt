package fans.itachi.meshharbor.core

import org.json.JSONArray
import org.json.JSONObject
import java.io.File
import java.io.IOException
import java.io.InputStream
import java.nio.file.Files
import java.nio.file.StandardCopyOption
import java.security.MessageDigest
import java.util.UUID

enum class QuickDropJobStatus(val wire: String) {
    QUEUED("queued"),
    AWAITING_ACCEPT("awaiting_accept"),
    SENDING("sending"),
    COMPLETED("completed"),
    FAILED("failed"),
    CANCELLED("cancelled");

    val isTerminal: Boolean
        get() = this == COMPLETED || this == FAILED || this == CANCELLED

    companion object {
        /**
         * Canonical recognition of active streaming wire statuses where Rust/remote is already
         * streaming chunks and Android MUST NOT invoke a competing `quickdrop.resume_chunks`
         * (P1-06, P1-09, P1-R5-02).
         */
        fun isActiveStreamingWireStatus(raw: String?): Boolean = when (raw?.trim()?.lowercase()) {
            "sending", "in_progress", "uploading", "transferring" -> true
            else -> false
        }

        /**
         * Canonical recognition of deferred-acceptance wire statuses indicating the receiver
         * accepted a `> 4 MiB` transfer and is waiting for Android to invoke
         * `quickdrop.resume_chunks` (P1-06, P1-09, P1-R5-02).
         */
        fun isDeferredAcceptanceWireStatus(raw: String?): Boolean = when (raw?.trim()?.lowercase()) {
            "accepted", "ready_for_chunks" -> true
            else -> false
        }

        /**
         * Keeps the in-memory deferred-acceptance set synchronized with live wire status events:
         * adds [transferId] on deferred acceptance ONLY if active streaming / terminal status has
         * not already been observed for [transferId], and removes it + records monotonic
         * streaming/terminal observation as soon as active streaming or any terminal status is
         * seen so a delayed/out-of-order acceptance event NEVER resurrects resume eligibility
         * during a zero-byte active stream (P1-R5-02).
         */
        fun updateAcceptedTransferIds(
            acceptedTransferIds: MutableSet<String>,
            transferId: String,
            wireStatus: String?,
            streamingOrTerminalTransferIds: MutableSet<String>? = null,
            protectedActiveTransferIds: Set<String> = emptySet(),
        ) {
            if (transferId.isBlank()) return
            if (isActiveStreamingWireStatus(wireStatus) || fromWire(wireStatus).isTerminal) {
                acceptedTransferIds.remove(transferId)
                if (streamingOrTerminalTransferIds != null) {
                    synchronized(streamingOrTerminalTransferIds) {
                        if (!streamingOrTerminalTransferIds.contains(transferId)) {
                            // Single-oldest FIFO eviction (NEVER wholesale .clear()!) preserving
                            // all currently active transfer IDs (P1-R5-02).
                            while (streamingOrTerminalTransferIds.size >= 4096) {
                                val victim = streamingOrTerminalTransferIds.firstOrNull {
                                    it !in protectedActiveTransferIds
                                } ?: break
                                streamingOrTerminalTransferIds.remove(victim)
                            }
                            streamingOrTerminalTransferIds.add(transferId)
                        }
                    }
                }
            } else if (isDeferredAcceptanceWireStatus(wireStatus)) {
                val alreadyObserved = if (streamingOrTerminalTransferIds != null) {
                    synchronized(streamingOrTerminalTransferIds) {
                        streamingOrTerminalTransferIds.contains(transferId)
                    }
                } else {
                    false
                }
                if (!alreadyObserved) {
                    acceptedTransferIds.add(transferId)
                }
            }
        }

        fun fromWire(value: String?): QuickDropJobStatus = when {
            value?.trim()?.lowercase() in setOf("awaiting_accept", "pending_accept", "pending_consent") -> AWAITING_ACCEPT
            isActiveStreamingWireStatus(value) || isDeferredAcceptanceWireStatus(value) -> SENDING
            value?.trim()?.lowercase() in setOf("completed", "done", "succeeded", "ok") -> COMPLETED
            value?.trim()?.lowercase() in setOf("failed", "error", "rejected", "declined") -> FAILED
            value?.trim()?.lowercase() in setOf("cancelled", "canceled") -> CANCELLED
            else -> QUEUED
        }
    }
}

data class QuickDropJob(
    val jobId: String,
    val accountId: String = "",
    val transferId: String? = null,
    val targetDeviceId: String,
    val targetDeviceName: String,
    val kind: String, // "file" | "text"
    val displayName: String,
    val textContent: String? = null,
    val stagedFilePath: String? = null,
    val sha256: String? = null,
    val sizeBytes: Long = 0L,
    val bytesSent: Long = 0L,
    val status: QuickDropJobStatus = QuickDropJobStatus.QUEUED,
    val error: String? = null,
    val missingRemoteRequeueCount: Int = 0,
    val createdAtMs: Long = System.currentTimeMillis(),
    val updatedAtMs: Long = createdAtMs,
) {
    val progressFraction: Float
        get() = when {
            status == QuickDropJobStatus.COMPLETED -> 1f
            sizeBytes <= 0L -> 0f
            else -> (bytesSent.toFloat() / sizeBytes.toFloat()).coerceIn(0f, 1f)
        }

    val hasRetryablePayload: Boolean
        get() = when (kind) {
            "text" -> !textContent.isNullOrEmpty()
            else -> !stagedFilePath.isNullOrBlank() && File(stagedFilePath).exists()
        }

    fun toJsonObject(): JSONObject = JSONObject().apply {
        put("job_id", jobId)
        put("account_id", accountId)
        if (transferId != null) put("transfer_id", transferId) else put("transfer_id", JSONObject.NULL)
        put("target_device_id", targetDeviceId)
        put("target_device_name", targetDeviceName)
        put("kind", kind)
        put("display_name", displayName)
        if (textContent != null) put("text_content", textContent) else put("text_content", JSONObject.NULL)
        if (stagedFilePath != null) put("staged_file_path", stagedFilePath) else put("staged_file_path", JSONObject.NULL)
        if (sha256 != null) put("sha256", sha256) else put("sha256", JSONObject.NULL)
        put("size_bytes", sizeBytes)
        put("bytes_sent", bytesSent)
        put("status", status.wire)
        if (error != null) put("error", error) else put("error", JSONObject.NULL)
        put("missing_remote_requeue_count", missingRemoteRequeueCount.coerceAtLeast(0))
        put("created_at_ms", createdAtMs)
        put("updated_at_ms", updatedAtMs)
    }

    companion object {
        fun fromJson(obj: JSONObject): QuickDropJob = QuickDropJob(
            jobId = obj.optString("job_id", UUID.randomUUID().toString()),
            accountId = obj.optString("account_id", ""),
            transferId = obj.optNullableString("transfer_id"),
            targetDeviceId = obj.optString("target_device_id", ""),
            targetDeviceName = obj.optString("target_device_name", ""),
            kind = obj.optString("kind", "file"),
            displayName = obj.optString("display_name", "file"),
            textContent = obj.optNullableString("text_content"),
            stagedFilePath = obj.optNullableString("staged_file_path"),
            sha256 = obj.optNullableString("sha256"),
            sizeBytes = obj.optLong("size_bytes", 0L),
            bytesSent = obj.optLong("bytes_sent", 0L),
            status = QuickDropJobStatus.fromWire(obj.optString("status", "queued")),
            error = obj.optNullableString("error"),
            missingRemoteRequeueCount = obj.optInt("missing_remote_requeue_count", 0).coerceAtLeast(0),
            createdAtMs = obj.optLong("created_at_ms", System.currentTimeMillis()),
            updatedAtMs = obj.optLong("updated_at_ms", System.currentTimeMillis()),
        )
    }
}

/**
 * Durable Quick Drop queue & staging file store owned exclusively by `QuickDropTransferService`
 * under `<filesDir>/quickdrop_queue/`.
 *
 * Hard ownership & durability invariants (K-03, P1-04..P1-10):
 * - Every job is bound to `accountId` and purged cleanly on account switch or logout (P1-04).
 * - Terminal `CANCELLED` / `COMPLETED` states are never overwritten by stale completions (P1-05).
 * - Staged files are RETAINED on `FAILED` / timeout so `retryJob()` ALWAYS succeeds, and deleted
 *   ONLY on `COMPLETED`, explicit `CANCELLED` / `discardJob()`, account clear, or 24h retention
 *   expiry (P1-08).
 * - Interrupted `SENDING` / `AWAITING_ACCEPT` jobs carrying an existing `transferId` are kept for
 *   remote reconciliation (`quickdrop.status`) instead of blindly reset to `QUEUED` (P1-10).
 * - Persistence I/O errors propagate cleanly and roll back in-memory mutations (P1-10).
 */
class QuickDropQueueStore(
    private val rootDir: File,
    private val onLoadError: ((String, Throwable) -> Unit)? = null,
) {

    companion object {
        private const val QUEUE_FILE_NAME = "queue.json"
        private const val STAGING_DIR_NAME = "staging"
        const val MAX_HISTORY_JOBS = 100
        const val QUICK_DROP_INLINE_MAX_BYTES = 4L * 1024L * 1024L
        const val FAILED_RETENTION_MS = 24L * 60L * 60L * 1000L
        const val DEFAULT_MAX_MISSING_REMOTE_REQUEUES = 2

        /**
         * Returns `true` iff [job] may be removed by "Clear Finished" (`clearCompletedHistory`, P1-08):
         * - `COMPLETED` and `CANCELLED` jobs are always clearable.
         * - `FAILED` jobs are clearable ONLY once past the 24-hour retention window (`>= 24h`) so
         *   recent failed file/text transfers and their staged retry files are NEVER deleted by bulk
         *   history cleanup (users can still discard individual failed jobs via `discardJob()`).
         */
        fun isClearableFinishedJob(job: QuickDropJob, nowMs: Long = System.currentTimeMillis()): Boolean =
            when (job.status) {
                QuickDropJobStatus.COMPLETED, QuickDropJobStatus.CANCELLED -> true
                QuickDropJobStatus.FAILED -> (nowMs - job.updatedAtMs) >= FAILED_RETENTION_MS
                else -> false
            }

        fun sanitizeFileName(raw: String): String =
            raw.trim()
                .replace(Regex("[^a-zA-Z0-9._\\-\\u4e00-\\u9fa5]"), "_")
                .ifBlank { "file-${System.currentTimeMillis()}" }

        fun sha256Hex(bytes: ByteArray): String {
            val digest = MessageDigest.getInstance("SHA-256").digest(bytes)
            val sb = StringBuilder(digest.size * 2)
            for (b in digest) {
                sb.append(String.format("%02x", b))
            }
            return sb.toString()
        }
    }

    private val lock = Any()
    private val queueFile = File(rootDir, QUEUE_FILE_NAME)
    private val stagingDir = File(rootDir, STAGING_DIR_NAME)
    private val jobs = mutableListOf<QuickDropJob>()

    @Volatile
    var lastLoadError: String? = null
        private set

    init {
        rootDir.mkdirs()
        stagingDir.mkdirs()
        loadLocked()
    }

    fun listJobs(activeAccountId: String? = null): List<QuickDropJob> = synchronized(lock) {
        if (activeAccountId == null) {
            jobs.toList()
        } else {
            jobs.filter { it.accountId == activeAccountId }
        }
    }

    fun getJob(jobId: String): QuickDropJob? = synchronized(lock) {
        jobs.firstOrNull { it.jobId == jobId }
    }

    fun hasPendingOrActiveJobs(activeAccountId: String? = null): Boolean = synchronized(lock) {
        jobs.any { !it.status.isTerminal && (activeAccountId == null || it.accountId == activeAccountId) }
    }

    fun nextQueuedJob(activeAccountId: String? = null): QuickDropJob? = synchronized(lock) {
        jobs.lastOrNull {
            it.status == QuickDropJobStatus.QUEUED &&
                (activeAccountId == null || (activeAccountId.isNotBlank() && it.accountId == activeAccountId))
        }
    }

    /**
     * Interrupted `SENDING` / `AWAITING_ACCEPT` jobs that already have a `transferId` MUST be
     * reconciled via `quickdrop.status(transferId)` before retrying/creating a new transfer (P1-10).
     */
    fun jobsNeedingReconciliation(activeAccountId: String? = null): List<QuickDropJob> = synchronized(lock) {
        jobs.filter {
            (it.status == QuickDropJobStatus.SENDING || it.status == QuickDropJobStatus.AWAITING_ACCEPT) &&
                !it.transferId.isNullOrBlank() &&
                (activeAccountId == null || (activeAccountId.isNotBlank() && it.accountId == activeAccountId))
        }
    }

    /**
     * Recover interrupted jobs on service restart:
     * - Prunes failed staging files older than 24 hours (P1-08).
     * - Interrupted `SENDING` / `AWAITING_ACCEPT` jobs WITH a `transferId` stay in their current
     *   active state so the worker reconciles remote status first (NEVER creating duplicates, P1-10).
     * - Interrupted jobs WITHOUT a `transferId` (crashed before RPC) reset to `QUEUED` if their
     *   backing payload is intact, or fail cleanly otherwise.
     */
    fun recoverInterruptedJobs(nowMs: Long = System.currentTimeMillis()): List<QuickDropJob> = synchronized(lock) {
        val snapshot = jobs.toList()
        val stagedExpired = collectExpiredFailedStagingLocked(nowMs)
        var changed = stagedExpired.isNotEmpty()
        for (i in jobs.indices) {
            val job = jobs[i]
            if ((job.status == QuickDropJobStatus.SENDING || job.status == QuickDropJobStatus.AWAITING_ACCEPT) &&
                job.transferId.isNullOrBlank()
            ) {
                val backingOk = job.hasRetryablePayload
                jobs[i] = if (backingOk) {
                    job.copy(status = QuickDropJobStatus.QUEUED, updatedAtMs = nowMs)
                } else {
                    job.copy(
                        status = QuickDropJobStatus.FAILED,
                        error = "Staged file unavailable after restart",
                        updatedAtMs = nowMs,
                    )
                }
                changed = true
            }
        }
        if (changed) {
            try {
                persistLocked()
            } catch (t: Throwable) {
                jobs.clear()
                jobs.addAll(snapshot)
                throw t
            }
            stagedExpired.forEach { deleteStagingForJob(it) }
        }
        jobs.toList()
    }

    /**
     * Atomically handles a job whose remote `transferId` was confirmed missing (e.g. HTTP 404)
     * during reconciliation or monitoring, bounded durably across process recreation by
     * [maxRequeues] (P1-09, P1-10, P1-R5-03):
     * - While `missingRemoteRequeueCount < maxRequeues` and the backing payload exists:
     *   increments `missingRemoteRequeueCount`, clears `transferId`, sets `QUEUED`, and persists
     *   atomically.
     * - Once `missingRemoteRequeueCount >= maxRequeues`: marks `FAILED` while **retaining** the
     *   staged file for manual user retry (`retryJob()`), and persists atomically.
     */
    fun requeueAfterMissingRemote(
        jobId: String,
        maxRequeues: Int = DEFAULT_MAX_MISSING_REMOTE_REQUEUES,
        errorMessage: String? = null,
        stage: String = "reconciliation",
    ): QuickDropJob? = synchronized(lock) {
        require(maxRequeues >= 1) { "maxRequeues must be >= 1, got $maxRequeues" }
        val cur = jobs.firstOrNull { it.jobId == jobId } ?: return null
        if (cur.status.isTerminal) return cur
        val now = System.currentTimeMillis()
        if (cur.missingRemoteRequeueCount >= maxRequeues) {
            val detail = errorMessage?.takeIf { it.isNotBlank() }?.let { ": $it" } ?: ""
            return updateJobLocked(jobId) { prev ->
                prev.copy(
                    status = QuickDropJobStatus.FAILED,
                    error = "Remote transfer missing during $stage after $maxRequeues recovery retries$detail",
                    updatedAtMs = now,
                )
            }
        }
        if (!cur.hasRetryablePayload) {
            return updateJobLocked(jobId) {
                it.copy(
                    status = QuickDropJobStatus.FAILED,
                    error = "Staged file unavailable for resend",
                    updatedAtMs = now,
                )
            }
        }
        updateJobLocked(jobId) { prev ->
            prev.copy(
                transferId = null,
                bytesSent = 0L,
                status = QuickDropJobStatus.QUEUED,
                error = null,
                missingRemoteRequeueCount = prev.missingRemoteRequeueCount + 1,
                updatedAtMs = now,
            )
        }
    }

    /**
     * Deletes retained staged files for `FAILED` jobs past the 24-hour retention window (P1-08, P1-10).
     * Persists atomically BEFORE deleting staged files and rolls back in-memory state on `IOException`.
     */
    fun pruneExpiredFailedStaging(nowMs: Long = System.currentTimeMillis()): Int = synchronized(lock) {
        val snapshot = jobs.toList()
        val expired = collectExpiredFailedStagingLocked(nowMs)
        if (expired.isEmpty()) return 0
        try {
            persistLocked()
        } catch (t: Throwable) {
            jobs.clear()
            jobs.addAll(snapshot)
            throw t
        }
        expired.forEach { deleteStagingForJob(it) }
        expired.size
    }

    private fun collectExpiredFailedStagingLocked(nowMs: Long): List<QuickDropJob> {
        val expired = mutableListOf<QuickDropJob>()
        for (i in jobs.indices) {
            val job = jobs[i]
            if (job.status == QuickDropJobStatus.FAILED &&
                !job.stagedFilePath.isNullOrBlank() &&
                (nowMs - job.updatedAtMs) >= FAILED_RETENTION_MS
            ) {
                expired.add(job)
                jobs[i] = job.copy(stagedFilePath = null, updatedAtMs = nowMs)
            }
        }
        return expired
    }

    private fun isProtectedFailedStaging(job: QuickDropJob, nowMs: Long): Boolean =
        job.status == QuickDropJobStatus.FAILED &&
            !job.stagedFilePath.isNullOrBlank() &&
            (nowMs - job.updatedAtMs) < FAILED_RETENTION_MS

    /**
     * Stream-stages an incoming file into `<rootDir>/staging/<jobId>/<safeName>` while computing
     * SHA-256 and exact byte size, then durably enqueues the account-bound `QuickDropJob`.
     * Propagates persistence `IOException` and cleans up staged file on failure (P1-10).
     */
    fun stageAndEnqueueFile(
        targetDeviceId: String,
        targetDeviceName: String,
        displayName: String,
        input: InputStream,
        accountId: String = "",
    ): QuickDropJob {
        val jobId = UUID.randomUUID().toString()
        val jobDir = File(stagingDir, jobId).apply { mkdirs() }
        val safeName = sanitizeFileName(displayName)
        val dst = File(jobDir, safeName)
        val md = MessageDigest.getInstance("SHA-256")
        var totalBytes = 0L
        try {
            val buf = ByteArray(64 * 1024)
            dst.outputStream().use { out ->
                while (true) {
                    val read = input.read(buf)
                    if (read <= 0) break
                    out.write(buf, 0, read)
                    md.update(buf, 0, read)
                    totalBytes += read.toLong()
                }
            }
        } catch (t: Throwable) {
            runCatching { dst.delete() }
            runCatching { jobDir.delete() }
            throw t
        }
        val sha = md.digest().joinToString("") { String.format("%02x", it) }
        val now = System.currentTimeMillis()
        val job = QuickDropJob(
            jobId = jobId,
            accountId = accountId,
            targetDeviceId = targetDeviceId,
            targetDeviceName = targetDeviceName,
            kind = "file",
            displayName = displayName,
            stagedFilePath = dst.absolutePath,
            sha256 = sha,
            sizeBytes = totalBytes,
            bytesSent = 0L,
            status = QuickDropJobStatus.QUEUED,
            createdAtMs = now,
            updatedAtMs = now,
        )
        return try {
            enqueueJob(job)
        } catch (t: Throwable) {
            runCatching { dst.delete() }
            runCatching { jobDir.delete() }
            throw t
        }
    }

    fun enqueueText(
        targetDeviceId: String,
        targetDeviceName: String,
        text: String,
        displayName: String = "Text Note",
        accountId: String = "",
    ): QuickDropJob {
        val bytes = text.toByteArray(Charsets.UTF_8)
        val now = System.currentTimeMillis()
        val job = QuickDropJob(
            jobId = UUID.randomUUID().toString(),
            accountId = accountId,
            targetDeviceId = targetDeviceId,
            targetDeviceName = targetDeviceName,
            kind = "text",
            displayName = displayName,
            textContent = text,
            sha256 = sha256Hex(bytes),
            sizeBytes = bytes.size.toLong(),
            bytesSent = 0L,
            status = QuickDropJobStatus.QUEUED,
            createdAtMs = now,
            updatedAtMs = now,
        )
        return enqueueJob(job)
    }

    fun enqueueJob(job: QuickDropJob, nowMs: Long = System.currentTimeMillis()): QuickDropJob = synchronized(lock) {
        val snapshot = jobs.toList()
        jobs.add(0, job)
        val evicted = trimHistoryLocked(nowMs)
        try {
            persistLocked()
        } catch (t: Throwable) {
            jobs.clear()
            jobs.addAll(snapshot)
            throw t
        }
        evicted.forEach { deleteStagingForJob(it) }
        job
    }

    fun markSending(jobId: String, transferId: String? = null): QuickDropJob? = synchronized(lock) {
        updateJobLocked(jobId) { cur ->
            if (cur.status.isTerminal) {
                cur
            } else {
                cur.copy(
                    transferId = transferId ?: cur.transferId,
                    status = QuickDropJobStatus.SENDING,
                    error = null,
                    updatedAtMs = System.currentTimeMillis(),
                )
            }
        }
    }

    fun markAwaitingAccept(jobId: String, transferId: String? = null): QuickDropJob? = synchronized(lock) {
        updateJobLocked(jobId) { cur ->
            if (cur.status.isTerminal) {
                cur
            } else {
                cur.copy(
                    transferId = transferId ?: cur.transferId,
                    status = QuickDropJobStatus.AWAITING_ACCEPT,
                    error = null,
                    updatedAtMs = System.currentTimeMillis(),
                )
            }
        }
    }

    fun updateProgress(
        jobId: String,
        bytesSent: Long,
        bytesTotal: Long? = null,
        transferId: String? = null,
        status: QuickDropJobStatus? = null,
    ): QuickDropJob? = synchronized(lock) {
        updateJobLocked(jobId) { cur ->
            if (cur.status.isTerminal) {
                cur
            } else {
                val nextTotal = bytesTotal?.takeIf { it > 0L } ?: cur.sizeBytes
                val nextStatus = status?.takeIf { !it.isTerminal } ?: cur.status
                cur.copy(
                    transferId = transferId ?: cur.transferId,
                    status = nextStatus,
                    bytesSent = bytesSent.coerceAtLeast(0L).let { if (nextTotal > 0L) it.coerceAtMost(nextTotal) else it },
                    sizeBytes = nextTotal,
                    updatedAtMs = System.currentTimeMillis(),
                )
            }
        }
    }

    /**
     * Transitions a job into a terminal state (`COMPLETED`, `FAILED`, or `CANCELLED`):
     * - NEVER allows stale RPC responses to overwrite `CANCELLED` or `COMPLETED` (P1-05).
     * - Deletes staged files ONLY on `COMPLETED` or explicit `CANCELLED` — NEVER on `FAILED`
     *   so `retryJob()` always succeeds on failed transfers (P1-08).
     */
    fun markTerminal(
        jobId: String,
        terminalStatus: QuickDropJobStatus,
        error: String? = null,
        bytesSent: Long? = null,
    ): QuickDropJob? {
        require(terminalStatus.isTerminal) { "markTerminal requires a terminal status, got $terminalStatus" }
        return synchronized(lock) {
            val existing = jobs.firstOrNull { it.jobId == jobId } ?: return@synchronized null
            // Stale completion guard (P1-05): terminal CANCELLED or COMPLETED cannot be overwritten.
            if (existing.status == QuickDropJobStatus.CANCELLED || existing.status == QuickDropJobStatus.COMPLETED) {
                return@synchronized existing
            }
            val shouldDeleteStaging =
                terminalStatus == QuickDropJobStatus.COMPLETED || terminalStatus == QuickDropJobStatus.CANCELLED
            val updated = updateJobLocked(jobId) { cur ->
                val finalBytes = when {
                    terminalStatus == QuickDropJobStatus.COMPLETED -> cur.sizeBytes
                    bytesSent != null -> bytesSent.coerceAtLeast(0L)
                    else -> cur.bytesSent
                }
                cur.copy(
                    status = terminalStatus,
                    bytesSent = finalBytes,
                    stagedFilePath = if (shouldDeleteStaging) null else cur.stagedFilePath,
                    error = if (terminalStatus == QuickDropJobStatus.COMPLETED) null else error ?: cur.error,
                    updatedAtMs = System.currentTimeMillis(),
                )
            }
            if (shouldDeleteStaging) {
                deleteStagingForJob(existing)
            }
            updated
        }
    }

    /**
     * Re-enqueues strictly a `FAILED` job when its backing payload is intact (P1-05, P1-08).
     * Terminal `CANCELLED` and `COMPLETED` jobs NEVER transition back to `QUEUED`.
     */
    fun retryJob(jobId: String, activeAccountId: String? = null): QuickDropJob? = synchronized(lock) {
        val cur = jobs.firstOrNull { it.jobId == jobId } ?: return null
        if (cur.status != QuickDropJobStatus.FAILED) return null
        if (activeAccountId != null && (activeAccountId.isBlank() || cur.accountId != activeAccountId)) {
            return null
        }
        if (!cur.hasRetryablePayload) return null
        updateJobLocked(jobId) { prev ->
            prev.copy(
                transferId = null,
                bytesSent = 0L,
                status = QuickDropJobStatus.QUEUED,
                error = null,
                missingRemoteRequeueCount = 0,
                updatedAtMs = System.currentTimeMillis(),
            )
        }
    }

    /**
     * Explicit user discard of a job (including retained staged files for FAILED jobs, P1-08).
     */
    fun discardJob(jobId: String): Boolean = synchronized(lock) {
        val idx = jobs.indexOfFirst { it.jobId == jobId }
        if (idx < 0) return false
        val removed = jobs[idx]
        val snapshot = jobs.toList()
        jobs.removeAt(idx)
        try {
            persistLocked()
        } catch (t: Throwable) {
            jobs.clear()
            jobs.addAll(snapshot)
            throw t
        }
        deleteStagingForJob(removed)
        true
    }

    /**
     * Clears finished history (`COMPLETED`, `CANCELLED`, and expired `>= 24h` `FAILED` jobs)
     * while strictly preserving recent (`< 24h`) `FAILED` jobs and their staged retry files (P1-08).
     * Users can still explicitly remove an individual recent failed job via [discardJob].
     */
    fun clearCompletedHistory(nowMs: Long = System.currentTimeMillis()): List<QuickDropJob> = synchronized(lock) {
        val removed = jobs.filter { isClearableFinishedJob(it, nowMs) }
        if (removed.isEmpty()) return jobs.toList()
        val snapshot = jobs.toList()
        jobs.removeAll { isClearableFinishedJob(it, nowMs) }
        try {
            persistLocked()
        } catch (t: Throwable) {
            jobs.clear()
            jobs.addAll(snapshot)
            throw t
        }
        removed.forEach { deleteStagingForJob(it) }
        jobs.toList()
    }

    /**
     * Account switch / logout cleanup (P1-04): removes every job whose `accountId` does not match
     * `keepAccountId` (or ALL jobs when `keepAccountId == null`), deletes all their staged files,
     * and persists the clean queue.
     */
    fun clearForAccountChange(keepAccountId: String? = null): List<QuickDropJob> = synchronized(lock) {
        val toRemove = if (keepAccountId.isNullOrBlank()) {
            jobs.toList()
        } else {
            jobs.filter { it.accountId != keepAccountId }
        }
        val removedIds = toRemove.map { it.jobId }.toHashSet()
        val snapshot = jobs.toList()
        if (toRemove.isNotEmpty()) {
            jobs.removeAll { it.jobId in removedIds }
            try {
                persistLocked()
            } catch (t: Throwable) {
                jobs.clear()
                jobs.addAll(snapshot)
                throw t
            }
            toRemove.forEach { deleteStagingForJob(it) }
        }
        if (keepAccountId.isNullOrBlank()) {
            // Also wipe any orphan staging subdirectories on logout / full clear.
            runCatching {
                stagingDir.listFiles()?.forEach { it.deleteRecursively() }
            }
        }
        toRemove
    }

    private fun updateJobLocked(jobId: String, transform: (QuickDropJob) -> QuickDropJob): QuickDropJob? {
        val idx = jobs.indexOfFirst { it.jobId == jobId }
        if (idx < 0) return null
        val previous = jobs[idx]
        val updated = transform(previous)
        if (updated == previous) return previous
        jobs[idx] = updated
        try {
            persistLocked()
        } catch (t: Throwable) {
            jobs[idx] = previous
            throw t
        }
        return updated
    }

    private fun deleteStagingForJob(job: QuickDropJob) {
        val path = job.stagedFilePath ?: return
        val file = File(path)
        runCatching {
            if (file.exists()) file.delete()
            val parent = file.parentFile
            if (parent != null && parent.parentFile?.canonicalFile == stagingDir.canonicalFile) {
                parent.delete()
            }
        }
    }

    /**
     * Evicts oldest terminal history entries above [MAX_HISTORY_JOBS] while strictly protecting
     * `FAILED` file jobs whose staged files are still within the 24-hour retry retention window (P1-08):
     * 1. Evict oldest `COMPLETED` / `CANCELLED` entries first.
     * 2. Then evict oldest `FAILED` entries without protected staging (text jobs, already-pruned,
     *    or `>= 24h` expired).
     * 3. NEVER evict or delete staged files of `FAILED` file jobs younger than 24 hours.
     */
    private fun trimHistoryLocked(nowMs: Long = System.currentTimeMillis()): List<QuickDropJob> {
        val evicted = mutableListOf<QuickDropJob>()
        while (jobs.size > MAX_HISTORY_JOBS) {
            val dropCompletedOrCancelled = jobs.indexOfLast {
                it.status == QuickDropJobStatus.COMPLETED || it.status == QuickDropJobStatus.CANCELLED
            }
            if (dropCompletedOrCancelled >= 0) {
                evicted.add(jobs.removeAt(dropCompletedOrCancelled))
                continue
            }
            val dropUnprotectedFailed = jobs.indexOfLast {
                it.status == QuickDropJobStatus.FAILED && !isProtectedFailedStaging(it, nowMs)
            }
            if (dropUnprotectedFailed >= 0) {
                evicted.add(jobs.removeAt(dropUnprotectedFailed))
                continue
            }
            break
        }
        return evicted
    }

    private fun loadLocked() {
        if (!queueFile.exists()) {
            lastLoadError = null
            return
        }
        try {
            val raw = queueFile.readText(Charsets.UTF_8)
            val arr = JSONArray(raw)
            val parsed = ArrayList<QuickDropJob>(arr.length())
            for (i in 0 until arr.length()) {
                val obj = arr.optJSONObject(i)
                    ?: throw IOException("Malformed QuickDrop queue entry at index $i")
                parsed.add(QuickDropJob.fromJson(obj))
            }
            jobs.clear()
            jobs.addAll(parsed)
            lastLoadError = null
        } catch (t: Throwable) {
            val msg = "Failed loading QuickDrop queue from ${queueFile.absolutePath}: ${t.message}"
            lastLoadError = msg
            onLoadError?.invoke(msg, t)
        }
    }

    @Throws(IOException::class)
    private fun persistLocked() {
        if (!rootDir.exists() && !rootDir.mkdirs()) {
            throw IOException("Failed to create QuickDrop queue directory: ${rootDir.absolutePath}")
        }
        if (rootDir.exists() && !rootDir.isDirectory) {
            throw IOException("QuickDrop queue root is not a directory: ${rootDir.absolutePath}")
        }
        val arr = JSONArray()
        for (job in jobs) {
            arr.put(job.toJsonObject())
        }
        val payload = arr.toString().toByteArray(Charsets.UTF_8)
        val tmp = File(rootDir, "$QUEUE_FILE_NAME.tmp")
        try {
            tmp.outputStream().use { fos ->
                fos.write(payload)
                fos.flush()
                fos.fd.sync()
            }
        } catch (t: Throwable) {
            runCatching { tmp.delete() }
            if (t is IOException) throw t
            throw IOException("Failed writing/syncing QuickDrop queue metadata to ${tmp.absolutePath}", t)
        }
        try {
            Files.move(
                tmp.toPath(),
                queueFile.toPath(),
                StandardCopyOption.REPLACE_EXISTING,
                StandardCopyOption.ATOMIC_MOVE,
            )
        } catch (_: IOException) {
            if (!tmp.renameTo(queueFile)) {
                try {
                    Files.move(tmp.toPath(), queueFile.toPath(), StandardCopyOption.REPLACE_EXISTING)
                } catch (moveErr: IOException) {
                    runCatching { tmp.delete() }
                    throw IOException("Failed to commit QuickDrop queue metadata to ${queueFile.absolutePath}", moveErr)
                }
            }
        }
    }
}

/**
 * Pure-Kotlin Quick Drop worker ownership & `stopSelfResult(lastStartId)` coordinator shared with
 * JVM tests (P1-10):
 * - Tags each worker launch with a monotonic `workerRunId` so a racing exiting worker's `finally`
 *   NEVER clears a replacement worker's ownership.
 * - Tracks `lastStartId` atomically under the same lock so `stopSelfResult(lastStartId)` NEVER
 *   kills a newly arriving `onStartCommand`.
 */
class QuickDropWorkerOwnershipTracker {
    private val lock = Any()
    private var nextRunId: Long = 0L
    private var activeRunId: Long = 0L
    private var running: Boolean = false
    private var pendingWakeup: Boolean = false
    private var stopping: Boolean = false
    private var lastStartId: Int = -1

    data class ExitDecision(
        val clearedOwnership: Boolean,
        val shouldRestart: Boolean,
        val stopCandidateStartId: Int?,
    )

    val isStopping: Boolean
        get() = synchronized(lock) { stopping }

    fun recordStartId(startId: Int) = synchronized(lock) {
        lastStartId = startId
        stopping = false
    }

    fun currentLastStartId(): Int = synchronized(lock) { lastStartId }

    fun tryBeginRun(): Long? = synchronized(lock) {
        if (stopping) {
            pendingWakeup = true
            return null
        }
        if (running) {
            pendingWakeup = true
            return null
        }
        val myRunId = ++nextRunId
        activeRunId = myRunId
        running = true
        pendingWakeup = false
        myRunId
    }

    fun cancelActiveRun(): Long = synchronized(lock) {
        val invalidated = ++nextRunId
        activeRunId = 0L
        running = false
        pendingWakeup = false
        invalidated
    }

    fun isCurrentOwner(runId: Long): Boolean = synchronized(lock) {
        running && activeRunId == runId
    }

    fun isBusy(hasPendingWork: Boolean): Boolean = synchronized(lock) {
        running || pendingWakeup || hasPendingWork
    }

    fun tryIdleExit(myRunId: Long, hasPendingWork: Boolean): Boolean = synchronized(lock) {
        if (activeRunId != myRunId) return true
        if (pendingWakeup || hasPendingWork) {
            pendingWakeup = false
            false
        } else {
            activeRunId = 0L
            running = false
            true
        }
    }

    fun finalizeRun(myRunId: Long, scopeActive: Boolean, hasPendingWork: Boolean): ExitDecision = synchronized(lock) {
        val cleared = if (activeRunId == myRunId) {
            activeRunId = 0L
            running = false
            true
        } else {
            false
        }
        if (!running && !stopping && scopeActive && (pendingWakeup || hasPendingWork)) {
            pendingWakeup = false
            ExitDecision(clearedOwnership = cleared, shouldRestart = true, stopCandidateStartId = null)
        } else if (!running && !stopping && !pendingWakeup && !hasPendingWork) {
            ExitDecision(clearedOwnership = cleared, shouldRestart = false, stopCandidateStartId = lastStartId)
        } else {
            ExitDecision(clearedOwnership = cleared, shouldRestart = false, stopCandidateStartId = null)
        }
    }

    fun confirmStopStartId(candidateStartId: Int, hasPendingWork: Boolean): Int? = synchronized(lock) {
        if (stopping || running || pendingWakeup || hasPendingWork) return null
        if (lastStartId != candidateStartId) return null
        lastStartId
    }

    /**
     * Atomically verifies idle state + `lastStartId == candidateStartId`, arms `stopping = true`,
     * and invokes [performStop] (e.g., `Service.stopSelfResult(confirmedStartId)`) **while holding
     * the tracker lock** (P1-10) so no concurrent background worker can acquire ownership between
     * idle confirmation and service shutdown!
     *
     * If [performStop] returns `false` (indicating Android already queued a newer `startId`) or
     * throws, `stopping` is immediately rolled back to `false`.
     */
    fun attemptAtomicStop(
        candidateStartId: Int,
        hasPendingWork: Boolean,
        performStop: (confirmedStartId: Int) -> Boolean,
    ): Boolean = synchronized(lock) {
        if (stopping || running || pendingWakeup || hasPendingWork) return false
        if (lastStartId != candidateStartId) return false
        stopping = true
        val stopped = try {
            performStop(lastStartId)
        } catch (t: Throwable) {
            stopping = false
            throw t
        }
        if (!stopped) {
            stopping = false
        }
        stopped
    }
}
