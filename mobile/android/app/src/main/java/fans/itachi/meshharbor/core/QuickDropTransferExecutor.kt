package fans.itachi.meshharbor.core

import kotlinx.coroutines.currentCoroutineContext
import kotlinx.coroutines.delay
import kotlinx.coroutines.isActive
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import java.io.File
import java.util.UUID

/**
 * RPC boundary for [QuickDropTransferExecutor], implemented by `MeshHarborCore` in production
 * and by deterministic fake clients in JVM unit tests (P1-05, P1-06, P1-08, P1-09, P1-10).
 */
interface QuickDropRpcClient {
    suspend fun send(
        targetDeviceId: String,
        kind: String,
        text: String?,
        filePath: String?,
        filename: String,
        sha256: String?,
        sizeBytes: Long,
        transferId: String,
        expectedAccountId: String,
        expectedEpoch: Long,
    ): RpcResult<QuickDropTransferStatus>

    suspend fun status(transferId: String): RpcResult<QuickDropTransferStatus>

    suspend fun resumeChunks(
        transferId: String,
        expectedAccountId: String,
        expectedEpoch: Long,
    ): RpcResult<QuickDropTransferStatus>

    suspend fun cancel(
        transferId: String,
        targetDeviceId: String?,
        kind: String?,
    ): RpcResult<QuickDropTransferStatus>
}

/**
 * Shared durable Quick Drop transfer executor used by **both** `QuickDropTransferService`
 * (foreground service) and `MeshHarborCore.runFallbackQuickDropLoop()` (in-process fallback when
 * Android 12+ blocks foreground-service starts, P1-09).
 *
 * Guarantees identical behavior on both execution paths:
 * - Reconciles interrupted `SENDING` / `AWAITING_ACCEPT` jobs via `quickdrop.status(transferId)`
 *   before starting new `QUEUED` transfers (P1-09, P1-10).
 * - Enforces account boundary, epoch fencing, transition gating, and `markSending()` terminal/null
 *   checks prior to invoking `quickdrop.send` (P1-04, P1-05).
 * - Monitors non-terminal transfers until completion/failure/cancellation and triggers deferred
 *   `quickdrop.resume_chunks({"transfer_id": transferId})` for accepted `> 4 MiB` transfers without
 *   competing calls once Rust already reports `sending`/`completed` (P1-06, P1-09).
 * - Retains staged files on `FAILED` / timeout for retry and deletes them on `COMPLETED` /
 *   `CANCELLED` (P1-08).
 */
class QuickDropTransferExecutor(
    private val store: QuickDropQueueStore,
    private val jobMutex: Mutex,
    private val rpc: QuickDropRpcClient,
    private val cancelledJobIds: MutableSet<String>,
    private val acceptedTransferIds: MutableSet<String>,
    private val streamingObservedTransferIds: MutableSet<String> =
        java.util.Collections.synchronizedSet(LinkedHashSet()),
    private val activeAccountIdProvider: () -> String?,
    private val currentAccountEpochProvider: () -> Long,
    private val isAccountTransitionInProgressProvider: () -> Boolean,
    private val onJobsChanged: () -> Unit,
    private val onLog: (level: String, tag: String, message: String) -> Unit = { _, _, _ -> },
    private val pollIntervalMs: Long = DEFAULT_STATUS_POLL_INTERVAL_MS,
    private val maxPollDurationMs: Long = DEFAULT_MAX_POLL_DURATION_MS,
    private val clockMs: () -> Long = { System.currentTimeMillis() },
    private val maxMissingRemoteRequeues: Int = DEFAULT_MAX_MISSING_REMOTE_REQUEUES,
) {
    init {
        require(maxMissingRemoteRequeues >= 1) {
            "maxMissingRemoteRequeues must be >= 1, got $maxMissingRemoteRequeues"
        }
    }

    companion object {
        private const val TAG = "QuickDropExecutor"
        const val DEFAULT_STATUS_POLL_INTERVAL_MS = 400L
        const val DEFAULT_MAX_POLL_DURATION_MS = 10 * 60 * 1000L
        const val DEFAULT_MAX_MISSING_REMOTE_REQUEUES = QuickDropQueueStore.DEFAULT_MAX_MISSING_REMOTE_REQUEUES

        internal fun isMissingRemoteTransferError(message: String): Boolean {
            val lower = message.lowercase()
            return lower.contains("404") ||
                lower.contains("not found") ||
                lower.contains("unknown transfer")
        }
    }

    private fun hasObservedStreamingOrTerminal(transferId: String): Boolean =
        synchronized(streamingObservedTransferIds) {
            streamingObservedTransferIds.contains(transferId)
        }

    private fun activeProtectedTransferIds(): Set<String> =
        store.listJobs().asSequence()
            .filter { !it.status.isTerminal }
            .mapNotNull { it.transferId }
            .toSet()

    private fun handleMissingRemoteTransfer(
        jobId: String,
        transferId: String,
        errorMessage: String,
        stage: String,
    ) {
        acceptedTransferIds.remove(transferId)
        runCatching {
            val updated = store.requeueAfterMissingRemote(
                jobId = jobId,
                maxRequeues = maxMissingRemoteRequeues,
                errorMessage = errorMessage,
                stage = stage,
            )
            if (updated != null && updated.status == QuickDropJobStatus.QUEUED) {
                onLog(
                    "WARN",
                    TAG,
                    "Remote transfer $transferId missing during $stage ($errorMessage); requeuing job $jobId (${updated.missingRemoteRequeueCount}/$maxMissingRemoteRequeues)",
                )
            } else if (updated != null && updated.status == QuickDropJobStatus.FAILED) {
                onLog(
                    "ERROR",
                    TAG,
                    "Remote transfer $transferId missing during $stage ($errorMessage); exhausted $maxMissingRemoteRequeues recovery retries for job $jobId",
                )
            }
        }
        onJobsChanged()
    }

    private fun isContextValid(
        activeAccountId: String,
        expectedEpoch: Long,
        shouldContinue: () -> Boolean,
    ): Boolean =
        shouldContinue() &&
            !isAccountTransitionInProgressProvider() &&
            currentAccountEpochProvider() == expectedEpoch &&
            activeAccountIdProvider() == activeAccountId

    /**
     * Executes a single serialized step for [activeAccountId] under [jobMutex]:
     * 1. Reconciles an interrupted `SENDING` / `AWAITING_ACCEPT` job carrying a `transferId`.
     * 2. Otherwise processes the next `QUEUED` job.
     *
     * Returns `true` if a job was handled and the caller loop should check for further work, or
     * `false` when no work remains or execution was halted by account transition/epoch/owner fence.
     */
    suspend fun stepOnce(
        activeAccountId: String,
        expectedEpoch: Long,
        shouldContinue: () -> Boolean = { true },
        onJobUpdated: (QuickDropJob) -> Unit = {},
    ): Boolean {
        if (!isContextValid(activeAccountId, expectedEpoch, shouldContinue)) return false

        val reconcileCandidate = store.jobsNeedingReconciliation(activeAccountId).firstOrNull()
        if (reconcileCandidate != null) {
            return jobMutex.withLock {
                if (!isContextValid(activeAccountId, expectedEpoch, shouldContinue)) return@withLock false
                val latest = store.getJob(reconcileCandidate.jobId) ?: return@withLock true
                if (latest.status.isTerminal || latest.accountId != activeAccountId || latest.transferId.isNullOrBlank()) {
                    onJobsChanged()
                    return@withLock true
                }
                reconcileInterruptedJob(
                    job = latest,
                    activeAccountId = activeAccountId,
                    expectedEpoch = expectedEpoch,
                    shouldContinue = shouldContinue,
                    onJobUpdated = onJobUpdated,
                )
            }
        }

        val queuedCandidate = store.nextQueuedJob(activeAccountId) ?: return false
        return jobMutex.withLock {
            if (!isContextValid(activeAccountId, expectedEpoch, shouldContinue)) return@withLock false
            val latest = store.getJob(queuedCandidate.jobId) ?: return@withLock true
            if (latest.status != QuickDropJobStatus.QUEUED || latest.accountId != activeAccountId) {
                onJobsChanged()
                return@withLock true
            }
            processQueuedJob(
                initialJob = latest,
                activeAccountId = activeAccountId,
                expectedEpoch = expectedEpoch,
                shouldContinue = shouldContinue,
                onJobUpdated = onJobUpdated,
            )
        }
    }

    private suspend fun reconcileInterruptedJob(
        job: QuickDropJob,
        activeAccountId: String,
        expectedEpoch: Long,
        shouldContinue: () -> Boolean,
        onJobUpdated: (QuickDropJob) -> Unit,
    ): Boolean {
        if (!isContextValid(activeAccountId, expectedEpoch, shouldContinue) || job.accountId != activeAccountId) {
            return false
        }
        val tid = job.transferId?.takeIf { it.isNotBlank() } ?: return true
        if (cancelledJobIds.remove(job.jobId) || store.getJob(job.jobId)?.status == QuickDropJobStatus.CANCELLED) {
            rpc.cancel(tid, job.targetDeviceId, job.kind)
            runCatching { store.markTerminal(job.jobId, QuickDropJobStatus.CANCELLED, error = "Cancelled by user") }
            onJobsChanged()
            return true
        }

        onJobUpdated(job)
        return when (val statusRes = rpc.status(tid)) {
            is RpcResult.Ok -> {
                if (!isContextValid(activeAccountId, expectedEpoch, shouldContinue)) return false
                if (cancelledJobIds.remove(job.jobId) || store.getJob(job.jobId)?.status == QuickDropJobStatus.CANCELLED) {
                    return true
                }
                val st = statusRes.value
                val mapped = QuickDropJobStatus.fromWire(st.status)
                if (mapped.isTerminal) {
                    acceptedTransferIds.remove(tid)
                    runCatching {
                        store.markTerminal(
                            jobId = job.jobId,
                            terminalStatus = mapped,
                            error = st.error,
                            bytesSent = st.bytesSent,
                        )
                    }
                    onJobsChanged()
                    return true
                }
                if (mapped == QuickDropJobStatus.AWAITING_ACCEPT) {
                    runCatching { store.markAwaitingAccept(job.jobId, transferId = tid) }
                    onJobsChanged()
                    val latest = store.getJob(job.jobId) ?: job
                    onJobUpdated(latest)
                    return monitorTransferUntilTerminal(
                        jobId = job.jobId,
                        transferId = tid,
                        activeAccountId = activeAccountId,
                        expectedEpoch = expectedEpoch,
                        initiallyAwaitingAccept = true,
                        initialChunkUploadResumed = false,
                        shouldContinue = shouldContinue,
                        onJobUpdated = onJobUpdated,
                    )
                }
                val updated = runCatching {
                    store.updateProgress(
                        jobId = job.jobId,
                        bytesSent = st.bytesSent,
                        bytesTotal = st.bytesTotal.takeIf { it > 0L },
                        transferId = tid,
                        status = mapped,
                    )
                }.getOrNull() ?: job
                onJobsChanged()
                onJobUpdated(updated)
                val alreadyStreamingOrDone =
                    QuickDropJobStatus.isActiveStreamingWireStatus(st.status) || mapped.isTerminal
                if (alreadyStreamingOrDone) {
                    QuickDropJobStatus.updateAcceptedTransferIds(
                        acceptedTransferIds = acceptedTransferIds,
                        transferId = tid,
                        wireStatus = st.status,
                        streamingOrTerminalTransferIds = streamingObservedTransferIds,
                        protectedActiveTransferIds = activeProtectedTransferIds(),
                    )
                }
                val observedStreaming = alreadyStreamingOrDone || hasObservedStreamingOrTerminal(tid)
                // P1-09, P1-R5-02: Preserve deferred-resume eligibility across interruption whether
                // the local job was persisted as AWAITING_ACCEPT OR recovered as SENDING while
                // remote status remains authoritatively deferred-accepted, while suppressing
                // competing resume_chunks for all active streaming aliases or prior streaming events.
                if (
                    MeshHarborRpcPayloads.shouldInvokeDeferredChunkResume(
                        wasAwaitingAccept = (!observedStreaming && job.status == QuickDropJobStatus.AWAITING_ACCEPT),
                        alreadyResumed = observedStreaming,
                        kind = updated.kind,
                        sizeBytes = updated.sizeBytes,
                        remoteBytesSent = st.bytesSent,
                        wireStatus = st.status,
                        localStatus = updated.status,
                        alreadyObservedStreaming = observedStreaming,
                    )
                ) {
                    acceptedTransferIds.remove(tid)
                    if (
                        triggerDeferredChunkResume(
                            jobId = job.jobId,
                            transferId = tid,
                            job = updated,
                            remoteBytesSent = st.bytesSent,
                            activeAccountId = activeAccountId,
                            expectedEpoch = expectedEpoch,
                            shouldContinue = shouldContinue,
                            onJobUpdated = onJobUpdated,
                        )
                    ) {
                        return isContextValid(activeAccountId, expectedEpoch, shouldContinue)
                    }
                    return monitorTransferUntilTerminal(
                        jobId = job.jobId,
                        transferId = tid,
                        activeAccountId = activeAccountId,
                        expectedEpoch = expectedEpoch,
                        initiallyAwaitingAccept = false,
                        initialChunkUploadResumed = true,
                        shouldContinue = shouldContinue,
                        onJobUpdated = onJobUpdated,
                    )
                }
                monitorTransferUntilTerminal(
                    jobId = job.jobId,
                    transferId = tid,
                    activeAccountId = activeAccountId,
                    expectedEpoch = expectedEpoch,
                    initiallyAwaitingAccept = (!alreadyStreamingOrDone && job.status == QuickDropJobStatus.AWAITING_ACCEPT),
                    initialChunkUploadResumed = alreadyStreamingOrDone,
                    shouldContinue = shouldContinue,
                    onJobUpdated = onJobUpdated,
                )
            }
            is RpcResult.Err -> {
                if (!isContextValid(activeAccountId, expectedEpoch, shouldContinue)) return false
                if (isMissingRemoteTransferError(statusRes.message)) {
                    handleMissingRemoteTransfer(
                        jobId = job.jobId,
                        transferId = tid,
                        errorMessage = statusRes.message,
                        stage = "reconciliation",
                    )
                } else {
                    runCatching {
                        store.markTerminal(
                            jobId = job.jobId,
                            terminalStatus = QuickDropJobStatus.FAILED,
                            error = "Interrupted; remote status unavailable: ${statusRes.message}",
                        )
                    }
                    onJobsChanged()
                }
                true
            }
        }
    }

    private suspend fun processQueuedJob(
        initialJob: QuickDropJob,
        activeAccountId: String,
        expectedEpoch: Long,
        shouldContinue: () -> Boolean,
        onJobUpdated: (QuickDropJob) -> Unit,
    ): Boolean {
        val jobId = initialJob.jobId
        if (activeAccountId.isBlank() || initialJob.accountId.isBlank() || initialJob.accountId != activeAccountId) {
            onLog("WARN", TAG, "Refusing QuickDrop job $jobId: account mismatch")
            runCatching { store.discardJob(jobId) }
            onJobsChanged()
            return true
        }
        if (!isContextValid(activeAccountId, expectedEpoch, shouldContinue)) {
            return false
        }
        if (cancelledJobIds.remove(jobId) || store.getJob(jobId)?.status == QuickDropJobStatus.CANCELLED) {
            runCatching { store.markTerminal(jobId, QuickDropJobStatus.CANCELLED, error = "Cancelled") }
            onJobsChanged()
            return true
        }
        if (initialJob.kind == "file") {
            val filePath = initialJob.stagedFilePath
            if (filePath.isNullOrBlank() || !File(filePath).exists()) {
                runCatching { store.markTerminal(jobId, QuickDropJobStatus.FAILED, error = "Staged file missing") }
                onJobsChanged()
                return true
            }
        }

        val clientTransferId = initialJob.transferId?.takeIf { it.isNotBlank() } ?: UUID.randomUUID().toString()
        val sending = try {
            store.markSending(jobId, transferId = clientTransferId)
        } catch (t: Throwable) {
            onLog("ERROR", TAG, "Failed persisting SENDING state for $jobId: ${t.message}")
            return false
        }
        // P1-05: Abort immediately if markSending() returned null or terminal status!
        if (sending == null || sending.status != QuickDropJobStatus.SENDING) {
            onJobsChanged()
            return true
        }
        if (!isContextValid(activeAccountId, expectedEpoch, shouldContinue) || sending.accountId != activeAccountId) {
            return false
        }
        if (cancelledJobIds.remove(jobId)) {
            runCatching { store.markTerminal(jobId, QuickDropJobStatus.CANCELLED, error = "Cancelled by user") }
            onJobsChanged()
            return true
        }
        if (store.getJob(jobId)?.status?.isTerminal == true) {
            onJobsChanged()
            return true
        }

        onJobsChanged()
        onJobUpdated(sending)

        val sendRes = rpc.send(
            targetDeviceId = sending.targetDeviceId,
            kind = sending.kind,
            text = if (sending.kind == "text") sending.textContent else null,
            filePath = if (sending.kind == "file") sending.stagedFilePath else null,
            filename = sending.displayName,
            sha256 = sending.sha256,
            sizeBytes = sending.sizeBytes,
            transferId = clientTransferId,
            expectedAccountId = activeAccountId,
            expectedEpoch = expectedEpoch,
        )

        if (!isContextValid(activeAccountId, expectedEpoch, shouldContinue)) return false
        if (cancelledJobIds.remove(jobId) || store.getJob(jobId)?.status == QuickDropJobStatus.CANCELLED) {
            runCatching { store.markTerminal(jobId, QuickDropJobStatus.CANCELLED, error = "Cancelled by user") }
            onJobsChanged()
            rpc.cancel(clientTransferId, sending.targetDeviceId, sending.kind)
            return true
        }

        return when (sendRes) {
            is RpcResult.Err -> {
                runCatching { store.markTerminal(jobId, QuickDropJobStatus.FAILED, error = sendRes.message) }
                onJobsChanged()
                onLog("ERROR", TAG, "quickdrop.send failed for ${sending.displayName}: ${sendRes.message}")
                true
            }
            is RpcResult.Ok -> {
                val statusObj = sendRes.value
                val transferId = statusObj.transferId.ifBlank { clientTransferId }
                val mappedStatus = QuickDropJobStatus.fromWire(statusObj.status)

                if (mappedStatus.isTerminal) {
                    acceptedTransferIds.remove(transferId)
                    runCatching {
                        store.markTerminal(
                            jobId = jobId,
                            terminalStatus = mappedStatus,
                            error = statusObj.error,
                            bytesSent = statusObj.bytesSent,
                        )
                    }
                    onJobsChanged()
                    return true
                }

                if (mappedStatus == QuickDropJobStatus.AWAITING_ACCEPT) {
                    runCatching { store.markAwaitingAccept(jobId, transferId = transferId) }
                    onJobsChanged()
                    store.getJob(jobId)?.let(onJobUpdated)
                    return monitorTransferUntilTerminal(
                        jobId = jobId,
                        transferId = transferId,
                        activeAccountId = activeAccountId,
                        expectedEpoch = expectedEpoch,
                        initiallyAwaitingAccept = true,
                        initialChunkUploadResumed = false,
                        shouldContinue = shouldContinue,
                        onJobUpdated = onJobUpdated,
                    )
                }

                val updated = runCatching {
                    store.updateProgress(
                        jobId = jobId,
                        bytesSent = statusObj.bytesSent,
                        bytesTotal = statusObj.bytesTotal.takeIf { it > 0L } ?: sending.sizeBytes,
                        transferId = transferId,
                        status = mappedStatus,
                    )
                }.getOrNull() ?: sending
                onJobsChanged()
                onJobUpdated(updated)

                val alreadyStreamingOrDone =
                    QuickDropJobStatus.isActiveStreamingWireStatus(statusObj.status) || mappedStatus.isTerminal
                if (alreadyStreamingOrDone) {
                    QuickDropJobStatus.updateAcceptedTransferIds(
                        acceptedTransferIds = acceptedTransferIds,
                        transferId = transferId,
                        wireStatus = statusObj.status,
                        streamingOrTerminalTransferIds = streamingObservedTransferIds,
                        protectedActiveTransferIds = activeProtectedTransferIds(),
                    )
                }
                val observedStreaming = alreadyStreamingOrDone || hasObservedStreamingOrTerminal(transferId)
                var chunkResumed = observedStreaming
                if (
                    MeshHarborRpcPayloads.shouldInvokeDeferredChunkResume(
                        wasAwaitingAccept = false,
                        alreadyResumed = chunkResumed,
                        kind = updated.kind,
                        sizeBytes = updated.sizeBytes,
                        remoteBytesSent = statusObj.bytesSent,
                        wireStatus = statusObj.status,
                        localStatus = updated.status,
                        alreadyObservedStreaming = observedStreaming,
                    )
                ) {
                    chunkResumed = true
                    acceptedTransferIds.remove(transferId)
                    if (
                        triggerDeferredChunkResume(
                            jobId = jobId,
                            transferId = transferId,
                            job = updated,
                            remoteBytesSent = statusObj.bytesSent,
                            activeAccountId = activeAccountId,
                            expectedEpoch = expectedEpoch,
                            shouldContinue = shouldContinue,
                            onJobUpdated = onJobUpdated,
                        )
                    ) {
                        return isContextValid(activeAccountId, expectedEpoch, shouldContinue)
                    }
                }

                monitorTransferUntilTerminal(
                    jobId = jobId,
                    transferId = transferId,
                    activeAccountId = activeAccountId,
                    expectedEpoch = expectedEpoch,
                    initiallyAwaitingAccept = false,
                    initialChunkUploadResumed = chunkResumed,
                    shouldContinue = shouldContinue,
                    onJobUpdated = onJobUpdated,
                )
            }
        }
    }

    private suspend fun monitorTransferUntilTerminal(
        jobId: String,
        transferId: String,
        activeAccountId: String,
        expectedEpoch: Long,
        initiallyAwaitingAccept: Boolean,
        initialChunkUploadResumed: Boolean = false,
        shouldContinue: () -> Boolean,
        onJobUpdated: (QuickDropJob) -> Unit,
    ): Boolean {
        var awaitingAccept = initiallyAwaitingAccept
        var chunkUploadResumed = initialChunkUploadResumed
        val deadlineMs = clockMs() + maxPollDurationMs

        while (currentCoroutineContext().isActive && clockMs() < deadlineMs) {
            if (!isContextValid(activeAccountId, expectedEpoch, shouldContinue)) return false
            val cur = store.getJob(jobId) ?: return true
            if (cur.status.isTerminal) {
                return true
            }
            if (cancelledJobIds.remove(jobId)) {
                runCatching { store.markTerminal(jobId, QuickDropJobStatus.CANCELLED, error = "Cancelled by user") }
                onJobsChanged()
                rpc.cancel(transferId, cur.targetDeviceId, cur.kind)
                return true
            }

            if (
                !chunkUploadResumed &&
                !hasObservedStreamingOrTerminal(transferId) &&
                (awaitingAccept || (cur.status == QuickDropJobStatus.SENDING && cur.bytesSent == 0L)) &&
                acceptedTransferIds.remove(transferId)
            ) {
                if (
                    MeshHarborRpcPayloads.shouldInvokeDeferredChunkResume(
                        wasAwaitingAccept = awaitingAccept,
                        alreadyResumed = false,
                        kind = cur.kind,
                        sizeBytes = cur.sizeBytes,
                        remoteBytesSent = cur.bytesSent,
                        wireStatus = "accepted",
                        localStatus = cur.status,
                        alreadyObservedStreaming = hasObservedStreamingOrTerminal(transferId),
                    )
                ) {
                    awaitingAccept = false
                    chunkUploadResumed = true
                    if (
                        triggerDeferredChunkResume(
                            jobId = jobId,
                            transferId = transferId,
                            job = cur,
                            remoteBytesSent = cur.bytesSent,
                            activeAccountId = activeAccountId,
                            expectedEpoch = expectedEpoch,
                            shouldContinue = shouldContinue,
                            onJobUpdated = onJobUpdated,
                        )
                    ) {
                        return isContextValid(activeAccountId, expectedEpoch, shouldContinue)
                    }
                }
            }

            if (pollIntervalMs > 0L) {
                delay(pollIntervalMs)
            }
            if (!isContextValid(activeAccountId, expectedEpoch, shouldContinue)) return false
            val curAfterDelay = store.getJob(jobId) ?: return true
            if (curAfterDelay.status.isTerminal) {
                return true
            }

            when (val pollRes = rpc.status(transferId)) {
                is RpcResult.Ok -> {
                    if (!isContextValid(activeAccountId, expectedEpoch, shouldContinue)) return false
                    if (cancelledJobIds.remove(jobId) || store.getJob(jobId)?.status == QuickDropJobStatus.CANCELLED) {
                        return true
                    }
                    val st = pollRes.value
                    val nextState = QuickDropJobStatus.fromWire(st.status)
                    if (nextState.isTerminal) {
                        acceptedTransferIds.remove(transferId)
                        runCatching {
                            store.markTerminal(
                                jobId = jobId,
                                terminalStatus = nextState,
                                error = st.error,
                                bytesSent = st.bytesSent,
                            )
                        }
                        onJobsChanged()
                        return true
                    } else if (nextState == QuickDropJobStatus.AWAITING_ACCEPT) {
                        awaitingAccept = true
                        runCatching { store.markAwaitingAccept(jobId, transferId = transferId) }
                        onJobsChanged()
                    } else {
                        val updated = runCatching {
                            store.updateProgress(
                                jobId = jobId,
                                bytesSent = st.bytesSent,
                                bytesTotal = st.bytesTotal.takeIf { it > 0L },
                                transferId = transferId,
                                status = nextState,
                            )
                        }.getOrNull() ?: curAfterDelay
                        onJobsChanged()
                        onJobUpdated(updated)

                        // P1-06, P1-R5-02: If status already reports any active streaming alias or
                        // terminal state, Rust already started/finished streaming chunks -> never
                        // emit a competing resume_chunks call.
                        if (QuickDropJobStatus.isActiveStreamingWireStatus(st.status) || nextState.isTerminal) {
                            awaitingAccept = false
                            chunkUploadResumed = true
                            QuickDropJobStatus.updateAcceptedTransferIds(
                                acceptedTransferIds = acceptedTransferIds,
                                transferId = transferId,
                                wireStatus = st.status,
                                streamingOrTerminalTransferIds = streamingObservedTransferIds,
                                protectedActiveTransferIds = activeProtectedTransferIds(),
                            )
                        } else if (hasObservedStreamingOrTerminal(transferId)) {
                            awaitingAccept = false
                            chunkUploadResumed = true
                            acceptedTransferIds.remove(transferId)
                        } else if (
                            MeshHarborRpcPayloads.shouldInvokeDeferredChunkResume(
                                wasAwaitingAccept = awaitingAccept,
                                alreadyResumed = chunkUploadResumed,
                                kind = updated.kind,
                                sizeBytes = updated.sizeBytes,
                                remoteBytesSent = st.bytesSent,
                                wireStatus = st.status,
                                localStatus = updated.status,
                                alreadyObservedStreaming = hasObservedStreamingOrTerminal(transferId),
                            )
                        ) {
                            awaitingAccept = false
                            chunkUploadResumed = true
                            acceptedTransferIds.remove(transferId)
                            if (
                                triggerDeferredChunkResume(
                                    jobId = jobId,
                                    transferId = transferId,
                                    job = updated,
                                    remoteBytesSent = st.bytesSent,
                                    activeAccountId = activeAccountId,
                                    expectedEpoch = expectedEpoch,
                                    shouldContinue = shouldContinue,
                                    onJobUpdated = onJobUpdated,
                                )
                            ) {
                                return isContextValid(activeAccountId, expectedEpoch, shouldContinue)
                            }
                        }
                    }
                }
                is RpcResult.Err -> {
                    if (!isContextValid(activeAccountId, expectedEpoch, shouldContinue)) return false
                    if (cancelledJobIds.remove(jobId) || store.getJob(jobId)?.status == QuickDropJobStatus.CANCELLED) {
                        return true
                    }
                    // P1-09: Apply the same missing-remote (HTTP 404 / not found) classification
                    // and bounded safe requeue recovery during monitoring so a disappeared transfer
                    // recovers immediately instead of waiting until the 10-minute deadline.
                    if (isMissingRemoteTransferError(pollRes.message)) {
                        handleMissingRemoteTransfer(
                            jobId = jobId,
                            transferId = transferId,
                            errorMessage = pollRes.message,
                            stage = "monitoring",
                        )
                        return true
                    }
                    onLog("WARN", TAG, "quickdrop.status($transferId): ${pollRes.message}")
                }
            }
        }

        if (!isContextValid(activeAccountId, expectedEpoch, shouldContinue)) return false
        val finalState = store.getJob(jobId)
        if (finalState != null && !finalState.status.isTerminal) {
            runCatching { store.markTerminal(jobId, QuickDropJobStatus.FAILED, error = "Transfer timed out") }
            onJobsChanged()
        }
        return true
    }

    /**
     * Resumes chunked upload for a `> 4 MiB` file job via `quickdrop.resume_chunks({"transfer_id": transferId})` (P1-06).
     * Returns `true` if the job reached a terminal state or context became invalid.
     */
    private suspend fun triggerDeferredChunkResume(
        jobId: String,
        transferId: String,
        job: QuickDropJob,
        remoteBytesSent: Long,
        activeAccountId: String,
        expectedEpoch: Long,
        shouldContinue: () -> Boolean,
        onJobUpdated: (QuickDropJob) -> Unit,
    ): Boolean {
        if (hasObservedStreamingOrTerminal(transferId)) {
            acceptedTransferIds.remove(transferId)
            return false
        }
        if (job.kind != "file" || job.sizeBytes <= QuickDropQueueStore.QUICK_DROP_INLINE_MAX_BYTES) {
            return false
        }
        if (remoteBytesSent >= job.sizeBytes && job.sizeBytes > 0L) {
            return false
        }
        if (!isContextValid(activeAccountId, expectedEpoch, shouldContinue)) {
            return true
        }
        val stagedPath = job.stagedFilePath
        if (stagedPath.isNullOrBlank() || !File(stagedPath).exists()) {
            runCatching {
                store.markTerminal(jobId, QuickDropJobStatus.FAILED, error = "Staged file missing for chunk resume")
            }
            onJobsChanged()
            return true
        }

        val resumeRes = rpc.resumeChunks(
            transferId = transferId,
            expectedAccountId = activeAccountId,
            expectedEpoch = expectedEpoch,
        )

        if (!isContextValid(activeAccountId, expectedEpoch, shouldContinue)) return true
        if (cancelledJobIds.remove(jobId) || store.getJob(jobId)?.status == QuickDropJobStatus.CANCELLED) {
            runCatching { store.markTerminal(jobId, QuickDropJobStatus.CANCELLED, error = "Cancelled by user") }
            onJobsChanged()
            return true
        }

        return when (resumeRes) {
            is RpcResult.Ok -> {
                val st = resumeRes.value
                val mapped = QuickDropJobStatus.fromWire(st.status)
                QuickDropJobStatus.updateAcceptedTransferIds(
                    acceptedTransferIds = acceptedTransferIds,
                    transferId = transferId,
                    wireStatus = st.status,
                    streamingOrTerminalTransferIds = streamingObservedTransferIds,
                    protectedActiveTransferIds = activeProtectedTransferIds(),
                )
                if (mapped.isTerminal) {
                    runCatching {
                        store.markTerminal(
                            jobId = jobId,
                            terminalStatus = mapped,
                            error = st.error,
                            bytesSent = st.bytesSent,
                        )
                    }
                    onJobsChanged()
                    true
                } else {
                    val updated = runCatching {
                        store.updateProgress(
                            jobId = jobId,
                            bytesSent = st.bytesSent,
                            bytesTotal = st.bytesTotal.takeIf { it > 0L },
                            transferId = transferId,
                            status = mapped,
                        )
                    }.getOrNull()
                    onJobsChanged()
                    if (updated != null) onJobUpdated(updated)
                    false
                }
            }
            is RpcResult.Err -> {
                val lower = resumeRes.message.lowercase()
                if (lower.contains("no pending chunked transfer")) {
                    onLog("DEBUG", TAG, "quickdrop.resume_chunks($transferId): already claimed/completed in core; continuing status poll")
                    false
                } else {
                    runCatching {
                        store.markTerminal(jobId, QuickDropJobStatus.FAILED, error = "Chunk resume failed: ${resumeRes.message}")
                    }
                    onJobsChanged()
                    true
                }
            }
        }
    }
}
