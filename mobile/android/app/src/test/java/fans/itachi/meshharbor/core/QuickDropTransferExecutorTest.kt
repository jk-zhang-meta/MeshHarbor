package fans.itachi.meshharbor.core

import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.sync.Mutex
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.ByteArrayInputStream
import java.io.File
import java.nio.file.Files
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicInteger
import java.util.concurrent.atomic.AtomicLong
import java.util.concurrent.atomic.AtomicReference

class QuickDropTransferExecutorTest {

    private class FakeQuickDropRpc(
        var onSend: suspend (transferId: String, kind: String, sizeBytes: Long) -> RpcResult<QuickDropTransferStatus> = { tid, _, size ->
            RpcResult.Ok(QuickDropTransferStatus(transferId = tid, status = "completed", bytesSent = size, bytesTotal = size))
        },
        var onStatus: suspend (transferId: String) -> RpcResult<QuickDropTransferStatus> = { tid ->
            RpcResult.Ok(QuickDropTransferStatus(transferId = tid, status = "completed", bytesSent = 10L, bytesTotal = 10L))
        },
        var onResumeChunks: suspend (transferId: String) -> RpcResult<QuickDropTransferStatus> = { tid ->
            RpcResult.Ok(QuickDropTransferStatus(transferId = tid, status = "sending", bytesSent = 1024L, bytesTotal = 5L * 1024L * 1024L))
        },
    ) : QuickDropRpcClient {
        val sendCalls = mutableListOf<String>()
        val statusCalls = mutableListOf<String>()
        val resumeCalls = mutableListOf<String>()
        val cancelCalls = mutableListOf<String>()

        override suspend fun send(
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
        ): RpcResult<QuickDropTransferStatus> {
            sendCalls.add(transferId)
            return onSend(transferId, kind, sizeBytes)
        }

        override suspend fun status(transferId: String): RpcResult<QuickDropTransferStatus> {
            statusCalls.add(transferId)
            return onStatus(transferId)
        }

        override suspend fun resumeChunks(
            transferId: String,
            expectedAccountId: String,
            expectedEpoch: Long,
        ): RpcResult<QuickDropTransferStatus> {
            resumeCalls.add(transferId)
            return onResumeChunks(transferId)
        }

        override suspend fun cancel(
            transferId: String,
            targetDeviceId: String?,
            kind: String?,
        ): RpcResult<QuickDropTransferStatus> {
            cancelCalls.add(transferId)
            return RpcResult.Ok(QuickDropTransferStatus(transferId = transferId, status = "cancelled"))
        }
    }

    @Test
    fun p109FallbackExecutorReconcilesSendingJobToCompletionAndDeletesStaging() = runBlocking {
        val tempRoot = Files.createTempDirectory("qd-exec-reconcile-sending").toFile()
        try {
            val store = QuickDropQueueStore(tempRoot)
            val payload = "persisted-in-flight-file".toByteArray(Charsets.UTF_8)
            val job = store.stageAndEnqueueFile("pc-1", "PC 1", "in-flight.bin", ByteArrayInputStream(payload), accountId = "acc-A")
            val stagedFile = File(job.stagedFilePath!!)
            store.markSending(job.jobId, transferId = "tx-inflight-1")

            val polls = AtomicInteger(0)
            val rpc = FakeQuickDropRpc(
                onStatus = { tid ->
                    when (polls.incrementAndGet()) {
                        1 -> RpcResult.Ok(QuickDropTransferStatus(transferId = tid, status = "sending", bytesSent = 8L, bytesTotal = payload.size.toLong()))
                        else -> RpcResult.Ok(QuickDropTransferStatus(transferId = tid, status = "completed", bytesSent = payload.size.toLong(), bytesTotal = payload.size.toLong()))
                    }
                },
            )
            val executor = QuickDropTransferExecutor(
                store = store,
                jobMutex = Mutex(),
                rpc = rpc,
                cancelledJobIds = ConcurrentHashMap.newKeySet(),
                acceptedTransferIds = ConcurrentHashMap.newKeySet(),
                activeAccountIdProvider = { "acc-A" },
                currentAccountEpochProvider = { 1L },
                isAccountTransitionInProgressProvider = { false },
                onJobsChanged = {},
                pollIntervalMs = 0L,
            )

            // Simulate fallback worker loop (no ForegroundService!)
            while (executor.stepOnce(activeAccountId = "acc-A", expectedEpoch = 1L)) {
                // drain all work
            }

            assertTrue("Reconciled SENDING job MUST NOT trigger duplicate quickdrop.send", rpc.sendCalls.isEmpty())
            assertEquals(listOf("tx-inflight-1", "tx-inflight-1"), rpc.statusCalls)
            assertEquals(QuickDropJobStatus.COMPLETED, store.getJob(job.jobId)!!.status)
            assertFalse("Staged file MUST be cleaned up once reconciled job completes", stagedFile.exists())
        } finally {
            tempRoot.deleteRecursively()
        }
    }

    @Test
    fun p109FallbackExecutorReconcilesAwaitingAcceptLargeFileAndResumesDeferredChunks() = runBlocking {
        val tempRoot = Files.createTempDirectory("qd-exec-awaiting-large").toFile()
        try {
            val store = QuickDropQueueStore(tempRoot)
            val largeSize = QuickDropQueueStore.QUICK_DROP_INLINE_MAX_BYTES + 256L * 1024L
            val stagedDir = File(tempRoot, "staging/large-job").apply { mkdirs() }
            val stagedFile = File(stagedDir, "big.bin").apply { writeBytes(ByteArray(16) { 0x2A }) }

            val largeJob = QuickDropJob(
                jobId = "large-job",
                accountId = "acc-A",
                transferId = "tx-large-accept-1",
                targetDeviceId = "pc-2",
                targetDeviceName = "Workstation",
                kind = "file",
                displayName = "big.bin",
                stagedFilePath = stagedFile.absolutePath,
                sha256 = "0123456789abcdef",
                sizeBytes = largeSize,
                bytesSent = 0L,
                status = QuickDropJobStatus.AWAITING_ACCEPT,
            )
            store.enqueueJob(largeJob)

            val polls = AtomicInteger(0)
            val rpc = FakeQuickDropRpc(
                onStatus = { tid ->
                    when (polls.incrementAndGet()) {
                        1 -> RpcResult.Ok(QuickDropTransferStatus(transferId = tid, status = "awaiting_accept", bytesSent = 0L, bytesTotal = largeSize))
                        2 -> RpcResult.Ok(QuickDropTransferStatus(transferId = tid, status = "accepted", bytesSent = 0L, bytesTotal = largeSize))
                        else -> RpcResult.Ok(QuickDropTransferStatus(transferId = tid, status = "completed", bytesSent = largeSize, bytesTotal = largeSize))
                    }
                },
                onResumeChunks = { tid ->
                    RpcResult.Ok(QuickDropTransferStatus(transferId = tid, status = "sending", bytesSent = largeSize / 2, bytesTotal = largeSize))
                },
            )
            val executor = QuickDropTransferExecutor(
                store = store,
                jobMutex = Mutex(),
                rpc = rpc,
                cancelledJobIds = ConcurrentHashMap.newKeySet(),
                acceptedTransferIds = ConcurrentHashMap.newKeySet(),
                activeAccountIdProvider = { "acc-A" },
                currentAccountEpochProvider = { 1L },
                isAccountTransitionInProgressProvider = { false },
                onJobsChanged = {},
                pollIntervalMs = 0L,
            )

            while (executor.stepOnce(activeAccountId = "acc-A", expectedEpoch = 1L)) {
                // drain
            }

            assertTrue("AWAITING_ACCEPT reconciliation MUST NOT call quickdrop.send", rpc.sendCalls.isEmpty())
            assertEquals("Deferred >4MiB accepted transfer MUST invoke quickdrop.resume_chunks once", listOf("tx-large-accept-1"), rpc.resumeCalls)
            assertEquals(QuickDropJobStatus.COMPLETED, store.getJob("large-job")!!.status)
            assertFalse("Staged file MUST be deleted upon completion", stagedFile.exists())
        } finally {
            tempRoot.deleteRecursively()
        }
    }

    @Test
    fun p109FallbackExecutorMonitorsQueuedLargeFileThroughAwaitingAcceptAnd404Requeue() = runBlocking {
        val tempRoot = Files.createTempDirectory("qd-exec-queued-404").toFile()
        try {
            val store = QuickDropQueueStore(tempRoot)
            // 1. Persisted SENDING job whose remote transfer disappeared (404) -> must requeue & resend cleanly
            val missingJob = store.enqueueText("pc-1", "PC 1", "resend-after-404", "Note", accountId = "acc-A")
            store.markSending(missingJob.jobId, transferId = "tx-gone-404")

            // 2. QUEUED > 4 MiB file whose send returns awaiting_accept -> accepted -> resume_chunks -> completed
            val largeSize = QuickDropQueueStore.QUICK_DROP_INLINE_MAX_BYTES + 1024L
            val stagedDir = File(tempRoot, "staging/queued-large").apply { mkdirs() }
            val stagedFile = File(stagedDir, "archive.tar").apply { writeBytes(ByteArray(32) { 0x55 }) }
            store.enqueueJob(
                QuickDropJob(
                    jobId = "queued-large",
                    accountId = "acc-A",
                    targetDeviceId = "pc-1",
                    targetDeviceName = "PC 1",
                    kind = "file",
                    displayName = "archive.tar",
                    stagedFilePath = stagedFile.absolutePath,
                    sha256 = "abcdef0123456789",
                    sizeBytes = largeSize,
                    status = QuickDropJobStatus.QUEUED,
                ),
            )

            val largeStatusCalls = AtomicInteger(0)
            val rpc = FakeQuickDropRpc(
                onSend = { tid, kind, size ->
                    if (kind == "file") {
                        RpcResult.Ok(QuickDropTransferStatus(transferId = tid, status = "awaiting_accept", bytesSent = 0L, bytesTotal = size))
                    } else {
                        RpcResult.Ok(QuickDropTransferStatus(transferId = tid, status = "completed", bytesSent = size, bytesTotal = size))
                    }
                },
                onStatus = { tid ->
                    if (tid == "tx-gone-404") {
                        RpcResult.Err("HTTP 404 unknown transfer")
                    } else {
                        when (largeStatusCalls.incrementAndGet()) {
                            1 -> RpcResult.Ok(QuickDropTransferStatus(transferId = tid, status = "accepted", bytesSent = 0L, bytesTotal = largeSize))
                            else -> RpcResult.Ok(QuickDropTransferStatus(transferId = tid, status = "completed", bytesSent = largeSize, bytesTotal = largeSize))
                        }
                    }
                },
                onResumeChunks = { tid ->
                    RpcResult.Ok(QuickDropTransferStatus(transferId = tid, status = "completed", bytesSent = largeSize, bytesTotal = largeSize))
                },
            )

            val epoch = AtomicLong(1L)
            val activeAcc = AtomicReference("acc-A")
            val transitioning = AtomicBoolean(false)
            val executor = QuickDropTransferExecutor(
                store = store,
                jobMutex = Mutex(),
                rpc = rpc,
                cancelledJobIds = ConcurrentHashMap.newKeySet(),
                acceptedTransferIds = ConcurrentHashMap.newKeySet(),
                activeAccountIdProvider = { activeAcc.get() },
                currentAccountEpochProvider = { epoch.get() },
                isAccountTransitionInProgressProvider = { transitioning.get() },
                onJobsChanged = {},
                pollIntervalMs = 0L,
            )

            while (executor.stepOnce(activeAccountId = "acc-A", expectedEpoch = 1L)) {
                // drain all reconciled + queued jobs
            }

            assertEquals(QuickDropJobStatus.COMPLETED, store.getJob(missingJob.jobId)!!.status)
            assertEquals(QuickDropJobStatus.COMPLETED, store.getJob("queued-large")!!.status)
            assertEquals("Both the 404-requeued text job and queued large file must send once", 2, rpc.sendCalls.size)
            assertEquals("Deferred >4MiB file must resume chunks once", 1, rpc.resumeCalls.size)
            assertFalse(stagedFile.exists())
        } finally {
            tempRoot.deleteRecursively()
        }
    }

    @Test
    fun p109RecoveredSendingLargeFileWithAuthoritativeAcceptedOrReadyForChunksInvokesDeferredResume() = runBlocking {
        val tempRoot = Files.createTempDirectory("qd-exec-recovered-sending-large").toFile()
        try {
            val store = QuickDropQueueStore(tempRoot)
            val largeSize = QuickDropQueueStore.QUICK_DROP_INLINE_MAX_BYTES + 512L * 1024L

            val stagedDir1 = File(tempRoot, "staging/rec-accepted").apply { mkdirs() }
            val stagedFile1 = File(stagedDir1, "video.mp4").apply { writeBytes(ByteArray(32) { 0x11 }) }
            store.enqueueJob(
                QuickDropJob(
                    jobId = "rec-accepted",
                    accountId = "acc-A",
                    transferId = "tx-rec-accepted",
                    targetDeviceId = "pc-1",
                    targetDeviceName = "Desktop",
                    kind = "file",
                    displayName = "video.mp4",
                    stagedFilePath = stagedFile1.absolutePath,
                    sha256 = "aaaa1111",
                    sizeBytes = largeSize,
                    bytesSent = 0L,
                    status = QuickDropJobStatus.SENDING,
                ),
            )

            val stagedDir2 = File(tempRoot, "staging/rec-ready").apply { mkdirs() }
            val stagedFile2 = File(stagedDir2, "backup.zip").apply { writeBytes(ByteArray(32) { 0x22 }) }
            store.enqueueJob(
                QuickDropJob(
                    jobId = "rec-ready",
                    accountId = "acc-A",
                    transferId = "tx-rec-ready",
                    targetDeviceId = "pc-1",
                    targetDeviceName = "Desktop",
                    kind = "file",
                    displayName = "backup.zip",
                    stagedFilePath = stagedFile2.absolutePath,
                    sha256 = "bbbb2222",
                    sizeBytes = largeSize,
                    bytesSent = 0L,
                    status = QuickDropJobStatus.SENDING,
                ),
            )

            val stagedDir3 = File(tempRoot, "staging/rec-already-streaming").apply { mkdirs() }
            val stagedFile3 = File(stagedDir3, "stream.bin").apply { writeBytes(ByteArray(32) { 0x33 }) }
            store.enqueueJob(
                QuickDropJob(
                    jobId = "rec-already-streaming",
                    accountId = "acc-A",
                    transferId = "tx-rec-streaming",
                    targetDeviceId = "pc-1",
                    targetDeviceName = "Desktop",
                    kind = "file",
                    displayName = "stream.bin",
                    stagedFilePath = stagedFile3.absolutePath,
                    sha256 = "cccc3333",
                    sizeBytes = largeSize,
                    bytesSent = 0L,
                    status = QuickDropJobStatus.SENDING,
                ),
            )

            val polls1 = AtomicInteger(0)
            val polls3 = AtomicInteger(0)
            val rpc = FakeQuickDropRpc(
                onStatus = { tid ->
                    when (tid) {
                        "tx-rec-accepted" -> when (polls1.incrementAndGet()) {
                            1 -> RpcResult.Ok(QuickDropTransferStatus(transferId = tid, status = "accepted", bytesSent = 0L, bytesTotal = largeSize))
                            // Even if a subsequent poll briefly still shows "accepted", resume MUST NOT fire twice!
                            2 -> RpcResult.Ok(QuickDropTransferStatus(transferId = tid, status = "accepted", bytesSent = 0L, bytesTotal = largeSize))
                            else -> RpcResult.Ok(QuickDropTransferStatus(transferId = tid, status = "completed", bytesSent = largeSize, bytesTotal = largeSize))
                        }
                        "tx-rec-ready" -> RpcResult.Ok(
                            QuickDropTransferStatus(transferId = tid, status = "ready_for_chunks", bytesSent = 0L, bytesTotal = largeSize),
                        )
                        "tx-rec-streaming" -> when (polls3.incrementAndGet()) {
                            1 -> RpcResult.Ok(QuickDropTransferStatus(transferId = tid, status = "sending", bytesSent = 1024L, bytesTotal = largeSize))
                            else -> RpcResult.Ok(QuickDropTransferStatus(transferId = tid, status = "completed", bytesSent = largeSize, bytesTotal = largeSize))
                        }
                        else -> RpcResult.Err("unexpected transfer $tid")
                    }
                },
                onResumeChunks = { tid ->
                    if (tid == "tx-rec-ready") {
                        RpcResult.Ok(QuickDropTransferStatus(transferId = tid, status = "completed", bytesSent = largeSize, bytesTotal = largeSize))
                    } else {
                        RpcResult.Ok(QuickDropTransferStatus(transferId = tid, status = "sending", bytesSent = largeSize / 2, bytesTotal = largeSize))
                    }
                },
            )

            val executor = QuickDropTransferExecutor(
                store = store,
                jobMutex = Mutex(),
                rpc = rpc,
                cancelledJobIds = ConcurrentHashMap.newKeySet(),
                acceptedTransferIds = ConcurrentHashMap.newKeySet(),
                activeAccountIdProvider = { "acc-A" },
                currentAccountEpochProvider = { 1L },
                isAccountTransitionInProgressProvider = { false },
                onJobsChanged = {},
                pollIntervalMs = 0L,
            )

            while (executor.stepOnce(activeAccountId = "acc-A", expectedEpoch = 1L)) {
                // drain all recovered SENDING jobs
            }

            assertTrue("Recovered SENDING jobs MUST NOT duplicate quickdrop.send", rpc.sendCalls.isEmpty())
            assertEquals("Exactly 2 resume_chunks calls expected (never duplicate, never on already-streaming)", 2, rpc.resumeCalls.size)
            assertEquals(
                "Both recovered SENDING jobs with remote accepted / ready_for_chunks MUST invoke resume_chunks once (and already-streaming job MUST NOT)",
                setOf("tx-rec-accepted", "tx-rec-ready"),
                rpc.resumeCalls.toSet(),
            )
            assertEquals(QuickDropJobStatus.COMPLETED, store.getJob("rec-accepted")!!.status)
            assertEquals(QuickDropJobStatus.COMPLETED, store.getJob("rec-ready")!!.status)
            assertEquals(QuickDropJobStatus.COMPLETED, store.getJob("rec-already-streaming")!!.status)
            assertFalse(stagedFile1.exists())
            assertFalse(stagedFile2.exists())
            assertFalse(stagedFile3.exists())
        } finally {
            tempRoot.deleteRecursively()
        }
    }

    @Test
    fun p109MonitoringStage404TriggersSafeRequeueAndBoundedPermanent404Failure() = runBlocking {
        val tempRoot = Files.createTempDirectory("qd-exec-monitoring-404").toFile()
        try {
            val store = QuickDropQueueStore(tempRoot)

            // Part A: Transfer disappears (HTTP 404) AFTER initial status succeeded during monitoring ->
            // must requeue immediately and complete on resend without waiting for 10-minute timeout!
            val payloadA = "recover-monitoring-404".toByteArray(Charsets.UTF_8)
            val jobA = store.stageAndEnqueueFile("pc-1", "PC 1", "notes.txt", ByteArrayInputStream(payloadA), accountId = "acc-A")
            val stagedFileA = File(jobA.stagedFilePath!!)

            val sendAttemptA = AtomicInteger(0)
            val firstTidPolls = AtomicInteger(0)
            val firstTransferId = AtomicReference<String?>(null)
            val rpcA = FakeQuickDropRpc(
                onSend = { tid, _, size ->
                    if (sendAttemptA.incrementAndGet() == 1) {
                        firstTransferId.set(tid)
                        RpcResult.Ok(QuickDropTransferStatus(transferId = tid, status = "awaiting_accept", bytesSent = 0L, bytesTotal = size))
                    } else {
                        RpcResult.Ok(QuickDropTransferStatus(transferId = tid, status = "completed", bytesSent = size, bytesTotal = size))
                    }
                },
                onStatus = { tid ->
                    if (tid == firstTransferId.get()) {
                        when (firstTidPolls.incrementAndGet()) {
                            1 -> RpcResult.Ok(QuickDropTransferStatus(transferId = tid, status = "awaiting_accept", bytesSent = 0L, bytesTotal = payloadA.size.toLong()))
                            else -> RpcResult.Err("HTTP 404 transfer not found")
                        }
                    } else {
                        RpcResult.Ok(QuickDropTransferStatus(transferId = tid, status = "completed", bytesSent = payloadA.size.toLong(), bytesTotal = payloadA.size.toLong()))
                    }
                },
            )
            val executorA = QuickDropTransferExecutor(
                store = store,
                jobMutex = Mutex(),
                rpc = rpcA,
                cancelledJobIds = ConcurrentHashMap.newKeySet(),
                acceptedTransferIds = ConcurrentHashMap.newKeySet(),
                activeAccountIdProvider = { "acc-A" },
                currentAccountEpochProvider = { 1L },
                isAccountTransitionInProgressProvider = { false },
                onJobsChanged = {},
                pollIntervalMs = 0L,
                maxPollDurationMs = 10 * 60 * 1000L,
                maxMissingRemoteRequeues = 2,
            )

            while (executorA.stepOnce(activeAccountId = "acc-A", expectedEpoch = 1L)) {
                // drain
            }

            assertEquals("Monitoring-stage 404 MUST trigger immediate requeue and resend", 2, rpcA.sendCalls.size)
            assertEquals("Should NOT spin polling after monitoring 404", 2, firstTidPolls.get())
            assertEquals(QuickDropJobStatus.COMPLETED, store.getJob(jobA.jobId)!!.status)
            assertFalse("Staged file MUST be deleted after recovered completion", stagedFileA.exists())

            // Part B: Permanent monitoring-stage 404 MUST obey bounded requeue cap (never infinite loop)
            // and retain staged file on FAILED for manual user retry (P1-08).
            val payloadB = "permanent-404-file".toByteArray(Charsets.UTF_8)
            val jobB = store.stageAndEnqueueFile("pc-2", "PC 2", "missing.bin", ByteArrayInputStream(payloadB), accountId = "acc-A")
            val stagedFileB = File(jobB.stagedFilePath!!)

            val rpcB = FakeQuickDropRpc(
                onSend = { tid, _, size ->
                    RpcResult.Ok(QuickDropTransferStatus(transferId = tid, status = "sending", bytesSent = 0L, bytesTotal = size))
                },
                onStatus = { _ ->
                    RpcResult.Err("HTTP 404 unknown transfer")
                },
            )
            val executorB = QuickDropTransferExecutor(
                store = store,
                jobMutex = Mutex(),
                rpc = rpcB,
                cancelledJobIds = ConcurrentHashMap.newKeySet(),
                acceptedTransferIds = ConcurrentHashMap.newKeySet(),
                activeAccountIdProvider = { "acc-A" },
                currentAccountEpochProvider = { 1L },
                isAccountTransitionInProgressProvider = { false },
                onJobsChanged = {},
                pollIntervalMs = 0L,
                maxMissingRemoteRequeues = 2,
            )

            var steps = 0
            while (executorB.stepOnce(activeAccountId = "acc-A", expectedEpoch = 1L)) {
                steps++
                assertTrue("Permanent monitoring 404 MUST NOT loop unboundedly", steps <= 10)
            }

            // 1 initial send + 2 bounded requeue retries = 3 total sends, then terminal FAILED
            assertEquals(3, rpcB.sendCalls.size)
            assertEquals(3, rpcB.statusCalls.size)
            val failedB = store.getJob(jobB.jobId)!!
            assertEquals(QuickDropJobStatus.FAILED, failedB.status)
            assertTrue("Failure error should mention recovery retry limit", failedB.error?.contains("2 recovery retries") == true)
            assertTrue("Staged file MUST be retained on FAILED for manual retry (P1-08)", stagedFileB.exists())
        } finally {
            tempRoot.deleteRecursively()
        }
    }

    @Test
    fun p1R502ZeroByteStreamingAliasesNeverInvokeCompetingDeferredChunkResume() = runBlocking {
        val tempRoot = Files.createTempDirectory("qd-exec-r502-streaming-aliases").toFile()
        try {
            val store = QuickDropQueueStore(tempRoot)
            val largeSize = QuickDropQueueStore.QUICK_DROP_INLINE_MAX_BYTES + 256L * 1024L
            val acceptedIds = ConcurrentHashMap.newKeySet<String>()

            // 1. Reconciliation path: recovered SENDING large file with remote zero-byte "uploading"
            //    AND a retained acceptance event in acceptedTransferIds -> MUST NOT invoke resume_chunks!
            val dir1 = File(tempRoot, "staging/alias-reconcile").apply { mkdirs() }
            val file1 = File(dir1, "uploading.bin").apply { writeBytes(ByteArray(32) { 0x1A }) }
            store.enqueueJob(
                QuickDropJob(
                    jobId = "alias-reconcile",
                    accountId = "acc-A",
                    transferId = "tx-alias-uploading",
                    targetDeviceId = "pc-1",
                    targetDeviceName = "Desktop",
                    kind = "file",
                    displayName = "uploading.bin",
                    stagedFilePath = file1.absolutePath,
                    sha256 = "1111aaaa",
                    sizeBytes = largeSize,
                    bytesSent = 0L,
                    status = QuickDropJobStatus.SENDING,
                ),
            )
            acceptedIds.add("tx-alias-uploading")

            // 2. Initial send path: QUEUED large file whose quickdrop.send immediately reports
            //    zero-byte "in_progress" -> MUST NOT invoke resume_chunks!
            val dir2 = File(tempRoot, "staging/alias-send").apply { mkdirs() }
            val file2 = File(dir2, "inprogress.bin").apply { writeBytes(ByteArray(32) { 0x2B }) }
            store.enqueueJob(
                QuickDropJob(
                    jobId = "alias-send",
                    accountId = "acc-A",
                    transferId = "tx-alias-inprogress",
                    targetDeviceId = "pc-1",
                    targetDeviceName = "Desktop",
                    kind = "file",
                    displayName = "inprogress.bin",
                    stagedFilePath = file2.absolutePath,
                    sha256 = "2222bbbb",
                    sizeBytes = largeSize,
                    bytesSent = 0L,
                    status = QuickDropJobStatus.QUEUED,
                ),
            )
            acceptedIds.add("tx-alias-inprogress")

            // 3. Monitoring path: AWAITING_ACCEPT large file that transitions to zero-byte
            //    "transferring" (with a stale acceptance event also present) -> MUST NOT invoke resume_chunks!
            val dir3 = File(tempRoot, "staging/alias-monitor").apply { mkdirs() }
            val file3 = File(dir3, "transferring.bin").apply { writeBytes(ByteArray(32) { 0x3C }) }
            store.enqueueJob(
                QuickDropJob(
                    jobId = "alias-monitor",
                    accountId = "acc-A",
                    transferId = "tx-alias-transferring",
                    targetDeviceId = "pc-1",
                    targetDeviceName = "Desktop",
                    kind = "file",
                    displayName = "transferring.bin",
                    stagedFilePath = file3.absolutePath,
                    sha256 = "3333cccc",
                    sizeBytes = largeSize,
                    bytesSent = 0L,
                    status = QuickDropJobStatus.AWAITING_ACCEPT,
                ),
            )

            val polls = ConcurrentHashMap<String, AtomicInteger>()
            val rpc = FakeQuickDropRpc(
                onSend = { tid, _, size ->
                    RpcResult.Ok(QuickDropTransferStatus(transferId = tid, status = "in_progress", bytesSent = 0L, bytesTotal = size))
                },
                onStatus = { tid ->
                    val n = polls.computeIfAbsent(tid) { AtomicInteger(0) }.incrementAndGet()
                    when (tid) {
                        "tx-alias-uploading" -> when (n) {
                            1 -> RpcResult.Ok(QuickDropTransferStatus(transferId = tid, status = "uploading", bytesSent = 0L, bytesTotal = largeSize))
                            2 -> RpcResult.Ok(QuickDropTransferStatus(transferId = tid, status = "uploading", bytesSent = 0L, bytesTotal = largeSize))
                            else -> RpcResult.Ok(QuickDropTransferStatus(transferId = tid, status = "completed", bytesSent = largeSize, bytesTotal = largeSize))
                        }
                        "tx-alias-inprogress" -> when (n) {
                            1 -> RpcResult.Ok(QuickDropTransferStatus(transferId = tid, status = "in_progress", bytesSent = 0L, bytesTotal = largeSize))
                            else -> RpcResult.Ok(QuickDropTransferStatus(transferId = tid, status = "completed", bytesSent = largeSize, bytesTotal = largeSize))
                        }
                        "tx-alias-transferring" -> when (n) {
                            1 -> RpcResult.Ok(QuickDropTransferStatus(transferId = tid, status = "awaiting_accept", bytesSent = 0L, bytesTotal = largeSize))
                            2 -> {
                                // Simulate live event delivering "accepted" followed by zero-byte "transferring"
                                QuickDropJobStatus.updateAcceptedTransferIds(acceptedIds, tid, "accepted")
                                QuickDropJobStatus.updateAcceptedTransferIds(acceptedIds, tid, "transferring")
                                RpcResult.Ok(QuickDropTransferStatus(transferId = tid, status = "transferring", bytesSent = 0L, bytesTotal = largeSize))
                            }
                            else -> RpcResult.Ok(QuickDropTransferStatus(transferId = tid, status = "completed", bytesSent = largeSize, bytesTotal = largeSize))
                        }
                        else -> RpcResult.Err("unexpected transfer $tid")
                    }
                },
            )

            val executor = QuickDropTransferExecutor(
                store = store,
                jobMutex = Mutex(),
                rpc = rpc,
                cancelledJobIds = ConcurrentHashMap.newKeySet(),
                acceptedTransferIds = acceptedIds,
                activeAccountIdProvider = { "acc-A" },
                currentAccountEpochProvider = { 1L },
                isAccountTransitionInProgressProvider = { false },
                onJobsChanged = {},
                pollIntervalMs = 0L,
            )

            while (executor.stepOnce(activeAccountId = "acc-A", expectedEpoch = 1L)) {
                // drain all 3 jobs
            }

            assertTrue(
                "Zero-byte uploading/in_progress/transferring MUST NEVER invoke competing resume_chunks, got ${rpc.resumeCalls}",
                rpc.resumeCalls.isEmpty(),
            )
            assertEquals(QuickDropJobStatus.COMPLETED, store.getJob("alias-reconcile")!!.status)
            assertEquals(QuickDropJobStatus.COMPLETED, store.getJob("alias-send")!!.status)
            assertEquals(QuickDropJobStatus.COMPLETED, store.getJob("alias-monitor")!!.status)
            assertFalse(file1.exists())
            assertFalse(file2.exists())
            assertFalse(file3.exists())
        } finally {
            tempRoot.deleteRecursively()
        }
    }

    @Test
    fun p1R503Permanent404RetryBudgetPersistsAcrossProcessRecreationAndResetsOnManualRetry() = runBlocking {
        val tempRoot = Files.createTempDirectory("qd-exec-r503-process-recreation").toFile()
        try {
            // Seed persisted queue with 1 staged file job
            val initialStore = QuickDropQueueStore(tempRoot)
            val payload = "survive-process-recreation-404".toByteArray(Charsets.UTF_8)
            val job = initialStore.stageAndEnqueueFile(
                targetDeviceId = "pc-1",
                targetDeviceName = "PC 1",
                displayName = "archive.zip",
                input = ByteArrayInputStream(payload),
                accountId = "acc-A",
            )
            val stagedFile = File(job.stagedFilePath!!)
            assertTrue(stagedFile.exists())

            val totalSendCalls = AtomicInteger(0)
            fun makePermanent404Executor(store: QuickDropQueueStore): QuickDropTransferExecutor {
                val rpc = FakeQuickDropRpc(
                    onSend = { tid, _, size ->
                        totalSendCalls.incrementAndGet()
                        RpcResult.Ok(QuickDropTransferStatus(transferId = tid, status = "sending", bytesSent = 0L, bytesTotal = size))
                    },
                    onStatus = { _ -> RpcResult.Err("HTTP 404 unknown transfer") },
                )
                return QuickDropTransferExecutor(
                    store = store,
                    jobMutex = Mutex(),
                    rpc = rpc,
                    cancelledJobIds = ConcurrentHashMap.newKeySet(),
                    acceptedTransferIds = ConcurrentHashMap.newKeySet(),
                    activeAccountIdProvider = { "acc-A" },
                    currentAccountEpochProvider = { 1L },
                    isAccountTransitionInProgressProvider = { false },
                    onJobsChanged = {},
                    pollIntervalMs = 0L,
                )
            }

            // Process 1: Send #1 -> 404 -> requeued (count = 1) -> process dies!
            val storeP1 = QuickDropQueueStore(tempRoot)
            assertTrue(makePermanent404Executor(storeP1).stepOnce(activeAccountId = "acc-A", expectedEpoch = 1L))
            assertEquals(QuickDropJobStatus.QUEUED, storeP1.getJob(job.jobId)!!.status)
            assertEquals(1, storeP1.getJob(job.jobId)!!.missingRemoteRequeueCount)

            // Process 2 (fresh QuickDropQueueStore & QuickDropTransferExecutor from same persisted file):
            // Send #2 -> 404 -> requeued (count = 2) -> process dies!
            val storeP2 = QuickDropQueueStore(tempRoot)
            assertEquals(1, storeP2.getJob(job.jobId)!!.missingRemoteRequeueCount)
            assertTrue(makePermanent404Executor(storeP2).stepOnce(activeAccountId = "acc-A", expectedEpoch = 1L))
            assertEquals(QuickDropJobStatus.QUEUED, storeP2.getJob(job.jobId)!!.status)
            assertEquals(2, storeP2.getJob(job.jobId)!!.missingRemoteRequeueCount)

            // Process 3 (fresh store & executor again):
            // Send #3 -> 404 -> persisted count == DEFAULT_MAX_MISSING_REMOTE_REQUEUES (2) -> FAILED!
            val storeP3 = QuickDropQueueStore(tempRoot)
            assertEquals(2, storeP3.getJob(job.jobId)!!.missingRemoteRequeueCount)
            assertTrue(makePermanent404Executor(storeP3).stepOnce(activeAccountId = "acc-A", expectedEpoch = 1L))
            val failedP3 = storeP3.getJob(job.jobId)!!
            assertEquals(QuickDropJobStatus.FAILED, failedP3.status)
            assertEquals(QuickDropTransferExecutor.DEFAULT_MAX_MISSING_REMOTE_REQUEUES, failedP3.missingRemoteRequeueCount)
            assertTrue("Staged file MUST remain intact after 404 retry cap exhaustion", stagedFile.exists())
            assertEquals("Total automatic sends across 3 process lifetimes MUST be capped at 1 + 2 = 3", 3, totalSendCalls.get())

            // Process 4 (fresh store): no automatic work remains until explicit manual retryJob()
            val storeP4 = QuickDropQueueStore(tempRoot)
            assertFalse(makePermanent404Executor(storeP4).stepOnce(activeAccountId = "acc-A", expectedEpoch = 1L))
            val retried = storeP4.retryJob(job.jobId, activeAccountId = "acc-A")
            assertEquals(QuickDropJobStatus.QUEUED, retried!!.status)
            assertEquals("Manual retryJob() MUST reset persisted missingRemoteRequeueCount to 0", 0, retried.missingRemoteRequeueCount)

            // Verify reset survives yet another process recreation AND grants a fresh recovery budget
            val storeP5 = QuickDropQueueStore(tempRoot)
            assertEquals(0, storeP5.getJob(job.jobId)!!.missingRemoteRequeueCount)
            val recoveryAttempt = AtomicInteger(0)
            val recoveringRpc = FakeQuickDropRpc(
                onSend = { tid, _, size ->
                    if (recoveryAttempt.incrementAndGet() == 1) {
                        RpcResult.Ok(QuickDropTransferStatus(transferId = tid, status = "sending", bytesSent = 0L, bytesTotal = size))
                    } else {
                        RpcResult.Ok(QuickDropTransferStatus(transferId = tid, status = "completed", bytesSent = size, bytesTotal = size))
                    }
                },
                onStatus = { _ -> RpcResult.Err("HTTP 404 not found") },
            )
            val execP5 = QuickDropTransferExecutor(
                store = storeP5,
                jobMutex = Mutex(),
                rpc = recoveringRpc,
                cancelledJobIds = ConcurrentHashMap.newKeySet(),
                acceptedTransferIds = ConcurrentHashMap.newKeySet(),
                activeAccountIdProvider = { "acc-A" },
                currentAccountEpochProvider = { 1L },
                isAccountTransitionInProgressProvider = { false },
                onJobsChanged = {},
                pollIntervalMs = 0L,
            )
            while (execP5.stepOnce(activeAccountId = "acc-A", expectedEpoch = 1L)) {
                // 1st attempt gets 404 -> requeued (count = 1), 2nd attempt completes!
            }
            assertEquals(2, recoveringRpc.sendCalls.size)
            assertEquals(QuickDropJobStatus.COMPLETED, storeP5.getJob(job.jobId)!!.status)
            assertFalse("Staged file MUST be deleted after manual-retry completion", stagedFile.exists())
        } finally {
            tempRoot.deleteRecursively()
        }
    }
}
