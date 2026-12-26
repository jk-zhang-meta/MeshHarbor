package fans.itachi.meshharbor.core

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.ByteArrayInputStream
import java.io.File
import java.io.IOException
import java.nio.file.Files

class QuickDropQueueStoreTest {

    @Test
    fun activityDestructionDoesNotDeleteStagingAndRestartReconcilesExistingTransferId() {
        val tempRoot = Files.createTempDirectory("quickdrop-queue-test").toFile()
        try {
            val payloadBytes = "MeshHarbor 8.0.0 Quick Drop payload".toByteArray(Charsets.UTF_8)
            val store = QuickDropQueueStore(tempRoot)

            // 1. Account-bound staging into durable filesDir/quickdrop_queue/
            val job = store.stageAndEnqueueFile(
                targetDeviceId = "pc-work",
                targetDeviceName = "Work PC",
                displayName = "report final.pdf",
                input = ByteArrayInputStream(payloadBytes),
                accountId = "acc-A",
            )
            val stagedFile = File(job.stagedFilePath!!)
            assertTrue("Staged file must exist after enqueue", stagedFile.exists())
            assertEquals("acc-A", job.accountId)
            assertEquals(payloadBytes.size.toLong(), job.sizeBytes)
            assertEquals(QuickDropQueueStore.sha256Hex(payloadBytes), job.sha256)

            // 2. Mark SENDING with client-side transferId -> staged file stays intact
            val sending = store.markSending(job.jobId, transferId = "tx-1001")
            assertNotNull(sending)
            assertEquals(QuickDropJobStatus.SENDING, sending!!.status)
            assertEquals("tx-1001", sending.transferId)
            assertTrue("Staged file must remain intact while SENDING", stagedFile.exists())

            val updated = store.updateProgress(job.jobId, bytesSent = 16L, bytesTotal = payloadBytes.size.toLong())
            assertEquals(16L, updated!!.bytesSent)
            assertTrue("Staged file must remain intact during byte-stream progress", stagedFile.exists())

            // Also enqueue a second job that crashed in SENDING *before* obtaining a transferId
            val preRpcJob = store.enqueueText("pc-work", "Work PC", "hello", "Note", accountId = "acc-A")
            store.markSending(preRpcJob.jobId, transferId = null)

            // 3. Reload store from disk (service restart, P1-10):
            //    - Job WITH transferId MUST stay SENDING for remote reconciliation (NO blind QUEUED duplicate!)
            //    - Job WITHOUT transferId resets to QUEUED cleanly
            val reloaded = QuickDropQueueStore(tempRoot)
            reloaded.recoverInterruptedJobs()

            val reconciled = reloaded.jobsNeedingReconciliation("acc-A")
            assertEquals(1, reconciled.size)
            assertEquals(job.jobId, reconciled.first().jobId)
            assertEquals(QuickDropJobStatus.SENDING, reloaded.getJob(job.jobId)!!.status)
            assertTrue("Staged file must survive restart recovery", stagedFile.exists())
            assertEquals(QuickDropJobStatus.QUEUED, reloaded.getJob(preRpcJob.jobId)!!.status)

            // 4. Terminal COMPLETED confirmation cleans up staged file & parent folder!
            val completed = reloaded.markTerminal(job.jobId, QuickDropJobStatus.COMPLETED)
            assertEquals(QuickDropJobStatus.COMPLETED, completed!!.status)
            assertEquals(payloadBytes.size.toLong(), completed.bytesSent)
            assertFalse("Staged file MUST be deleted on terminal COMPLETED", stagedFile.exists())
            assertFalse("Empty job staging dir should be removed", stagedFile.parentFile!!.exists())
        } finally {
            tempRoot.deleteRecursively()
        }
    }

    @Test
    fun p108FailedFileRetainsStagingForRetryWhileCancelledAndExpiryCleanUp() {
        val tempRoot = Files.createTempDirectory("quickdrop-terminal-test").toFile()
        try {
            val store = QuickDropQueueStore(tempRoot)

            // 1. FAILED file job MUST retain its staged file so retryJob() ALWAYS succeeds (P1-08)
            val fileForFail = store.stageAndEnqueueFile(
                targetDeviceId = "pc-1",
                targetDeviceName = "PC 1",
                displayName = "clip.bin",
                input = ByteArrayInputStream(byteArrayOf(1, 2, 3, 4)),
                accountId = "acc-A",
            )
            val failFile = File(fileForFail.stagedFilePath!!)
            assertTrue(failFile.exists())
            store.markTerminal(fileForFail.jobId, QuickDropJobStatus.FAILED, error = "peer offline")
            assertTrue("Staged file MUST be retained on FAILED for retry (P1-08)", failFile.exists())

            val retriedFile = store.retryJob(fileForFail.jobId, activeAccountId = "acc-A")
            assertNotNull("retryJob() MUST succeed on FAILED file job", retriedFile)
            assertEquals(QuickDropJobStatus.QUEUED, retriedFile!!.status)
            assertNull("Retry clears old transferId", retriedFile.transferId)
            assertEquals(0L, retriedFile.bytesSent)

            // Fail again and verify 24h retention expiry cleans up staged file
            store.markTerminal(fileForFail.jobId, QuickDropJobStatus.FAILED, error = "timeout")
            assertTrue(failFile.exists())
            val pruned = store.pruneExpiredFailedStaging(
                nowMs = System.currentTimeMillis() + QuickDropQueueStore.FAILED_RETENTION_MS + 1_000L,
            )
            assertEquals(1, pruned)
            assertFalse("Expired FAILED staged file MUST be pruned after 24h", failFile.exists())

            // 2. CANCELLED deletes staged file AND stale COMPLETED/FAILED cannot overwrite CANCELLED (P1-05)
            val fileForCancel = store.stageAndEnqueueFile(
                targetDeviceId = "pc-1",
                targetDeviceName = "PC 1",
                displayName = "video.mp4",
                input = ByteArrayInputStream(byteArrayOf(5, 6, 7, 8)),
                accountId = "acc-A",
            )
            val cancelFile = File(fileForCancel.stagedFilePath!!)
            assertTrue(cancelFile.exists())
            store.markTerminal(fileForCancel.jobId, QuickDropJobStatus.CANCELLED, error = "cancelled")
            assertFalse("Staged file MUST be deleted on terminal CANCELLED", cancelFile.exists())

            val staleAttempt = store.markTerminal(fileForCancel.jobId, QuickDropJobStatus.COMPLETED)
            assertEquals("Stale completion MUST NOT overwrite CANCELLED", QuickDropJobStatus.CANCELLED, staleAttempt!!.status)

            // 3. AWAITING_ACCEPT retains staged file across deferred consent (P1-06)
            val deferredJob = store.stageAndEnqueueFile(
                targetDeviceId = "pc-2",
                targetDeviceName = "PC 2",
                displayName = "archive.tar",
                input = ByteArrayInputStream(byteArrayOf(9, 10, 11, 12)),
                accountId = "acc-A",
            )
            val deferredFile = File(deferredJob.stagedFilePath!!)
            val awaiting = store.markAwaitingAccept(deferredJob.jobId, transferId = "tx-defer-1")
            assertEquals(QuickDropJobStatus.AWAITING_ACCEPT, awaiting!!.status)
            assertTrue("Staged file MUST remain intact while AWAITING_ACCEPT", deferredFile.exists())
            store.discardJob(deferredJob.jobId)
            assertFalse("Explicit discard MUST delete staged file", deferredFile.exists())
        } finally {
            tempRoot.deleteRecursively()
        }
    }

    @Test
    fun p104AccountBoundQueueCleanupAndP110PersistenceFailurePropagation() {
        val tempRoot = Files.createTempDirectory("quickdrop-account-test").toFile()
        try {
            val store = QuickDropQueueStore(tempRoot)
            val jobA = store.stageAndEnqueueFile(
                targetDeviceId = "pc-a",
                targetDeviceName = "PC A",
                displayName = "a.txt",
                input = ByteArrayInputStream("from-a".toByteArray()),
                accountId = "acc-A",
            )
            val fileA = File(jobA.stagedFilePath!!)
            assertTrue(fileA.exists())

            // Active account B MUST NOT see or dequeue account A's job
            assertNull(store.nextQueuedJob(activeAccountId = "acc-B"))
            assertEquals(jobA.jobId, store.nextQueuedJob(activeAccountId = "acc-A")?.jobId)

            // Account switch / logout clears old account jobs & staged files completely
            val removed = store.clearForAccountChange(keepAccountId = "acc-B")
            assertEquals(1, removed.size)
            assertFalse("Old account staged file MUST be deleted on switch", fileA.exists())
            assertTrue(store.listJobs().isEmpty())

            // Persistence failure propagation (P1-10): replace queue.json with a directory so commit throws IOException
            val badRoot = Files.createTempDirectory("quickdrop-bad-io").toFile()
            try {
                val badStore = QuickDropQueueStore(badRoot)
                File(badRoot, "queue.json").mkdirs()
                File(badRoot, "queue.json/blocker").writeText("block")
                var threwIo = false
                try {
                    badStore.enqueueText("pc-1", "PC 1", "will fail persist", accountId = "acc-A")
                } catch (_: IOException) {
                    threwIo = true
                }
                assertTrue("Persistence I/O failure MUST propagate instead of being swallowed", threwIo)
                assertTrue("Failed persistence MUST roll back in-memory queue", badStore.listJobs().isEmpty())
            } finally {
                badRoot.deleteRecursively()
            }
        } finally {
            tempRoot.deleteRecursively()
        }
    }

    @Test
    fun p105CancelledJobBlocksMarkSendingAndRetryIsStrictlyLimitedToFailed() {
        val tempRoot = Files.createTempDirectory("quickdrop-p105-test").toFile()
        try {
            val store = QuickDropQueueStore(tempRoot)
            val textJob = store.enqueueText("pc-1", "PC 1", "do not send me", "Secret", accountId = "acc-A")

            // Simulate race: user cancels job BEFORE worker calls markSending()
            val cancelled = store.markTerminal(textJob.jobId, QuickDropJobStatus.CANCELLED, error = "Cancelled by user")
            assertEquals(QuickDropJobStatus.CANCELLED, cancelled!!.status)

            // Worker calls markSending() -> MUST return terminal CANCELLED unchanged (NO transferId attached!)
            val sendingResult = store.markSending(textJob.jobId, transferId = "tx-should-not-send")
            assertNotNull(sendingResult)
            assertEquals(QuickDropJobStatus.CANCELLED, sendingResult!!.status)
            assertNull("Cancelled job MUST NOT accept transferId via markSending", sendingResult.transferId)

            // retryJob() MUST reject CANCELLED and COMPLETED terminal jobs (only FAILED allowed!)
            assertNull("CANCELLED text job MUST NOT retry back to QUEUED", store.retryJob(textJob.jobId, "acc-A"))
            assertEquals(QuickDropJobStatus.CANCELLED, store.getJob(textJob.jobId)!!.status)

            val doneJob = store.enqueueText("pc-1", "PC 1", "already sent", "Done", accountId = "acc-A")
            store.markTerminal(doneJob.jobId, QuickDropJobStatus.COMPLETED)
            assertNull("COMPLETED job MUST NOT retry back to QUEUED", store.retryJob(doneJob.jobId, "acc-A"))

            val failedJob = store.enqueueText("pc-1", "PC 1", "retry me", "Fail", accountId = "acc-A")
            store.markTerminal(failedJob.jobId, QuickDropJobStatus.FAILED, error = "network error")
            val retried = store.retryJob(failedJob.jobId, "acc-A")
            assertNotNull("FAILED job with payload MUST retry cleanly", retried)
            assertEquals(QuickDropJobStatus.QUEUED, retried!!.status)
        } finally {
            tempRoot.deleteRecursively()
        }
    }

    @Test
    fun p108HistoryEvictionNeverDeletesFailedFileStagingWithin24HourRetention() {
        val tempRoot = Files.createTempDirectory("quickdrop-p108-eviction-test").toFile()
        try {
            val store = QuickDropQueueStore(tempRoot)
            val t0 = 1_750_000_000_000L

            // Stage and fail a file job inside the 24h retention window
            val failedFileJob = store.stageAndEnqueueFile(
                targetDeviceId = "pc-1",
                targetDeviceName = "PC 1",
                displayName = "important-backup.zip",
                input = ByteArrayInputStream("precious-bytes".toByteArray()),
                accountId = "acc-A",
            )
            val stagedFile = File(failedFileJob.stagedFilePath!!)
            assertTrue(stagedFile.exists())
            store.markTerminal(failedFileJob.jobId, QuickDropJobStatus.FAILED, error = "temporary offline")
            val failedUpdatedMs = store.getJob(failedFileJob.jobId)!!.updatedAtMs

            // Exceed MAX_HISTORY_JOBS (100) with 110 COMPLETED jobs within 1 hour (< 24h)
            val withinRetention = failedUpdatedMs + 60L * 60L * 1000L
            for (i in 0 until QuickDropQueueStore.MAX_HISTORY_JOBS + 10) {
                val j = QuickDropJob(
                    jobId = "done-$i",
                    accountId = "acc-A",
                    targetDeviceId = "pc-1",
                    targetDeviceName = "PC 1",
                    kind = "text",
                    displayName = "note-$i",
                    textContent = "hi-$i",
                    status = QuickDropJobStatus.COMPLETED,
                    createdAtMs = t0 + i,
                    updatedAtMs = t0 + i,
                )
                store.enqueueJob(j, nowMs = withinRetention)
            }

            // Protected FAILED file job MUST still exist with its staged file intact and retryable!
            val stillPresent = store.getJob(failedFileJob.jobId)
            assertNotNull("Protected <24h FAILED file job MUST NOT be evicted by history trim", stillPresent)
            assertTrue("Protected <24h FAILED staged file MUST NOT be deleted by history trim", stagedFile.exists())

            // Even if queue has > MAX_HISTORY_JOBS protected FAILED file jobs, none of their staged files are deleted
            val retried = store.retryJob(failedFileJob.jobId, activeAccountId = "acc-A")
            assertNotNull(retried)
            assertEquals(QuickDropJobStatus.QUEUED, retried!!.status)

            // Re-fail and advance past 24h retention -> now eligible for eviction & staging cleanup
            store.markTerminal(failedFileJob.jobId, QuickDropJobStatus.FAILED, error = "still offline")
            val pastRetention = store.getJob(failedFileJob.jobId)!!.updatedAtMs + QuickDropQueueStore.FAILED_RETENTION_MS + 1_000L
            val extra = QuickDropJob(
                jobId = "done-trigger-evict",
                accountId = "acc-A",
                targetDeviceId = "pc-1",
                targetDeviceName = "PC 1",
                kind = "text",
                displayName = "trigger",
                textContent = "x",
                status = QuickDropJobStatus.COMPLETED,
                createdAtMs = pastRetention,
                updatedAtMs = pastRetention,
            )
            // After pruning expired staging, the expired staged file is removed cleanly
            assertEquals(1, store.pruneExpiredFailedStaging(nowMs = pastRetention))
            assertFalse("Expired >24h staged file MUST be pruned", stagedFile.exists())
            store.enqueueJob(extra, nowMs = pastRetention)
        } finally {
            tempRoot.deleteRecursively()
        }
    }

    @Test
    fun p109AndP110WorkerOwnershipStopSelfResultAtomicRollbackAndLoadErrorSurfacing() {
        // 1. Worker ownership race: stale exiting worker's finally MUST NOT clear replacement worker's ownership (P1-10)
        val tracker = QuickDropWorkerOwnershipTracker()
        tracker.recordStartId(1)
        val run1 = tracker.tryBeginRun()
        assertNotNull(run1)
        assertTrue(tracker.isCurrentOwner(run1!!))

        // Worker 1 finishes idle check before entering finally; Worker 2 launches immediately
        assertTrue(tracker.tryIdleExit(run1, hasPendingWork = false))
        tracker.recordStartId(2)
        val run2 = tracker.tryBeginRun()
        assertNotNull(run2)
        assertTrue(run2!! > run1)
        assertTrue(tracker.isCurrentOwner(run2))

        // Stale Worker 1 enters finally -> MUST NOT clear Worker 2 or trigger stop!
        val staleExit = tracker.finalizeRun(run1, scopeActive = true, hasPendingWork = false)
        assertFalse("Stale worker MUST NOT clear replacement worker's ownership", staleExit.clearedOwnership)
        assertFalse(staleExit.shouldRestart)
        assertNull(staleExit.stopCandidateStartId)
        assertTrue("Replacement worker MUST remain active owner", tracker.isCurrentOwner(run2))

        // 2. Service shutdown race: stopSelfResult(lastStartId) refuses stopping when newer startId arrived (P1-10)
        val run2Exit = tracker.finalizeRun(run2, scopeActive = true, hasPendingWork = false)
        assertTrue(run2Exit.clearedOwnership)
        assertEquals(2, run2Exit.stopCandidateStartId)
        tracker.recordStartId(3)
        assertNull("Newer startId=3 MUST block stopping with stale candidateStartId=2", tracker.confirmStopStartId(2, hasPendingWork = false))
        assertEquals(3, tracker.confirmStopStartId(3, hasPendingWork = false))

        // Account transition cancellation invalidates active run immediately (P1-04)
        val run3 = tracker.tryBeginRun()!!
        tracker.cancelActiveRun()
        assertFalse(tracker.isCurrentOwner(run3))

        // 3. Atomic rollback on recoverInterruptedJobs & pruneExpiredFailedStaging + loadLocked error surfacing (P1-09, P1-10)
        val tempRoot = Files.createTempDirectory("quickdrop-p110-atomic-test").toFile()
        try {
            val store = QuickDropQueueStore(tempRoot)
            val fileJob = store.stageAndEnqueueFile(
                targetDeviceId = "pc-1",
                targetDeviceName = "PC 1",
                displayName = "atomic.bin",
                input = ByteArrayInputStream("atomic-data".toByteArray()),
                accountId = "acc-A",
            )
            val staged = File(fileJob.stagedFilePath!!)
            store.markTerminal(fileJob.jobId, QuickDropJobStatus.FAILED, error = "fail")
            val expiredNow = store.getJob(fileJob.jobId)!!.updatedAtMs + QuickDropQueueStore.FAILED_RETENTION_MS + 5_000L

            // Block queue.json with a directory so persistLocked() throws IOException
            File(tempRoot, "queue.json").delete()
            File(tempRoot, "queue.json").mkdirs()
            File(tempRoot, "queue.json/blocker").writeText("lock")

            var pruneThrew = false
            try {
                store.pruneExpiredFailedStaging(nowMs = expiredNow)
            } catch (_: IOException) {
                pruneThrew = true
            }
            assertTrue("pruneExpiredFailedStaging MUST propagate persistence IOException", pruneThrew)
            assertTrue("Failed persist MUST NOT delete staged file before commit", staged.exists())
            assertNotNull("Failed persist MUST roll back in-memory stagedFilePath", store.getJob(fileJob.jobId)!!.stagedFilePath)

            var recoverThrew = false
            try {
                store.recoverInterruptedJobs(nowMs = expiredNow)
            } catch (_: IOException) {
                recoverThrew = true
            }
            assertTrue("recoverInterruptedJobs MUST propagate persistence IOException", recoverThrew)
            assertTrue("Failed recovery persist MUST preserve staged file", staged.exists())

            // Corrupt queue.json -> loadLocked() MUST surface parse error cleanly instead of silently swallowing
            File(tempRoot, "queue.json").deleteRecursively()
            File(tempRoot, "queue.json").writeText("{not-a-json-array")
            var callbackMsg: String? = null
            val corruptStore = QuickDropQueueStore(tempRoot) { msg, _ -> callbackMsg = msg }
            assertNotNull("lastLoadError MUST surface queue.json parse failure", corruptStore.lastLoadError)
            assertNotNull("onLoadError callback MUST receive parse failure", callbackMsg)
        } finally {
            tempRoot.deleteRecursively()
        }
    }

    @Test
    fun p108ClearCompletedHistoryPreservesRecentFailedStagingAndRemovesCompletedCancelledExpiredFailed() {
        val tempRoot = Files.createTempDirectory("quickdrop-p108-clear-finished-test").toFile()
        try {
            val store = QuickDropQueueStore(tempRoot)

            val completedJob = store.enqueueText("pc-1", "PC 1", "done", "Done Note", accountId = "acc-A")
            store.markTerminal(completedJob.jobId, QuickDropJobStatus.COMPLETED)

            val cancelledJob = store.enqueueText("pc-1", "PC 1", "cancel", "Cancelled Note", accountId = "acc-A")
            store.markTerminal(cancelledJob.jobId, QuickDropJobStatus.CANCELLED, error = "Cancelled")

            // Recent (< 24h) FAILED file job -> MUST survive clearCompletedHistory() with staged file intact!
            val recentFailedFile = store.stageAndEnqueueFile(
                targetDeviceId = "pc-1",
                targetDeviceName = "PC 1",
                displayName = "recent-fail.zip",
                input = ByteArrayInputStream("keep-me-for-retry".toByteArray()),
                accountId = "acc-A",
            )
            val recentStaged = File(recentFailedFile.stagedFilePath!!)
            store.markTerminal(recentFailedFile.jobId, QuickDropJobStatus.FAILED, error = "peer offline")
            val recentUpdatedMs = store.getJob(recentFailedFile.jobId)!!.updatedAtMs

            // Expired (>= 24h) FAILED file job -> SHOULD be removed by clearCompletedHistory()!
            val expiredStagedDir = File(tempRoot, "staging/expired-fail").apply { mkdirs() }
            val expiredStaged = File(expiredStagedDir, "old-fail.zip").apply { writeText("expired-payload") }
            val expiredFailedJob = QuickDropJob(
                jobId = "expired-fail",
                accountId = "acc-A",
                targetDeviceId = "pc-1",
                targetDeviceName = "PC 1",
                kind = "file",
                displayName = "old-fail.zip",
                stagedFilePath = expiredStaged.absolutePath,
                sizeBytes = 15L,
                status = QuickDropJobStatus.FAILED,
                error = "old error",
                createdAtMs = recentUpdatedMs - QuickDropQueueStore.FAILED_RETENTION_MS - 60_000L,
                updatedAtMs = recentUpdatedMs - QuickDropQueueStore.FAILED_RETENTION_MS - 1_000L,
            )
            store.enqueueJob(expiredFailedJob, nowMs = recentUpdatedMs)

            // Active QUEUED job -> MUST NOT be removed
            val activeQueued = store.enqueueText("pc-1", "PC 1", "pending", "Queued Note", accountId = "acc-A")

            val checkNow = recentUpdatedMs + 5_000L
            assertFalse(
                "Recent (<24h) FAILED job must NOT be considered clearable finished history",
                QuickDropQueueStore.isClearableFinishedJob(store.getJob(recentFailedFile.jobId)!!, nowMs = checkNow),
            )
            assertTrue(
                "Expired (>=24h) FAILED job MUST be clearable",
                QuickDropQueueStore.isClearableFinishedJob(store.getJob("expired-fail")!!, nowMs = checkNow),
            )

            // Trigger "Clear Finished"
            store.clearCompletedHistory(nowMs = checkNow)

            assertNull("COMPLETED job must be cleared", store.getJob(completedJob.jobId))
            assertNull("CANCELLED job must be cleared", store.getJob(cancelledJob.jobId))
            assertNull("Expired (>=24h) FAILED job must be cleared", store.getJob("expired-fail"))
            assertFalse("Expired FAILED staged file must be deleted", expiredStaged.exists())

            assertNotNull("Active QUEUED job must remain", store.getJob(activeQueued.jobId))
            assertNotNull("Recent (<24h) FAILED file job MUST remain after Clear Finished (P1-08)", store.getJob(recentFailedFile.jobId))
            assertTrue("Recent (<24h) FAILED staged file MUST remain intact for retry (P1-08)", recentStaged.exists())

            // Individual explicit discard still removes the recent FAILED job and its staged file cleanly
            assertTrue(store.discardJob(recentFailedFile.jobId))
            assertNull(store.getJob(recentFailedFile.jobId))
            assertFalse("Explicit discardJob() must delete staged file", recentStaged.exists())
        } finally {
            tempRoot.deleteRecursively()
        }
    }

    @Test
    fun p110AttemptAtomicStopSerializesStopSelfResultUnderLockAndGuardsConcurrentWorkerStart() {
        val tracker = QuickDropWorkerOwnershipTracker()
        tracker.recordStartId(7)
        val run1 = tracker.tryBeginRun()!!
        assertTrue(tracker.tryIdleExit(run1, hasPendingWork = false))

        // 1. Concurrent background thread trying tryBeginRun() while performStop (stopSelfResult)
        //    is running inside attemptAtomicStop MUST block until performStop completes AND then
        //    observe stopping=true (returning null instead of starting a worker on a dying service)!
        val insideStopLatch = java.util.concurrent.CountDownLatch(1)
        val releaseStopLatch = java.util.concurrent.CountDownLatch(1)
        val workerAttemptedRunId = java.util.concurrent.atomic.AtomicReference<Long?>(999L)

        val stopThread = Thread {
            val stopped = tracker.attemptAtomicStop(candidateStartId = 7, hasPendingWork = false) { confirmedId ->
                assertEquals(7, confirmedId)
                insideStopLatch.countDown()
                assertTrue(releaseStopLatch.await(5, java.util.concurrent.TimeUnit.SECONDS))
                true
            }
            assertTrue(stopped)
        }
        stopThread.start()
        assertTrue(insideStopLatch.await(5, java.util.concurrent.TimeUnit.SECONDS))

        val competingWorkerThread = Thread {
            workerAttemptedRunId.set(tracker.tryBeginRun())
        }
        competingWorkerThread.start()
        competingWorkerThread.join(60)
        assertTrue("Competing worker MUST block on tracker lock during stopSelfResult", competingWorkerThread.isAlive)

        releaseStopLatch.countDown()
        stopThread.join(5000)
        competingWorkerThread.join(5000)

        assertTrue("Service must remain marked stopping after stopSelfResult returned true", tracker.isStopping)
        assertNull("Worker MUST NOT acquire ownership on a stopping service", workerAttemptedRunId.get())

        // 2. If a fresh onStartCommand arrives (recordStartId(8)), stopping clears cleanly;
        //    and if stopSelfResult returns false (newer startId queued in AMS), stopping rolls back!
        tracker.recordStartId(8)
        assertFalse(tracker.isStopping)
        val stopRejectedByAms = tracker.attemptAtomicStop(candidateStartId = 8, hasPendingWork = false) { false }
        assertFalse(stopRejectedByAms)
        assertFalse("stopping MUST roll back to false when stopSelfResult returns false", tracker.isStopping)
        val runAfterRollback = tracker.tryBeginRun()
        assertNotNull("Fresh worker must launch cleanly after stopSelfResult=false rollback", runAfterRollback)
    }

    @Test
    fun p1R503MissingRemoteRequeueCountPersistsDefaultsToZeroAndResetsOnManualRetry() {
        val tempRoot = Files.createTempDirectory("quickdrop-p1r503-store-test").toFile()
        try {
            // 1. Legacy JSON without missing_remote_requeue_count MUST default cleanly to 0
            val legacyJson = org.json.JSONObject(
                """
                {
                  "job_id": "legacy-job-1",
                  "account_id": "acc-A",
                  "transfer_id": "tx-legacy",
                  "target_device_id": "pc-1",
                  "target_device_name": "PC 1",
                  "kind": "text",
                  "display_name": "Legacy Note",
                  "text_content": "hello",
                  "size_bytes": 5,
                  "bytes_sent": 0,
                  "status": "sending"
                }
                """.trimIndent(),
            )
            val legacyJob = QuickDropJob.fromJson(legacyJson)
            assertEquals("Legacy persisted job without counter MUST default to 0", 0, legacyJob.missingRemoteRequeueCount)

            // 2. Durable requeue counter increments atomically and survives store recreation
            val store1 = QuickDropQueueStore(tempRoot)
            val fileJob = store1.stageAndEnqueueFile(
                targetDeviceId = "pc-1",
                targetDeviceName = "PC 1",
                displayName = "report.bin",
                input = ByteArrayInputStream("durable-404-budget".toByteArray(Charsets.UTF_8)),
                accountId = "acc-A",
            )
            val stagedFile = File(fileJob.stagedFilePath!!)
            assertEquals(0, fileJob.missingRemoteRequeueCount)
            store1.markSending(fileJob.jobId, transferId = "tx-1")

            val rq1 = store1.requeueAfterMissingRemote(fileJob.jobId, maxRequeues = 2, errorMessage = "HTTP 404", stage = "monitoring")
            assertNotNull(rq1)
            assertEquals(QuickDropJobStatus.QUEUED, rq1!!.status)
            assertNull(rq1.transferId)
            assertEquals(1, rq1.missingRemoteRequeueCount)

            // Recreate store from disk -> counter MUST remain 1
            val store2 = QuickDropQueueStore(tempRoot)
            assertEquals(1, store2.getJob(fileJob.jobId)!!.missingRemoteRequeueCount)
            store2.markSending(fileJob.jobId, transferId = "tx-2")
            val rq2 = store2.requeueAfterMissingRemote(fileJob.jobId, maxRequeues = 2, errorMessage = "HTTP 404", stage = "reconciliation")
            assertEquals(QuickDropJobStatus.QUEUED, rq2!!.status)
            assertNull(rq2.transferId)
            assertEquals(2, rq2.missingRemoteRequeueCount)

            // Recreate store from disk -> 3rd 404 hits cap (2 >= 2) -> FAILED while RETAINING staged file!
            val store3 = QuickDropQueueStore(tempRoot)
            assertEquals(2, store3.getJob(fileJob.jobId)!!.missingRemoteRequeueCount)
            store3.markSending(fileJob.jobId, transferId = "tx-3")
            val exhausted = store3.requeueAfterMissingRemote(fileJob.jobId, maxRequeues = 2, errorMessage = "HTTP 404", stage = "monitoring")
            assertEquals(QuickDropJobStatus.FAILED, exhausted!!.status)
            assertEquals(2, exhausted.missingRemoteRequeueCount)
            assertTrue("Exhausted 404 FAILED state MUST retain staged file for manual retry", stagedFile.exists())
            assertTrue(exhausted.error?.contains("2 recovery retries") == true)

            // 3. Explicit manual retryJob() MUST reset missingRemoteRequeueCount to 0 and persist it!
            val store4 = QuickDropQueueStore(tempRoot)
            assertEquals(QuickDropJobStatus.FAILED, store4.getJob(fileJob.jobId)!!.status)
            assertEquals(2, store4.getJob(fileJob.jobId)!!.missingRemoteRequeueCount)
            val retried = store4.retryJob(fileJob.jobId, activeAccountId = "acc-A")
            assertNotNull(retried)
            assertEquals(QuickDropJobStatus.QUEUED, retried!!.status)
            assertEquals("Manual retryJob() MUST reset missingRemoteRequeueCount to 0", 0, retried.missingRemoteRequeueCount)

            val store5 = QuickDropQueueStore(tempRoot)
            assertEquals(0, store5.getJob(fileJob.jobId)!!.missingRemoteRequeueCount)
            assertTrue(stagedFile.exists())
        } finally {
            tempRoot.deleteRecursively()
        }
    }
}
