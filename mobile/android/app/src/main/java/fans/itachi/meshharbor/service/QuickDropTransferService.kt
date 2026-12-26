package fans.itachi.meshharbor.service

import android.app.Notification
import android.app.NotificationManager
import android.app.PendingIntent
import android.app.Service
import android.content.Context
import android.content.Intent
import android.content.pm.ServiceInfo
import android.os.Build
import android.os.IBinder
import androidx.core.app.NotificationCompat
import androidx.core.content.ContextCompat
import fans.itachi.meshharbor.MainActivity
import fans.itachi.meshharbor.MeshHarborApplication
import fans.itachi.meshharbor.R
import fans.itachi.meshharbor.core.QuickDropJob
import fans.itachi.meshharbor.core.QuickDropJobStatus
import fans.itachi.meshharbor.core.QuickDropWorkerOwnershipTracker
import fans.itachi.meshharbor.core.formatBytes
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.currentCoroutineContext
import kotlinx.coroutines.flow.drop
import kotlinx.coroutines.isActive
import kotlinx.coroutines.launch

/**
 * Dedicated durable Quick Drop `ForegroundService` (`foregroundServiceType="dataSync"`, K-03).
 *
 * Hard durability & safety invariants (P1-04..P1-10):
 * - Account-bound execution: refuses executing jobs whose `accountId != activeAccountId` and
 *   immediately cancels active transfers on account switch or logout (P1-04).
 * - Shares `MeshHarborCore.quickDropTransferExecutor` directly with the in-process fallback worker
 *   so foreground-service and fallback paths execute identical reconciliation, status monitoring,
 *   and deferred `> 4 MiB` `quickdrop.resume_chunks` logic (P1-05, P1-06, P1-08, P1-09).
 * - Performs idle confirmation AND `stopSelfResult(confirmedStartId)` atomically under `workerLock`
 *   with an `isStopping` guard so no concurrent worker or `onStartCommand` can race shutdown (P1-10).
 */
class QuickDropTransferService : Service() {

    companion object {
        private const val TAG = "QuickDropTransferService"

        const val ACTION_START_QUEUE = "fans.itachi.meshharbor.quickdrop.START_QUEUE"
        const val ACTION_CANCEL_JOB = "fans.itachi.meshharbor.quickdrop.CANCEL_JOB"
        const val ACTION_RETRY_JOB = "fans.itachi.meshharbor.quickdrop.RETRY_JOB"
        const val EXTRA_JOB_ID = "extra_job_id"

        fun enqueueAndStart(context: Context) {
            val intent = Intent(context, QuickDropTransferService::class.java).apply {
                action = ACTION_START_QUEUE
            }
            ContextCompat.startForegroundService(context, intent)
        }

        fun cancelJob(context: Context, jobId: String) {
            val intent = Intent(context, QuickDropTransferService::class.java).apply {
                action = ACTION_CANCEL_JOB
                putExtra(EXTRA_JOB_ID, jobId)
            }
            try {
                ContextCompat.startForegroundService(context, intent)
            } catch (_: Throwable) {
                MeshHarborApplication.instance.core.cancelQuickDropJobInProcess(jobId)
            }
        }

        fun retryJob(context: Context, jobId: String) {
            val intent = Intent(context, QuickDropTransferService::class.java).apply {
                action = ACTION_RETRY_JOB
                putExtra(EXTRA_JOB_ID, jobId)
            }
            try {
                ContextCompat.startForegroundService(context, intent)
            } catch (_: Throwable) {
                MeshHarborApplication.instance.core.retryQuickDropJobInProcess(jobId)
            }
        }
    }

    private val core get() = MeshHarborApplication.instance.core
    private val store get() = core.quickDropQueueStore
    private val serviceScope = CoroutineScope(SupervisorJob() + Dispatchers.IO)

    private val workerLock = Any()
    private val workerOwnership = QuickDropWorkerOwnershipTracker()
    private var workerJob: Job? = null
    private var eventCollectorJob: Job? = null
    private var accountEpochObserverJob: Job? = null

    override fun onBind(intent: Intent?): IBinder? = null

    override fun onCreate() {
        super.onCreate()
        Notifications.ensureChannels(this)
        core.setQuickDropWorkerCanceller { cancelWorkerForAccountTransition() }
        runCatching { store.recoverInterruptedJobs() }
            .onFailure { core.appendLog("ERROR", TAG, "Failed recovering QuickDrop queue: ${it.message}") }
        core.publishQuickDropJobs()
        startEventCollector()
        startAccountEpochObserver()
    }

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        synchronized(workerLock) {
            workerOwnership.recordStartId(startId)
        }
        // Foreground service is now active -> clear deferred retry flag and stop fallback worker loop.
        core.needsQuickDropWorkerRetry.set(false)
        core.cancelFallbackQuickDropWorker()

        val activeAccId = core.activeAccount.value?.id
        val current = store.listJobs(activeAccId).firstOrNull { !it.status.isTerminal }
        enterForeground(current)

        when (intent?.action) {
            ACTION_CANCEL_JOB -> {
                val jobId = intent.getStringExtra(EXTRA_JOB_ID)
                if (!jobId.isNullOrBlank()) {
                    handleCancel(jobId)
                }
            }
            ACTION_RETRY_JOB -> {
                val jobId = intent.getStringExtra(EXTRA_JOB_ID)
                if (!jobId.isNullOrBlank()) {
                    core.quickDropCancelledJobIds.remove(jobId)
                    val retried = runCatching { store.retryJob(jobId, activeAccountId = activeAccId) }
                        .onFailure { err ->
                            core.appendLog("ERROR", TAG, "Failed persisting retry for $jobId: ${err.message}")
                            core.emitToast("Failed to persist retry: ${err.message}")
                        }
                        .getOrNull()
                    core.publishQuickDropJobs()
                    if (retried == null) {
                        val isZh = core.preferences.value.language.wire == "zh"
                        core.emitToast(
                            if (isZh) "仅可重试失败任务，且文件缓存有效且账号未切换" else "Only failed jobs with valid staging in the active account can be retried",
                        )
                    }
                }
            }
            else -> Unit
        }

        ensureQueueWorkerRunning()
        // START_STICKY guarantees Android restarts the service to resume persisted queued/active transfers (P1-09).
        return START_STICKY
    }

    override fun onDestroy() {
        core.setQuickDropWorkerCanceller(null)
        synchronized(workerLock) {
            workerOwnership.cancelActiveRun()
            workerJob?.cancel()
            workerJob = null
        }
        eventCollectorJob?.cancel()
        accountEpochObserverJob?.cancel()
        serviceScope.cancel()
        super.onDestroy()
    }

    private fun cancelWorkerForAccountTransition() {
        core.quickDropCancelledJobIds.clear()
        core.quickDropAcceptedTransferIds.clear()
        // Keep `quickDropStreamingObservedTransferIds` intact across transient worker cancellations
        // so surviving jobs never lose monotonic streaming suppression (P1-R5-02).
        synchronized(workerLock) {
            workerOwnership.cancelActiveRun()
            workerJob?.cancel()
            workerJob = null
        }
        finishServiceIfIdle()
    }

    private fun startAccountEpochObserver() {
        accountEpochObserverJob?.cancel()
        accountEpochObserverJob = serviceScope.launch {
            core.accountEpochFlow.drop(1).collect {
                cancelWorkerForAccountTransition()
            }
        }
    }

    private fun hasPendingWorkForActiveAccount(): Boolean {
        val activeAcc = core.activeAccount.value?.id
        return !activeAcc.isNullOrBlank() && store.hasPendingOrActiveJobs(activeAcc)
    }

    private fun startEventCollector() {
        eventCollectorJob?.cancel()
        eventCollectorJob = serviceScope.launch {
            core.quickDropStatusEvents.collect { st ->
                val activeAccId = core.activeAccount.value?.id ?: return@collect
                val matching = store.listJobs(activeAccId).firstOrNull {
                    !it.status.isTerminal && it.transferId == st.transferId
                } ?: return@collect
                val mapped = QuickDropJobStatus.fromWire(st.status)
                // MeshHarborCore is the single authoritative live-event writer for
                // `quickDropAcceptedTransferIds` (P1-R5-02); this delayed SharedFlow collector
                // MUST NOT mutate acceptance flags out of order!
                runCatching {
                    if (mapped.isTerminal) {
                        store.markTerminal(
                            jobId = matching.jobId,
                            terminalStatus = mapped,
                            error = st.error,
                            bytesSent = st.bytesSent,
                        )
                    } else if (mapped == QuickDropJobStatus.AWAITING_ACCEPT) {
                        store.markAwaitingAccept(
                            jobId = matching.jobId,
                            transferId = st.transferId,
                        )
                    } else {
                        store.updateProgress(
                            jobId = matching.jobId,
                            bytesSent = st.bytesSent,
                            bytesTotal = st.bytesTotal.takeIf { it > 0L },
                            transferId = st.transferId,
                            status = mapped,
                        )
                    }
                }.onFailure { err ->
                    core.appendLog("WARN", TAG, "Failed persisting status event for ${matching.jobId}: ${err.message}")
                }
                core.publishQuickDropJobs()
                store.getJob(matching.jobId)?.let { updateNotification(it) }
            }
        }
    }

    private fun handleCancel(jobId: String) {
        core.quickDropCancelledJobIds.add(jobId)
        serviceScope.launch {
            val existing = store.getJob(jobId) ?: return@launch
            val tid = existing.transferId
            // Mark terminal CANCELLED immediately so any racing RPC completion cannot overwrite it (P1-05).
            runCatching {
                store.markTerminal(jobId, QuickDropJobStatus.CANCELLED, error = "Cancelled by user")
            }.onFailure { err ->
                core.appendLog("ERROR", TAG, "Failed persisting cancel for $jobId: ${err.message}")
            }
            core.publishQuickDropJobs()
            if (!tid.isNullOrBlank()) {
                core.quickDropCancel(
                    transferId = tid,
                    targetDeviceId = existing.targetDeviceId,
                    kind = existing.kind,
                )
            }
            finishServiceIfIdle()
        }
    }

    /**
     * Serializes worker launch with loop exit and service shutdown under `workerLock` using a
     * monotonic `workerRunId` and `isStopping` guard so an exiting worker's `finally` can NEVER
     * clear a replacement worker's ownership and pending work arriving during shutdown cleanly
     * relaunches the worker (P1-10).
     */
    private fun ensureQueueWorkerRunning() {
        val blockedByStopping = synchronized(workerLock) {
            val myRunId = workerOwnership.tryBeginRun()
            if (myRunId != null) {
                workerJob = serviceScope.launch {
                    runWorkerLoop(myRunId)
                }
                false
            } else {
                workerOwnership.isStopping
            }
        }
        if (blockedByStopping && hasPendingWorkForActiveAccount()) {
            core.requestQuickDropWorkerStart("service_stopping_relaunch")
        }
    }

    private suspend fun runWorkerLoop(myRunId: Long) {
        try {
            while (currentCoroutineContext().isActive && workerOwnership.isCurrentOwner(myRunId)) {
                if (core.isAccountTransitionInProgress() || !core.isAccountIdentityAuthoritative()) {
                    break
                }
                val activeAccId = core.activeAccount.value?.id
                val expectedEpoch = core.currentAccountEpoch()

                if (activeAccId.isNullOrBlank()) {
                    // P1-10: NEVER destructively wipe persisted QuickDrop queue when activeAccount
                    // is transiently null (e.g., startup/START_STICKY before auth restoration)!
                    core.appendLog("DEBUG", TAG, "Active account unavailable; pausing worker without wiping persisted queue")
                    core.publishQuickDropJobs()
                    break
                }

                // Confirmed non-null active account -> prune mismatched accounts strictly inside
                // `accountDispatchLock.readLock()` + authoritative identity validation (P1-04, P1-10, P1-R5-01).
                core.pruneStaleOtherAccountQuickDropJobsLocked(activeAccId, expectedEpoch)

                // Execute next reconciliation (SENDING / AWAITING_ACCEPT) or QUEUED job via shared executor (P1-09).
                val handled = core.quickDropTransferExecutor.stepOnce(
                    activeAccountId = activeAccId,
                    expectedEpoch = expectedEpoch,
                    shouldContinue = { workerOwnership.isCurrentOwner(myRunId) },
                    onJobUpdated = { job -> updateNotification(job) },
                )
                if (handled) {
                    continue
                }

                // Atomically check pendingWakeup + queue emptiness under workerLock before exiting (P1-10).
                val exited = synchronized(workerLock) {
                    val didExit = workerOwnership.tryIdleExit(myRunId, hasPendingWork = hasPendingWorkForActiveAccount())
                    if (didExit) {
                        workerJob = null
                    }
                    didExit
                }
                if (exited) {
                    finishServiceIfIdle()
                    return
                }
            }
        } finally {
            val decision = synchronized(workerLock) {
                val dec = workerOwnership.finalizeRun(
                    myRunId = myRunId,
                    scopeActive = serviceScope.isActive,
                    hasPendingWork = hasPendingWorkForActiveAccount(),
                )
                if (dec.clearedOwnership) {
                    workerJob = null
                }
                dec
            }
            if (decision.shouldRestart) {
                ensureQueueWorkerRunning()
            } else if (decision.stopCandidateStartId != null) {
                finishServiceIfIdle(decision.stopCandidateStartId)
            }
        }
    }

    /**
     * Performs idle confirmation AND `stopSelfResult(confirmedStartId)` **atomically while holding
     * `workerLock`** on the Main thread (serialized with `onStartCommand`'s `recordStartId` and
     * `ensureQueueWorkerRunning`'s `tryBeginRun`), guarded by `workerOwnership.isStopping` so NO
     * background worker can acquire ownership between idle confirmation and service shutdown (P1-10).
     */
    private fun finishServiceIfIdle(candidateStartId: Int? = null) {
        val targetStartId = synchronized(workerLock) {
            if (workerOwnership.isBusy(hasPendingWorkForActiveAccount())) return
            candidateStartId ?: workerOwnership.currentLastStartId()
        }
        serviceScope.launch(Dispatchers.Main) {
            val stopped = synchronized(workerLock) {
                workerOwnership.attemptAtomicStop(
                    candidateStartId = targetStartId,
                    hasPendingWork = hasPendingWorkForActiveAccount(),
                ) { confirmedStartId ->
                    if (confirmedStartId >= 0) {
                        if (stopSelfResult(confirmedStartId)) {
                            stopForeground(STOP_FOREGROUND_REMOVE)
                            true
                        } else {
                            false
                        }
                    } else {
                        stopForeground(STOP_FOREGROUND_REMOVE)
                        stopSelf()
                        true
                    }
                }
            }
            if (stopped && hasPendingWorkForActiveAccount()) {
                core.requestQuickDropWorkerStart("post_stop_pending_work")
            }
        }
    }

    private fun enterForeground(job: QuickDropJob?) {
        val notif = buildNotification(job)
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
            startForeground(
                Notifications.NOTIF_ID_TRANSFER,
                notif,
                ServiceInfo.FOREGROUND_SERVICE_TYPE_DATA_SYNC,
            )
        } else {
            startForeground(Notifications.NOTIF_ID_TRANSFER, notif)
        }
    }

    private fun updateNotification(job: QuickDropJob) {
        val nm = getSystemService(NotificationManager::class.java) ?: return
        runCatching { nm.notify(Notifications.NOTIF_ID_TRANSFER, buildNotification(job)) }
    }

    private fun buildNotification(job: QuickDropJob?): Notification {
        val isZh = core.preferences.value.language.wire == "zh"
        val openIntent = PendingIntent.getActivity(
            this,
            30,
            Intent(this, MainActivity::class.java).apply {
                flags = Intent.FLAG_ACTIVITY_SINGLE_TOP or Intent.FLAG_ACTIVITY_CLEAR_TOP
            },
            PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE,
        )

        val title = if (job != null) {
            if (job.status == QuickDropJobStatus.AWAITING_ACCEPT) {
                if (isZh) "等待 ${job.targetDeviceName} 确认接收" else "Waiting for ${job.targetDeviceName} to accept"
            } else {
                if (isZh) "正在发送到 ${job.targetDeviceName}" else "Sending to ${job.targetDeviceName}"
            }
        } else {
            if (isZh) "MeshHarbor 快传队列" else "MeshHarbor Quick Drop"
        }

        val pct = ((job?.progressFraction ?: 0f) * 100f).toInt().coerceIn(0, 100)
        val detail = if (job != null) {
            val sentStr = formatBytes(job.bytesSent)
            val totalStr = formatBytes(job.sizeBytes)
            "${job.displayName} · $sentStr / $totalStr ($pct%)"
        } else {
            if (isZh) "准备传输…" else "Preparing transfer…"
        }

        val builder = NotificationCompat.Builder(this, Notifications.CHANNEL_TRANSFER)
            .setSmallIcon(R.drawable.ic_tile_meshharbor)
            .setContentTitle(title)
            .setContentText(detail)
            .setOngoing(true)
            .setOnlyAlertOnce(true)
            .setCategory(NotificationCompat.CATEGORY_PROGRESS)
            .setContentIntent(openIntent)
            .setProgress(100, pct, job == null || job.sizeBytes <= 0L || job.status == QuickDropJobStatus.AWAITING_ACCEPT)

        if (job != null && !job.status.isTerminal) {
            val cancelIntent = PendingIntent.getService(
                this,
                31,
                Intent(this, QuickDropTransferService::class.java).apply {
                    action = ACTION_CANCEL_JOB
                    putExtra(EXTRA_JOB_ID, job.jobId)
                },
                PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE,
            )
            builder.addAction(0, if (isZh) "取消" else "Cancel", cancelIntent)
        }

        return builder.build()
    }
}
