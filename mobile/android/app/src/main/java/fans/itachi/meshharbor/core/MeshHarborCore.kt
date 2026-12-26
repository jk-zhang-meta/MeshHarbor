package fans.itachi.meshharbor.core

import android.content.ClipData
import android.content.ClipDescription
import android.content.ClipboardManager
import android.content.Context
import android.content.Intent
import android.net.Uri
import android.os.BaseBundle
import android.os.Build
import android.os.Handler
import android.os.Looper
import android.os.PersistableBundle
import android.util.Log
import androidx.lifecycle.DefaultLifecycleObserver
import androidx.lifecycle.Lifecycle
import androidx.lifecycle.LifecycleOwner
import androidx.lifecycle.ProcessLifecycleOwner
import fans.itachi.meshharbor.service.QuickDropTransferService
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Deferred
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.NonCancellable
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.async
import kotlinx.coroutines.channels.BufferOverflow
import kotlinx.coroutines.currentCoroutineContext
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.MutableSharedFlow
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.SharedFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asSharedFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.collectLatest
import kotlinx.coroutines.flow.combine
import kotlinx.coroutines.flow.distinctUntilChanged
import kotlinx.coroutines.flow.update
import kotlinx.coroutines.isActive
import kotlinx.coroutines.launch
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import kotlinx.coroutines.withContext
import org.json.JSONArray
import org.json.JSONObject
import java.io.File
import java.util.UUID
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicInteger
import java.util.concurrent.atomic.AtomicLong
import java.util.concurrent.atomic.AtomicReference
import java.util.concurrent.locks.ReentrantReadWriteLock

/**
 * Application-scoped controller wrapping the frozen Rust JNI handle (`NativeBridge`)
 * and dispatching native callbacks to VPN, Remote Host, Accessibility, Viewer, SSH, and Compose UI.
 */
class MeshHarborCore(private val appContext: Context) : NativeCallbacks {

    companion object {
        private const val TAG = "MeshHarborCore"
        private const val PREFS_NAME = "meshharbor_prefs"
        private const val KEY_PREFS_JSON = "app_preferences_json"
        private const val KEY_OVERLAY_IP_PREFIX = "last_overlay_ip_"
        private const val MAX_LOG_ENTRIES = 500
    }

    private val scope = CoroutineScope(SupervisorJob() + Dispatchers.IO)
    private val prefsStore = appContext.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)

    private val nativeHandle = AtomicLong(0L)
    private val nativeLoaded = AtomicBoolean(false)
    private val vpnActive = AtomicBoolean(false)
    private val lifecycleObserverRegistered = AtomicBoolean(false)
    private val _appInForeground = MutableStateFlow(false)
    private val _vpnActiveFlow = MutableStateFlow(false)
    private val hostFramesSentCount = AtomicLong(0L)
    private val lastHostFramesPublishMs = AtomicLong(0L)
    private val unfilteredDevicesGen = AtomicLong(0L)
    private val filteredDevicesGen = AtomicLong(0L)
    private val activeDeviceQueries = AtomicInteger(0)
    private val selectionRequestSeq = AtomicLong(0L)
    private val topologySyncSeq = AtomicLong(0L)

    // Monotonic account transition epoch starting at 1L (NEVER 0L) + fair ReentrantReadWriteLock
    // (`accountDispatchLock`) protecting native account transitions vs account-scoped native
    // dispatches (`quickdrop.send`, `quickdrop.resume_chunks`, `quickdrop.respond`, `clipboard.push`,
    // P1-04-A, P1-04-B, P1-11).
    internal val accountDispatchGate = AccountDispatchGate(
        initialEpoch = 1L,
        initialIdentityAuthoritative = false,
    )
    private val accountDispatchLock: ReentrantReadWriteLock = accountDispatchGate.dispatchLock
    private val _accountEpochFlow = MutableStateFlow(accountDispatchGate.currentEpoch())
    val accountEpochFlow: StateFlow<Long> = _accountEpochFlow.asStateFlow()
    private val accountTransitionMutex = Mutex()

    // Quick Drop ForegroundService + fallback worker mutual exclusion, shared cancellation/accept
    // sets, and retry state (P1-04, P1-09, P1-10).
    val quickDropJobMutex = Mutex()
    val needsQuickDropWorkerRetry = AtomicBoolean(false)
    val quickDropCancelledJobIds: MutableSet<String> = ConcurrentHashMap.newKeySet()
    val quickDropAcceptedTransferIds: MutableSet<String> = ConcurrentHashMap.newKeySet()
    val quickDropStreamingObservedTransferIds: MutableSet<String> =
        java.util.Collections.synchronizedSet(LinkedHashSet())
    private val quickDropWorkerCanceller = AtomicReference<(() -> Unit)?>(null)
    private val fallbackQuickDropLock = Any()
    private var fallbackQuickDropWorkerJob: Job? = null

    // Serialized Remote Viewer lifecycle & session-scoped ownership (P1-16).
    private val viewerLifecycleMutex = Mutex()
    private val nextViewerOwnerToken = AtomicLong(0L)
    private val latestViewerOwnerToken = AtomicLong(0L)
    private val activeViewerSessionOwnerToken = AtomicLong(0L)
    private val activeViewerSessionId = AtomicReference<String?>(null)
    private val stoppedViewerTokens = ConcurrentHashMap.newKeySet<Long>()
    private val videoFrameListenerOwner = AtomicLong(0L)

    /**
     * Fail-closed socket protector registered by `MeshHarborVpnService`.
     * When `vpnActive` is true, any missing protector or `false` return MUST fail closed (`false`).
     */
    private val socketProtector = AtomicReference<((Int) -> Boolean)?>(null)

    /**
     * Direct high-throughput video frame listener (avoids per-frame coroutine allocations).
     */
    private val videoFrameListener = AtomicReference<((ByteArray, Long, Boolean) -> Unit)?>(null)

    /**
     * Attended remote-input consumer registered by `MeshHarborAccessibilityService`.
     * Only invoked when `remoteHostState.value.active && remoteHostState.value.allowInput`.
     */
    private val remoteInputListener = AtomicReference<((String) -> Unit)?>(null)

    private val sshListeners = ConcurrentHashMap<String, (ByteArray) -> Unit>()

    private val _nativeAvailable = MutableStateFlow(false)
    val nativeAvailable: StateFlow<Boolean> = _nativeAvailable.asStateFlow()

    private val _nativeLoadError = MutableStateFlow<String?>(null)
    val nativeLoadError: StateFlow<String?> = _nativeLoadError.asStateFlow()

    private val _preferences = MutableStateFlow(loadPreferences())
    val preferences: StateFlow<AppPreferences> = _preferences.asStateFlow()

    private val _engineStatus = MutableStateFlow(EngineStatus())
    val engineStatus: StateFlow<EngineStatus> = _engineStatus.asStateFlow()

    private val _activeAccount = MutableStateFlow<AccountProfile?>(null)
    val activeAccount: StateFlow<AccountProfile?> = _activeAccount.asStateFlow()

    private val _accounts = MutableStateFlow<List<AccountProfile>>(emptyList())
    val accounts: StateFlow<List<AccountProfile>> = _accounts.asStateFlow()

    private val _inviteStatus = MutableStateFlow(
        InviteStatus(active = false, inviteId = null, serverUrl = null, orgName = null, accessUntilMs = null, features = emptyList()),
    )
    val inviteStatus: StateFlow<InviteStatus> = _inviteStatus.asStateFlow()

    private val _devices = MutableStateFlow<List<FleetDevice>>(emptyList())
    val devices: StateFlow<List<FleetDevice>> = _devices.asStateFlow()

    private val _filteredDevices = MutableStateFlow<List<FleetDevice>?>(null)
    val filteredDevices: StateFlow<List<FleetDevice>?> = _filteredDevices.asStateFlow()

    private val _baseDeviceOwners = MutableStateFlow<List<DeviceOwnerFacet>>(emptyList())
    val baseDeviceOwners: StateFlow<List<DeviceOwnerFacet>> = _baseDeviceOwners.asStateFlow()
    val deviceOwners: StateFlow<List<DeviceOwnerFacet>> = baseDeviceOwners

    private val _baseDeviceFacets = MutableStateFlow<DeviceListFacets?>(null)
    val baseDeviceFacets: StateFlow<DeviceListFacets?> = _baseDeviceFacets.asStateFlow()
    val deviceFacets: StateFlow<DeviceListFacets?> = baseDeviceFacets

    private val _isRefreshingDevices = MutableStateFlow(false)
    val isRefreshingDevices: StateFlow<Boolean> = _isRefreshingDevices.asStateFlow()

    private val _services = MutableStateFlow<List<ExposedService>>(emptyList())
    val services: StateFlow<List<ExposedService>> = _services.asStateFlow()

    private val _exitNodes = MutableStateFlow<List<ExitNodeCandidate>>(emptyList())
    val exitNodes: StateFlow<List<ExitNodeCandidate>> = _exitNodes.asStateFlow()

    private val _gpuFleet = MutableStateFlow<List<GpuDeviceInfo>>(emptyList())
    val gpuFleet: StateFlow<List<GpuDeviceInfo>> = _gpuFleet.asStateFlow()

    private val _proxyGroups = MutableStateFlow<List<ProxyGroup>>(emptyList())
    val proxyGroups: StateFlow<List<ProxyGroup>> = _proxyGroups.asStateFlow()

    private val _vpnTopology = MutableStateFlow<VpnSmartTopology?>(null)
    val vpnTopology: StateFlow<VpnSmartTopology?> = _vpnTopology.asStateFlow()

    private val _nativeTemplateGroups = MutableStateFlow<List<ProxyGroup>>(emptyList())
    val nativeTemplateGroups: StateFlow<List<ProxyGroup>> = _nativeTemplateGroups.asStateFlow()

    private val _selectedPaths = MutableStateFlow<List<SelectedPathSummary>>(emptyList())
    val selectedPaths: StateFlow<List<SelectedPathSummary>> = _selectedPaths.asStateFlow()

    private val _activeSmartPath = MutableStateFlow<SelectedPathSummary?>(null)
    val activeSmartPath: StateFlow<SelectedPathSummary?> = _activeSmartPath.asStateFlow()

    private val _isSyncingTopology = MutableStateFlow(false)
    val isSyncingTopology: StateFlow<Boolean> = _isSyncingTopology.asStateFlow()

    private val _transfers = MutableStateFlow<List<TransferRecord>>(emptyList())
    val transfers: StateFlow<List<TransferRecord>> = _transfers.asStateFlow()

    private val _remoteHostState = MutableStateFlow(RemoteHostState())
    val remoteHostState: StateFlow<RemoteHostState> = _remoteHostState.asStateFlow()

    private val _remoteViewerState = MutableStateFlow(RemoteViewerState())
    val remoteViewerState: StateFlow<RemoteViewerState> = _remoteViewerState.asStateFlow()

    private val _accessibilityEnabled = MutableStateFlow(false)
    val accessibilityEnabled: StateFlow<Boolean> = _accessibilityEnabled.asStateFlow()

    private val _logs = MutableStateFlow<List<DiagnosticLogEntry>>(emptyList())
    val logs: StateFlow<List<DiagnosticLogEntry>> = _logs.asStateFlow()

    private val _keyframeRequests = MutableSharedFlow<Unit>(
        extraBufferCapacity = 8,
        onBufferOverflow = BufferOverflow.DROP_OLDEST,
    )
    val keyframeRequests: SharedFlow<Unit> = _keyframeRequests.asSharedFlow()

    private val _toastEvents = MutableSharedFlow<String>(
        extraBufferCapacity = 16,
        onBufferOverflow = BufferOverflow.DROP_OLDEST,
    )
    val toastEvents: SharedFlow<String> = _toastEvents.asSharedFlow()

    // --- MeshHarbor 8.0.0 State & Managers (K-02..K-05) ---
    val quickDropQueueStore = QuickDropQueueStore(
        rootDir = File(appContext.filesDir, "quickdrop_queue"),
        onLoadError = { msg, _ -> appendLog("ERROR", "QuickDropStore", msg) },
    )
    val quickDropTransferExecutor: QuickDropTransferExecutor by lazy {
        QuickDropTransferExecutor(
            store = quickDropQueueStore,
            jobMutex = quickDropJobMutex,
            rpc = object : QuickDropRpcClient {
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
                ): RpcResult<QuickDropTransferStatus> = quickDropSend(
                    targetDeviceId = targetDeviceId,
                    kind = kind,
                    text = text,
                    filePath = filePath,
                    filename = filename,
                    sha256 = sha256,
                    sizeBytes = sizeBytes,
                    transferId = transferId,
                    expectedAccountId = expectedAccountId,
                    expectedEpoch = expectedEpoch,
                )

                override suspend fun status(transferId: String): RpcResult<QuickDropTransferStatus> =
                    quickDropStatus(transferId)

                override suspend fun resumeChunks(
                    transferId: String,
                    expectedAccountId: String,
                    expectedEpoch: Long,
                ): RpcResult<QuickDropTransferStatus> = quickDropResumeChunks(
                    transferId = transferId,
                    expectedAccountId = expectedAccountId,
                    expectedEpoch = expectedEpoch,
                )

                override suspend fun cancel(
                    transferId: String,
                    targetDeviceId: String?,
                    kind: String?,
                ): RpcResult<QuickDropTransferStatus> = quickDropCancel(
                    transferId = transferId,
                    targetDeviceId = targetDeviceId,
                    kind = kind,
                )
            },
            cancelledJobIds = quickDropCancelledJobIds,
            acceptedTransferIds = quickDropAcceptedTransferIds,
            streamingObservedTransferIds = quickDropStreamingObservedTransferIds,
            activeAccountIdProvider = { if (isAccountIdentityAuthoritative()) _activeAccount.value?.id else null },
            currentAccountEpochProvider = { currentAccountEpoch() },
            isAccountTransitionInProgressProvider = { isAccountTransitionInProgress() || !isAccountIdentityAuthoritative() },
            onJobsChanged = { publishQuickDropJobs() },
            onLog = { level, tag, message -> appendLog(level, tag, message) },
        )
    }
    val universalClipboard = UniversalClipboardManager()

    private val _subscriptionsView = MutableStateFlow(VpnSubscriptionsView())
    val subscriptionsView: StateFlow<VpnSubscriptionsView> = _subscriptionsView.asStateFlow()

    private val _gameBoostConfig = MutableStateFlow(GameBoostConfig())
    val gameBoostConfig: StateFlow<GameBoostConfig> = _gameBoostConfig.asStateFlow()

    private val _sharesList = MutableStateFlow(SharesListView())
    val sharesList: StateFlow<SharesListView> = _sharesList.asStateFlow()

    private val _temporaryInvites = MutableStateFlow<List<TemporaryInviteRecord>>(emptyList())
    val temporaryInvites: StateFlow<List<TemporaryInviteRecord>> = _temporaryInvites.asStateFlow()

    private val _quickDropConfig = MutableStateFlow(QuickDropConfig())
    val quickDropConfig: StateFlow<QuickDropConfig> = _quickDropConfig.asStateFlow()

    private val _quickDropJobs = MutableStateFlow<List<QuickDropJob>>(quickDropQueueStore.listJobs())
    val quickDropJobs: StateFlow<List<QuickDropJob>> = _quickDropJobs.asStateFlow()

    private val _incomingQuickDrops = MutableStateFlow<List<IncomingQuickDropRecord>>(emptyList())
    val incomingQuickDrops: StateFlow<List<IncomingQuickDropRecord>> = _incomingQuickDrops.asStateFlow()

    private val _clipboardConfig = MutableStateFlow(ClipboardSyncConfig())
    val clipboardConfig: StateFlow<ClipboardSyncConfig> = _clipboardConfig.asStateFlow()

    private val _clipboardHistory = MutableStateFlow<List<ClipboardHistoryItem>>(emptyList())
    val clipboardHistory: StateFlow<List<ClipboardHistoryItem>> = _clipboardHistory.asStateFlow()

    private val _clipboardEvents = MutableSharedFlow<ClipboardSyncEvent>(
        extraBufferCapacity = 16,
        onBufferOverflow = BufferOverflow.DROP_OLDEST,
    )
    val clipboardEvents: SharedFlow<ClipboardSyncEvent> = _clipboardEvents.asSharedFlow()

    private val _quickDropStatusEvents = MutableSharedFlow<QuickDropTransferStatus>(
        extraBufferCapacity = 32,
        onBufferOverflow = BufferOverflow.DROP_OLDEST,
    )
    val quickDropStatusEvents: SharedFlow<QuickDropTransferStatus> = _quickDropStatusEvents.asSharedFlow()

    val defaultDeviceName: String
        get() = listOf(Build.MANUFACTURER, Build.MODEL)
            .filter { it.isNotBlank() }
            .joinToString(" ")
            .replaceFirstChar { it.uppercase() }
            .ifBlank { "Android Device" }

    fun initialize() {
        if (nativeHandle.get() != 0L) return
        val storageDir = File(appContext.filesDir, "meshharbor-core").apply { mkdirs() }
        try {
            val handle = NativeBridge.create(
                storageDir = storageDir.absolutePath,
                osName = "android",
                memoryProfile = "android",
                callbacks = this,
            )
            if (handle != 0L) {
                nativeHandle.set(handle)
                nativeLoaded.set(true)
                _nativeAvailable.value = true
                _nativeLoadError.value = null
                appendLog("INFO", "Core", "Native engine initialized (handle=$handle)")
                registerProcessLifecycleObserver()
                startStatusPolling()
                scope.launch {
                    refreshAuthAndInvite()
                    val startupEpoch = currentAccountEpoch()
                    val activeAccId = _activeAccount.value?.id
                    // P1-10, P1-R5-01: NEVER wipe persisted QuickDrop jobs merely because
                    // activeAccountId is null or stale; serialize mismatch pruning with
                    // accountDispatchLock.readLock() and authoritative identity validation!
                    if (!activeAccId.isNullOrBlank() && isAccountIdentityAuthoritative()) {
                        pruneStaleOtherAccountQuickDropJobsLocked(activeAccId, startupEpoch)
                    }
                    runCatching { quickDropQueueStore.recoverInterruptedJobs() }
                        .onFailure { appendLog("ERROR", "QuickDrop", "Startup queue recovery failed: ${it.message}") }
                    publishQuickDropJobs()
                    // P1-09: Automatically resume persisted queued/active transfers on init!
                    if (!activeAccId.isNullOrBlank() && quickDropQueueStore.hasPendingOrActiveJobs(activeAccId)) {
                        requestQuickDropWorkerStart("init_recovery")
                    }
                    if (_activeAccount.value?.let { !it.isInviteOnly } == true) {
                        syncVpnTopology()
                        refreshSubscriptions()
                        refreshGameBoost()
                    }
                    refreshProxies()
                    refreshFleet()
                    refreshClipboardConfig()
                    refreshQuickDropConfig()
                }
            } else {
                val msg = "NativeBridge.create returned null handle (0)"
                _nativeLoadError.value = msg
                appendLog("ERROR", "Core", msg)
            }
        } catch (err: UnsatisfiedLinkError) {
            val msg = "libmeshharbor_mobile.so not packaged yet: ${err.message}"
            _nativeLoadError.value = msg
            appendLog("WARN", "Core", msg)
        } catch (err: Throwable) {
            val msg = "Failed to initialize native core: ${err.message}"
            _nativeLoadError.value = msg
            appendLog("ERROR", "Core", msg)
        }
    }

    fun shutdown() {
        val handle = nativeHandle.getAndSet(0L)
        nativeLoaded.set(false)
        _nativeAvailable.value = false
        if (handle != 0L) {
            runCatching { NativeBridge.destroy(handle) }
        }
    }

    // -------------------------------------------------------------------------
    // NativeCallbacks (invoked directly from Rust JNI threads)
    // -------------------------------------------------------------------------

    override fun protectFd(fd: Int): Boolean {
        val active = vpnActive.get()
        val protector = socketProtector.get()
        if (active && protector == null) {
            Log.w(TAG, "protectFd($fd) denied: VPN active but no VpnService protector registered")
            return false
        }
        return evaluateProtectFd(
            vpnActive = active,
            protector = protector?.let { fn ->
                { sockFd ->
                    try {
                        fn.invoke(sockFd)
                    } catch (t: Throwable) {
                        Log.e(TAG, "protectFd($sockFd) threw exception; failing closed", t)
                        false
                    }
                }
            },
            fd = fd,
        )
    }

    override fun onEvent(eventJson: String) {
        try {
            val obj = JSONObject(eventJson)
            val eventType = obj.optString("type")
                .ifEmpty { obj.optString("event") }
                .ifEmpty { obj.optString("t") }
            val payload = obj.optJSONObject("data")
                ?: obj.optJSONObject("payload")
                ?: obj

            when (eventType) {
                "vpn_status", "status", "engine_status" -> {
                    _engineStatus.value = EngineStatus.fromJson(payload)
                }
                "rc_host_keyframe_requested", "keyframe_requested" -> {
                    _keyframeRequests.tryEmit(Unit)
                }
                "rc_host_started" -> {
                    appendLog("INFO", "RemoteHost", "Host started")
                }
                "rc_host_session_connected", "rc_host_viewer_connected" -> {
                    val viewer = payload.optNullableString("viewer")
                        ?: payload.optNullableString("user")
                        ?: payload.optNullableString("session_id")
                        ?: "Desktop"
                    _remoteHostState.update { it.copy(connectedViewer = viewer) }
                    appendLog("INFO", "RemoteHost", "Viewer connected: $viewer")
                }
                "rc_host_session_ended", "rc_host_viewer_disconnected" -> {
                    _remoteHostState.update { it.copy(connectedViewer = null) }
                    emitLocalHostInputCancel("session_ended")
                    appendLog("INFO", "RemoteHost", "Viewer disconnected")
                }
                "rc_host_stopped" -> {
                    _remoteHostState.update { it.copy(active = false, connectedViewer = null) }
                    emitLocalHostInputCancel("host_stopped")
                    appendLog("INFO", "RemoteHost", "Host stopped")
                }
                "rc_host_error" -> {
                    val err = payload.optString("error", payload.optString("message", "Host error"))
                    _remoteHostState.update { it.copy(lastError = err) }
                    appendLog("ERROR", "RemoteHost", err)
                }
                "rc_viewer_session_created", "rc_viewer_consent_pending", "rc_viewer_ready",
                "rc_viewer_ended", "rc_viewer_state", "rc_viewer_connected",
                "rc_viewer_disconnected", "rc_viewer_error" -> {
                    val evSessionId = payload.optNullableString("session_id")
                    val currentSid = activeViewerSessionId.get()
                    if (!evSessionId.isNullOrBlank() && !currentSid.isNullOrBlank() && evSessionId != currentSid) {
                        appendLog("DEBUG", "RemoteViewer", "Ignoring stale $eventType for session=$evSessionId (active=$currentSid)")
                    } else {
                        val phase = payload.optNullableString("phase") ?: eventType.removePrefix("rc_viewer_")
                        val err = payload.optNullableString("error")
                            ?: payload.optNullableString("reason")
                            ?: payload.optNullableString("message")
                        _remoteViewerState.update {
                            it.copy(
                                phase = phase,
                                lastError = if (eventType == "rc_viewer_ended" || eventType == "rc_viewer_error") err ?: it.lastError else null,
                            )
                        }
                        appendLog("INFO", "RemoteViewer", "State=$phase ${err ?: ""}".trim())
                    }
                }
                "overlay.netmap", "netmap_updated" -> {
                    val assignedIp = payload.optNullableString("self_ip")
                        ?: payload.optNullableString("self_overlay_ip")
                    if (!assignedIp.isNullOrBlank()) {
                        rememberSelfOverlayIp(assignedIp)
                        _engineStatus.update { it.copy(selfOverlayIp = assignedIp) }
                    }
                    appendLog("INFO", "Overlay", "$eventType: ${payload.toString().take(180)}")
                    scope.launch { refreshVpnStatus() }
                }
                "control.connected", "control.disconnected", "overlay_connected",
                "overlay_disconnected" -> {
                    appendLog("INFO", "Overlay", "$eventType: ${payload.toString().take(180)}")
                    scope.launch { refreshVpnStatus() }
                }
                "vpn.topology" -> {
                    appendLog("INFO", "SmartVPN", "Live topology push: ${payload.toString().take(160)}")
                    scope.launch {
                        syncVpnTopology(applyNativeProfile = !hasActiveExternalSubscription)
                    }
                }
                "clipboard_synced", "clipboard.synced", "clipboard.updated" -> {
                    if (_activeAccount.value == null || isAccountTransitionInProgress() || !isAccountIdentityAuthoritative()) {
                        appendLog("DEBUG", "Clipboard", "Ignoring $eventType while signed out or transitioning account")
                    } else {
                        val currentEpoch = currentAccountEpoch()
                        val ev = ClipboardSyncEvent.fromJson(payload).copy(accountEpoch = currentEpoch)
                        val cfg = _clipboardConfig.value
                        // Enforce concealed/sensitive check before emitting or storing (P1-12).
                        if (ev.concealed && cfg.skipConcealed) {
                            appendLog("DEBUG", "Clipboard", "Skipped concealed incoming $eventType (sha=${ev.sha256?.take(8) ?: "none"})")
                        } else {
                            _clipboardEvents.tryEmit(ev)
                            ClipboardHistoryItem.fromJson(payload)?.let { item ->
                                if (!(item.concealed && cfg.skipConcealed)) {
                                    _clipboardHistory.update { prev ->
                                        (listOf(item) + prev.filterNot { it.id == item.id || (it.sha256.isNotEmpty() && it.sha256 == item.sha256) })
                                            .take(50)
                                    }
                                }
                            }
                            val digestPrefix = ev.sha256?.take(8) ?: "none"
                            appendLog("INFO", "Clipboard", "Received $eventType (sha=$digestPrefix, concealed=${ev.concealed})")
                        }
                    }
                }
                "quickdrop_status", "quickdrop.status", "quickdrop_progress", "quickdrop.progress",
                "quickdrop_received", "quickdrop.received" -> {
                    if (_activeAccount.value != null && !isAccountTransitionInProgress() && isAccountIdentityAuthoritative()) {
                        val eventEpoch = currentAccountEpoch()
                        val st = QuickDropTransferStatus.fromJson(payload)
                        if (st.transferId.isNotBlank()) {
                            val isIncoming = eventType.contains("received") ||
                                st.direction.equals("incoming", ignoreCase = true) ||
                                !st.savedPath.isNullOrBlank() ||
                                st.receivedText != null
                            if (isIncoming) {
                                recordIncomingQuickDropStatus(st, payload, expectedEpoch = eventEpoch)
                            } else if (!st.action.equals("offer", ignoreCase = true)) {
                                val protectedIds = quickDropQueueStore.listJobs()
                                    .asSequence()
                                    .filter { !it.status.isTerminal }
                                    .mapNotNull { it.transferId }
                                    .toSet()
                                QuickDropJobStatus.updateAcceptedTransferIds(
                                    acceptedTransferIds = quickDropAcceptedTransferIds,
                                    transferId = st.transferId,
                                    wireStatus = st.status,
                                    streamingOrTerminalTransferIds = quickDropStreamingObservedTransferIds,
                                    protectedActiveTransferIds = protectedIds,
                                )
                                _quickDropStatusEvents.tryEmit(st)
                            }
                        }
                    }
                }
                "quickdrop_request", "quickdrop.request" -> {
                    if (_activeAccount.value != null && !isAccountTransitionInProgress() && isAccountIdentityAuthoritative()) {
                        val eventEpoch = currentAccountEpoch()
                        // Bare offer metadata MUST NEVER be synthesized as completed before payload delivery (P1-07).
                        val st = QuickDropTransferStatus.fromJson(payload)
                        if (st.transferId.isNotBlank() && st.isVerifiedIncomingCompletion()) {
                            recordIncomingQuickDropStatus(st, payload, expectedEpoch = eventEpoch)
                        } else {
                            appendLog("INFO", "QuickDrop", "Incoming transfer offer received (awaiting delivery/consent)")
                        }
                        scope.launch { refreshQuickDropConfig() }
                    }
                }
                "log" -> {
                    val lvl = payload.optString("level", "INFO").uppercase()
                    val msg = payload.optString("message", eventJson)
                    appendLog(lvl, "Rust", msg)
                }
                else -> {
                    if (obj.has("connected") && obj.has("phase")) {
                        _engineStatus.value = EngineStatus.fromJson(obj)
                    }
                    appendLog("DEBUG", "Event", "$eventType ${eventJson.take(200)}".trim())
                }
            }
        } catch (t: Throwable) {
            appendLog("WARN", "Event", "Malformed native event: ${eventJson.take(160)}")
        }
    }

    override fun onVideoFrame(annexB: ByteArray, ptsUs: Long, isKeyframe: Boolean) {
        videoFrameListener.get()?.invoke(annexB, ptsUs, isKeyframe)
    }

    private fun isInputCancelMessage(inputJson: String): Boolean {
        if (!inputJson.contains("input_cancel")) return false
        return runCatching { JSONObject(inputJson).optString("t") == "input_cancel" }
            .getOrDefault(false)
    }

    override fun onRemoteInput(inputJson: String) {
        // Always let session-scoped cancellation events bypass the active/permission guard
        // so teardown or permission revocation immediately clears stuck pointer/drag state.
        if (isInputCancelMessage(inputJson)) {
            remoteInputListener.get()?.invoke(inputJson)
            return
        }
        val host = _remoteHostState.value
        if (!host.active || !host.allowInput) {
            return
        }
        remoteInputListener.get()?.invoke(inputJson)
    }

    private fun emitLocalHostInputCancel(reason: String) {
        remoteInputListener.get()?.invoke("""{"t":"input_cancel","gen":0,"reason":"$reason"}""")
    }

    override fun onSshData(sessionId: String, data: ByteArray) {
        sshListeners[sessionId]?.invoke(data)
    }

    // -------------------------------------------------------------------------
    // Service Registration & Direct JNI Fast Paths
    // -------------------------------------------------------------------------

    fun registerVpnProtector(active: Boolean, protector: ((Int) -> Boolean)?) {
        socketProtector.set(protector)
        vpnActive.set(active)
        _vpnActiveFlow.value = active
        if (!active) {
            _engineStatus.update { it.copy(connected = false, phase = "disconnected", txBps = 0L, rxBps = 0L) }
        }
    }

    fun isVpnActive(): Boolean = vpnActive.get()

    fun setVideoFrameListener(listener: ((ByteArray, Long, Boolean) -> Unit)?) {
        videoFrameListenerOwner.set(0L)
        videoFrameListener.set(listener)
    }

    fun allocateViewerOwnerToken(): Long {
        val token = nextViewerOwnerToken.incrementAndGet()
        latestViewerOwnerToken.set(token)
        // Keep stopped token set bounded
        if (stoppedViewerTokens.size > 64) {
            stoppedViewerTokens.removeIf { it < token - 64 }
        }
        return token
    }

    fun setVideoFrameListenerForOwner(
        ownerToken: Long,
        listener: ((ByteArray, Long, Boolean) -> Unit)?,
    ) {
        if (listener != null) {
            if (latestViewerOwnerToken.get() == ownerToken) {
                videoFrameListenerOwner.set(ownerToken)
                videoFrameListener.set(listener)
            }
        } else {
            if (videoFrameListenerOwner.compareAndSet(ownerToken, 0L)) {
                videoFrameListener.set(null)
            }
        }
    }

    fun setRemoteInputListener(listener: ((String) -> Unit)?) {
        remoteInputListener.set(listener)
    }

    fun setAccessibilityConnected(connected: Boolean) {
        _accessibilityEnabled.value = connected
        if (!connected) {
            emitLocalHostInputCancel("accessibility_revoked")
        }
    }

    fun registerSshListener(sessionId: String, listener: (ByteArray) -> Unit) {
        sshListeners[sessionId] = listener
    }

    fun unregisterSshListener(sessionId: String) {
        sshListeners.remove(sessionId)
    }

    fun updateRemoteHostState(transform: (RemoteHostState) -> RemoteHostState) {
        var revoked = false
        _remoteHostState.update { prev ->
            val next = transform(prev)
            revoked = prev.active && prev.allowInput && (!next.active || !next.allowInput)
            next
        }
        if (revoked) {
            emitLocalHostInputCancel("permission_revoked")
        }
    }

    fun updateRemoteViewerVideoMeta(width: Int, height: Int, fps: Int) {
        _remoteViewerState.update {
            it.copy(
                videoWidth = if (width > 0) width else it.videoWidth,
                videoHeight = if (height > 0) height else it.videoHeight,
                fps = fps,
                phase = if (it.active) "streaming" else it.phase,
            )
        }
    }

    fun updateRemoteViewerDecoderMode(usingSoftware: Boolean) {
        _remoteViewerState.update { it.copy(usingSoftwareDecoder = usingSoftware) }
    }

    fun publishQuickDropJobs() {
        val activeAccId = if (isAccountIdentityAuthoritative()) _activeAccount.value?.id else null
        _quickDropJobs.value = if (activeAccId.isNullOrBlank()) {
            emptyList()
        } else {
            quickDropQueueStore.listJobs(activeAccId)
        }
    }

    fun currentAccountEpoch(): Long = accountDispatchGate.currentEpoch()

    fun isAccountTransitionInProgress(): Boolean = accountDispatchGate.isTransitionInProgress()

    fun isAccountIdentityAuthoritative(): Boolean = accountDispatchGate.isIdentityAuthoritative()

    fun setQuickDropWorkerCanceller(canceller: (() -> Unit)?) {
        quickDropWorkerCanceller.set(canceller)
    }

    /**
     * Reads Android's current primary clipboard text SHA-256 on a best-effort basis so account
     * switches preserve the pre-existing OS clipboard baseline and never silently upload Account A's
     * clipboard content under Account B (P1-12).
     */
    fun captureCurrentSystemClipboardSha256(context: Context = appContext): String? {
        return runCatching {
            val cm = context.getSystemService(ClipboardManager::class.java) ?: return@runCatching null
            val clip = cm.primaryClip ?: return@runCatching null
            if (clip.itemCount <= 0) return@runCatching null
            val text = clip.getItemAt(0)?.coerceToText(context)?.toString()?.takeIf { it.isNotBlank() }
                ?: return@runCatching null
            UniversalClipboardManager.sha256Hex(text)
        }.getOrNull()
    }

    /**
     * Pre-RPC account transition fence invoked BEFORE native `auth.poll_device_login`,
     * `auth.switch_account`, `auth.sign_out`, `invite.redeem`, or `invite.leave` (P1-04, P1-11, P1-12):
     * - Marks transition in progress and advances monotonic `accountEpoch` BEFORE Rust changes account.
     * - Synchronously cancels active Quick Drop workers so NO old-account job can enter `quickdrop.send`.
     * - Preserves prior-account / OS clipboard digest baseline to block cross-account upload leaks.
     * - Does NOT wipe persisted Quick Drop jobs until the native transition is confirmed.
     */
    private fun beginAccountTransition(clearTransientCaches: Boolean = true): Long {
        val systemClipSha = captureCurrentSystemClipboardSha256(appContext)
        val nextEpoch = accountDispatchGate.beginTransition()
        _accountEpochFlow.value = nextEpoch
        universalClipboard.advanceAccountEpoch(currentSystemClipboardSha256 = systemClipSha)
        quickDropWorkerCanceller.get()?.invoke()
        cancelFallbackQuickDropWorker()
        needsQuickDropWorkerRetry.set(false)
        if (clearTransientCaches) {
            quickDropCancelledJobIds.clear()
            quickDropAcceptedTransferIds.clear()
            _clipboardHistory.value = emptyList()
            _clipboardConfig.value = ClipboardSyncConfig()
            _subscriptionsView.value = VpnSubscriptionsView()
            _gameBoostConfig.value = GameBoostConfig()
            _sharesList.value = SharesListView()
            _temporaryInvites.value = emptyList()
            _quickDropConfig.value = QuickDropConfig()
            _incomingQuickDrops.value = emptyList()
        }
        return nextEpoch
    }

    /**
     * Post-RPC confirmed account-transition cleanup (P1-04, P1-10, P1-11, P1-12):
     * - Advances `accountEpoch` once more to invalidate any event emitted during the transition RPC.
     * - Clears persisted QuickDrop queue & staged files ONLY on confirmed switch/logout/invite change.
     */
    private fun resetAccountScopedState(
        clearAllQuickDrop: Boolean = true,
        keepAccountId: String? = null,
    ) {
        val systemClipSha = captureCurrentSystemClipboardSha256(appContext)
        val nextEpoch = accountDispatchGate.bumpEpoch()
        _accountEpochFlow.value = nextEpoch
        universalClipboard.advanceAccountEpoch(currentSystemClipboardSha256 = systemClipSha)
        quickDropWorkerCanceller.get()?.invoke()
        cancelFallbackQuickDropWorker()
        needsQuickDropWorkerRetry.set(false)
        quickDropCancelledJobIds.clear()
        quickDropAcceptedTransferIds.clear()
        _clipboardHistory.value = emptyList()
        _clipboardConfig.value = ClipboardSyncConfig()
        _subscriptionsView.value = VpnSubscriptionsView()
        _gameBoostConfig.value = GameBoostConfig()
        _sharesList.value = SharesListView()
        _temporaryInvites.value = emptyList()
        _quickDropConfig.value = QuickDropConfig()
        _incomingQuickDrops.value = emptyList()
        val effectiveKeepAccountId = if (clearAllQuickDrop) null else keepAccountId
        runCatching {
            quickDropQueueStore.clearForAccountChange(
                keepAccountId = effectiveKeepAccountId,
            )
        }.onFailure { err ->
            appendLog("WARN", "QuickDrop", "Failed clearing QuickDrop queue on account transition: ${err.message}")
        }
        synchronized(quickDropStreamingObservedTransferIds) {
            if (effectiveKeepAccountId.isNullOrBlank()) {
                quickDropStreamingObservedTransferIds.clear()
            } else {
                val survivingIds = quickDropQueueStore.listJobs(effectiveKeepAccountId)
                    .mapNotNull { it.transferId }
                    .toSet()
                quickDropStreamingObservedTransferIds.retainAll(survivingIds)
            }
        }
        publishQuickDropJobs()
    }

    /**
     * Post-RPC cleanup when authoritative identity reconciliation fails
     * (`!isAccountIdentityAuthoritative()`, P1-R5-01):
     * - Keeps the dispatch gate closed (`invalidateIdentity()`) and bumps monotonic `accountEpoch`.
     * - Cancels active Quick Drop workers and clears in-memory account-scoped caches safely.
     * - Strictly PRESERVES persisted Quick Drop jobs and staged files until native identity is
     *   authoritatively confirmed.
     */
    private fun clearUnverifiedAccountScopedCaches() {
        val systemClipSha = captureCurrentSystemClipboardSha256(appContext)
        accountDispatchGate.invalidateIdentity()
        val nextEpoch = accountDispatchGate.bumpEpoch()
        _accountEpochFlow.value = nextEpoch
        universalClipboard.advanceAccountEpoch(currentSystemClipboardSha256 = systemClipSha)
        quickDropWorkerCanceller.get()?.invoke()
        cancelFallbackQuickDropWorker()
        needsQuickDropWorkerRetry.set(false)
        quickDropCancelledJobIds.clear()
        quickDropAcceptedTransferIds.clear()
        // Strictly preserve `quickDropStreamingObservedTransferIds` alongside persisted Quick Drop
        // jobs while identity remains unverified so surviving jobs never lose monotonic suppression (P1-R5-02).
        _filteredDevices.value = null
        _baseDeviceOwners.value = emptyList()
        _baseDeviceFacets.value = null
        _clipboardHistory.value = emptyList()
        _clipboardConfig.value = ClipboardSyncConfig()
        _subscriptionsView.value = VpnSubscriptionsView()
        _gameBoostConfig.value = GameBoostConfig()
        _sharesList.value = SharesListView()
        _temporaryInvites.value = emptyList()
        _quickDropConfig.value = QuickDropConfig()
        _incomingQuickDrops.value = emptyList()
        publishQuickDropJobs()
    }

    private fun recordIncomingQuickDropStatus(
        st: QuickDropTransferStatus,
        rawPayload: JSONObject,
        expectedEpoch: Long = currentAccountEpoch(),
    ) {
        if (isAccountTransitionInProgress() || !isAccountIdentityAuthoritative() || currentAccountEpoch() != expectedEpoch) return
        val verified = st.isVerifiedIncomingCompletion()
        val display = st.fileName
            ?: rawPayload.optNullableString("file_name")
            ?: rawPayload.optNullableString("filename")
            ?: st.receivedText?.lineSequence()?.firstOrNull()?.take(60)?.ifBlank { null }
            ?: rawPayload.optNullableString("text_preview")
            ?: st.transferId
        val sender = rawPayload.optNullableString("source_device_name")
            ?: rawPayload.optNullableString("sender_device_name")
            ?: ""
        val kind = st.kind
            ?: rawPayload.optNullableString("kind")
            ?: if (st.receivedText != null && st.savedPath.isNullOrBlank()) "text" else "file"
        val reportedStatus = st.status.trim().lowercase()
        val effectiveStatus = when {
            verified -> "completed"
            reportedStatus in setOf("failed", "error", "cancelled", "canceled", "rejected") -> reportedStatus
            else -> "receiving" // NEVER display premature "completed" without verified delivered payload (P1-07)
        }
        if (!verified && reportedStatus in setOf("completed", "done", "received", "succeeded")) {
            appendLog(
                "WARN",
                "QuickDrop",
                "Suppressed premature incoming completed status for ${st.transferId} (missing verified saved_path/payload)",
            )
        }
        val rec = IncomingQuickDropRecord(
            transferId = st.transferId,
            senderDeviceName = sender,
            kind = kind,
            displayName = display,
            bytesTotal = st.bytesTotal,
            savedPath = if (verified) st.savedPath else null,
            receivedText = if (verified) st.receivedText else null,
            verifiedCompleted = verified,
            status = effectiveStatus,
            updatedAtMs = System.currentTimeMillis(),
        )
        _incomingQuickDrops.update { prev ->
            (listOf(rec) + prev.filterNot { it.transferId == rec.transferId }).take(20)
        }
        if (verified) {
            val isZh = _preferences.value.language.wire == "zh"
            emitToast(if (isZh) "已接收快传: $display" else "Quick Drop received: $display")
            scope.launch { refreshQuickDropConfig() }
        }
    }

    /**
     * Starts `QuickDropTransferService` cleanly and catches Android 12+ background startup blocks
     * (`ForegroundServiceStartNotAllowedException` / `IllegalStateException`, P1-09):
     * marks [needsQuickDropWorkerRetry] and schedules a fallback in-process coroutine worker
     * serialized via [quickDropJobMutex] so persisted queued jobs are NEVER stranded.
     */
    fun requestQuickDropWorkerStart(reason: String = "enqueue"): Boolean {
        val activeAccId = _activeAccount.value?.id?.takeIf { it.isNotBlank() } ?: return false
        if (isAccountTransitionInProgress()) return false
        if (!quickDropQueueStore.hasPendingOrActiveJobs(activeAccId)) {
            needsQuickDropWorkerRetry.set(false)
            return false
        }
        return try {
            QuickDropTransferService.enqueueAndStart(appContext)
            needsQuickDropWorkerRetry.set(false)
            true
        } catch (err: Throwable) {
            needsQuickDropWorkerRetry.set(true)
            appendLog(
                "WARN",
                "QuickDrop",
                "FGS start blocked ($reason): ${err.javaClass.simpleName}: ${err.message}; arming retry & fallback worker",
            )
            launchFallbackQuickDropWorker()
            false
        }
    }

    fun retryPendingQuickDropWorkerIfNeeded(reason: String = "foreground_resume") {
        val activeAccId = _activeAccount.value?.id?.takeIf { it.isNotBlank() } ?: return
        if (isAccountTransitionInProgress() || !isAccountIdentityAuthoritative()) return
        if (needsQuickDropWorkerRetry.get() || quickDropQueueStore.hasPendingOrActiveJobs(activeAccId)) {
            requestQuickDropWorkerStart(reason)
        }
    }

    fun cancelFallbackQuickDropWorker() {
        synchronized(fallbackQuickDropLock) {
            fallbackQuickDropWorkerJob?.cancel()
            fallbackQuickDropWorkerJob = null
        }
    }

    private fun launchFallbackQuickDropWorker() {
        synchronized(fallbackQuickDropLock) {
            if (fallbackQuickDropWorkerJob?.isActive == true) return
            fallbackQuickDropWorkerJob = scope.launch(Dispatchers.IO) {
                runFallbackQuickDropLoop()
            }
        }
    }

    /**
     * Prunes persisted Quick Drop jobs belonging to accounts other than [expectedAccountId]
     * strictly inside `accountDispatchGate.executeAccountScopedLocked(...)` so startup and worker
     * loops are serialized against concurrent account transitions and can NEVER delete a newly
     * switched account's surviving queue using a stale snapshot (P1-R5-01).
     */
    internal fun pruneStaleOtherAccountQuickDropJobsLocked(
        expectedAccountId: String,
        expectedEpoch: Long,
    ) {
        accountDispatchGate.executeAccountScopedLocked(
            expectedAccountId = expectedAccountId,
            expectedEpoch = expectedEpoch,
            currentActiveAccountIdProvider = { _activeAccount.value?.id },
            onRejected = { Unit },
            block = {
                if (quickDropQueueStore.listJobs().any { it.accountId != expectedAccountId }) {
                    runCatching { quickDropQueueStore.clearForAccountChange(keepAccountId = expectedAccountId) }
                        .onFailure { appendLog("WARN", "QuickDrop", "Serialized mismatch cleanup failed: ${it.message}") }
                    publishQuickDropJobs()
                }
            },
        )
    }

    /**
     * Full in-process fallback Quick Drop worker loop used whenever Android 12+ blocks starting
     * `QuickDropTransferService` (P1-09). Shares [quickDropTransferExecutor] directly with
     * `QuickDropTransferService` so `SENDING` & `AWAITING_ACCEPT` jobs are reconciled, monitored
     * until completion, and deferred `> 4 MiB` transfers resume via `quickdrop.resume_chunks`
     * without ever stranding persisted work.
     */
    internal suspend fun runFallbackQuickDropLoop() {
        val currentJob = currentCoroutineContext()[Job]
        try {
            runCatching { quickDropQueueStore.recoverInterruptedJobs() }
                .onFailure { appendLog("ERROR", "QuickDropFallback", "Recovery failed: ${it.message}") }
            publishQuickDropJobs()

            while (currentCoroutineContext().isActive && needsQuickDropWorkerRetry.get()) {
                if (isAccountTransitionInProgress() || !isAccountIdentityAuthoritative()) break
                val activeAccId = _activeAccount.value?.id
                val expectedEpoch = currentAccountEpoch()
                if (activeAccId.isNullOrBlank()) {
                    appendLog("DEBUG", "QuickDropFallback", "Active account unavailable; pausing without wiping queue")
                    publishQuickDropJobs()
                    break
                }
                pruneStaleOtherAccountQuickDropJobsLocked(activeAccId, expectedEpoch)
                val handled = quickDropTransferExecutor.stepOnce(
                    activeAccountId = activeAccId,
                    expectedEpoch = expectedEpoch,
                    shouldContinue = { needsQuickDropWorkerRetry.get() },
                )
                if (!handled) break
            }
        } finally {
            val shouldRelaunch = synchronized(fallbackQuickDropLock) {
                if (fallbackQuickDropWorkerJob === currentJob) {
                    fallbackQuickDropWorkerJob = null
                }
                val curAcc = _activeAccount.value?.id
                val hasWork = !curAcc.isNullOrBlank() && quickDropQueueStore.hasPendingOrActiveJobs(curAcc)
                if (!hasWork) {
                    needsQuickDropWorkerRetry.set(false)
                    false
                } else {
                    needsQuickDropWorkerRetry.get() &&
                        !isAccountTransitionInProgress() &&
                        isAccountIdentityAuthoritative() &&
                        fallbackQuickDropWorkerJob == null
                }
            }
            if (shouldRelaunch) {
                launchFallbackQuickDropWorker()
            }
        }
    }

    /**
     * Fallback cancel path if `QuickDropTransferService.cancelJob()` hits a background FGS block.
     */
    fun cancelQuickDropJobInProcess(jobId: String) {
        quickDropCancelledJobIds.add(jobId)
        scope.launch(Dispatchers.IO) {
            val existing = quickDropQueueStore.getJob(jobId) ?: return@launch
            val tid = existing.transferId
            runCatching {
                quickDropQueueStore.markTerminal(jobId, QuickDropJobStatus.CANCELLED, error = "Cancelled by user")
            }.onFailure { err ->
                appendLog("ERROR", "QuickDrop", "Failed persisting fallback cancel for $jobId: ${err.message}")
            }
            publishQuickDropJobs()
            if (!tid.isNullOrBlank()) {
                quickDropCancel(tid, existing.targetDeviceId, existing.kind)
            }
        }
    }

    /**
     * Fallback retry path if `QuickDropTransferService.retryJob()` hits a background FGS block.
     */
    fun retryQuickDropJobInProcess(jobId: String) {
        quickDropCancelledJobIds.remove(jobId)
        val activeAccId = _activeAccount.value?.id
        val retried = runCatching { quickDropQueueStore.retryJob(jobId, activeAccountId = activeAccId) }
            .onFailure { err ->
                appendLog("ERROR", "QuickDrop", "Failed persisting fallback retry for $jobId: ${err.message}")
                emitToast("Failed to persist retry: ${err.message}")
            }
            .getOrNull()
        publishQuickDropJobs()
        if (retried != null) {
            requestQuickDropWorkerStart("retry_fallback")
        } else {
            val isZh = _preferences.value.language.wire == "zh"
            emitToast(
                if (isZh) "仅可重试失败任务，且文件缓存有效且账号未切换" else "Only failed jobs with valid staging in the active account can be retried",
            )
        }
    }

    /**
     * Foreground/window-focus hook invoked by `MainActivity` (P1-09, P1-12):
     * - Retries any deferred Quick Drop foreground service start.
     * - Syncs Android local clipboard while respecting post-switch baseline protection.
     */
    suspend fun onWindowFocusAcquired(context: Context) {
        retryPendingQuickDropWorkerIfNeeded("window_focus")
        syncLocalClipboardToMesh(context, forcePush = false)
    }

    /**
     * Stages content URIs, persists queue metadata, publishes jobs, and starts
     * `QuickDropTransferService` entirely inside Application-scoped `NonCancellable` execution so
     * leaving `TransferScreen` or closing `ShareReceiverActivity` mid-staging NEVER strands files (P1-09).
     */
    fun stageAndEnqueueUrisAsync(
        targetDeviceId: String,
        targetDeviceName: String,
        items: List<Pair<Uri, String>>,
        onComplete: ((List<String>) -> Unit)? = null,
    ): Deferred<List<String>> {
        val accountId = _activeAccount.value?.id?.takeIf { it.isNotBlank() }
        val capturedEpoch = currentAccountEpoch()
        return scope.async(Dispatchers.IO + NonCancellable) {
            val isZh = _preferences.value.language.wire == "zh"
            if (accountId == null || isAccountTransitionInProgress()) {
                emitToast(if (isZh) "请先登录账号后再发送快传" else "Sign in before sending Quick Drop transfers")
                onComplete?.invoke(emptyList())
                return@async emptyList()
            }
            val enqueuedIds = mutableListOf<String>()
            var failedCount = 0
            for ((uri, displayName) in items) {
                if (currentAccountEpoch() != capturedEpoch || isAccountTransitionInProgress()) break
                try {
                    val inputStream = appContext.contentResolver.openInputStream(uri)
                    if (inputStream != null) {
                        inputStream.use { stream ->
                            val job = quickDropQueueStore.stageAndEnqueueFile(
                                targetDeviceId = targetDeviceId,
                                targetDeviceName = targetDeviceName,
                                displayName = displayName,
                                input = stream,
                                accountId = accountId,
                            )
                            enqueuedIds.add(job.jobId)
                        }
                    } else {
                        failedCount++
                    }
                } catch (t: Throwable) {
                    failedCount++
                    appendLog("WARN", "QuickDrop", "Failed staging $uri: ${t.message}")
                }
            }
            if (currentAccountEpoch() != capturedEpoch || isAccountTransitionInProgress()) {
                enqueuedIds.forEach { runCatching { quickDropQueueStore.discardJob(it) } }
                publishQuickDropJobs()
                onComplete?.invoke(emptyList())
                return@async emptyList()
            }
            if (enqueuedIds.isNotEmpty()) {
                publishQuickDropJobs()
                requestQuickDropWorkerStart("stage_uris")
            } else if (failedCount > 0) {
                emitToast(if (isZh) "快传文件准备失败，请重试" else "Failed to stage file(s) for Quick Drop")
            }
            onComplete?.invoke(enqueuedIds)
            enqueuedIds
        }
    }

    fun enqueueQuickDropText(
        targetDeviceId: String,
        targetDeviceName: String,
        text: String,
        displayName: String = "Text Note",
    ): QuickDropJob? {
        val isZh = _preferences.value.language.wire == "zh"
        val accountId = _activeAccount.value?.id?.takeIf { it.isNotBlank() }
        if (accountId == null || isAccountTransitionInProgress()) {
            emitToast(if (isZh) "请先登录账号后再发送快传" else "Sign in before sending Quick Drop transfers")
            return null
        }
        val job = try {
            quickDropQueueStore.enqueueText(
                targetDeviceId = targetDeviceId,
                targetDeviceName = targetDeviceName,
                text = text,
                displayName = displayName,
                accountId = accountId,
            )
        } catch (t: Throwable) {
            appendLog("ERROR", "QuickDrop", "Failed persisting text job: ${t.message}")
            emitToast(if (isZh) "保存快传任务失败: ${t.message}" else "Failed to save Quick Drop job: ${t.message}")
            return null
        }
        publishQuickDropJobs()
        requestQuickDropWorkerStart("enqueue_text")
        return job
    }

    fun discardQuickDropJob(jobId: String): Boolean {
        return try {
            val removed = quickDropQueueStore.discardJob(jobId)
            publishQuickDropJobs()
            removed
        } catch (t: Throwable) {
            appendLog("ERROR", "QuickDrop", "Failed discarding job $jobId: ${t.message}")
            false
        }
    }

    fun clearCompletedQuickDropJobs() {
        try {
            quickDropQueueStore.clearCompletedHistory()
            publishQuickDropJobs()
        } catch (t: Throwable) {
            appendLog("ERROR", "QuickDrop", "Failed clearing QuickDrop history: ${t.message}")
        }
    }

    /**
     * Checks BOTH `intent.extras` AND `intent.clipData.description.extras` for API 33+
     * `ClipDescription.EXTRA_IS_SENSITIVE` as well as legacy/explicit concealed flags (P1-12).
     */
    fun isIntentSensitive(intent: Intent?): Boolean {
        if (intent == null) return false
        fun bundleHasSensitive(b: BaseBundle?): Boolean {
            if (b == null) return false
            val api33 = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
                b.getBoolean(ClipDescription.EXTRA_IS_SENSITIVE, false)
            } else {
                false
            }
            return api33 || UniversalClipboardManager.hasSensitiveFlag { key -> b.getBoolean(key, false) }
        }
        return bundleHasSensitive(intent.extras) || bundleHasSensitive(intent.clipData?.description?.extras)
    }

    fun vpnStartFd(tunFd: Int, mtu: Int, config: VpnConfig): Int {
        val handle = nativeHandle.get()
        if (handle == 0L) {
            appendLog("ERROR", "VPN", "Cannot start VPN: native core not loaded")
            return -1
        }
        vpnActive.set(true)
        _vpnActiveFlow.value = true
        _engineStatus.update { it.copy(phase = "connecting", routeMode = config.routeMode, lastError = null) }
        val rc = NativeBridge.vpnStartFd(handle, tunFd, mtu, config.toJsonString())
        if (rc == 0) {
            _engineStatus.update { it.copy(connected = true, phase = "connected", routeMode = config.routeMode) }
            appendLog("INFO", "VPN", "TUN started (fd=$tunFd, mtu=$mtu, mode=${config.routeMode.wire})")
        } else {
            vpnActive.set(false)
            _vpnActiveFlow.value = false
            _engineStatus.update {
                it.copy(connected = false, phase = "error", lastError = "vpnStartFd failed ($rc)")
            }
            appendLog("ERROR", "VPN", "vpnStartFd failed with code $rc")
        }
        return rc
    }

    fun vpnStop(disconnectIdleOverlay: Boolean = true): Int {
        val handle = nativeHandle.get()
        val rc = if (handle != 0L) NativeBridge.vpnStop(handle) else 0
        vpnActive.set(false)
        _vpnActiveFlow.value = false
        val willDisconnectOverlay = disconnectIdleOverlay && shouldDisconnectIdleOverlay()
        _engineStatus.update {
            it.copy(
                connected = false,
                phase = "disconnected",
                txBps = 0L,
                rxBps = 0L,
                derpConnected = if (willDisconnectOverlay) false else it.derpConnected,
                meshPeersOnline = if (willDisconnectOverlay) 0 else it.meshPeersOnline,
            )
        }
        if (willDisconnectOverlay) {
            scope.launch(NonCancellable) { disconnectIdleOverlayIfUnused() }
        }
        appendLog("INFO", "VPN", "VPN stopped (rc=$rc, disconnectOverlay=$willDisconnectOverlay)")
        return rc
    }

    /**
     * Best-known assigned overlay IPv4 for the active enrolled account so
     * `MeshHarborVpnService` binds the real overlay IP (e.g. `100.65.0.6/32`) on `tun0`
     * from the very first packet rather than falling back to `100.64.0.1/32`.
     */
    fun preferredSelfOverlayIp(): String? {
        _engineStatus.value.selfOverlayIp?.takeIf { it.isNotBlank() }?.let { return it }
        _devices.value.firstOrNull { it.isSelf && !it.overlayIp.isNullOrBlank() }?.overlayIp?.let { return it }
        val accKey = _activeAccount.value?.id?.takeIf { it.isNotBlank() } ?: return null
        return prefsStore.getString("$KEY_OVERLAY_IP_PREFIX$accKey", null)?.takeIf { it.isNotBlank() }
    }

    fun rememberSelfOverlayIp(ip: String?) {
        val clean = ip?.trim()?.takeIf { it.isNotEmpty() } ?: return
        val accKey = _activeAccount.value?.id?.takeIf { it.isNotBlank() } ?: return
        prefsStore.edit().putString("$KEY_OVERLAY_IP_PREFIX$accKey", clean).apply()
    }

    private fun clearRememberedOverlayIp(accountId: String?) {
        val accKey = accountId?.takeIf { it.isNotBlank() } ?: return
        prefsStore.edit().remove("$KEY_OVERLAY_IP_PREFIX$accKey").apply()
    }

    fun vpnRebindNetwork(lowPower: Boolean): Int {
        val handle = nativeHandle.get()
        if (handle == 0L || !vpnActive.get()) return 0
        val rc = NativeBridge.vpnRebindNetwork(handle, lowPower)
        appendLog("INFO", "VPN", "Network rebound (lowPower=$lowPower, rc=$rc)")
        return rc
    }

    fun sshWrite(sessionId: String, data: ByteArray): Int {
        val handle = nativeHandle.get()
        if (handle == 0L) return -1
        return NativeBridge.sshWrite(handle, sessionId, data)
    }

    fun sshResize(sessionId: String, cols: Int, rows: Int): Int {
        val handle = nativeHandle.get()
        if (handle == 0L) return -1
        return NativeBridge.sshResize(handle, sessionId, cols, rows)
    }

    fun sshClose(sessionId: String): Int {
        unregisterSshListener(sessionId)
        val handle = nativeHandle.get()
        if (handle == 0L) return 0
        val rc = NativeBridge.sshClose(handle, sessionId)
        if (shouldDisconnectIdleOverlay()) {
            scope.launch(NonCancellable) { disconnectIdleOverlayIfUnused() }
        }
        return rc
    }

    fun rcHostPushH264(annexB: ByteArray, ptsUs: Long, isKeyframe: Boolean): Int {
        val handle = nativeHandle.get()
        if (handle == 0L) return -1
        val rc = NativeBridge.rcHostPushH264(handle, annexB, ptsUs, isKeyframe)
        if (rc == 0) {
            val total = hostFramesSentCount.incrementAndGet()
            val now = System.currentTimeMillis()
            val prev = lastHostFramesPublishMs.get()
            if (now - prev >= 1000L && lastHostFramesPublishMs.compareAndSet(prev, now)) {
                _remoteHostState.update { it.copy(framesSent = total) }
            }
        }
        return rc
    }

    fun rcViewerAnnotate(command: AnnotateCommand): Int {
        val handle = nativeHandle.get()
        if (handle == 0L) return -1
        return NativeBridge.rcViewerAnnotate(handle, command.toJsonString())
    }

    fun rcViewerRequestKeyframe(): Int {
        val handle = nativeHandle.get()
        if (handle == 0L) return -1
        return NativeBridge.rcViewerRequestKeyframe(handle)
    }

    // -------------------------------------------------------------------------
    // Generic JSON-RPC Bridge
    // -------------------------------------------------------------------------

    private fun invokeRpcBlocking(method: String, params: JSONObject = JSONObject()): RpcResult<Any> {
        val handle = nativeHandle.get()
        if (handle == 0L) {
            return RpcResult.Err(_nativeLoadError.value ?: "Native engine unavailable")
        }
        return try {
            val raw = NativeBridge.invokeJson(handle, method, params.toString())
            if (raw.isBlank()) {
                return RpcResult.Ok(JSONObject())
            }
            val trimmed = raw.trim()
            if (trimmed.startsWith("[")) {
                return RpcResult.Ok(JSONArray(trimmed))
            }
            val root = JSONObject(trimmed)
            if (root.has("ok") && !root.optBoolean("ok", true)) {
                val err = root.optNullableString("error")
                    ?: root.optJSONObject("error")?.optNullableString("message")
                    ?: root.optNullableString("message")
                    ?: "RPC $method failed"
                return RpcResult.Err(err)
            }
            if (root.has("error") && !root.isNull("error")) {
                val errVal = root.opt("error")
                val errMsg = when (errVal) {
                    is JSONObject -> errVal.optString("message", errVal.toString())
                    else -> errVal?.toString().orEmpty()
                }
                if (errMsg.isNotBlank()) {
                    return RpcResult.Err(errMsg)
                }
            }
            val unwrapped = when {
                root.has("result") && !root.isNull("result") -> root.get("result")
                root.has("data") && !root.isNull("data") -> root.get("data")
                else -> root
            }
            RpcResult.Ok(unwrapped)
        } catch (t: Throwable) {
            appendLog("ERROR", "RPC", "$method failed: ${t.message}")
            RpcResult.Err(t.message ?: "RPC $method exception")
        }
    }

    private suspend fun invokeRpcRaw(method: String, params: JSONObject = JSONObject()): RpcResult<Any> =
        withContext(Dispatchers.IO) {
            invokeRpcBlocking(method, params)
        }

    /**
     * Executes an account-changing native RPC (`auth.poll_device_login`, `auth.switch_account`,
     * `auth.sign_out`, `invite.redeem`, `invite.leave`) while holding `accountDispatchLock.writeLock()`
     * inside `withContext(Dispatchers.IO + NonCancellable)` so no account-scoped native dispatch
     * can execute concurrently in Rust during a native account change (P1-04-A, P1-04-B, P1-04-C, P1-11).
     */
    private suspend fun invokeRpcRawAccountMutation(
        method: String,
        params: JSONObject = JSONObject(),
    ): RpcResult<Any> = withContext(Dispatchers.IO + NonCancellable) {
        val wl = accountDispatchLock.writeLock()
        wl.lock()
        try {
            invokeRpcBlocking(method, params)
        } finally {
            wl.unlock()
        }
    }

    /**
     * Executes an account-scoped native dispatch (`quickdrop.send`, `quickdrop.resume_chunks`,
     * `quickdrop.respond`, `clipboard.push`) inside `withContext(Dispatchers.IO)` while holding
     * `accountDispatchLock.readLock()`, re-validating `!isAccountTransitionInProgress()`,
     * `activeAccountId == expectedAccountId`, and `accountEpoch == expectedEpoch` **while holding
     * `readLock`** immediately before invoking `NativeBridge.invokeJson(...)` (P1-04-B, P1-11).
     */
    private suspend fun invokeRpcRawAccountScoped(
        method: String,
        params: JSONObject = JSONObject(),
        expectedAccountId: String?,
        expectedEpoch: Long?,
        preDispatchGuard: (() -> String?)? = null,
    ): RpcResult<Any> = withContext(Dispatchers.IO) {
        accountDispatchGate.executeAccountScopedLocked(
            expectedAccountId = expectedAccountId,
            expectedEpoch = expectedEpoch,
            currentActiveAccountIdProvider = { _activeAccount.value?.id },
            onRejected = { reason -> RpcResult.Err("$reason before $method") },
            block = {
                val guardReject = preDispatchGuard?.invoke()
                if (guardReject != null) {
                    RpcResult.Err(guardReject)
                } else {
                    invokeRpcBlocking(method, params)
                }
            },
        )
    }

    // -------------------------------------------------------------------------
    // Auth & Multi-Account RPCs
    // -------------------------------------------------------------------------

    suspend fun startDeviceLogin(serverUrl: String, deviceName: String): RpcResult<DeviceLoginStart> {
        val cleanUrl = serverUrl.trim().trimEnd('/')
        val cleanName = deviceName.trim().ifBlank { defaultDeviceName }
        updatePreferences { it.copy(defaultServerUrl = cleanUrl) }
        val params = JSONObject().apply {
            put("server_url", cleanUrl)
            put("device_name", cleanName)
        }
        return when (val res = invokeRpcRaw("auth.start_device_login", params)) {
            is RpcResult.Err -> res
            is RpcResult.Ok -> {
                val obj = res.value as? JSONObject ?: return RpcResult.Err("Invalid login response")
                val verificationUri = obj.optString("verification_uri", obj.optString("verification_url", ""))
                val completeUri = obj.optNullableString("verification_uri_complete")
                    ?: obj.optNullableString("verification_url_complete")
                RpcResult.Ok(
                    DeviceLoginStart(
                        loginId = obj.optNullableString("login_id"),
                        deviceCode = obj.optString("device_code"),
                        userCode = obj.optString("user_code"),
                        verificationUri = verificationUri,
                        verificationUriComplete = completeUri,
                        codeVerifier = obj.optString("code_verifier"),
                        intervalSec = obj.optInt("interval", 3).coerceAtLeast(1),
                        expiresInSec = obj.optInt("expires_in", 600),
                        serverUrl = cleanUrl,
                        deviceName = cleanName,
                    ),
                )
            }
        }
    }

    suspend fun pollDeviceLogin(session: DeviceLoginStart): RpcResult<Pair<String, AccountProfile?>> =
        accountTransitionMutex.withLock {
            withContext(NonCancellable) {
                val params = JSONObject().apply {
                    if (!session.loginId.isNullOrBlank()) put("login_id", session.loginId)
                    put("device_code", session.deviceCode)
                    put("code_verifier", session.codeVerifier)
                    put("server_url", session.serverUrl)
                    put("device_name", session.deviceName)
                }
                val prevAccId = if (accountDispatchGate.hasVerifiedAccount()) {
                    accountDispatchGate.lastVerifiedAccountId()
                } else {
                    _activeAccount.value?.id
                }
                var accountChanged = false
                val pollResult: RpcResult<Pair<String, AccountProfile?>> = run {
                    // Fence workers, advance epoch, and hold writeLock BEFORE native `auth.poll_device_login`
                    // so existing workers and clipboard operations CANNOT race a native account switch (P1-04-A, P1-04-C).
                    beginAccountTransition(clearTransientCaches = false)
                    try {
                        when (val res = invokeRpcRawAccountMutation("auth.poll_device_login", params)) {
                            is RpcResult.Err -> {
                                refreshAuthAndInvite()
                                val nextAccId = _activeAccount.value?.id
                                when (accountDispatchGate.classifyFailedMutationReconciliation(prevAccId, nextAccId)) {
                                    AccountDispatchGate.FailedMutationReconciliationAction.UNVERIFIED_PRESERVE_QUEUE -> {
                                        clearUnverifiedAccountScopedCaches()
                                    }
                                    AccountDispatchGate.FailedMutationReconciliationAction.CONFIRMED_ACCOUNT_CHANGE_CLEAR_QUEUE -> {
                                        accountChanged = true
                                        unfilteredDevicesGen.incrementAndGet()
                                        filteredDevicesGen.incrementAndGet()
                                        selectionRequestSeq.incrementAndGet()
                                        topologySyncSeq.incrementAndGet()
                                        _filteredDevices.value = null
                                        _baseDeviceOwners.value = emptyList()
                                        _baseDeviceFacets.value = null
                                        clearNativeVpnState()
                                        resetAccountScopedState(
                                            clearAllQuickDrop = nextAccId.isNullOrBlank(),
                                            keepAccountId = nextAccId,
                                        )
                                    }
                                    AccountDispatchGate.FailedMutationReconciliationAction.NO_ACCOUNT_CHANGE -> Unit
                                }
                                res
                            }
                            is RpcResult.Ok -> {
                                val obj = res.value as? JSONObject ?: JSONObject()
                                val status = obj.optString("status", if (obj.has("account") || obj.has("id")) "completed" else "pending")
                                val accountObj = obj.optJSONObject("account") ?: if (obj.has("server_url") && obj.has("id")) obj else null
                                val account = accountObj?.let { AccountProfile.fromJson(it) }
                                refreshAuthAndInvite()
                                val nextAccId = _activeAccount.value?.id
                                when (accountDispatchGate.classifyFailedMutationReconciliation(prevAccId, nextAccId)) {
                                    AccountDispatchGate.FailedMutationReconciliationAction.UNVERIFIED_PRESERVE_QUEUE -> {
                                        clearUnverifiedAccountScopedCaches()
                                    }
                                    AccountDispatchGate.FailedMutationReconciliationAction.CONFIRMED_ACCOUNT_CHANGE_CLEAR_QUEUE -> {
                                        accountChanged = true
                                        unfilteredDevicesGen.incrementAndGet()
                                        filteredDevicesGen.incrementAndGet()
                                        selectionRequestSeq.incrementAndGet()
                                        topologySyncSeq.incrementAndGet()
                                        _filteredDevices.value = null
                                        _baseDeviceOwners.value = emptyList()
                                        _baseDeviceFacets.value = null
                                        clearNativeVpnState()
                                        resetAccountScopedState(
                                            clearAllQuickDrop = nextAccId.isNullOrBlank(),
                                            keepAccountId = nextAccId,
                                        )
                                    }
                                    AccountDispatchGate.FailedMutationReconciliationAction.NO_ACCOUNT_CHANGE -> Unit
                                }
                                RpcResult.Ok(status to account)
                            }
                        }
                    } finally {
                        accountDispatchGate.endTransition()
                    }
                }
                val completed = (pollResult is RpcResult.Ok && (
                    pollResult.value.first == "completed" ||
                        pollResult.value.first == "authorized" ||
                        pollResult.value.second != null
                    )) || accountChanged
                if (completed) {
                    if (_activeAccount.value?.let { !it.isInviteOnly } == true) {
                        syncVpnTopology()
                        refreshSubscriptions()
                        refreshGameBoost()
                    }
                    refreshFleet()
                    refreshClipboardConfig()
                    refreshQuickDropConfig()
                    retryPendingQuickDropWorkerIfNeeded("device_login_completed")
                } else {
                    retryPendingQuickDropWorkerIfNeeded("device_login_poll_unchanged")
                }
                pollResult
            }
        }

    /**
     * Authoritatively queries native `auth.get_active_account` and atomically reconciles
     * `_activeAccount` and `accountDispatchGate.identityAuthoritative` under `writeLock`:
     * - On `RpcResult.Ok`: updates `_activeAccount` and marks identity authoritative (ONLY if no
     *   newer account epoch superseded this query).
     * - On `RpcResult.Err`: clears `_activeAccount.value = null` (NEVER retaining the previous
     *   account!) and keeps `identityAuthoritative = false` so `AccountDispatchGate` fails closed
     *   on all account-scoped dispatches until authoritative restoration succeeds (P1-04-B, P1-11).
     */
    private suspend fun refreshActiveAccountAuthoritative(): Boolean {
        val startEpoch = currentAccountEpoch()
        return when (val activeRes = invokeRpcRaw("auth.get_active_account")) {
            is RpcResult.Ok -> {
                val obj = activeRes.value as? JSONObject
                val accObj = obj?.optJSONObject("account") ?: obj
                val parsed = if (accObj != null && (accObj.has("id") || accObj.has("server_url"))) {
                    AccountProfile.fromJson(accObj)
                } else {
                    null
                }
                accountDispatchGate.executeAccountMutationLocked {
                    if (currentAccountEpoch() == startEpoch) {
                        _activeAccount.value = parsed
                        accountDispatchGate.markIdentityAuthoritative(parsed?.id)
                        true
                    } else {
                        false
                    }
                }
            }
            is RpcResult.Err -> {
                accountDispatchGate.executeAccountMutationLocked {
                    if (currentAccountEpoch() == startEpoch) {
                        accountDispatchGate.invalidateIdentity()
                        _activeAccount.value = null
                    }
                }
                false
            }
        }
    }

    suspend fun refreshAuthAndInvite() {
        val prevAccId = _activeAccount.value?.id
        val authoritative = refreshActiveAccountAuthoritative()
        val restoredAccId = _activeAccount.value?.id
        if (authoritative && prevAccId == null && !restoredAccId.isNullOrBlank() && !isAccountTransitionInProgress()) {
            publishQuickDropJobs()
            if (quickDropQueueStore.hasPendingOrActiveJobs(restoredAccId)) {
                requestQuickDropWorkerStart("auth_restored")
            }
        } else if (!authoritative) {
            publishQuickDropJobs()
        }

        when (val listRes = invokeRpcRaw("auth.list_accounts")) {
            is RpcResult.Ok -> {
                val arr = when (val v = listRes.value) {
                    is JSONArray -> v
                    is JSONObject -> v.optJSONArray("accounts") ?: v.optJSONArray("items") ?: JSONArray()
                    else -> JSONArray()
                }
                val parsed = buildList {
                    for (i in 0 until arr.length()) {
                        arr.optJSONObject(i)?.let { add(AccountProfile.fromJson(it)) }
                    }
                }
                _accounts.value = parsed
            }
            is RpcResult.Err -> Unit
        }

        when (val invRes = invokeRpcRaw("invite.status")) {
            is RpcResult.Ok -> {
                val obj = invRes.value as? JSONObject ?: JSONObject()
                _inviteStatus.value = InviteStatus(
                    active = obj.optBoolean("active", obj.optNullableString("invite_id") != null),
                    inviteId = obj.optNullableString("invite_id"),
                    serverUrl = obj.optNullableString("server_url"),
                    orgName = obj.optNullableString("org_name") ?: obj.optNullableString("tenant_name"),
                    accessUntilMs = if (obj.has("access_until_ms") && !obj.isNull("access_until_ms")) {
                        obj.optLong("access_until_ms")
                    } else {
                        null
                    },
                    features = obj.optStringList("features"),
                )
            }
            is RpcResult.Err -> Unit
        }
    }

    suspend fun switchAccount(accountId: String): RpcResult<Unit> = accountTransitionMutex.withLock {
        withContext(NonCancellable) {
            val prevAccId = if (accountDispatchGate.hasVerifiedAccount()) {
                accountDispatchGate.lastVerifiedAccountId()
            } else {
                _activeAccount.value?.id
            }
            val res = run {
                // Advance accountEpoch + cancel QuickDrop workers BEFORE entering native writeLock RPC (P1-04, P1-11).
                beginAccountTransition()
                try {
                    val params = JSONObject().put("account_id", accountId)
                    val rpcRes = invokeRpcRawAccountMutation("auth.switch_account", params)
                    refreshAuthAndInvite()
                    val nextAccId = _activeAccount.value?.id
                    when (accountDispatchGate.classifyFailedMutationReconciliation(prevAccId, nextAccId)) {
                        AccountDispatchGate.FailedMutationReconciliationAction.CONFIRMED_ACCOUNT_CHANGE_CLEAR_QUEUE -> {
                            unfilteredDevicesGen.incrementAndGet()
                            filteredDevicesGen.incrementAndGet()
                            selectionRequestSeq.incrementAndGet()
                            topologySyncSeq.incrementAndGet()
                            _filteredDevices.value = null
                            _baseDeviceOwners.value = emptyList()
                            _baseDeviceFacets.value = null
                            clearNativeVpnState()
                            resetAccountScopedState(
                                clearAllQuickDrop = nextAccId.isNullOrBlank(),
                                keepAccountId = nextAccId,
                            )
                        }
                        AccountDispatchGate.FailedMutationReconciliationAction.UNVERIFIED_PRESERVE_QUEUE -> {
                            clearNativeVpnState()
                            clearUnverifiedAccountScopedCaches()
                        }
                        AccountDispatchGate.FailedMutationReconciliationAction.NO_ACCOUNT_CHANGE -> {
                            if (rpcRes is RpcResult.Ok) {
                                unfilteredDevicesGen.incrementAndGet()
                                filteredDevicesGen.incrementAndGet()
                                selectionRequestSeq.incrementAndGet()
                                topologySyncSeq.incrementAndGet()
                                _filteredDevices.value = null
                                _baseDeviceOwners.value = emptyList()
                                _baseDeviceFacets.value = null
                            }
                        }
                    }
                    rpcRes
                } finally {
                    accountDispatchGate.endTransition()
                }
            }
            if (res is RpcResult.Ok) {
                if (_activeAccount.value?.let { !it.isInviteOnly } == true) {
                    syncVpnTopology()
                    refreshSubscriptions()
                    refreshGameBoost()
                }
                refreshFleet()
                refreshClipboardConfig()
                refreshQuickDropConfig()
                return@withContext RpcResult.Ok(Unit)
            }
            refreshClipboardConfig()
            refreshQuickDropConfig()
            retryPendingQuickDropWorkerIfNeeded("switch_account_failed_restore")
            return@withContext res as RpcResult.Err
        }
    }

    suspend fun signOut(): RpcResult<Unit> = accountTransitionMutex.withLock {
        withContext(NonCancellable) {
            val prevAccId = if (accountDispatchGate.hasVerifiedAccount()) {
                accountDispatchGate.lastVerifiedAccountId()
            } else {
                _activeAccount.value?.id
            }
            val res = run {
                // Advance accountEpoch + cancel QuickDrop workers BEFORE entering native writeLock RPC (P1-04, P1-11).
                beginAccountTransition()
                try {
                    val rpcRes = invokeRpcRawAccountMutation("auth.sign_out")
                    refreshAuthAndInvite()
                    val nextAccId = _activeAccount.value?.id
                    when (accountDispatchGate.classifyFailedMutationReconciliation(prevAccId, nextAccId)) {
                        AccountDispatchGate.FailedMutationReconciliationAction.CONFIRMED_ACCOUNT_CHANGE_CLEAR_QUEUE -> {
                            unfilteredDevicesGen.incrementAndGet()
                            filteredDevicesGen.incrementAndGet()
                            selectionRequestSeq.incrementAndGet()
                            topologySyncSeq.incrementAndGet()
                            clearRememberedOverlayIp(prevAccId)
                            clearNativeVpnState()
                            _devices.value = emptyList()
                            _filteredDevices.value = null
                            _baseDeviceOwners.value = emptyList()
                            _baseDeviceFacets.value = null
                            _services.value = emptyList()
                            _exitNodes.value = emptyList()
                            _gpuFleet.value = emptyList()
                            resetAccountScopedState(
                                clearAllQuickDrop = nextAccId.isNullOrBlank(),
                                keepAccountId = nextAccId,
                            )
                            _engineStatus.update { it.copy(selfOverlayIp = null) }
                        }
                        AccountDispatchGate.FailedMutationReconciliationAction.UNVERIFIED_PRESERVE_QUEUE -> {
                            clearNativeVpnState()
                            if (rpcRes is RpcResult.Ok) {
                                unfilteredDevicesGen.incrementAndGet()
                                filteredDevicesGen.incrementAndGet()
                                selectionRequestSeq.incrementAndGet()
                                topologySyncSeq.incrementAndGet()
                                _devices.value = emptyList()
                                _services.value = emptyList()
                                _exitNodes.value = emptyList()
                                _gpuFleet.value = emptyList()
                                _engineStatus.update { it.copy(selfOverlayIp = null) }
                            }
                            clearUnverifiedAccountScopedCaches()
                        }
                        AccountDispatchGate.FailedMutationReconciliationAction.NO_ACCOUNT_CHANGE -> Unit
                    }
                    rpcRes
                } finally {
                    accountDispatchGate.endTransition()
                }
            }
            if (res is RpcResult.Ok) {
                return@withContext RpcResult.Ok(Unit)
            }
            refreshClipboardConfig()
            refreshQuickDropConfig()
            retryPendingQuickDropWorkerIfNeeded("sign_out_failed_restore")
            return@withContext res as RpcResult.Err
        }
    }

    // -------------------------------------------------------------------------
    // Invite RPCs
    // -------------------------------------------------------------------------

    suspend fun previewInvite(serverUrl: String, code: String): RpcResult<InvitePreview> {
        val cleanUrl = serverUrl.trim().trimEnd('/')
        val cleanCode = code.trim().uppercase()
        val params = JSONObject().apply {
            put("server_url", cleanUrl)
            put("code", cleanCode)
        }
        return when (val res = invokeRpcRaw("invite.preview", params)) {
            is RpcResult.Err -> res
            is RpcResult.Ok -> {
                val obj = res.value as? JSONObject ?: JSONObject()
                val perms = obj.optStringList("permissions").ifEmpty { obj.optStringList("features") }
                RpcResult.Ok(
                    InvitePreview(
                        code = cleanCode,
                        serverUrl = cleanUrl,
                        inviterName = obj.optNullableString("inviter") ?: obj.optNullableString("inviter_name"),
                        orgName = obj.optNullableString("org")
                            ?: obj.optNullableString("org_name")
                            ?: obj.optNullableString("tenant_name"),
                        targetDeviceName = obj.optNullableString("device_name") ?: obj.optNullableString("target_device"),
                        expiresAt = obj.optNullableString("expires_at"),
                        permissions = perms,
                        valid = obj.optBoolean("valid", true),
                        message = obj.optNullableString("message"),
                    ),
                )
            }
        }
    }

    suspend fun redeemInvite(
        serverUrl: String,
        code: String,
        deviceName: String,
    ): RpcResult<Unit> = accountTransitionMutex.withLock {
        withContext(NonCancellable) {
            val prevAccId = if (accountDispatchGate.hasVerifiedAccount()) {
                accountDispatchGate.lastVerifiedAccountId()
            } else {
                _activeAccount.value?.id
            }
            val params = JSONObject().apply {
                put("server_url", serverUrl.trim().trimEnd('/'))
                put("code", code.trim().uppercase())
                put("device_name", deviceName.trim().ifBlank { defaultDeviceName })
            }
            val res = run {
                beginAccountTransition()
                try {
                    val rpcRes = invokeRpcRawAccountMutation("invite.redeem", params)
                    refreshAuthAndInvite()
                    val nextAccId = _activeAccount.value?.id
                    when (accountDispatchGate.classifyFailedMutationReconciliation(prevAccId, nextAccId)) {
                        AccountDispatchGate.FailedMutationReconciliationAction.CONFIRMED_ACCOUNT_CHANGE_CLEAR_QUEUE -> {
                            clearNativeVpnState()
                            resetAccountScopedState(
                                clearAllQuickDrop = nextAccId.isNullOrBlank(),
                                keepAccountId = nextAccId,
                            )
                        }
                        AccountDispatchGate.FailedMutationReconciliationAction.UNVERIFIED_PRESERVE_QUEUE -> {
                            clearNativeVpnState()
                            clearUnverifiedAccountScopedCaches()
                        }
                        AccountDispatchGate.FailedMutationReconciliationAction.NO_ACCOUNT_CHANGE -> Unit
                    }
                    rpcRes
                } finally {
                    accountDispatchGate.endTransition()
                }
            }
            if (res is RpcResult.Ok) {
                if (_activeAccount.value?.let { !it.isInviteOnly } == true) {
                    syncVpnTopology()
                    refreshSubscriptions()
                    refreshGameBoost()
                }
                refreshFleet()
                refreshClipboardConfig()
                refreshQuickDropConfig()
                return@withContext RpcResult.Ok(Unit)
            }
            refreshClipboardConfig()
            refreshQuickDropConfig()
            retryPendingQuickDropWorkerIfNeeded("redeem_invite_failed_restore")
            return@withContext res as RpcResult.Err
        }
    }

    suspend fun leaveInvite(inviteId: String): RpcResult<Unit> = accountTransitionMutex.withLock {
        withContext(NonCancellable) {
            val prevAccId = if (accountDispatchGate.hasVerifiedAccount()) {
                accountDispatchGate.lastVerifiedAccountId()
            } else {
                _activeAccount.value?.id
            }
            val params = JSONObject().put("invite_id", inviteId)
            val res = run {
                beginAccountTransition()
                try {
                    val rpcRes = invokeRpcRawAccountMutation("invite.leave", params)
                    refreshAuthAndInvite()
                    val nextAccId = _activeAccount.value?.id
                    when (accountDispatchGate.classifyFailedMutationReconciliation(prevAccId, nextAccId)) {
                        AccountDispatchGate.FailedMutationReconciliationAction.CONFIRMED_ACCOUNT_CHANGE_CLEAR_QUEUE -> {
                            clearNativeVpnState()
                            resetAccountScopedState(
                                clearAllQuickDrop = nextAccId.isNullOrBlank(),
                                keepAccountId = nextAccId,
                            )
                        }
                        AccountDispatchGate.FailedMutationReconciliationAction.UNVERIFIED_PRESERVE_QUEUE -> {
                            clearNativeVpnState()
                            clearUnverifiedAccountScopedCaches()
                        }
                        AccountDispatchGate.FailedMutationReconciliationAction.NO_ACCOUNT_CHANGE -> Unit
                    }
                    rpcRes
                } finally {
                    accountDispatchGate.endTransition()
                }
            }
            if (res is RpcResult.Ok) {
                if (_activeAccount.value?.let { !it.isInviteOnly } == true) {
                    syncVpnTopology()
                    refreshSubscriptions()
                    refreshGameBoost()
                }
                refreshFleet()
                refreshClipboardConfig()
                refreshQuickDropConfig()
                return@withContext RpcResult.Ok(Unit)
            }
            refreshClipboardConfig()
            refreshQuickDropConfig()
            retryPendingQuickDropWorkerIfNeeded("leave_invite_failed_restore")
            return@withContext res as RpcResult.Err
        }
    }

    // -------------------------------------------------------------------------
    // Fleet: Devices, Services, Exit Nodes, GPU Telemetry
    // -------------------------------------------------------------------------

    private data class ParsedDevicesEnvelope(
        val devices: List<FleetDevice>,
        val owners: List<DeviceOwnerFacet>,
        val facets: DeviceListFacets?,
    )

    private fun parseDevicesEnvelope(value: Any): ParsedDevicesEnvelope {
        val selfAgentId = _activeAccount.value?.agentId
        val arr = extractArray(value, "devices", "agents", "items")
        val list = buildList {
            for (i in 0 until arr.length()) {
                val o = arr.optJSONObject(i) ?: continue
                val agentId = o.optString("agent_id", o.optString("id", o.optString("node_id")))
                val overlayNodeId = o.optNullableString("overlay_node_id")
                val online = when {
                    o.has("online") -> o.optBoolean("online", false)
                    o.has("is_online") -> o.optBoolean("is_online", false)
                    else -> o.optString("status") == "online" || o.optString("presence") == "online"
                }
                val presence = o.optNullableString("presence")?.lowercase()
                    ?: if (online) "online" else "offline"
                val conn = o.optNullableString("connection_type")
                    ?: if (!online) "offline" else if (o.optBoolean("direct", false)) "direct" else "derp"
                val vpnRole = o.optNullableString("vpn_role")?.lowercase()
                val isExit = o.optBoolean("is_exit_node", o.optBoolean("exit_node_approved", false)) ||
                    vpnRole == "exit" || vpnRole == "both"
                val isSelf = o.optBoolean("is_self", false) ||
                    (!selfAgentId.isNullOrBlank() && (
                        agentId.equals(selfAgentId, ignoreCase = true) ||
                            overlayNodeId?.equals(selfAgentId, ignoreCase = true) == true
                        ))
                val isInvited = o.optBoolean("is_invited", false) ||
                    (o.has("invite") && !o.isNull("invite"))
                val osStr = o.optString("os", o.optString("os_kind", "linux"))
                val caps = o.optStringList("capabilities")
                val isGpuServer = o.optBoolean("gpu_server", false) ||
                    (o.has("gpu_inventory") && !o.isNull("gpu_inventory"))
                val devClass = DeviceClass.infer(
                    rawClass = o.optNullableString("device_class") ?: o.optNullableString("class"),
                    os = osStr,
                    gpuServer = isGpuServer,
                    vpnRole = vpnRole,
                    capabilities = caps,
                )
                add(
                    FleetDevice(
                        agentId = agentId,
                        name = o.optNullableString("display_name")
                            ?: o.optString("name", o.optString("hostname", "Device")),
                        os = osStr,
                        online = online,
                        overlayIp = o.optNullableString("overlay_ip") ?: o.optNullableString("ip"),
                        rttMs = if (o.has("rtt_ms") && !o.isNull("rtt_ms")) o.optInt("rtt_ms") else null,
                        connectionType = conn,
                        isExitNode = isExit,
                        isSelf = isSelf,
                        capabilities = caps,
                        presence = presence,
                        isInvited = isInvited,
                        ephemeral = o.optBoolean("ephemeral", false),
                        vpnRole = vpnRole,
                        isRelay = o.optBoolean("is_relay", false),
                        gpuServer = isGpuServer,
                        ownerUserId = o.optNullableString("owner_user_id"),
                        ownerEmail = o.optNullableString("owner_email"),
                        ownerDisplayName = o.optNullableString("owner_display_name"),
                        ownerUsername = o.optNullableString("owner_username"),
                        tenantName = o.optNullableString("tenant_name"),
                        version = o.optNullableString("version"),
                        tags = o.optStringList("tags"),
                        deviceClass = devClass,
                        macAddress = o.optNullableString("mac_address") ?: o.optNullableString("mac"),
                        shareGrantId = o.optNullableString("share_grant_id"),
                    ),
                )
            }
        }
        val rootObj = value as? JSONObject
        val ownersArr = rootObj?.optJSONArray("owners")
        val owners = buildList {
            if (ownersArr != null) {
                for (i in 0 until ownersArr.length()) {
                    ownersArr.optJSONObject(i)?.let { obj ->
                        DeviceOwnerFacet.fromJson(obj)?.let { add(it) }
                    }
                }
            }
        }
        val facets = DeviceListFacets.fromJson(rootObj?.optJSONObject("facets"))
        return ParsedDevicesEnvelope(devices = list, owners = owners, facets = facets)
    }

    fun clearDeviceFilters() {
        filteredDevicesGen.incrementAndGet()
        _filteredDevices.value = null
    }

    suspend fun refreshDevices(
        filter: DeviceFilterState = DeviceFilterState(),
        searchQuery: String = "",
    ) {
        val expectedAccountId = _activeAccount.value?.id
        val trimmedQuery = searchQuery.trim()
        val isUnfiltered = filter.isEmpty && trimmedQuery.isEmpty()

        val myUnfilteredGen: Long
        val myFilteredGen: Long
        if (isUnfiltered) {
            myUnfilteredGen = unfilteredDevicesGen.incrementAndGet()
            myFilteredGen = filteredDevicesGen.get()
        } else {
            myUnfilteredGen = unfilteredDevicesGen.get()
            myFilteredGen = filteredDevicesGen.incrementAndGet()
        }

        activeDeviceQueries.incrementAndGet()
        _isRefreshingDevices.value = true
        try {
            when (val devRes = invokeRpcRaw("fleet.devices", filter.toRpcParams(trimmedQuery))) {
                is RpcResult.Ok -> {
                    if (_activeAccount.value?.id != expectedAccountId) return
                    val parsed = parseDevicesEnvelope(devRes.value)
                    if (isUnfiltered) {
                        if (unfilteredDevicesGen.get() != myUnfilteredGen) return
                        _devices.value = parsed.devices
                        if (filteredDevicesGen.get() == myFilteredGen) {
                            _filteredDevices.value = null
                        }
                        _baseDeviceFacets.value = parsed.facets ?: DeviceListFacets.computeLocally(parsed.devices)
                        _baseDeviceOwners.value = if (parsed.owners.isNotEmpty()) {
                            parsed.owners
                        } else {
                            parsed.devices
                                .filter { !it.ownerUserId.isNullOrBlank() }
                                .groupBy { it.ownerUserId!! }
                                .map { (uid, list) ->
                                    val first = list.first()
                                    DeviceOwnerFacet(
                                        userId = uid,
                                        email = first.ownerEmail,
                                        displayName = first.ownerDisplayName,
                                        username = first.ownerUsername,
                                        count = list.size,
                                    )
                                }
                                .sortedByDescending { it.count }
                        }
                        parsed.devices.firstOrNull { it.isSelf && !it.overlayIp.isNullOrBlank() }?.overlayIp?.let { ip ->
                            rememberSelfOverlayIp(ip)
                        }
                    } else {
                        if (filteredDevicesGen.get() != myFilteredGen) return
                        // Preserve unfiltered `_baseDeviceFacets` and `_baseDeviceOwners` untouched so
                        // All / Online / Offline / Owned / Invited chip counts never collapse while filtering.
                        _filteredDevices.value = parsed.devices.filter { filter.matches(it, trimmedQuery) }
                    }
                }
                is RpcResult.Err -> {
                    if (_activeAccount.value?.id == expectedAccountId && !isUnfiltered && filteredDevicesGen.get() == myFilteredGen) {
                        _filteredDevices.value = _devices.value.filter { filter.matches(it, trimmedQuery) }
                    }
                }
            }
        } finally {
            if (activeDeviceQueries.decrementAndGet() <= 0) {
                activeDeviceQueries.set(0)
                _isRefreshingDevices.value = false
            }
        }
    }

    suspend fun refreshFleet() {
        refreshDevices()

        when (val svcRes = invokeRpcRaw("fleet.services")) {
            is RpcResult.Ok -> {
                val arr = extractArray(svcRes.value, "services", "items")
                val list = buildList {
                    for (i in 0 until arr.length()) {
                        val o = arr.optJSONObject(i) ?: continue
                        val fqdn = o.optNullableString("fqdn")
                        val rawUrl = o.optNullableString("url")
                            ?: fqdn?.let { "http://$it" }
                            ?: o.optNullableString("vip")?.let { "http://$it:${o.optInt("port", 80)}" }
                            ?: ""
                        add(
                            ExposedService(
                                id = o.optString("id", o.optString("name", "svc-$i")),
                                name = o.optString("name", "Service"),
                                url = rawUrl,
                                targetDevice = o.optString("device_name", o.optString("agent_name", o.optString("agent_id", ""))),
                                protocol = o.optString("protocol", "http"),
                                port = o.optInt("port", 80),
                                online = o.optBoolean("online", true),
                            ),
                        )
                    }
                }
                _services.value = list
            }
            is RpcResult.Err -> Unit
        }

        when (val exitRes = invokeRpcRaw("fleet.exit_nodes")) {
            is RpcResult.Ok -> {
                val arr = extractArray(exitRes.value, "exit_nodes", "nodes", "items")
                val list = buildList {
                    for (i in 0 until arr.length()) {
                        val o = arr.optJSONObject(i) ?: continue
                        add(
                            ExitNodeCandidate(
                                nodeId = o.optString("node_id", o.optString("agent_id", o.optString("id"))),
                                name = o.optString("name", "Exit Node"),
                                overlayIp = o.optString("overlay_ip", ""),
                                online = o.optBoolean("online", true),
                                rttMs = if (o.has("rtt_ms") && !o.isNull("rtt_ms")) o.optInt("rtt_ms") else null,
                            ),
                        )
                    }
                }
                _exitNodes.value = list
            }
            is RpcResult.Err -> Unit
        }

        when (val gpuRes = invokeRpcRaw("fleet.gpu")) {
            is RpcResult.Ok -> {
                val arr = extractArray(gpuRes.value, "gpus", "nodes", "items")
                val list = buildList {
                    for (i in 0 until arr.length()) {
                        val o = arr.optJSONObject(i) ?: continue
                        add(
                            GpuDeviceInfo(
                                deviceName = o.optString("device_name", o.optString("agent_name", "GPU Node")),
                                agentId = o.optString("agent_id", ""),
                                gpuName = o.optString("gpu_name", o.optString("model", "GPU")),
                                utilizationPct = o.optInt("utilization_pct", o.optInt("util_pct", 0)),
                                memoryUsedMb = o.optLong("memory_used_mb", o.optLong("vram_used_mb", 0L)),
                                memoryTotalMb = o.optLong("memory_total_mb", o.optLong("vram_total_mb", 0L)),
                                temperatureC = if (o.has("temperature_c") && !o.isNull("temperature_c")) o.optInt("temperature_c") else null,
                            ),
                        )
                    }
                }
                _gpuFleet.value = list
            }
            is RpcResult.Err -> Unit
        }
    }

    // -------------------------------------------------------------------------
    // VPN, Proxies, Subscriptions & Rules RPCs
    // -------------------------------------------------------------------------

    suspend fun refreshVpnStatus() {
        when (val res = invokeRpcRaw("vpn.status")) {
            is RpcResult.Ok -> {
                val obj = res.value as? JSONObject ?: return
                val next = EngineStatus.fromJson(obj)
                if (!next.selfOverlayIp.isNullOrBlank()) {
                    rememberSelfOverlayIp(next.selfOverlayIp)
                }
                val resolvedPath = resolveActiveSmartPath(
                    statusPath = next.activePath,
                    cachedActivePath = _activeSmartPath.value,
                    selectedPaths = _selectedPaths.value,
                    topology = _vpnTopology.value,
                    nativeGroups = _nativeTemplateGroups.value,
                    statusActiveRaw = next.activeExitOrProxy,
                )
                if (resolvedPath != null) {
                    _activeSmartPath.value = resolvedPath
                }
                _engineStatus.value = next.copy(activePath = resolvedPath ?: next.activePath)
            }
            is RpcResult.Err -> Unit
        }
    }

    suspend fun updateVpnConfig(transform: (VpnConfig) -> VpnConfig): RpcResult<Unit> {
        val prevConfig = _preferences.value.vpnConfig
        val nextConfig = transform(prevConfig)
        updatePreferences { it.copy(vpnConfig = nextConfig) }
        _engineStatus.update {
            it.copy(
                routeMode = nextConfig.routeMode,
                activeExitOrProxy = nextConfig.activeOutbound ?: nextConfig.activeGroup,
            )
        }
        // Zero-retention VPN-OFF: when VPN is inactive, persist preferences to disk/UI only
        // without compiling native VpnEngine state in RAM (compiled lazily on vpnStartFd).
        if (!vpnActive.get()) {
            return RpcResult.Ok(Unit)
        }
        // Narrow route-mode switch when only routeMode changed (preserves external sub & Fake-IP!).
        val onlyRouteModeChanged = prevConfig.copy(routeMode = nextConfig.routeMode) == nextConfig
        val res = if (onlyRouteModeChanged) {
            invokeRpcRaw("vpn.set_route_mode", JSONObject().put("route_mode", nextConfig.routeMode.wire))
        } else {
            invokeRpcRaw("vpn.update_config", nextConfig.toJsonObject())
        }
        return when (res) {
            is RpcResult.Ok -> RpcResult.Ok(Unit)
            is RpcResult.Err -> res
        }
    }

    /**
     * Local-only instant hot-switch via `vpn.select_group_member`:
     * Updates the policy group member in-place inside `VpnEngine`, bumps `route_generation`,
     * and invalidates stale proxy flows WITHOUT resetting `FakeIpPool` or hitting the server.
     *
     * Pass `activateGroup = true` when switching the top-level active policy group (e.g. from
     * the Home quick-picker in Global mode) so `VpnEngine` atomically updates `active_group`,
     * `RuleEngine`, and Split-DNS state.
     */
    suspend fun selectGroupMemberLocal(
        group: String,
        member: String,
        activateGroup: Boolean = false,
    ): RpcResult<SelectedPathSummary?> {
        val cleanGroup = group.trim()
        val cleanMember = member.trim()
        if (cleanGroup.isEmpty() || cleanMember.isEmpty()) {
            return RpcResult.Err("Both group and member must be non-empty")
        }
        val seq = selectionRequestSeq.incrementAndGet()
        val expectedAccountId = _activeAccount.value?.id
        val params = JSONObject().apply {
            put("group", cleanGroup)
            put("member", cleanMember)
            put("activate_group", activateGroup)
        }
        return when (val res = invokeRpcRaw("vpn.select_group_member", params)) {
            is RpcResult.Err -> res
            is RpcResult.Ok -> {
                val obj = res.value as? JSONObject
                if (obj != null && obj.has("ok") && !obj.optBoolean("ok", true)) {
                    val err = obj.optNullableString("error") ?: "Group member selection rejected"
                    return RpcResult.Err(err)
                }
                if (selectionRequestSeq.get() != seq || _activeAccount.value?.id != expectedAccountId) {
                    return RpcResult.Ok(null)
                }
                val effectiveGroup = obj?.optNullableString("group") ?: cleanGroup
                val effectiveMember = obj?.optNullableString("member") ?: cleanMember
                val activePath = SelectedPathSummary.fromJson(obj?.optJSONObject("active_path"))
                val updatesTopLevel = activateGroup || _preferences.value.vpnConfig.activeGroup == effectiveGroup

                if (updatesTopLevel) {
                    updatePreferences { prefs ->
                        prefs.copy(
                            vpnConfig = prefs.vpnConfig.copy(
                                activeGroup = effectiveGroup,
                                activeOutbound = if (effectiveGroup == "🚀 节点选择" && prefs.subscriptions.isEmpty()) {
                                    null
                                } else {
                                    effectiveMember
                                },
                            ),
                        )
                    }
                }
                val groupUpdater: (List<ProxyGroup>) -> List<ProxyGroup> = { groups ->
                    groups.map { g ->
                        if (g.name == effectiveGroup) g.copy(activeNode = effectiveMember) else g
                    }
                }
                _proxyGroups.update(groupUpdater)
                _nativeTemplateGroups.update(groupUpdater)
                if (activePath != null) {
                    _activeSmartPath.value = activePath
                }
                _engineStatus.update { st ->
                    st.copy(
                        activeExitOrProxy = if (updatesTopLevel) effectiveMember else st.activeExitOrProxy,
                        activePath = activePath ?: st.activePath,
                    )
                }
                appendLog("INFO", "VPN", "Hot-switched '$effectiveGroup' -> '$effectiveMember' (activate=$activateGroup, zero-reset)")
                RpcResult.Ok(activePath)
            }
        }
    }

    suspend fun importSubscription(name: String, url: String?, content: String): RpcResult<Int> {
        val cleanName = name.trim().ifBlank { "Subscription" }
        val params = JSONObject().apply {
            put("name", cleanName)
            if (!url.isNullOrBlank()) put("url", url.trim())
            if (content.isNotBlank()) {
                put("input", content)
            }
        }
        return when (val res = invokeRpcRaw("vpn.import_subscription", params)) {
            is RpcResult.Err -> res
            is RpcResult.Ok -> {
                val obj = res.value as? JSONObject
                val proxiesArr = obj?.optJSONArray("proxies") ?: obj?.optJSONArray("outbounds")
                val count = obj?.optInt("node_count", obj.optInt("proxies_count", proxiesArr?.length() ?: 0)) ?: 0
                val compiledJson = obj?.optNullableString("compiled_profile_json")
                    ?: obj?.optNullableString("compiled_json")
                    ?: obj?.toString()
                val item = SubscriptionItem(
                    id = UUID.randomUUID().toString(),
                    name = cleanName,
                    url = url?.trim()?.ifBlank { null },
                    nodeCount = count,
                    updatedAtMs = System.currentTimeMillis(),
                )
                updatePreferences { prefs ->
                    val existing = prefs.subscriptions.filterNot { it.name == cleanName }
                    val updatedConfig = if (compiledJson != null) {
                        prefs.vpnConfig.copy(compiledProfileJson = compiledJson)
                    } else {
                        prefs.vpnConfig
                    }
                    prefs.copy(
                        subscriptions = listOf(item) + existing,
                        vpnConfig = updatedConfig,
                    )
                }
                if (compiledJson != null && vpnActive.get()) {
                    invokeRpcRaw("vpn.update_config", _preferences.value.vpnConfig.toJsonObject())
                    refreshProxies()
                }
                RpcResult.Ok(count)
            }
        }
    }

    val hasActiveExternalSubscription: Boolean
        get() {
            val prefs = _preferences.value
            return prefs.subscriptions.isNotEmpty() || !prefs.vpnConfig.compiledProfileJson.isNullOrBlank()
        }

    fun removeSubscription(id: String) {
        var clearedProfile = false
        updatePreferences { prefs ->
            val remaining = prefs.subscriptions.filterNot { it.id == id }
            if (remaining.isEmpty() && !prefs.vpnConfig.compiledProfileJson.isNullOrBlank()) {
                clearedProfile = true
                prefs.copy(
                    subscriptions = remaining,
                    vpnConfig = prefs.vpnConfig.copy(compiledProfileJson = null),
                )
            } else {
                prefs.copy(subscriptions = remaining)
            }
        }
        if (clearedProfile && vpnActive.get()) {
            scope.launch {
                invokeRpcRaw("vpn.update_config", _preferences.value.vpnConfig.toJsonObject())
                refreshProxies()
            }
        }
    }

    suspend fun refreshProxies() {
        when (val res = invokeRpcRaw("vpn.list_proxies")) {
            is RpcResult.Ok -> {
                val rootObj = res.value as? JSONObject
                val proxiesObj = rootObj?.optJSONObject("proxies")
                val arr = when {
                    proxiesObj != null -> extractArray(proxiesObj, "groups", "policy_groups", "proxies")
                    else -> extractArray(res.value, "groups", "policy_groups", "proxies")
                }
                val parsed = parseProxyGroupsArray(arr)
                _proxyGroups.value = parsed

                val pathsArr = proxiesObj?.optJSONArray("selected_paths")
                    ?: rootObj?.optJSONArray("selected_paths")
                if (pathsArr != null) {
                    val paths = parseSelectedPathsArray(pathsArr)
                    if (paths.isNotEmpty()) {
                        _selectedPaths.value = paths
                    }
                }

                val exitsArr = rootObj?.optJSONArray("approved_exit_nodes")
                if (exitsArr != null && exitsArr.length() > 0) {
                    val exits = buildList {
                        for (i in 0 until exitsArr.length()) {
                            val o = exitsArr.optJSONObject(i) ?: continue
                            add(
                                ExitNodeCandidate(
                                    nodeId = o.optString("node_id", o.optString("agent_id", o.optString("id"))),
                                    name = o.optString("name", "Exit Node"),
                                    overlayIp = o.optString("overlay_ip", ""),
                                    online = o.optBoolean("online", true),
                                    rttMs = if (o.has("rtt_ms") && !o.isNull("rtt_ms")) o.optInt("rtt_ms") else null,
                                ),
                            )
                        }
                    }
                    _exitNodes.value = exits
                }
            }
            is RpcResult.Err -> Unit
        }
    }

    // -------------------------------------------------------------------------
    // Zero-Subscription Native Smart Mesh VPN & Remote Router Gateway RPCs
    // -------------------------------------------------------------------------

    private fun clearNativeVpnState() {
        _vpnTopology.value = null
        _nativeTemplateGroups.value = emptyList()
        _selectedPaths.value = emptyList()
        _activeSmartPath.value = null
    }

    suspend fun syncVpnTopology(
        applyNativeProfile: Boolean = !hasActiveExternalSubscription,
    ): RpcResult<VpnSmartTopology> {
        val acc = _activeAccount.value
        if (acc == null || acc.isInviteOnly) {
            clearNativeVpnState()
            return RpcResult.Err("Sign in with a personal account to sync Smart Mesh VPN")
        }
        val syncSeq = topologySyncSeq.incrementAndGet()
        val expectedAccountId = acc.id
        // Let Rust's authoritative `vpn_active` + `vpn_lifecycle_epoch` under `native_apply_lock`
        // decide at commit time whether to compile into `VpnEngine` (P1-20), so OFF->ON transitions
        // mid-fetch still apply immediately and ON->OFF transitions never reinstall stopped state!
        val wantNativeApply = applyNativeProfile && !hasActiveExternalSubscription
        _isSyncingTopology.value = true
        return try {
            val params = JSONObject()
                .put("apply_native_profile", wantNativeApply)
                .put("only_if_vpn_active", true)
            when (val res = invokeRpcRaw("vpn.sync_topology", params)) {
                is RpcResult.Err -> res
                is RpcResult.Ok -> {
                    val root = res.value as? JSONObject
                        ?: return RpcResult.Err("Invalid vpn.sync_topology response")
                    val topoObj = root.optJSONObject("topology") ?: root
                    val topo = VpnSmartTopology.fromJson(topoObj, root.optJSONObject("profile"))
                    if (_activeAccount.value?.id != expectedAccountId || topologySyncSeq.get() != syncSeq) {
                        return RpcResult.Ok(_vpnTopology.value ?: topo)
                    }
                    val currentRev = _vpnTopology.value?.profile?.revision ?: 0L
                    if (topo.profile.revision > 0L && topo.profile.revision < currentRev) {
                        return RpcResult.Ok(_vpnTopology.value ?: topo)
                    }
                    _vpnTopology.value = topo
                    val appliedNative = root.optBoolean("applied_native_profile", false)
                    if (appliedNative && !hasActiveExternalSubscription) {
                        applyCompiledNativeResponse(root)
                    }
                    appendLog(
                        "INFO",
                        "SmartVPN",
                        "Synced topology (exits=${topo.exits.size}, regions=${topo.regions.size}, gateways=${topo.manageableGateways.size}, preset=${topo.profile.templatePreset.wire}, applyNative=$appliedNative)",
                    )
                    RpcResult.Ok(topo)
                }
            }
        } finally {
            if (topologySyncSeq.get() == syncSeq) {
                _isSyncingTopology.value = false
            }
        }
    }

    suspend fun selectTemplateGroup(
        group: String,
        member: String,
        activateGroup: Boolean = (group == "🚀 节点选择"),
    ): RpcResult<Unit> {
        val seq = selectionRequestSeq.incrementAndGet()
        val expectedAccountId = _activeAccount.value?.id
        val params = JSONObject().apply {
            put("group", group)
            put("member", member)
            put("activate_group", activateGroup)
        }
        return when (val res = invokeRpcRaw("vpn.select_template_group", params)) {
            is RpcResult.Err -> res
            is RpcResult.Ok -> {
                if (selectionRequestSeq.get() != seq || _activeAccount.value?.id != expectedAccountId) {
                    return RpcResult.Ok(Unit)
                }
                // Fence any in-flight older topology sync so it cannot clobber this committed selection.
                topologySyncSeq.incrementAndGet()
                val root = res.value as? JSONObject
                if (root != null) {
                    val savedProfileObj = root.optJSONObject("profile")
                    if (savedProfileObj != null) {
                        val savedProfile = VpnUserProfile.fromJson(savedProfileObj)
                        _vpnTopology.update { it?.copy(profile = savedProfile) }
                    } else {
                        _vpnTopology.update { topo ->
                            topo?.copy(
                                profile = topo.profile.copy(
                                    groupSelections = topo.profile.groupSelections + (group to member),
                                ),
                            )
                        }
                    }
                    applyCompiledNativeResponse(root)
                }
                if (activateGroup || group == "🚀 节点选择") {
                    // Clear any stale or raw internal outbound tag in local prefs so Overview
                    // always stays in sync with the active native Smart Mesh selection.
                    updatePreferences { p ->
                        p.copy(
                            vpnConfig = p.vpnConfig.copy(
                                activeGroup = group,
                                activeOutbound = null,
                            ),
                        )
                    }
                }
                refreshVpnStatus()
                RpcResult.Ok(Unit)
            }
        }
    }

    suspend fun setTemplatePreset(preset: TemplatePreset): RpcResult<Unit> {
        val params = JSONObject().apply {
            put("preset", preset.wire)
            put("apply_native_profile", !hasActiveExternalSubscription)
            put("only_if_vpn_active", true)
        }
        return when (val res = invokeRpcRaw("vpn.set_template_preset", params)) {
            is RpcResult.Err -> res
            is RpcResult.Ok -> {
                val root = res.value as? JSONObject
                if (root != null) {
                    applyCompiledNativeResponse(root)
                    val savedProfileObj = root.optJSONObject("profile")
                    if (savedProfileObj != null) {
                        val savedProfile = VpnUserProfile.fromJson(savedProfileObj)
                        _vpnTopology.update { it?.copy(profile = savedProfile) }
                    } else {
                        _vpnTopology.update { topo ->
                            topo?.copy(profile = topo.profile.copy(templatePreset = preset))
                        }
                    }
                }
                RpcResult.Ok(Unit)
            }
        }
    }

    suspend fun getGatewayStatus(agentId: String): RpcResult<VpnGatewayStatus> {
        val params = JSONObject().put("agent_id", agentId)
        return when (val res = invokeRpcRaw("vpn.gateway_get", params)) {
            is RpcResult.Err -> res
            is RpcResult.Ok -> {
                val obj = res.value as? JSONObject
                    ?: return RpcResult.Err("Invalid vpn.gateway_get response")
                RpcResult.Ok(VpnGatewayStatus.fromJson(obj))
            }
        }
    }

    suspend fun updateGatewayConfig(config: VpnGatewayStatus): RpcResult<VpnGatewayStatus> {
        return when (val res = invokeRpcRaw("vpn.gateway_update", config.toUpdateParamsJson())) {
            is RpcResult.Err -> res
            is RpcResult.Ok -> {
                val obj = res.value as? JSONObject
                    ?: return RpcResult.Err("Invalid vpn.gateway_update response")
                val updated = VpnGatewayStatus.fromJson(obj)
                _vpnTopology.update { topo ->
                    topo?.copy(
                        manageableGateways = topo.manageableGateways.map { gw ->
                            if (gw.agentId == updated.agentId) {
                                gw.copy(
                                    online = updated.online,
                                    enabled = updated.enabled,
                                    gatewayMode = updated.gatewayMode,
                                    desiredRev = updated.desiredRev,
                                    appliedRev = updated.appliedRev,
                                    applyState = updated.applyState,
                                )
                            } else {
                                gw
                            }
                        },
                    )
                }
                RpcResult.Ok(updated)
            }
        }
    }

    suspend fun probeGateway(
        agentId: String,
        groupOrExits: List<String> = emptyList(),
        timeoutMs: Int = 5000,
    ): RpcResult<GatewayProbeResult> {
        val params = JSONObject().apply {
            put("agent_id", agentId)
            put("group_or_exits", JSONArray(groupOrExits))
            put("timeout_ms", timeoutMs)
        }
        return when (val res = invokeRpcRaw("vpn.gateway_probe", params)) {
            is RpcResult.Err -> res
            is RpcResult.Ok -> {
                val obj = res.value as? JSONObject
                    ?: return RpcResult.Err("Invalid vpn.gateway_probe response")
                RpcResult.Ok(GatewayProbeResult.fromJson(obj))
            }
        }
    }

    private fun applyCompiledNativeResponse(root: JSONObject) {
        val proxiesObj = root.optJSONObject("proxies")
        val groupsArr = root.optJSONArray("groups")
            ?: proxiesObj?.optJSONArray("groups")
            ?: JSONArray()
        val parsedGroups = parseProxyGroupsArray(groupsArr)
        if (parsedGroups.isNotEmpty()) {
            _nativeTemplateGroups.value = parsedGroups
            _proxyGroups.value = parsedGroups
        }
        val paths = parseSelectedPathsArray(
            root.optJSONArray("selected_paths") ?: proxiesObj?.optJSONArray("selected_paths"),
        )
        _selectedPaths.value = paths
        val activeDisplay = root.optNullableString("active_exit_or_proxy")
        val activePath = resolveActiveSmartPath(
            statusPath = SelectedPathSummary.fromJson(root.optJSONObject("active_path")),
            cachedActivePath = _activeSmartPath.value,
            selectedPaths = paths,
            topology = _vpnTopology.value,
            nativeGroups = if (parsedGroups.isNotEmpty()) parsedGroups else _nativeTemplateGroups.value,
            statusActiveRaw = activeDisplay,
        )
        _activeSmartPath.value = activePath
        _engineStatus.update { st ->
            st.copy(
                activePath = activePath ?: st.activePath,
                activeExitOrProxy = activeDisplay?.takeUnless { isRawSmartCandidateTag(it) } ?: st.activeExitOrProxy,
            )
        }
    }

    private fun parseProxyGroupsArray(arr: JSONArray): List<ProxyGroup> = buildList {
        for (i in 0 until arr.length()) {
            val g = arr.optJSONObject(i) ?: continue
            val nodesArr = g.optJSONArray("members")
                ?: g.optJSONArray("nodes")
                ?: g.optJSONArray("proxies")
                ?: JSONArray()
            val nodes = buildList {
                for (j in 0 until nodesArr.length()) {
                    val item = nodesArr.opt(j)
                    when (item) {
                        is JSONObject -> {
                            val err = item.optNullableString("error")
                            add(
                                ProxyNode(
                                    name = item.optString("name", "Node $j"),
                                    protocol = item.optString("protocol", item.optString("type", "proxy")),
                                    server = item.optNullableString("server"),
                                    rttMs = if (item.has("rtt_ms") && !item.isNull("rtt_ms")) item.optInt("rtt_ms") else null,
                                    alive = item.optBoolean("alive", err == null),
                                    isExitNode = item.optBoolean("is_exit_node", false),
                                ),
                            )
                        }
                        is String -> add(
                            ProxyNode(name = item, protocol = "proxy", server = null, rttMs = null),
                        )
                    }
                }
            }
            add(
                ProxyGroup(
                    name = g.optString("name", "Proxy"),
                    type = g.optString("type", "select"),
                    activeNode = g.optNullableString("selected")
                        ?: g.optNullableString("active")
                        ?: g.optNullableString("now"),
                    nodes = nodes,
                ),
            )
        }
    }

    private fun parseSelectedPathsArray(arr: JSONArray?): List<SelectedPathSummary> {
        if (arr == null) return emptyList()
        return buildList {
            for (i in 0 until arr.length()) {
                SelectedPathSummary.fromJson(arr.optJSONObject(i))?.let { add(it) }
            }
        }
    }

    suspend fun probeGroup(groupName: String): RpcResult<Map<String, Int?>> {
        val params = JSONObject().put("group_name", groupName)
        return when (val res = invokeRpcRaw("vpn.probe_group", params)) {
            is RpcResult.Err -> res
            is RpcResult.Ok -> {
                val map = mutableMapOf<String, Int?>()
                when (val v = res.value) {
                    is JSONObject -> {
                        val latenciesArr = v.optJSONArray("latencies")
                        if (latenciesArr != null) {
                            for (i in 0 until latenciesArr.length()) {
                                val o = latenciesArr.optJSONObject(i) ?: continue
                                val n = o.optString("name", o.optString("outbound"))
                                if (n.isNotEmpty()) {
                                    map[n] = if (o.isNull("rtt_ms")) null else o.optInt("rtt_ms", -1).takeIf { it >= 0 }
                                }
                            }
                        } else {
                            val resultsObj = v.optJSONObject("latencies") ?: v.optJSONObject("results") ?: v
                            val keys = resultsObj.keys()
                            while (keys.hasNext()) {
                                val k = keys.next()
                                if (k == "group_name") continue
                                map[k] = if (resultsObj.isNull(k)) null else resultsObj.optInt(k, -1).takeIf { it >= 0 }
                            }
                        }
                    }
                    is JSONArray -> {
                        for (i in 0 until v.length()) {
                            val o = v.optJSONObject(i) ?: continue
                            val name = o.optString("name")
                            if (name.isNotEmpty()) {
                                map[name] = if (o.isNull("rtt_ms")) null else o.optInt("rtt_ms", -1).takeIf { it >= 0 }
                            }
                        }
                    }
                }
                if (map.isNotEmpty()) {
                    val updater: (List<ProxyGroup>) -> List<ProxyGroup> = { groups ->
                        groups.map { g ->
                            if (g.name == groupName) {
                                g.copy(nodes = g.nodes.map { n ->
                                    if (map.containsKey(n.name)) {
                                        val rtt = map[n.name]
                                        n.copy(rttMs = rtt, alive = rtt != null)
                                    } else {
                                        n
                                    }
                                })
                            } else {
                                g
                            }
                        }
                    }
                    _proxyGroups.update(updater)
                    _nativeTemplateGroups.update(updater)
                    if (groupName == "🚀 节点选择") {
                        val topo = _vpnTopology.value
                        if (topo != null) {
                            val rttByExitId = hashMapOf<String, Int?>()
                            for (exit in topo.exits) {
                                val matchedKey = listOf(exit.displayName, exit.name, exit.nodeId)
                                    .firstOrNull { map.containsKey(it) }
                                if (matchedKey != null) {
                                    rttByExitId[exit.nodeId] = map[matchedKey]
                                }
                            }
                            if (rttByExitId.isNotEmpty()) {
                                _selectedPaths.update { list ->
                                    list.map { p ->
                                        if (rttByExitId.containsKey(p.exitId)) {
                                            p.copy(rttMs = rttByExitId[p.exitId])
                                        } else {
                                            p
                                        }
                                    }
                                }
                                _activeSmartPath.update { cur ->
                                    if (cur != null && rttByExitId.containsKey(cur.exitId)) {
                                        cur.copy(rttMs = rttByExitId[cur.exitId])
                                    } else {
                                        cur
                                    }
                                }
                            }
                        }
                    }
                } else {
                    refreshProxies()
                }
                RpcResult.Ok(map)
            }
        }
    }

    // -------------------------------------------------------------------------
    // SSH & SFTP RPCs
    // -------------------------------------------------------------------------

    suspend fun sshConnect(agentId: String, cols: Int, rows: Int): RpcResult<String> {
        val params = JSONObject().apply {
            put("agent_id", agentId)
            put("cols", cols.coerceAtLeast(20))
            put("rows", rows.coerceAtLeast(8))
        }
        return when (val res = invokeRpcRaw("ssh.connect", params)) {
            is RpcResult.Err -> res
            is RpcResult.Ok -> {
                val sessionId = when (val v = res.value) {
                    is JSONObject -> v.optString("session_id", v.optString("id"))
                    is String -> v
                    else -> ""
                }
                if (sessionId.isBlank()) {
                    RpcResult.Err("SSH connect returned empty session_id")
                } else {
                    appendLog("INFO", "SSH", "Connected session $sessionId -> $agentId")
                    RpcResult.Ok(sessionId)
                }
            }
        }
    }

    suspend fun sftpUpload(
        agentId: String,
        peerName: String,
        localPath: String,
        remoteName: String,
        sizeBytes: Long,
    ): RpcResult<Unit> {
        val recordId = UUID.randomUUID().toString()
        val initial = TransferRecord(
            id = recordId,
            direction = TransferDirection.UPLOAD,
            fileName = remoteName,
            peerAgentId = agentId,
            peerName = peerName,
            sizeBytes = sizeBytes,
            localPath = localPath,
            remotePath = remoteName,
            state = TransferState.IN_PROGRESS,
        )
        _transfers.update { listOf(initial) + it.take(99) }

        val params = JSONObject().apply {
            put("agent_id", agentId)
            put("local_path", localPath)
            put("remote_name", remoteName)
        }
        return when (val res = invokeRpcRaw("sftp.upload", params)) {
            is RpcResult.Ok -> {
                _transfers.update { list ->
                    list.map { if (it.id == recordId) it.copy(state = TransferState.COMPLETED) else it }
                }
                appendLog("INFO", "SFTP", "Uploaded $remoteName to $peerName")
                RpcResult.Ok(Unit)
            }
            is RpcResult.Err -> {
                _transfers.update { list ->
                    list.map { if (it.id == recordId) it.copy(state = TransferState.FAILED, error = res.message) else it }
                }
                res
            }
        }
    }

    suspend fun sftpListDir(agentId: String, path: String): RpcResult<List<RemoteFileEntry>> {
        val params = JSONObject().apply {
            put("agent_id", agentId)
            put("path", path)
        }
        return when (val res = invokeRpcRaw("sftp.list_dir", params)) {
            is RpcResult.Err -> res
            is RpcResult.Ok -> {
                val arr = extractArray(res.value, "entries", "files", "items")
                val entries = buildList {
                    for (i in 0 until arr.length()) {
                        val o = arr.optJSONObject(i) ?: continue
                        val name = o.optString("name")
                        if (name.isBlank() || name == "." || name == "..") continue
                        val fullPath = o.optNullableString("path") ?: if (path.endsWith("/")) "$path$name" else "$path/$name"
                        val kind = o.optString("kind", o.optString("type", ""))
                        val isDir = o.optBoolean("is_dir", kind == "dir" || kind == "directory")
                        val modMs = when {
                            o.has("modified_ms") && !o.isNull("modified_ms") -> o.optLong("modified_ms")
                            o.has("mtime") && !o.isNull("mtime") -> o.optLong("mtime") * 1000L
                            else -> null
                        }
                        add(
                            RemoteFileEntry(
                                name = name,
                                path = fullPath,
                                isDir = isDir,
                                sizeBytes = o.optLong("size", o.optLong("size_bytes", 0L)),
                                modifiedMs = modMs,
                            ),
                        )
                    }
                }.sortedWith(compareByDescending<RemoteFileEntry> { it.isDir }.thenBy { it.name.lowercase() })
                RpcResult.Ok(entries)
            }
        }
    }

    suspend fun sftpDownload(
        agentId: String,
        peerName: String,
        remotePath: String,
        fileName: String,
        localPath: String,
        sizeBytes: Long,
    ): RpcResult<String> {
        val recordId = UUID.randomUUID().toString()
        val initial = TransferRecord(
            id = recordId,
            direction = TransferDirection.DOWNLOAD,
            fileName = fileName,
            peerAgentId = agentId,
            peerName = peerName,
            sizeBytes = sizeBytes,
            localPath = localPath,
            remotePath = remotePath,
            state = TransferState.IN_PROGRESS,
        )
        _transfers.update { listOf(initial) + it.take(99) }

        val params = JSONObject().apply {
            put("agent_id", agentId)
            put("remote_path", remotePath)
            put("local_path", localPath)
        }
        return when (val res = invokeRpcRaw("sftp.download", params)) {
            is RpcResult.Ok -> {
                _transfers.update { list ->
                    list.map { if (it.id == recordId) it.copy(state = TransferState.COMPLETED) else it }
                }
                appendLog("INFO", "SFTP", "Downloaded $fileName from $peerName")
                RpcResult.Ok(localPath)
            }
            is RpcResult.Err -> {
                _transfers.update { list ->
                    list.map { if (it.id == recordId) it.copy(state = TransferState.FAILED, error = res.message) else it }
                }
                res
            }
        }
    }

    // -------------------------------------------------------------------------
    // Remote Host & View-Only Viewer RPCs
    // -------------------------------------------------------------------------

    suspend fun startRemoteHost(widthPx: Int, heightPx: Int, allowInput: Boolean): RpcResult<Unit> {
        val params = JSONObject().apply {
            put("width_px", widthPx)
            put("height_px", heightPx)
            put("allow_input", allowInput)
        }
        return when (val res = invokeRpcRaw("rc.start_host", params)) {
            is RpcResult.Ok -> {
                hostFramesSentCount.set(0L)
                lastHostFramesPublishMs.set(0L)
                _remoteHostState.value = RemoteHostState(
                    active = true,
                    allowInput = allowInput,
                    widthPx = widthPx,
                    heightPx = heightPx,
                    startedAtMs = System.currentTimeMillis(),
                )
                emitLocalHostInputCancel("host_started")
                appendLog("INFO", "RemoteHost", "Started (${widthPx}x${heightPx}, allowInput=$allowInput)")
                RpcResult.Ok(Unit)
            }
            is RpcResult.Err -> {
                _remoteHostState.update { it.copy(active = false, lastError = res.message) }
                res
            }
        }
    }

    suspend fun stopRemoteHost(): RpcResult<Unit> = withContext(NonCancellable) {
        val res = invokeRpcRaw("rc.stop_host")
        hostFramesSentCount.set(0L)
        lastHostFramesPublishMs.set(0L)
        _remoteHostState.value = RemoteHostState(active = false)
        emitLocalHostInputCancel("host_stopped")
        disconnectIdleOverlayIfUnused()
        appendLog("INFO", "RemoteHost", "Stopped")
        when (res) {
            is RpcResult.Ok -> RpcResult.Ok(Unit)
            is RpcResult.Err -> res
        }
    }

    fun stopRemoteHostAsync() {
        scope.launch(NonCancellable) {
            stopRemoteHost()
        }
    }

    suspend fun startRemoteViewer(
        targetAgentId: String,
        targetName: String,
        audioEnabled: Boolean,
        shareGrantId: String? = null,
        ownerToken: Long = allocateViewerOwnerToken(),
    ): RpcResult<String> {
        return viewerLifecycleMutex.withLock {
            if (latestViewerOwnerToken.get() != ownerToken || stoppedViewerTokens.contains(ownerToken)) {
                return@withLock RpcResult.Err("Viewer start superseded")
            }
            _remoteViewerState.value = RemoteViewerState(
                active = true,
                sessionId = null,
                targetAgentId = targetAgentId,
                targetName = targetName,
                shareGrantId = shareGrantId,
                phase = "connecting",
                audioEnabled = audioEnabled,
            )
            val params = MeshHarborRpcPayloads.buildStartViewerParams(
                targetAgentId = targetAgentId,
                audioEnabled = audioEnabled,
                shareGrantId = shareGrantId,
            )
            when (val res = invokeRpcRaw("rc.start_viewer", params)) {
                is RpcResult.Ok -> {
                    val obj = res.value as? JSONObject
                    val sessionId = obj?.optNullableString("session_id").orEmpty()
                    if (latestViewerOwnerToken.get() != ownerToken || stoppedViewerTokens.contains(ownerToken)) {
                        // Disposed/superseded while `rc.start_viewer` was in-flight -> stop only THIS session immediately!
                        val stopRes = invokeRpcRaw("rc.stop_viewer", MeshHarborRpcPayloads.buildStopViewerParams(sessionId.ifBlank { null }))
                        val stopResp = if (stopRes is RpcResult.Ok) StopViewerResponse.fromJson(stopRes.value as? JSONObject) else null
                        if (stopResp?.isSessionMismatch != true && latestViewerOwnerToken.get() == ownerToken) {
                            activeViewerSessionId.set(null)
                            activeViewerSessionOwnerToken.set(0L)
                            _remoteViewerState.value = RemoteViewerState(active = false, phase = "idle")
                            disconnectIdleOverlayIfUnused()
                        }
                        return@withLock RpcResult.Err("Viewer cancelled during startup")
                    }
                    activeViewerSessionId.set(sessionId.ifBlank { null })
                    activeViewerSessionOwnerToken.set(ownerToken)
                    _remoteViewerState.update {
                        it.copy(
                            sessionId = sessionId.ifBlank { null },
                            phase = "connected",
                            lastError = null,
                        )
                    }
                    appendLog(
                        "INFO",
                        "RemoteViewer",
                        "Started viewing $targetName (session=${sessionId.ifBlank { "none" }}, audio=$audioEnabled, shareGrant=${shareGrantId ?: "none"})",
                    )
                    RpcResult.Ok(sessionId)
                }
                is RpcResult.Err -> {
                    if (latestViewerOwnerToken.get() == ownerToken) {
                        activeViewerSessionId.set(null)
                        activeViewerSessionOwnerToken.set(0L)
                        _remoteViewerState.update { it.copy(active = false, phase = "error", lastError = res.message) }
                    }
                    res
                }
            }
        }
    }

    fun launchRemoteViewerStart(
        ownerToken: Long,
        targetAgentId: String,
        targetName: String,
        audioEnabled: Boolean,
        shareGrantId: String? = null,
        onSessionStarted: (String) -> Unit = {},
    ) {
        scope.launch {
            val res = startRemoteViewer(
                targetAgentId = targetAgentId,
                targetName = targetName,
                audioEnabled = audioEnabled,
                shareGrantId = shareGrantId,
                ownerToken = ownerToken,
            )
            if (res is RpcResult.Ok && res.value.isNotBlank()) {
                onSessionStarted(res.value)
            }
        }
    }

    // -------------------------------------------------------------------------
    // MeshHarbor 8.0.0 Typed RPC Wrappers (phase3_mobile_rpc_contract.md)
    // -------------------------------------------------------------------------

    // 1. VPN 1-Account-1-Subscription & Independent Game Boost

    suspend fun refreshSubscriptions(): RpcResult<VpnSubscriptionsView> {
        return when (val res = invokeRpcRaw("vpn.subscriptions_list")) {
            is RpcResult.Err -> res
            is RpcResult.Ok -> {
                val view = VpnSubscriptionsView.fromJson(res.value as? JSONObject)
                _subscriptionsView.value = view
                RpcResult.Ok(view)
            }
        }
    }

    suspend fun syncSubscriptions(profileId: String? = null): RpcResult<VpnSubscriptionsView> {
        val officialServerId = _subscriptionsView.value.autoProfile?.serverSubscriptionId
        val params = JSONObject().apply {
            profileId?.trim()?.takeIf { it.isNotEmpty() }?.let {
                put("profile_id", normalizeSubscriptionProfileId(it, officialServerSubscriptionId = officialServerId))
            }
        }
        return when (val res = invokeRpcRaw("vpn.subscriptions_sync", params)) {
            is RpcResult.Err -> res
            is RpcResult.Ok -> {
                val view = VpnSubscriptionsView.fromJson(res.value as? JSONObject)
                _subscriptionsView.value = view
                refreshProxies()
                RpcResult.Ok(view)
            }
        }
    }

    suspend fun selectSubscription(profileId: String): RpcResult<VpnSubscriptionsView> {
        val officialServerId = _subscriptionsView.value.autoProfile?.serverSubscriptionId
        val canonicalId = normalizeSubscriptionProfileId(profileId, officialServerSubscriptionId = officialServerId)
        val params = JSONObject().put("profile_id", canonicalId)
        return when (val res = invokeRpcRaw("vpn.subscriptions_select", params)) {
            is RpcResult.Err -> res
            is RpcResult.Ok -> {
                val view = VpnSubscriptionsView.fromJson(res.value as? JSONObject)
                _subscriptionsView.value = view
                refreshProxies()
                refreshVpnStatus()
                RpcResult.Ok(view)
            }
        }
    }

    suspend fun upsertCustomSubscription(
        id: String? = null,
        name: String,
        url: String,
        enabled: Boolean = true,
        updateIntervalHours: Int = 24,
    ): RpcResult<VpnSubscriptionsView> {
        val params = MeshHarborRpcPayloads.buildSubscriptionsUpsertParams(
            id = id,
            name = name,
            url = url,
            enabled = enabled,
            updateIntervalHours = updateIntervalHours,
        )
        return when (val res = invokeRpcRaw("vpn.subscriptions_upsert", params)) {
            is RpcResult.Err -> res
            is RpcResult.Ok -> {
                val view = VpnSubscriptionsView.fromJson(res.value as? JSONObject)
                _subscriptionsView.value = view
                refreshProxies()
                RpcResult.Ok(view)
            }
        }
    }

    suspend fun removeCustomSubscription(profileId: String): RpcResult<VpnSubscriptionsView> {
        val params = JSONObject().put("profile_id", profileId)
        return when (val res = invokeRpcRaw("vpn.subscriptions_remove", params)) {
            is RpcResult.Err -> res
            is RpcResult.Ok -> {
                val view = VpnSubscriptionsView.fromJson(res.value as? JSONObject)
                _subscriptionsView.value = view
                refreshProxies()
                RpcResult.Ok(view)
            }
        }
    }

    suspend fun refreshGameBoost(): RpcResult<GameBoostConfig> {
        return when (val res = invokeRpcRaw("vpn.game_boost_get")) {
            is RpcResult.Err -> res
            is RpcResult.Ok -> {
                val cfg = GameBoostConfig.fromJson(res.value as? JSONObject)
                _gameBoostConfig.value = cfg
                RpcResult.Ok(cfg)
            }
        }
    }

    suspend fun setGameBoost(config: GameBoostConfig): RpcResult<GameBoostConfig> {
        return when (val res = invokeRpcRaw("vpn.game_boost_set", config.toSetParams())) {
            is RpcResult.Err -> res
            is RpcResult.Ok -> {
                val updated = GameBoostConfig.fromJson(res.value as? JSONObject)
                _gameBoostConfig.value = updated
                appendLog(
                    "INFO",
                    "GameBoost",
                    "Updated enabled=${updated.enabled} entry=${updated.primaryEntryId ?: updated.entryMode} exit=${updated.exitNodeId ?: updated.exitRegion ?: "auto"}",
                )
                RpcResult.Ok(updated)
            }
        }
    }

    // 2. Standalone Sharing & Temporary Invitations (M3)

    private fun currentTenantId(): String? = _activeAccount.value?.tenantId?.takeIf { it.isNotBlank() }

    suspend fun refreshShares(tenantId: String? = currentTenantId()): RpcResult<SharesListView> {
        val params = JSONObject().apply {
            tenantId?.takeIf { it.isNotBlank() }?.let { put("tenant_id", it) }
        }
        return when (val res = invokeRpcRaw("shares.list", params)) {
            is RpcResult.Err -> res
            is RpcResult.Ok -> {
                val view = SharesListView.fromJson(res.value as? JSONObject)
                _sharesList.value = view
                RpcResult.Ok(view)
            }
        }
    }

    suspend fun createShare(
        agentId: String,
        targetEmail: String,
        permissions: SharePermissions,
        expiresAtMs: Long? = null,
        tenantId: String? = currentTenantId(),
        sshAccount: String? = null,
    ): RpcResult<DeviceShareGrant> {
        val params = MeshHarborRpcPayloads.buildShareCreateParams(
            tenantId = tenantId,
            agentId = agentId,
            targetEmail = targetEmail,
            permissions = permissions,
            expiresAtMs = expiresAtMs,
            sshAccount = sshAccount,
        )
        return when (val res = invokeRpcRaw("shares.create", params)) {
            is RpcResult.Err -> res
            is RpcResult.Ok -> {
                val obj = res.value as? JSONObject ?: JSONObject()
                val grant = DeviceShareGrant.fromJson(obj.optJSONObject("share") ?: obj)
                refreshShares(tenantId)
                RpcResult.Ok(grant)
            }
        }
    }

    suspend fun revokeShare(shareId: String, tenantId: String? = currentTenantId()): RpcResult<Unit> {
        val params = JSONObject().apply {
            tenantId?.takeIf { it.isNotBlank() }?.let { put("tenant_id", it) }
            put("share_id", shareId)
        }
        return when (val res = invokeRpcRaw("shares.revoke", params)) {
            is RpcResult.Err -> res
            is RpcResult.Ok -> {
                refreshShares(tenantId)
                RpcResult.Ok(Unit)
            }
        }
    }

    suspend fun refreshTemporaryInvites(tenantId: String? = currentTenantId()): RpcResult<List<TemporaryInviteRecord>> {
        val params = JSONObject().apply {
            tenantId?.takeIf { it.isNotBlank() }?.let { put("tenant_id", it) }
        }
        return when (val res = invokeRpcRaw("shares.invites_list", params)) {
            is RpcResult.Err -> res
            is RpcResult.Ok -> {
                val arr = extractArray(res.value, "invites", "items")
                val list = buildList {
                    for (i in 0 until arr.length()) {
                        arr.optJSONObject(i)?.let { add(TemporaryInviteRecord.fromJson(it)) }
                    }
                }
                _temporaryInvites.value = list
                RpcResult.Ok(list)
            }
        }
    }

    suspend fun createTemporaryInvite(
        agentId: String,
        permissions: SharePermissions,
        expiresInSecs: Long,
        tenantId: String? = currentTenantId(),
    ): RpcResult<TemporaryInviteRecord> {
        val params = MeshHarborRpcPayloads.buildInviteCreateParams(
            tenantId = tenantId,
            agentId = agentId,
            permissions = permissions,
            expiresInSecs = expiresInSecs,
        )
        return when (val res = invokeRpcRaw("shares.invites_create", params)) {
            is RpcResult.Err -> res
            is RpcResult.Ok -> {
                val obj = res.value as? JSONObject ?: JSONObject()
                val invite = TemporaryInviteRecord.fromJson(obj.optJSONObject("invite") ?: obj)
                refreshTemporaryInvites(tenantId)
                RpcResult.Ok(invite)
            }
        }
    }

    suspend fun revokeTemporaryInvite(inviteId: String, tenantId: String? = currentTenantId()): RpcResult<Unit> {
        val params = JSONObject().apply {
            tenantId?.takeIf { it.isNotBlank() }?.let { put("tenant_id", it) }
            put("invite_id", inviteId)
        }
        return when (val res = invokeRpcRaw("shares.invites_revoke", params)) {
            is RpcResult.Err -> res
            is RpcResult.Ok -> {
                refreshTemporaryInvites(tenantId)
                RpcResult.Ok(Unit)
            }
        }
    }

    // 3. Quick Drop (M9)

    suspend fun refreshQuickDropConfig(): RpcResult<QuickDropConfig> {
        val startEpoch = currentAccountEpoch()
        val startAccountId = _activeAccount.value?.id.orEmpty()
        if (isAccountTransitionInProgress() || !isAccountIdentityAuthoritative() || startAccountId.isBlank()) {
            return RpcResult.Err("Account transition in progress or signed out")
        }
        return when (val res = invokeRpcRaw("quickdrop.config_get")) {
            is RpcResult.Err -> res
            is RpcResult.Ok -> {
                val cfg = QuickDropConfig.fromJson(
                    res.value as? JSONObject,
                    originAccountId = startAccountId,
                    originAccountEpoch = startEpoch,
                )
                // Fence publication against stale account epochs/identities so old pending_requests
                // never repopulate state after account switch/logout (P1-04, P1-11).
                if (
                    currentAccountEpoch() == startEpoch &&
                    !isAccountTransitionInProgress() &&
                    isAccountIdentityAuthoritative() &&
                    _activeAccount.value?.id == startAccountId
                ) {
                    _quickDropConfig.value = cfg
                }
                RpcResult.Ok(cfg)
            }
        }
    }

    suspend fun updateQuickDropConfig(
        downloadDir: String? = null,
        autoAcceptOwnDevices: Boolean? = null,
        maxFileBytes: Long? = null,
    ): RpcResult<QuickDropConfig> {
        val startEpoch = currentAccountEpoch()
        val startAccountId = _activeAccount.value?.id.orEmpty()
        if (isAccountTransitionInProgress() || !isAccountIdentityAuthoritative() || startAccountId.isBlank()) {
            return RpcResult.Err("Account transition in progress or signed out")
        }
        val params = JSONObject().apply {
            downloadDir?.let { put("download_dir", it) }
            autoAcceptOwnDevices?.let { put("auto_accept_own_devices", it) }
            maxFileBytes?.let { put("max_file_bytes", it) }
        }
        return when (val res = invokeRpcRaw("quickdrop.config_set", params)) {
            is RpcResult.Err -> res
            is RpcResult.Ok -> {
                val cfg = QuickDropConfig.fromJson(
                    res.value as? JSONObject,
                    originAccountId = startAccountId,
                    originAccountEpoch = startEpoch,
                )
                if (
                    currentAccountEpoch() == startEpoch &&
                    !isAccountTransitionInProgress() &&
                    isAccountIdentityAuthoritative() &&
                    _activeAccount.value?.id == startAccountId
                ) {
                    _quickDropConfig.value = cfg
                }
                RpcResult.Ok(cfg)
            }
        }
    }

    suspend fun quickDropSend(
        targetDeviceId: String,
        kind: String,
        text: String? = null,
        filePath: String? = null,
        filename: String? = null,
        inlineContentB64: String? = null,
        sha256: String? = null,
        sizeBytes: Long? = null,
        transferId: String? = null,
        expectedAccountId: String? = null,
        expectedEpoch: Long? = null,
    ): RpcResult<QuickDropTransferStatus> {
        val effectiveEpoch = expectedEpoch ?: currentAccountEpoch()
        val effectiveAccountId = expectedAccountId ?: _activeAccount.value?.id
        if (effectiveAccountId.isNullOrBlank()) {
            return RpcResult.Err("Active account mismatch before quickdrop.send")
        }
        val params = MeshHarborRpcPayloads.buildQuickDropSendParams(
            targetDeviceId = targetDeviceId,
            kind = kind,
            text = text,
            filePath = filePath,
            filename = filename,
            inlineContentB64 = inlineContentB64,
            sha256 = sha256,
            sizeBytes = sizeBytes,
            transferId = transferId,
        )
        return when (
            val res = invokeRpcRawAccountScoped(
                method = "quickdrop.send",
                params = params,
                expectedAccountId = effectiveAccountId,
                expectedEpoch = effectiveEpoch,
            )
        ) {
            is RpcResult.Err -> res
            is RpcResult.Ok -> RpcResult.Ok(QuickDropTransferStatus.fromJson(res.value as? JSONObject))
        }
    }

    /**
     * Resumes chunked upload for a deferred `> 4 MiB` transfer using the exact live Rust
     * dispatcher RPC `quickdrop.resume_chunks` with `{"transfer_id": transferId}` (P1-06).
     * Never falls back to a bogus `quickdrop.send(..., resume=true)` offer.
     */
    suspend fun quickDropResumeChunks(
        transferId: String,
        expectedAccountId: String? = null,
        expectedEpoch: Long? = null,
    ): RpcResult<QuickDropTransferStatus> {
        val effectiveEpoch = expectedEpoch ?: currentAccountEpoch()
        val effectiveAccountId = expectedAccountId ?: _activeAccount.value?.id
        if (effectiveAccountId.isNullOrBlank()) {
            return RpcResult.Err("Active account mismatch before quickdrop.resume_chunks")
        }
        val params = MeshHarborRpcPayloads.buildQuickDropResumeChunksParams(transferId)
        return when (
            val res = invokeRpcRawAccountScoped(
                method = "quickdrop.resume_chunks",
                params = params,
                expectedAccountId = effectiveAccountId,
                expectedEpoch = effectiveEpoch,
                preDispatchGuard = {
                    // Atomically synchronize resume dispatch with live streaming observations
                    // inside `accountDispatchLock.readLock()` before entering native FFI so a
                    // concurrent streaming event arriving right after executor entry guard
                    // can NEVER race a competing `resume_chunks` (P1-R5-02).
                    synchronized(quickDropStreamingObservedTransferIds) {
                        if (quickDropStreamingObservedTransferIds.contains(transferId)) {
                            "no pending chunked transfer: streaming already observed for $transferId"
                        } else {
                            quickDropAcceptedTransferIds.remove(transferId)
                            val protectedIds = quickDropQueueStore.listJobs()
                                .asSequence()
                                .filter { !it.status.isTerminal }
                                .mapNotNull { it.transferId }
                                .toSet()
                            while (quickDropStreamingObservedTransferIds.size >= 4096) {
                                val victim = quickDropStreamingObservedTransferIds.firstOrNull {
                                    it !in protectedIds
                                } ?: break
                                quickDropStreamingObservedTransferIds.remove(victim)
                            }
                            quickDropStreamingObservedTransferIds.add(transferId)
                            null
                        }
                    }
                },
            )
        ) {
            is RpcResult.Ok -> RpcResult.Ok(QuickDropTransferStatus.fromJson(res.value as? JSONObject))
            is RpcResult.Err -> res
        }
    }

    suspend fun quickDropStatus(transferId: String): RpcResult<QuickDropTransferStatus> {
        val params = JSONObject().put("transfer_id", transferId)
        return when (val res = invokeRpcRaw("quickdrop.status", params)) {
            is RpcResult.Err -> res
            is RpcResult.Ok -> RpcResult.Ok(QuickDropTransferStatus.fromJson(res.value as? JSONObject))
        }
    }

    suspend fun quickDropRespond(
        transferId: String,
        accept: Boolean,
        expectedAccountId: String,
        expectedEpoch: Long,
        targetDeviceId: String? = null,
        kind: String? = null,
    ): RpcResult<QuickDropTransferStatus> {
        if (expectedAccountId.isBlank() || expectedEpoch <= 0L) {
            return RpcResult.Err("Missing originating account binding before quickdrop.respond")
        }
        val params = JSONObject().apply {
            put("transfer_id", transferId)
            put("accept", accept)
            targetDeviceId?.takeIf { it.isNotBlank() }?.let { put("target_device_id", it) }
            kind?.takeIf { it.isNotBlank() }?.let { put("kind", it) }
        }
        return when (
            val res = invokeRpcRawAccountScoped(
                method = "quickdrop.respond",
                params = params,
                expectedAccountId = expectedAccountId,
                expectedEpoch = expectedEpoch,
            )
        ) {
            is RpcResult.Err -> res
            is RpcResult.Ok -> {
                val rawObj = res.value as? JSONObject ?: JSONObject()
                val status = QuickDropTransferStatus.fromJson(rawObj)
                if (accept && status.transferId.isNotBlank() && status.isVerifiedIncomingCompletion()) {
                    recordIncomingQuickDropStatus(status, rawObj, expectedEpoch = expectedEpoch)
                }
                refreshQuickDropConfig()
                RpcResult.Ok(status)
            }
        }
    }

    suspend fun quickDropCancel(
        transferId: String,
        targetDeviceId: String? = null,
        kind: String? = null,
    ): RpcResult<QuickDropTransferStatus> {
        val params = JSONObject().apply {
            put("transfer_id", transferId)
            targetDeviceId?.takeIf { it.isNotBlank() }?.let { put("target_device_id", it) }
            kind?.takeIf { it.isNotBlank() }?.let { put("kind", it) }
        }
        return when (val res = invokeRpcRaw("quickdrop.cancel", params)) {
            is RpcResult.Err -> res
            is RpcResult.Ok -> RpcResult.Ok(QuickDropTransferStatus.fromJson(res.value as? JSONObject))
        }
    }

    // 4. Universal Encrypted Clipboard (M15, Single Toggle)

    suspend fun refreshClipboardConfig(): RpcResult<ClipboardSyncConfig> {
        val capturedEpoch = currentAccountEpoch()
        return when (val res = invokeRpcRaw("clipboard.config_get")) {
            is RpcResult.Err -> res
            is RpcResult.Ok -> {
                val cfg = ClipboardSyncConfig.fromJson(res.value as? JSONObject)
                if (
                    currentAccountEpoch() == capturedEpoch &&
                    !isAccountTransitionInProgress() &&
                    isAccountIdentityAuthoritative() &&
                    _activeAccount.value != null
                ) {
                    _clipboardConfig.value = cfg
                }
                RpcResult.Ok(cfg)
            }
        }
    }

    suspend fun setClipboardConfig(
        enabled: Boolean,
        skipConcealed: Boolean = _clipboardConfig.value.skipConcealed,
    ): RpcResult<ClipboardSyncConfig> {
        val capturedEpoch = currentAccountEpoch()
        val next = ClipboardSyncConfig(
            enabled = enabled,
            skipConcealed = skipConcealed,
            maxItemBytes = _clipboardConfig.value.maxItemBytes,
        )
        _clipboardConfig.value = next
        return when (val res = invokeRpcRaw("clipboard.config_set", next.toSetParams())) {
            is RpcResult.Err -> res
            is RpcResult.Ok -> {
                val updated = ClipboardSyncConfig.fromJson(res.value as? JSONObject)
                if (currentAccountEpoch() == capturedEpoch) {
                    _clipboardConfig.value = updated
                }
                RpcResult.Ok(updated)
            }
        }
    }

    suspend fun pushClipboardText(
        text: String,
        concealed: Boolean = false,
        sha256: String? = null,
        expectedEpoch: Long = currentAccountEpoch(),
        expectedAccountId: String? = null,
        replacesSystemClipboard: Boolean = true,
    ): RpcResult<ClipboardPushResult> {
        val effectiveAccountId = expectedAccountId ?: _activeAccount.value?.id
        if (effectiveAccountId.isNullOrBlank()) {
            return RpcResult.Err("Account transition in progress or signed out")
        }
        val digest = sha256?.trim()?.lowercase()?.ifEmpty { null }
            ?: UniversalClipboardManager.sha256Hex(text)
        val params = MeshHarborRpcPayloads.buildClipboardPushParams(
            contentType = "text/plain",
            text = text,
            sha256 = digest,
            concealed = concealed,
        )
        return when (
            val res = invokeRpcRawAccountScoped(
                method = "clipboard.push",
                params = params,
                expectedAccountId = effectiveAccountId,
                expectedEpoch = expectedEpoch,
            )
        ) {
            is RpcResult.Err -> res
            is RpcResult.Ok -> {
                val pushRes = ClipboardPushResult.fromJson(res.value as? JSONObject)
                if (pushRes.ok && !pushRes.skippedConcealed && currentAccountEpoch() == expectedEpoch) {
                    universalClipboard.recordLocalPushed(
                        sha256 = pushRes.sha256 ?: digest,
                        expectedEpoch = expectedEpoch,
                        replacesSystemClipboard = replacesSystemClipboard,
                    )
                }
                RpcResult.Ok(pushRes)
            }
        }
    }

    suspend fun refreshClipboardHistory(limit: Int = 20): RpcResult<List<ClipboardHistoryItem>> {
        val capturedEpoch = currentAccountEpoch()
        val params = JSONObject().put("limit", limit.coerceIn(1, 100))
        return when (val res = invokeRpcRaw("clipboard.history", params)) {
            is RpcResult.Err -> res
            is RpcResult.Ok -> {
                // Reject stale async history responses after account switch, logout, or unverified identity (P1-11).
                if (currentAccountEpoch() != capturedEpoch || _activeAccount.value == null || !isAccountIdentityAuthoritative()) {
                    return RpcResult.Ok(emptyList())
                }
                val cfg = _clipboardConfig.value
                val arr = extractArray(res.value, "items", "history")
                val list = buildList {
                    for (i in 0 until arr.length()) {
                        val item = ClipboardHistoryItem.fromJson(arr.optJSONObject(i)) ?: continue
                        if (item.concealed && cfg.skipConcealed) continue
                        add(item)
                    }
                }
                if (currentAccountEpoch() != capturedEpoch || _activeAccount.value == null || !isAccountIdentityAuthoritative()) {
                    return RpcResult.Ok(emptyList())
                }
                _clipboardHistory.value = list
                RpcResult.Ok(list)
            }
        }
    }

    suspend fun pullLatestClipboard(): RpcResult<ClipboardHistoryItem?> {
        val capturedEpoch = currentAccountEpoch()
        return when (val res = invokeRpcRaw("clipboard.pull_latest")) {
            is RpcResult.Err -> res
            is RpcResult.Ok -> {
                // Reject stale pull response after account switch, logout, or unverified identity (P1-11).
                if (currentAccountEpoch() != capturedEpoch || _activeAccount.value == null || !isAccountIdentityAuthoritative()) {
                    return RpcResult.Ok(null)
                }
                val obj = res.value as? JSONObject
                val item = ClipboardHistoryItem.fromJson(obj?.optJSONObject("item") ?: obj)
                if (item != null && item.concealed && _clipboardConfig.value.skipConcealed) {
                    return RpcResult.Ok(null)
                }
                RpcResult.Ok(item)
            }
        }
    }

    suspend fun clearClipboardHistory(): RpcResult<Unit> {
        return when (val res = invokeRpcRaw("clipboard.clear")) {
            is RpcResult.Err -> res
            is RpcResult.Ok -> {
                _clipboardHistory.value = emptyList()
                universalClipboard.reset()
                RpcResult.Ok(Unit)
            }
        }
    }

    /**
     * Reads Android primary clipboard (MUST be called when an Activity has window focus on API 29+)
     * and pushes text to MeshHarbor if Universal Clipboard is enabled, content changed, and
     * item is NOT marked sensitive (`ClipDescription.EXTRA_IS_SENSITIVE`).
     */
    suspend fun syncLocalClipboardToMesh(
        context: Context,
        forcePush: Boolean = false,
    ): RpcResult<ClipboardPushResult?> {
        val startEpoch = currentAccountEpoch()
        val startAccountId = _activeAccount.value?.id
        if (isAccountTransitionInProgress() || !isAccountIdentityAuthoritative() || startAccountId.isNullOrBlank()) return RpcResult.Ok(null)
        val cfg = _clipboardConfig.value
        if (!cfg.enabled && !forcePush) return RpcResult.Ok(null)
        val cm = context.getSystemService(ClipboardManager::class.java)
            ?: return RpcResult.Ok(null)
        val clip = runCatching { cm.primaryClip }.getOrNull() ?: return RpcResult.Ok(null)
        if (clip.itemCount <= 0) return RpcResult.Ok(null)

        val extras = clip.description?.extras
        val isSensitive = if (extras == null) {
            false
        } else {
            val api33 = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
                extras.getBoolean(ClipDescription.EXTRA_IS_SENSITIVE, false)
            } else {
                false
            }
            api33 || UniversalClipboardManager.hasSensitiveFlag { key -> extras.getBoolean(key, false) }
        }
        val text = runCatching { clip.getItemAt(0)?.coerceToText(context)?.toString() }.getOrNull()
        val decision = universalClipboard.evaluateLocalPush(
            config = cfg,
            text = text,
            isSensitive = isSensitive,
            forcePush = forcePush,
            expectedEpoch = startEpoch,
            fromSystemClipboard = true,
        )
        if (!decision.shouldPush || text == null || decision.sha256 == null) {
            if (decision.skipReason == "sensitive_skipped") {
                appendLog("DEBUG", "Clipboard", "Skipped sensitive Android clipboard item (EXTRA_IS_SENSITIVE)")
            } else if (decision.skipReason == "account_switch_baseline") {
                appendLog("DEBUG", "Clipboard", "Captured/suppressed pre-switch OS clipboard baseline without uploading (P1-12)")
            }
            return RpcResult.Ok(null)
        }
        if (isAccountTransitionInProgress() || !isAccountIdentityAuthoritative() || currentAccountEpoch() != startEpoch) {
            return RpcResult.Ok(null)
        }
        return when (
            val res = pushClipboardText(
                text = text,
                concealed = isSensitive,
                sha256 = decision.sha256,
                expectedEpoch = startEpoch,
                expectedAccountId = startAccountId,
                replacesSystemClipboard = true,
            )
        ) {
            is RpcResult.Ok -> RpcResult.Ok(res.value)
            is RpcResult.Err -> res
        }
    }

    /**
     * Writes an incoming PC -> Android `clipboard_synced` item into Android `ClipboardManager`
     * with strict non-zero `accountEpoch` enforcement and OS-level `EXTRA_IS_SENSITIVE` metadata
     * preservation for allowed concealed items (P1-11, P1-12).
     */
    suspend fun applyRemoteClipboardToAndroid(
        context: Context,
        event: ClipboardSyncEvent,
    ): Boolean {
        if (!event.contentType.startsWith("text/")) return false
        if (isAccountTransitionInProgress() || !isAccountIdentityAuthoritative() || _activeAccount.value == null) return false
        val capturedEpoch = currentAccountEpoch()
        // Strict epoch fencing with ZERO epoch-0 exemption (P1-11).
        if (event.accountEpoch <= 0L || event.accountEpoch != capturedEpoch) return false
        val cfg = _clipboardConfig.value
        val decision = universalClipboard.evaluateRemoteIncoming(
            config = cfg,
            text = event.text,
            providedSha256 = event.sha256,
            concealed = event.concealed,
            eventEpoch = event.accountEpoch,
        )
        if (!decision.shouldApply || event.text == null || decision.sha256 == null) {
            return false
        }
        val applied = withContext(Dispatchers.Main) {
            if (isAccountTransitionInProgress() || currentAccountEpoch() != capturedEpoch) return@withContext false
            runCatching {
                val cm = context.getSystemService(ClipboardManager::class.java) ?: return@runCatching false
                val clip = ClipData.newPlainText("MeshHarbor Clipboard", event.text)
                // Preserve Android OS-level sensitivity metadata for allowed concealed items (P1-12).
                if (event.concealed) {
                    val extras = PersistableBundle().apply {
                        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
                            putBoolean(ClipDescription.EXTRA_IS_SENSITIVE, true)
                        } else {
                            putBoolean(UniversalClipboardManager.LEGACY_EXTRA_IS_SENSITIVE, true)
                        }
                        putBoolean(UniversalClipboardManager.EXTRA_CONCEALED, true)
                    }
                    clip.description.extras = extras
                }
                cm.setPrimaryClip(clip)
                true
            }.getOrDefault(false)
        }
        if (applied && !isAccountTransitionInProgress() && currentAccountEpoch() == capturedEpoch) {
            universalClipboard.recordRemoteApplied(decision.sha256, expectedEpoch = capturedEpoch)
            appendLog(
                "INFO",
                "Clipboard",
                "Applied remote clipboard (${event.text.length} chars, concealed=${event.concealed}, sha=${decision.sha256.take(8)})",
            )
            return true
        }
        return false
    }

    // 5. Wake-on-LAN & Safe Power Control (M16)

    suspend fun wakeDeviceOnLan(
        agentId: String,
        mac: String? = null,
        broadcastIp: String? = null,
        port: Int? = null,
        tenantId: String? = currentTenantId(),
    ): RpcResult<WolWakeResult> {
        if (port != null && !MeshHarborRpcPayloads.isValidWolPort(port)) {
            return RpcResult.Err("WoL UDP port must be 7 or 9, got $port")
        }
        val params = MeshHarborRpcPayloads.buildWolWakeParams(
            tenantId = tenantId,
            agentId = agentId,
            mac = mac,
            broadcastIp = broadcastIp,
            port = port,
        )
        return when (val res = invokeRpcRaw("wol.wake", params)) {
            is RpcResult.Err -> res
            is RpcResult.Ok -> {
                val wakeRes = WolWakeResult.fromJson(res.value as? JSONObject)
                appendLog("INFO", "WoL", "Sent Wake-on-LAN to $agentId (relay=${wakeRes.relayAgentId ?: "auto"})")
                RpcResult.Ok(wakeRes)
            }
        }
    }

    suspend fun controlDevicePower(
        agentId: String,
        action: DevicePowerAction,
        confirm: Boolean,
        tenantId: String? = currentTenantId(),
    ): RpcResult<DevicePowerResult> {
        if (!confirm) {
            return RpcResult.Err("Power action requires explicit confirmation")
        }
        val params = MeshHarborRpcPayloads.buildDevicePowerParams(
            tenantId = tenantId,
            agentId = agentId,
            action = action,
            confirm = true,
        )
        return when (val res = invokeRpcRaw("devices.power", params)) {
            is RpcResult.Err -> res
            is RpcResult.Ok -> {
                val powerRes = DevicePowerResult.fromJson(res.value as? JSONObject)
                appendLog("INFO", "Power", "Executed devices.power(${action.wire}) on $agentId")
                RpcResult.Ok(powerRes)
            }
        }
    }

    suspend fun stopRemoteViewer(
        sessionId: String? = null,
        ownerToken: Long? = null,
    ): RpcResult<Unit> = withContext(NonCancellable) {
        if (ownerToken != null) {
            stoppedViewerTokens.add(ownerToken)
        }
        viewerLifecycleMutex.withLock {
            val currentToken = activeViewerSessionOwnerToken.get()
            val latestToken = latestViewerOwnerToken.get()
            val currentSid = activeViewerSessionId.get()

            // Strict session/owner scoping (P1-16): delayed teardown of Viewer A MUST NEVER
            // stop Viewer B or reset Viewer B's Android state!
            if (ownerToken != null && latestToken != ownerToken && currentToken != ownerToken) {
                appendLog("DEBUG", "RemoteViewer", "Skipping stale stop for ownerToken=$ownerToken (latest=$latestToken)")
                return@withLock RpcResult.Ok(Unit)
            }
            if (!sessionId.isNullOrBlank() && !currentSid.isNullOrBlank() && currentSid != sessionId) {
                appendLog("DEBUG", "RemoteViewer", "Skipping stale stop for session=$sessionId (active=$currentSid)")
                return@withLock RpcResult.Ok(Unit)
            }

            val effectiveSid = sessionId?.takeIf { it.isNotBlank() } ?: currentSid
            val res = invokeRpcRaw("rc.stop_viewer", MeshHarborRpcPayloads.buildStopViewerParams(effectiveSid))
            val stopResp = if (res is RpcResult.Ok) {
                StopViewerResponse.fromJson(res.value as? JSONObject)
            } else {
                null
            }
            // P1-16: Parse `stopped: false` + `reason: "session_mismatch"` from `rc.stop_viewer`
            // and NEVER reset local viewer state when Rust reports a session mismatch!
            if (stopResp?.isSessionMismatch == true) {
                appendLog(
                    "INFO",
                    "RemoteViewer",
                    "Preserving active viewer state: rc.stop_viewer returned session_mismatch (requested=${effectiveSid ?: "any"}, active=${stopResp.activeSessionId ?: "unknown"})",
                )
                return@withLock RpcResult.Ok(Unit)
            }
            val shouldReset = stopResp?.shouldResetLocalViewerState(
                requestedOwnerToken = ownerToken,
                currentOwnerToken = activeViewerSessionOwnerToken.get(),
                latestOwnerToken = latestViewerOwnerToken.get(),
            ) ?: (ownerToken == null || activeViewerSessionOwnerToken.get() == ownerToken || latestViewerOwnerToken.get() == ownerToken)

            if (shouldReset && (ownerToken == null || activeViewerSessionOwnerToken.get() == ownerToken)) {
                activeViewerSessionId.set(null)
                activeViewerSessionOwnerToken.set(0L)
            }
            if (shouldReset && (ownerToken == null || latestViewerOwnerToken.get() == ownerToken)) {
                _remoteViewerState.value = RemoteViewerState(active = false, phase = "idle")
                disconnectIdleOverlayIfUnused()
            }
            appendLog("INFO", "RemoteViewer", "Stopped (session=${effectiveSid ?: "any"}, stopped=${stopResp?.stopped ?: true})")
            when (res) {
                is RpcResult.Ok -> RpcResult.Ok(Unit)
                is RpcResult.Err -> res
            }
        }
    }

    fun stopRemoteViewerAsync(
        sessionId: String? = null,
        ownerToken: Long? = null,
    ) {
        if (ownerToken != null) {
            stoppedViewerTokens.add(ownerToken)
        }
        scope.launch(NonCancellable) {
            stopRemoteViewer(sessionId = sessionId, ownerToken = ownerToken)
        }
    }

    // -------------------------------------------------------------------------
    // Preferences & Diagnostics
    // -------------------------------------------------------------------------

    fun updatePreferences(transform: (AppPreferences) -> AppPreferences) {
        val updated = transform(_preferences.value)
        _preferences.value = updated
        savePreferences(updated)
    }

    fun emitToast(message: String) {
        _toastEvents.tryEmit(message)
    }

    fun appendLog(level: String, tag: String, message: String) {
        val entry = DiagnosticLogEntry(
            timestampMs = System.currentTimeMillis(),
            level = level,
            tag = tag,
            message = message,
        )
        _logs.update { current ->
            if (current.size >= MAX_LOG_ENTRIES) {
                current.drop(current.size - MAX_LOG_ENTRIES + 1) + entry
            } else {
                current + entry
            }
        }
    }

    fun clearLogs() {
        _logs.value = emptyList()
    }

    fun buildDiagnosticsSummary(): String {
        val st = _engineStatus.value
        val acc = _activeAccount.value
        val prefs = _preferences.value
        return buildString {
            appendLine("=== MeshHarbor Android Diagnostics ===")
            appendLine("Device: ${Build.MANUFACTURER} ${Build.MODEL} (Android ${Build.VERSION.RELEASE} / API ${Build.VERSION.SDK_INT})")
            appendLine("ABIs: ${Build.SUPPORTED_ABIS.joinToString()}")
            appendLine("Native Core Loaded: ${_nativeAvailable.value} (${_nativeLoadError.value ?: "ok"})")
            appendLine("Account: ${acc?.email ?: acc?.label ?: "Not signed in"} | Server: ${acc?.serverUrl ?: prefs.defaultServerUrl}")
            appendLine("Agent ID: ${acc?.agentId ?: "none"} | Overlay IP: ${st.selfOverlayIp ?: "none"}")
            appendLine("VPN: connected=${st.connected} phase=${st.phase} mode=${st.routeMode.wire} exit=${st.activeExitOrProxy ?: "none"}")
            appendLine("Traffic: tx=${formatBytes(st.txBytes)} rx=${formatBytes(st.rxBytes)} flows=tcp:${st.activeTcpFlows}/udp:${st.activeUdpFlows}")
            appendLine("Mesh Peers Online: ${st.meshPeersOnline} | DERP: ${st.derpConnected}")
            appendLine("Per-App VPN: mode=${prefs.perAppMode.wire} count=${prefs.perAppPackages.size}")
            appendLine("Accessibility Enabled: ${_accessibilityEnabled.value} | Remote Host Active: ${_remoteHostState.value.active}")
            appendLine("--- Recent Logs ---")
            _logs.value.takeLast(40).forEach { log ->
                appendLine("[${log.level}/${log.tag}] ${log.message}")
            }
        }
    }

    fun setAppInForeground(foreground: Boolean) {
        _appInForeground.value = foreground
        if (foreground) {
            retryPendingQuickDropWorkerIfNeeded("app_foreground")
        }
    }

    private fun shouldDisconnectIdleOverlay(): Boolean =
        !vpnActive.get() &&
            !_remoteHostState.value.active &&
            !_remoteViewerState.value.active &&
            sshListeners.isEmpty()

    private suspend fun disconnectIdleOverlayIfUnused() {
        if (nativeHandle.get() == 0L || !shouldDisconnectIdleOverlay()) return
        invokeRpcRaw("overlay.disconnect")
    }

    private fun registerProcessLifecycleObserver() {
        if (!lifecycleObserverRegistered.compareAndSet(false, true)) return
        val register = {
            runCatching {
                val lifecycle = ProcessLifecycleOwner.get().lifecycle
                _appInForeground.value = lifecycle.currentState.isAtLeast(Lifecycle.State.STARTED)
                lifecycle.addObserver(object : DefaultLifecycleObserver {
                    override fun onStart(owner: LifecycleOwner) {
                        _appInForeground.value = true
                        retryPendingQuickDropWorkerIfNeeded("process_foreground")
                    }

                    override fun onStop(owner: LifecycleOwner) {
                        _appInForeground.value = false
                    }
                })
            }
        }
        if (Looper.myLooper() == Looper.getMainLooper()) {
            register()
        } else {
            runCatching { Handler(Looper.getMainLooper()).post { register() } }
        }
    }

    private fun startStatusPolling() {
        scope.launch {
            // Pause 1.5s status polling completely when app is backgrounded or VPN is inactive.
            combine(_appInForeground, _vpnActiveFlow) { fg, active -> fg && active }
                .distinctUntilChanged()
                .collectLatest { shouldPoll ->
                    if (!shouldPoll) return@collectLatest
                    while (isActive && nativeHandle.get() != 0L && vpnActive.get()) {
                        refreshVpnStatus()
                        delay(1500L)
                    }
                }
        }
    }

    private fun extractArray(value: Any, vararg keys: String): JSONArray = when (value) {
        is JSONArray -> value
        is JSONObject -> {
            var found: JSONArray? = null
            for (k in keys) {
                val arr = value.optJSONArray(k)
                if (arr != null) {
                    found = arr
                    break
                }
            }
            found ?: JSONArray()
        }
        else -> JSONArray()
    }

    private fun loadPreferences(): AppPreferences {
        val raw = prefsStore.getString(KEY_PREFS_JSON, null) ?: return AppPreferences()
        return try {
            val obj = JSONObject(raw)
            val subsArr = obj.optJSONArray("subscriptions") ?: JSONArray()
            val subs = buildList {
                for (i in 0 until subsArr.length()) {
                    subsArr.optJSONObject(i)?.let { add(SubscriptionItem.fromJson(it)) }
                }
            }
            AppPreferences(
                language = AppLanguage.fromWire(obj.optString("language", "zh")),
                themeMode = ThemeMode.fromWire(obj.optString("theme_mode", "system")),
                defaultServerUrl = obj.optString("default_server_url", "https://www.itachi.fans/meshharbor")
                    .ifBlank { "https://www.itachi.fans/meshharbor" },
                perAppMode = PerAppVpnMode.fromWire(obj.optString("per_app_mode", "all")),
                perAppPackages = obj.optStringList("per_app_packages").toSet(),
                vpnConfig = VpnConfig.fromJson(obj.optJSONObject("vpn_config")),
                subscriptions = subs,
            )
        } catch (_: Throwable) {
            AppPreferences()
        }
    }

    private fun savePreferences(prefs: AppPreferences) {
        val obj = JSONObject().apply {
            put("language", prefs.language.wire)
            put("theme_mode", prefs.themeMode.wire)
            put("default_server_url", prefs.defaultServerUrl)
            put("per_app_mode", prefs.perAppMode.wire)
            put("per_app_packages", JSONArray(prefs.perAppPackages.toList()))
            put("vpn_config", prefs.vpnConfig.toJsonObject())
            put("subscriptions", JSONArray().apply {
                prefs.subscriptions.forEach { put(it.toJsonObject()) }
            })
        }
        prefsStore.edit().putString(KEY_PREFS_JSON, obj.toString()).apply()
    }
}
