package fans.itachi.meshharbor.service

import android.app.Activity
import android.app.Notification
import android.app.NotificationManager
import android.app.PendingIntent
import android.app.Service
import android.content.Context
import android.content.Intent
import android.content.pm.ServiceInfo
import android.hardware.display.DisplayManager
import android.hardware.display.VirtualDisplay
import android.media.MediaCodec
import android.media.MediaCodecInfo
import android.media.MediaFormat
import android.media.projection.MediaProjection
import android.media.projection.MediaProjectionManager
import android.os.Build
import android.os.Bundle
import android.os.Handler
import android.os.IBinder
import android.os.Looper
import android.util.DisplayMetrics
import android.view.Display
import android.view.Surface
import android.view.WindowManager
import androidx.core.app.NotificationCompat
import androidx.core.content.ContextCompat
import fans.itachi.meshharbor.MainActivity
import fans.itachi.meshharbor.MeshHarborApplication
import fans.itachi.meshharbor.R
import fans.itachi.meshharbor.core.RpcResult
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.flow.collectLatest
import kotlinx.coroutines.flow.distinctUntilChanged
import kotlinx.coroutines.flow.map
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import java.util.concurrent.atomic.AtomicBoolean
import kotlin.math.max
import kotlin.math.roundToInt

/**
 * Separate Android 16 / API 36 foreground service (`foregroundServiceType="mediaProjection"`).
 *
 * Strictly enforces:
 * - Fresh MediaProjection token per session (never persisted or reused).
 * - `startForeground(..., FOREGROUND_SERVICE_TYPE_MEDIA_PROJECTION)` called BEFORE `getMediaProjection`.
 * - `MediaProjection.Callback` registered BEFORE `createVirtualDisplay`.
 * - Hardware H.264 Constrained Baseline Annex-B encoding with SPS/PPS prepended before every IDR.
 * - Responds to `rc_host_keyframe_requested` via `PARAMETER_KEY_REQUEST_SYNC_FRAME`.
 * - Handles screen rotation cleanly without crashing the pipeline.
 * - Persistent high-visibility notification with one-tap instant Stop.
 */
class RemoteHostService : Service() {

    companion object {
        private const val TAG = "RemoteHostService"
        private const val MAX_LONG_EDGE_PX = 1280
        private const val TARGET_BITRATE = 4_000_000
        private const val TARGET_FPS = 30
        private const val I_FRAME_INTERVAL_SEC = 2
        private const val NOTIF_ID_REMOTE_HOST_ERROR = 1004

        const val ACTION_START = "fans.itachi.meshharbor.rc.HOST_START"
        const val ACTION_STOP = "fans.itachi.meshharbor.rc.HOST_STOP"

        const val EXTRA_RESULT_CODE = "extra_result_code"
        const val EXTRA_RESULT_DATA = "extra_result_data"
        const val EXTRA_ALLOW_INPUT = "extra_allow_input"

        fun start(context: Context, resultCode: Int, resultData: Intent, allowInput: Boolean) {
            val intent = Intent(context, RemoteHostService::class.java).apply {
                action = ACTION_START
                putExtra(EXTRA_RESULT_CODE, resultCode)
                putExtra(EXTRA_RESULT_DATA, resultData)
                putExtra(EXTRA_ALLOW_INPUT, allowInput)
            }
            ContextCompat.startForegroundService(context, intent)
        }

        fun stop(context: Context) {
            val intent = Intent(context, RemoteHostService::class.java).apply {
                action = ACTION_STOP
            }
            context.startService(intent)
        }
    }

    private val core get() = MeshHarborApplication.instance.core
    private val serviceScope = CoroutineScope(SupervisorJob() + Dispatchers.IO)
    private val mainHandler = Handler(Looper.getMainLooper())
    private val encodingActive = AtomicBoolean(false)
    private val viewerConnected = AtomicBoolean(false)
    private val encoderLock = Any()

    private var mediaProjection: MediaProjection? = null
    private var virtualDisplay: VirtualDisplay? = null
    private var mediaCodec: MediaCodec? = null
    private var inputSurface: Surface? = null
    private var drainThread: Thread? = null
    private var startHostJob: Job? = null
    private var viewerStateJob: Job? = null
    private var keyframeJob: Job? = null
    private var displayListener: DisplayManager.DisplayListener? = null

    @Volatile
    private var cachedSpsPps: ByteArray? = null

    @Volatile
    private var currentWidth: Int = 720

    @Volatile
    private var currentHeight: Int = 1280

    @Volatile
    private var currentDpi: Int = DisplayMetrics.DENSITY_XHIGH

    @Volatile
    private var currentAllowInput: Boolean = false

    private val projectionCallback = object : MediaProjection.Callback() {
        override fun onStop() {
            core.appendLog("INFO", TAG, "MediaProjection stopped by user or system")
            stopHostingAndSelf()
        }

        override fun onCapturedContentResize(width: Int, height: Int) {
            if (width > 0 && height > 0) {
                val (scaledW, scaledH) = scaleCaptureSize(width, height)
                if (scaledW != currentWidth || scaledH != currentHeight) {
                    core.appendLog("INFO", TAG, "Captured content resized -> ${scaledW}x${scaledH}")
                    reconfigurePipeline(scaledW, scaledH)
                }
            }
        }
    }

    override fun onBind(intent: Intent?): IBinder? = null

    override fun onCreate() {
        super.onCreate()
        Notifications.ensureChannels(this)
    }

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        when (intent?.action) {
            ACTION_STOP -> {
                stopHostingAndSelf()
                return START_NOT_STICKY
            }
            ACTION_START -> {
                val resultCode = intent.getIntExtra(EXTRA_RESULT_CODE, Activity.RESULT_CANCELED)
                val resultData: Intent? = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
                    intent.getParcelableExtra(EXTRA_RESULT_DATA, Intent::class.java)
                } else {
                    @Suppress("DEPRECATION")
                    intent.getParcelableExtra(EXTRA_RESULT_DATA)
                }
                val requestedAllowInput = intent.getBooleanExtra(EXTRA_ALLOW_INPUT, false)
                val effectiveAllowInput = requestedAllowInput && core.accessibilityEnabled.value
                currentAllowInput = effectiveAllowInput

                // MUST enter foreground with MEDIA_PROJECTION type BEFORE calling getMediaProjection.
                enterForeground(effectiveAllowInput)

                if (resultCode != Activity.RESULT_OK || resultData == null) {
                    core.appendLog("ERROR", TAG, "Missing valid MediaProjection consent token")
                    stopHostingAndSelf()
                    return START_NOT_STICKY
                }

                startHosting(resultCode, resultData, effectiveAllowInput)
                return START_NOT_STICKY
            }
            else -> {
                stopSelf()
                return START_NOT_STICKY
            }
        }
    }

    override fun onDestroy() {
        tearDownHosting()
        serviceScope.cancel()
        super.onDestroy()
    }

    private fun enterForeground(allowInput: Boolean) {
        val notif = buildNotification(allowInput)
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
            startForeground(
                Notifications.NOTIF_ID_REMOTE_HOST,
                notif,
                ServiceInfo.FOREGROUND_SERVICE_TYPE_MEDIA_PROJECTION,
            )
        } else {
            startForeground(Notifications.NOTIF_ID_REMOTE_HOST, notif)
        }
    }

    private fun startHosting(resultCode: Int, resultData: Intent, allowInput: Boolean) {
        tearDownHosting()

        val (w, h, dpi) = computeDisplayMetrics()
        currentWidth = w
        currentHeight = h
        currentDpi = dpi

        // Validate `rc.start_host` RPC BEFORE starting MediaProjection/VirtualDisplay/MediaCodec
        // so failed sign-in / network / server rejections never spin up hardware capture.
        startHostJob = serviceScope.launch {
            val startRes = core.startRemoteHost(w, h, allowInput)
            if (startRes is RpcResult.Err) {
                core.appendLog("ERROR", TAG, "rc.start_host failed: ${startRes.message}")
                showStartFailureNotification(startRes.message)
                core.emitToast(startRes.message)
                mainHandler.post { stopHostingAndSelf(stopCoreHost = false) }
                return@launch
            }

            val projection = withContext(Dispatchers.Main) {
                val mpm = getSystemService(MediaProjectionManager::class.java)
                if (mpm == null) {
                    core.appendLog("ERROR", TAG, "MediaProjectionManager unavailable")
                    return@withContext null
                }
                try {
                    mpm.getMediaProjection(resultCode, resultData)
                } catch (t: Throwable) {
                    core.appendLog("ERROR", TAG, "getMediaProjection failed: ${t.message}")
                    null
                }
            }

            if (projection == null) {
                val msg = "MediaProjection unavailable"
                core.appendLog("ERROR", TAG, msg)
                showStartFailureNotification(msg)
                mainHandler.post { stopHostingAndSelf(stopCoreHost = true) }
                return@launch
            }

            val vdCreated = synchronized(encoderLock) {
                mediaProjection = projection
                projection.registerCallback(projectionCallback, mainHandler)
                // Create VirtualDisplay initially paused (surface = null): 0 GPU/MediaCodec cost
                // until a viewer actually connects (`rc_host_session_connected`).
                val vd = try {
                    projection.createVirtualDisplay(
                        "MeshHarborRemoteHost",
                        currentWidth,
                        currentHeight,
                        currentDpi,
                        DisplayManager.VIRTUAL_DISPLAY_FLAG_AUTO_MIRROR,
                        null,
                        null,
                        mainHandler,
                    )
                } catch (t: Throwable) {
                    core.appendLog("ERROR", TAG, "createVirtualDisplay failed: ${t.message}")
                    null
                }
                virtualDisplay = vd
                vd != null
            }

            if (!vdCreated) {
                showStartFailureNotification("Failed to initialize virtual display")
                mainHandler.post { stopHostingAndSelf(stopCoreHost = true) }
                return@launch
            }

            registerDisplayRotationListener()
            startKeyframeListener()
            startViewerConnectionObserver()
        }
    }

    private fun startViewerConnectionObserver() {
        viewerStateJob?.cancel()
        viewerStateJob = serviceScope.launch {
            core.remoteHostState
                .map { it.active && it.connectedViewer != null }
                .distinctUntilChanged()
                .collectLatest { connected ->
                    viewerConnected.set(connected)
                    if (connected) {
                        val started = startEncoderAndAttachSurfaceLocked(currentWidth, currentHeight)
                        if (started) {
                            requestSyncFrame()
                        } else {
                            core.appendLog("ERROR", TAG, "Failed to start H.264 encoder when viewer connected")
                        }
                    } else {
                        pauseEncoderAndDetachSurfaceLocked()
                    }
                }
        }
    }

    private fun startEncoderAndAttachSurfaceLocked(width: Int, height: Int): Boolean {
        synchronized(encoderLock) {
            val vd = virtualDisplay ?: return false
            if (mediaCodec != null && encodingActive.get()) {
                return true
            }
            cachedSpsPps = null
            val codec = createConfiguredEncoder(width, height) ?: return false
            val surface = try {
                codec.createInputSurface()
            } catch (t: Throwable) {
                core.appendLog("ERROR", TAG, "createInputSurface failed: ${t.message}")
                runCatching { codec.release() }
                return false
            }

            try {
                codec.start()
                vd.resize(width, height, currentDpi)
                vd.surface = surface
            } catch (t: Throwable) {
                core.appendLog("ERROR", TAG, "Failed to attach encoder surface: ${t.message}")
                runCatching { vd.surface = null }
                runCatching { codec.stop() }
                runCatching { codec.release() }
                runCatching { surface.release() }
                return false
            }

            mediaCodec = codec
            inputSurface = surface
            encodingActive.set(true)
            startDrainLoop(codec)
            return true
        }
    }

    private fun pauseEncoderAndDetachSurfaceLocked() {
        synchronized(encoderLock) {
            runCatching { virtualDisplay?.surface = null }
            encodingActive.set(false)
            val codec = mediaCodec
            mediaCodec = null
            if (codec != null) {
                // Stopping codec unblocks dequeueOutputBuffer immediately.
                runCatching { codec.stop() }
            }
            val t = drainThread
            drainThread = null
            if (t != null && t !== Thread.currentThread()) {
                t.interrupt()
                runCatching { t.join(500L) }
            }
            if (codec != null) {
                runCatching { codec.release() }
            }
            runCatching { inputSurface?.release() }
            inputSurface = null
            cachedSpsPps = null
        }
    }

    private fun createConfiguredEncoder(width: Int, height: Int): MediaCodec? {
        val profilesToTry = listOf(
            MediaCodecInfo.CodecProfileLevel.AVCProfileConstrainedBaseline,
            MediaCodecInfo.CodecProfileLevel.AVCProfileBaseline,
            null,
        )
        for (profile in profilesToTry) {
            var codec: MediaCodec? = null
            try {
                codec = MediaCodec.createEncoderByType(MediaFormat.MIMETYPE_VIDEO_AVC)
                val format = MediaFormat.createVideoFormat(MediaFormat.MIMETYPE_VIDEO_AVC, width, height).apply {
                    setInteger(MediaFormat.KEY_COLOR_FORMAT, MediaCodecInfo.CodecCapabilities.COLOR_FormatSurface)
                    setInteger(MediaFormat.KEY_BIT_RATE, TARGET_BITRATE)
                    setInteger(MediaFormat.KEY_FRAME_RATE, TARGET_FPS)
                    setInteger(MediaFormat.KEY_I_FRAME_INTERVAL, I_FRAME_INTERVAL_SEC)
                    // Do NOT set KEY_REPEAT_PREVIOUS_FRAME_AFTER — emit frames only on actual screen
                    // updates or explicit `rc_host_keyframe_requested` sync requests (0 idle encode burn).
                    setInteger(MediaFormat.KEY_PRIORITY, 0)
                    if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
                        setInteger(MediaFormat.KEY_LATENCY, 0)
                    }
                    if (profile != null) {
                        setInteger(MediaFormat.KEY_PROFILE, profile)
                        setInteger(MediaFormat.KEY_LEVEL, MediaCodecInfo.CodecProfileLevel.AVCLevel41)
                    }
                }
                codec.configure(format, null, null, MediaCodec.CONFIGURE_FLAG_ENCODE)
                return codec
            } catch (t: Throwable) {
                core.appendLog("WARN", TAG, "Encoder configure (profile=$profile) failed: ${t.message}")
                runCatching { codec?.release() }
            }
        }
        return null
    }

    private fun startDrainLoop(codec: MediaCodec) {
        val thread = Thread({
            val info = MediaCodec.BufferInfo()
            while (encodingActive.get()) {
                val outIndex = try {
                    codec.dequeueOutputBuffer(info, 100_000L)
                } catch (_: IllegalStateException) {
                    break
                } catch (_: Throwable) {
                    break
                }

                when {
                    outIndex == MediaCodec.INFO_TRY_AGAIN_LATER -> Unit
                    outIndex == MediaCodec.INFO_OUTPUT_FORMAT_CHANGED -> {
                        val fmt = runCatching { codec.outputFormat }.getOrNull()
                        extractCsdFromFormat(fmt)?.let { cachedSpsPps = it }
                    }
                    outIndex >= 0 -> {
                        try {
                            val buf = codec.getOutputBuffer(outIndex)
                            if (buf != null && info.size > 0 && viewerConnected.get()) {
                                buf.position(info.offset)
                                buf.limit(info.offset + info.size)
                                val raw = ByteArray(info.size)
                                buf.get(raw)

                                val isConfig = (info.flags and MediaCodec.BUFFER_FLAG_CODEC_CONFIG) != 0
                                val isKey = (info.flags and MediaCodec.BUFFER_FLAG_KEY_FRAME) != 0
                                if (isConfig) {
                                    cachedSpsPps = ensureAnnexB(raw)
                                } else {
                                    val annexB = ensureAnnexB(raw)
                                    val payload = if (isKey) {
                                        prependSpsPpsIfMissing(annexB, cachedSpsPps)
                                    } else {
                                        annexB
                                    }
                                    core.rcHostPushH264(payload, info.presentationTimeUs, isKey)
                                }
                            }
                        } finally {
                            runCatching { codec.releaseOutputBuffer(outIndex, false) }
                        }
                    }
                }
            }
        }, "mh-h264-encoder").apply { isDaemon = true }
        drainThread = thread
        thread.start()
    }

    private fun startKeyframeListener() {
        keyframeJob?.cancel()
        keyframeJob = serviceScope.launch {
            core.keyframeRequests.collectLatest {
                requestSyncFrame()
            }
        }
    }

    private fun requestSyncFrame() {
        synchronized(encoderLock) {
            val codec = mediaCodec ?: return
            try {
                val params = Bundle().apply {
                    putInt(MediaCodec.PARAMETER_KEY_REQUEST_SYNC_FRAME, 0)
                }
                codec.setParameters(params)
            } catch (t: Throwable) {
                core.appendLog("WARN", TAG, "requestSyncFrame failed: ${t.message}")
            }
        }
    }

    private fun registerDisplayRotationListener() {
        val dm = getSystemService(DisplayManager::class.java) ?: return
        val listener = object : DisplayManager.DisplayListener {
            override fun onDisplayAdded(displayId: Int) = Unit
            override fun onDisplayRemoved(displayId: Int) = Unit
            override fun onDisplayChanged(displayId: Int) {
                if (displayId != Display.DEFAULT_DISPLAY) return
                val (newW, newH, newDpi) = computeDisplayMetrics()
                if (newW != currentWidth || newH != currentHeight) {
                    core.appendLog("INFO", TAG, "Display rotated -> ${newW}x${newH}")
                    currentDpi = newDpi
                    reconfigurePipeline(newW, newH)
                }
            }
        }
        dm.registerDisplayListener(listener, mainHandler)
        displayListener = listener
    }

    private fun reconfigurePipeline(newWidth: Int, newHeight: Int) {
        if (mediaProjection == null) return
        serviceScope.launch {
            synchronized(encoderLock) {
                currentWidth = newWidth
                currentHeight = newHeight

                // Always release any active encoder before resizing.
                pauseEncoderAndDetachSurfaceLocked()
                virtualDisplay?.resize(newWidth, newHeight, currentDpi)

                // Only spin up MediaCodec if a viewer is actively connected.
                if (viewerConnected.get()) {
                    if (startEncoderAndAttachSurfaceLocked(newWidth, newHeight)) {
                        requestSyncFrame()
                    }
                }
            }

            core.updateRemoteHostState {
                it.copy(widthPx = newWidth, heightPx = newHeight)
            }
        }
    }

    private fun computeDisplayMetrics(): Triple<Int, Int, Int> {
        val wm = getSystemService(WindowManager::class.java)
        val dpi = resources.displayMetrics.densityDpi
        val (rawW, rawH) = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R && wm != null) {
            val bounds = wm.currentWindowMetrics.bounds
            bounds.width() to bounds.height()
        } else {
            resources.displayMetrics.widthPixels to resources.displayMetrics.heightPixels
        }
        val (w, h) = scaleCaptureSize(rawW, rawH)
        return Triple(w, h, dpi)
    }

    private fun scaleCaptureSize(rawW: Int, rawH: Int): Pair<Int, Int> {
        val safeW = rawW.coerceAtLeast(256)
        val safeH = rawH.coerceAtLeast(256)
        val longEdge = max(safeW, safeH)
        val scale = if (longEdge > MAX_LONG_EDGE_PX) MAX_LONG_EDGE_PX.toFloat() / longEdge else 1f
        val alignedW = ((safeW * scale).roundToInt() and 0xFFFFFFF0.toInt()).coerceAtLeast(256)
        val alignedH = ((safeH * scale).roundToInt() and 0xFFFFFFF0.toInt()).coerceAtLeast(256)
        return alignedW to alignedH
    }

    private fun extractCsdFromFormat(format: MediaFormat?): ByteArray? {
        if (format == null) return null
        val spsBuf = format.getByteBuffer("csd-0") ?: return null
        val ppsBuf = format.getByteBuffer("csd-1")
        val sps = ByteArray(spsBuf.remaining()).also { spsBuf.duplicate().get(it) }
        val pps = ppsBuf?.let { ByteArray(it.remaining()).also { b -> it.duplicate().get(b) } } ?: ByteArray(0)
        return ensureAnnexB(sps) + if (pps.isNotEmpty()) ensureAnnexB(pps) else ByteArray(0)
    }

    private fun ensureAnnexB(data: ByteArray): ByteArray {
        if (data.size >= 4 && data[0] == 0.toByte() && data[1] == 0.toByte() &&
            ((data[2] == 0.toByte() && data[3] == 1.toByte()) || data[2] == 1.toByte())
        ) {
            return data
        }
        return byteArrayOf(0, 0, 0, 1) + data
    }

    private fun prependSpsPpsIfMissing(frame: ByteArray, spsPps: ByteArray?): ByteArray {
        if (spsPps == null || spsPps.isEmpty()) return frame
        if (containsNalType(frame, 7)) return frame
        return spsPps + frame
    }

    private fun containsNalType(annexB: ByteArray, targetType: Int): Boolean {
        var i = 0
        while (i + 4 < annexB.size) {
            val startCodeLen = when {
                annexB[i] == 0.toByte() && annexB[i + 1] == 0.toByte() && annexB[i + 2] == 0.toByte() && annexB[i + 3] == 1.toByte() -> 4
                annexB[i] == 0.toByte() && annexB[i + 1] == 0.toByte() && annexB[i + 2] == 1.toByte() -> 3
                else -> 0
            }
            if (startCodeLen > 0) {
                val nalHeader = annexB[i + startCodeLen].toInt() and 0x1F
                if (nalHeader == targetType) return true
                i += startCodeLen + 1
            } else {
                i++
            }
        }
        return false
    }

    private fun buildNotification(allowInput: Boolean): Notification {
        val openIntent = PendingIntent.getActivity(
            this,
            20,
            Intent(this, MainActivity::class.java).apply {
                flags = Intent.FLAG_ACTIVITY_SINGLE_TOP or Intent.FLAG_ACTIVITY_CLEAR_TOP
            },
            PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE,
        )

        val stopIntent = PendingIntent.getService(
            this,
            21,
            Intent(this, RemoteHostService::class.java).apply { action = ACTION_STOP },
            PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE,
        )

        val isZh = core.preferences.value.language.wire == "zh"
        val title = when {
            isZh && allowInput -> "电脑正在控制此手机 · 点击立即停止"
            isZh -> "电脑正在查看此手机 · 点击立即停止"
            allowInput -> "PC is controlling this phone · Tap to stop"
            else -> "PC is viewing this phone · Tap to stop"
        }
        val subtitle = if (isZh) {
            "屏幕画面正在通过端到端加密传输"
        } else {
            "Screen stream active over end-to-end encrypted WebRTC"
        }

        return NotificationCompat.Builder(this, Notifications.CHANNEL_REMOTE_HOST)
            .setSmallIcon(R.drawable.ic_tile_meshharbor)
            .setContentTitle(title)
            .setContentText(subtitle)
            .setOngoing(true)
            .setPriority(NotificationCompat.PRIORITY_HIGH)
            .setCategory(NotificationCompat.CATEGORY_SERVICE)
            .setContentIntent(stopIntent)
            .addAction(0, if (isZh) "立即停止" else "Stop Now", stopIntent)
            .addAction(0, if (isZh) "打开应用" else "Open App", openIntent)
            .build()
    }

    private fun showStartFailureNotification(reason: String) {
        val nm = getSystemService(NotificationManager::class.java) ?: return
        val isZh = core.preferences.value.language.wire == "zh"
        val title = if (isZh) "屏幕共享启动失败" else "Screen sharing failed to start"
        val notif = NotificationCompat.Builder(this, Notifications.CHANNEL_REMOTE_HOST)
            .setSmallIcon(R.drawable.ic_tile_meshharbor)
            .setContentTitle(title)
            .setContentText(reason)
            .setAutoCancel(true)
            .setPriority(NotificationCompat.PRIORITY_HIGH)
            .setCategory(NotificationCompat.CATEGORY_ERROR)
            .build()
        runCatching { nm.notify(NOTIF_ID_REMOTE_HOST_ERROR, notif) }
    }

    private fun tearDownHosting() {
        startHostJob?.cancel()
        startHostJob = null
        viewerStateJob?.cancel()
        viewerStateJob = null
        keyframeJob?.cancel()
        keyframeJob = null
        viewerConnected.set(false)

        displayListener?.let { listener ->
            getSystemService(DisplayManager::class.java)?.unregisterDisplayListener(listener)
        }
        displayListener = null

        synchronized(encoderLock) {
            pauseEncoderAndDetachSurfaceLocked()
            runCatching { virtualDisplay?.release() }
            virtualDisplay = null
        }

        val proj = mediaProjection
        mediaProjection = null
        if (proj != null) {
            runCatching { proj.unregisterCallback(projectionCallback) }
            runCatching { proj.stop() }
        }
    }

    private fun stopHostingAndSelf(stopCoreHost: Boolean = true) {
        tearDownHosting()
        if (stopCoreHost) {
            core.stopRemoteHostAsync()
        }
        stopForeground(STOP_FOREGROUND_REMOVE)
        stopSelf()
    }
}
