package fans.itachi.meshharbor.rc

import android.media.MediaCodec
import android.media.MediaCodecInfo
import android.media.MediaCodecList
import android.media.MediaFormat
import android.os.Build
import android.view.Surface
import java.util.concurrent.TimeUnit
import java.util.concurrent.locks.ReentrantLock
import kotlin.concurrent.withLock

/**
 * Low-latency hardware H.264 Annex-B decoder bound directly to an Android Surface
 * (TextureView/SurfaceView) fed from `NativeCallbacks.onVideoFrame`.
 *
 * Key invariants (K-05, P1-13..P1-15):
 * - Caches `cachedSps` and `cachedPps` INDEPENDENTLY (even during IDR gating), so split
 *   `SPS -> PPS -> IDR` streams never lose parameter sets and prepend whichever is missing (P1-13).
 * - Bounded 3-frame input queue: on overflow retains a valid IDR + clean tail if present,
 *   otherwise clears the queue, arms `waitingForKeyframe`, and invokes `onKeyframeNeeded`.
 * - NEVER clears `waitingForKeyframe` on SPS/PPS alone or before confirmed submission
 *   to `MediaCodec.queueInputBuffer`.
 * - Monotonic `workerGen` generation ownership: invalidates `workerGen` BEFORE teardown,
 *   NEVER holds `lifecycleLock` while joining the old worker thread, validates `myGen == currentGen`
 *   before replacing any `MediaCodec`, and ALWAYS finalizes `running = false` in `finally` on
 *   every worker exit so foreground/resize recovery restarts cleanly (P1-14, P1-15).
 */
class H264SurfaceDecoder(
    private val onVideoMetrics: (width: Int, height: Int, fps: Int) -> Unit,
    private val onError: (String) -> Unit,
    private val onKeyframeNeeded: () -> Unit = {},
    private val onDecoderModeChanged: (usingSoftware: Boolean) -> Unit = {},
) {
    companion object {
        private const val MAX_QUEUE_CAPACITY = 3
        private const val INPUT_RETRY_ATTEMPTS = 6
        private const val INPUT_DEQUEUE_TIMEOUT_US = 5_000L
        private const val OUTPUT_DRAIN_WAIT_MS = 4L
        private const val ADAPTIVE_MAX_WIDTH = 3840
        private const val ADAPTIVE_MAX_HEIGHT = 2160

        internal fun containsIdr(data: ByteArray): Boolean = H264AnnexBHelpers.containsIdr(data)

        internal fun extractSpsPps(data: ByteArray): ByteArray? = H264AnnexBHelpers.extractSpsPps(data)

        internal fun prependSpsPpsIfMissing(frame: ByteArray, cachedSpsPps: ByteArray?): ByteArray =
            H264AnnexBHelpers.prependSpsPpsIfMissing(frame, cachedSpsPps)

        internal fun chooseSoftwareAvcDecoderName(candidateNames: List<String>): String? =
            H264AnnexBHelpers.chooseSoftwareAvcDecoderName(candidateNames)

        internal fun extractDisplayDimensions(fmt: MediaFormat): Pair<Int, Int> {
            val croppedW = if (fmt.containsKey("crop-left") && fmt.containsKey("crop-right")) {
                fmt.getInteger("crop-right") - fmt.getInteger("crop-left") + 1
            } else {
                0
            }
            val croppedH = if (fmt.containsKey("crop-top") && fmt.containsKey("crop-bottom")) {
                fmt.getInteger("crop-bottom") - fmt.getInteger("crop-top") + 1
            } else {
                0
            }
            val width = if (croppedW > 0) {
                croppedW
            } else if (fmt.containsKey(MediaFormat.KEY_WIDTH)) {
                fmt.getInteger(MediaFormat.KEY_WIDTH)
            } else {
                0
            }
            val height = if (croppedH > 0) {
                croppedH
            } else if (fmt.containsKey(MediaFormat.KEY_HEIGHT)) {
                fmt.getInteger(MediaFormat.KEY_HEIGHT)
            } else {
                0
            }
            return width to height
        }
    }

    private data class EncodedFrame(
        val annexB: ByteArray,
        val ptsUs: Long,
        val isIdr: Boolean,
        val generation: Long,
    )

    private class OwnedCodec(
        val codec: MediaCodec,
        val releaseGuard: CodecReleaseGuard = CodecReleaseGuard(),
    )

    private data class DetachedDecoder(
        val thread: Thread?,
        val ownedCodec: OwnedCodec?,
    )

    private val queueLock = ReentrantLock()
    private val queueNotEmpty = queueLock.newCondition()
    private val frameQueue = ArrayDeque<EncodedFrame>(MAX_QUEUE_CAPACITY)
    private var waitingForKeyframe = true
    private var generation = 0L
    private var inFlightIdrGen: Long? = null

    private val workerGate = DecoderWorkerGenerationGate()
    private val lifecycleLock = Any()

    private var surface: Surface? = null
    private var ownedCodec: OwnedCodec? = null
    private var workerThread: Thread? = null

    @Volatile
    private var videoWidth = 1920

    @Volatile
    private var videoHeight = 1080

    @Volatile
    private var cachedSps: ByteArray? = null

    @Volatile
    private var cachedPps: ByteArray? = null

    @Volatile
    var usingSoftwareFallback: Boolean = false
        private set

    private var hardwareFailureCount: Int = 0

    fun attachSurface(newSurface: Surface) {
        val oldDetached = synchronized(lifecycleLock) {
            surface = newSurface
            invalidateAndDetachDecoderLocked()
        }
        // NEVER hold `lifecycleLock` while joining the old worker thread or creating MediaCodec (P1-15).
        completeStopUnlocked(oldDetached)

        val started = startDecoderOnSurface(newSurface)
        if (started) {
            onKeyframeNeeded()
        }
    }

    fun detachSurface() {
        val oldDetached = synchronized(lifecycleLock) {
            surface = null
            invalidateAndDetachDecoderLocked()
        }
        completeStopUnlocked(oldDetached)
    }

    /**
     * Re-arms IDR gating (e.g. on foreground resume or rotation) and restarts the decoder
     * automatically if the previous worker exited while the Surface remained valid (P1-14).
     */
    fun requestKeyframeRecovery() {
        val (oldDetached, targetSurface) = synchronized(lifecycleLock) {
            val s = surface
            if (!workerGate.isRunning && s != null && s.isValid) {
                invalidateAndDetachDecoderLocked() to s
            } else {
                null to null
            }
        }
        if (oldDetached != null && targetSurface != null) {
            completeStopUnlocked(oldDetached)
            startDecoderOnSurface(targetSurface)
        } else {
            queueLock.withLock {
                generation++
                waitingForKeyframe = true
                inFlightIdrGen = null
                val idrIdx = frameQueue.indexOfLast { it.isIdr }
                if (idrIdx >= 0) {
                    val kept = frameQueue.drop(idrIdx).map { it.copy(generation = generation) }
                    frameQueue.clear()
                    frameQueue.addAll(kept)
                } else {
                    frameQueue.clear()
                }
            }
        }
        onKeyframeNeeded()
    }

    private fun hasPendingIdrForCurrentGenLocked(): Boolean {
        return inFlightIdrGen == generation ||
            frameQueue.any { it.isIdr && it.generation == generation }
    }

    fun submitFrame(annexB: ByteArray, ptsUs: Long, isKeyframe: Boolean) {
        if (annexB.isEmpty()) return
        // Always cache SPS and PPS independently — even during IDR gating or decoder restart —
        // so split `SPS -> PPS -> IDR` packets NEVER lose earlier parameter sets (P1-13).
        H264AnnexBHelpers.extractSps(annexB)?.let { cachedSps = it }
        H264AnnexBHelpers.extractPps(annexB)?.let { cachedPps = it }

        if (!workerGate.isRunning) return

        // Require an actual IDR slice (NAL type 5); SPS/PPS alone must NEVER clear waitingForKeyframe.
        val hasIdr = containsIdr(annexB)
        val normalizedAnnexB = if (hasIdr) {
            H264AnnexBHelpers.SpsPpsCache(cachedSps, cachedPps).prependMissingTo(annexB)
        } else {
            annexB
        }

        var requestKeyframe = false
        queueLock.withLock {
            if (!workerGate.isRunning) return
            // While waiting for an IDR, accept a bounded contiguous tail of delta frames
            // ONLY if an IDR for the current generation is already queued or in flight.
            if (waitingForKeyframe && !hasIdr && !hasPendingIdrForCurrentGenLocked()) {
                return
            }

            val item = EncodedFrame(normalizedAnnexB, ptsUs, hasIdr, generation)
            if (frameQueue.size >= MAX_QUEUE_CAPACITY) {
                if (item.isIdr) {
                    // Brand-new IDR supersedes all stale queued frames cleanly.
                    frameQueue.clear()
                    frameQueue.addLast(item)
                } else {
                    val idrIdx = frameQueue.indexOfLast { it.isIdr && it.generation == generation }
                    if (idrIdx > 0) {
                        // Retain valid IDR + its clean contiguous tail, making room for `item`.
                        repeat(idrIdx) { frameQueue.removeFirst() }
                        frameQueue.addLast(item)
                    } else {
                        // Cannot drop without breaking H.264 reference chain -> reset, clear & request IDR.
                        frameQueue.clear()
                        generation++
                        inFlightIdrGen = null
                        waitingForKeyframe = true
                        requestKeyframe = true
                    }
                }
            } else {
                frameQueue.addLast(item)
            }
            if (frameQueue.isNotEmpty()) {
                queueNotEmpty.signal()
            }
        }
        if (requestKeyframe) {
            onKeyframeNeeded()
        }
    }

    fun release() {
        detachSurface()
        cachedSps = null
        cachedPps = null
        resetQueueLocked(rearmKeyframe = true)
    }

    private fun resetQueueLocked(rearmKeyframe: Boolean) {
        queueLock.withLock {
            generation++
            inFlightIdrGen = null
            if (rearmKeyframe) {
                waitingForKeyframe = true
            }
            frameQueue.clear()
            queueNotEmpty.signalAll()
        }
    }

    /**
     * Atomically verifies [workerGate.isCurrentOwner] AND resets the shared frame queue inside
     * `synchronized(lifecycleLock)` (strict global lock hierarchy: `lifecycleLock` -> `queueLock`,
     * P1-15) so a superseded worker can NEVER clear a replacement decoder's queued frames.
     */
    internal fun resetFrameQueueIfCurrentOwner(
        workerGen: Long,
        rearmKeyframe: Boolean = true,
    ): Boolean = workerGate.runIfCurrentOwnerLocked(lifecycleLock, workerGen) {
        resetQueueLocked(rearmKeyframe = rearmKeyframe)
    }

    private fun clearInFlightIdrIfCurrentOwner(workerGen: Long) {
        workerGate.runIfCurrentOwnerLocked(lifecycleLock, workerGen) {
            queueLock.withLock {
                inFlightIdrGen = null
            }
        }
    }

    private fun findSoftwareAvcDecoderName(): String? {
        return runCatching {
            val list = MediaCodecList(MediaCodecList.REGULAR_CODECS)
            val candidates = list.codecInfos
                .filter { info ->
                    !info.isEncoder && info.supportedTypes.any { it.equals(MediaFormat.MIMETYPE_VIDEO_AVC, ignoreCase = true) }
                }
                .map { it.name }
            chooseSoftwareAvcDecoderName(candidates)
        }.getOrNull()
    }

    private fun configureAndStartCodec(dec: MediaCodec, targetSurface: Surface, software: Boolean): MediaCodec {
        try {
            val format = MediaFormat.createVideoFormat(MediaFormat.MIMETYPE_VIDEO_AVC, videoWidth, videoHeight).apply {
                setInteger(MediaFormat.KEY_PRIORITY, 0)
                if (!software && Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
                    setInteger(MediaFormat.KEY_LOW_LATENCY, 1)
                }
                val caps = runCatching {
                    dec.codecInfo.getCapabilitiesForType(MediaFormat.MIMETYPE_VIDEO_AVC)
                }.getOrNull()
                if (caps?.isFeatureSupported(MediaCodecInfo.CodecCapabilities.FEATURE_AdaptivePlayback) == true) {
                    val vCaps = caps.videoCapabilities
                    val maxW = vCaps?.supportedWidths?.upper?.coerceAtMost(ADAPTIVE_MAX_WIDTH) ?: ADAPTIVE_MAX_WIDTH
                    val maxH = vCaps?.supportedHeights?.upper?.coerceAtMost(ADAPTIVE_MAX_HEIGHT) ?: ADAPTIVE_MAX_HEIGHT
                    setInteger(MediaFormat.KEY_MAX_WIDTH, maxW.coerceAtLeast(videoWidth))
                    setInteger(MediaFormat.KEY_MAX_HEIGHT, maxH.coerceAtLeast(videoHeight))
                }
            }
            dec.configure(format, targetSurface, null, 0)
            dec.start()
            return dec
        } catch (t: Throwable) {
            runCatching { dec.release() }
            throw t
        }
    }

    private fun createAndStartCodec(targetSurface: Surface, forceSoftware: Boolean = usingSoftwareFallback): MediaCodec {
        if (!forceSoftware) {
            try {
                val hw = MediaCodec.createDecoderByType(MediaFormat.MIMETYPE_VIDEO_AVC)
                val started = configureAndStartCodec(hw, targetSurface, software = false)
                usingSoftwareFallback = false
                onDecoderModeChanged(false)
                return started
            } catch (hwErr: Throwable) {
                hardwareFailureCount++
                onError("Hardware H.264 decoder failed, falling back to software: ${hwErr.message}")
            }
        }
        val swName = findSoftwareAvcDecoderName()
            ?: throw IllegalStateException("No software AVC decoder available on device")
        val sw = MediaCodec.createByCodecName(swName)
        val started = configureAndStartCodec(sw, targetSurface, software = true)
        usingSoftwareFallback = true
        onDecoderModeChanged(true)
        return started
    }

    /**
     * Starts a fresh decoder generation while keeping blocking `MediaCodec` creation/configuration
     * completely OUTSIDE `lifecycleLock` (P1-15).
     */
    private fun startDecoderOnSurface(targetSurface: Surface): Boolean {
        val myGen: Long = synchronized(lifecycleLock) {
            if (workerGate.isRunning || surface !== targetSurface || !targetSurface.isValid) {
                return false
            }
            resetQueueLocked(rearmKeyframe = true)
            workerGate.beginStart()
        }

        val freshCodec = try {
            createAndStartCodec(targetSurface, forceSoftware = usingSoftwareFallback)
        } catch (t: Throwable) {
            if (workerGate.isCurrentOwner(myGen)) {
                onError("H.264 decoder init failed: ${t.message}")
            }
            synchronized(lifecycleLock) {
                if (workerGate.finalizeWorkerExit(myGen)) {
                    ownedCodec = null
                    workerThread = null
                }
            }
            return false
        }

        val freshOwned = OwnedCodec(freshCodec)
        val startedThread: Thread? = synchronized(lifecycleLock) {
            if (!workerGate.isCurrentOwner(myGen) || surface !== targetSurface || !targetSurface.isValid) {
                null
            } else {
                ownedCodec = freshOwned
                val thread = Thread({ runDecodeLoop(freshOwned, myGen) }, "mh-h264-decoder-$myGen").apply {
                    isDaemon = true
                }
                workerThread = thread
                thread
            }
        }

        if (startedThread == null) {
            if (freshOwned.releaseGuard.tryClaimFromWorker()) {
                runCatching { freshOwned.codec.stop() }
                runCatching { freshOwned.codec.release() }
            }
            synchronized(lifecycleLock) {
                if (workerGate.finalizeWorkerExit(myGen)) {
                    if (ownedCodec === freshOwned) ownedCodec = null
                    workerThread = null
                }
            }
            return false
        }

        return try {
            startedThread.start()
            true
        } catch (t: Throwable) {
            onError("H.264 decoder thread start failed: ${t.message}")
            synchronized(lifecycleLock) {
                if (workerGate.finalizeWorkerExit(myGen)) {
                    if (ownedCodec === freshOwned) ownedCodec = null
                    if (workerThread === startedThread) workerThread = null
                }
            }
            if (freshOwned.releaseGuard.tryClaimFromTeardown(workerStillAlive = startedThread.isAlive)) {
                runCatching { freshOwned.codec.stop() }
                runCatching { freshOwned.codec.release() }
            }
            false
        }
    }

    /**
     * Recreates `MediaCodec` on the owning worker thread with ALL blocking `stop()`, `release()`,
     * and `createAndStartCodec()` operations executed OUTSIDE `lifecycleLock` (P1-15).
     */
    private fun recreateCodecOnWorker(
        failedOwned: OwnedCodec,
        myGen: Long,
        forceSoftware: Boolean = usingSoftwareFallback,
    ): OwnedCodec? {
        // 1. Snapshot targetSurface and detach failedOwned briefly under lifecycleLock.
        val targetSurface = synchronized(lifecycleLock) {
            if (!workerGate.isCurrentOwner(myGen)) return null
            val s = surface
            if (s == null || !s.isValid) return null
            if (ownedCodec === failedOwned) {
                ownedCodec = null
            }
            s
        }

        // 2. Blocking stop/release and fresh codec creation strictly OUTSIDE lifecycleLock (P1-15).
        if (failedOwned.releaseGuard.tryClaimFromWorker()) {
            runCatching { failedOwned.codec.stop() }
            runCatching { failedOwned.codec.release() }
        }
        if (!workerGate.isCurrentOwner(myGen)) return null

        val freshCodec = try {
            createAndStartCodec(targetSurface, forceSoftware = forceSoftware)
        } catch (t: Throwable) {
            if (workerGate.isCurrentOwner(myGen)) {
                onError("H.264 decoder recreate failed: ${t.message}")
            }
            return null
        }
        val freshOwned = OwnedCodec(freshCodec)

        // 3. Re-verify ownership & surface briefly under lifecycleLock before publishing.
        val installed = synchronized(lifecycleLock) {
            if (workerGate.isCurrentOwner(myGen) && surface === targetSurface && targetSurface.isValid) {
                ownedCodec = freshOwned
                true
            } else {
                false
            }
        }
        if (!installed) {
            if (freshOwned.releaseGuard.tryClaimFromWorker()) {
                runCatching { freshOwned.codec.stop() }
                runCatching { freshOwned.codec.release() }
            }
            return null
        }
        return freshOwned
    }

    /**
     * Invalidates `workerGen` BEFORE teardown and detaches thread/codec handles without blocking
     * while holding `lifecycleLock` (P1-15).
     */
    private fun invalidateAndDetachDecoderLocked(): DetachedDecoder {
        workerGate.invalidateBeforeTeardown()
        resetQueueLocked(rearmKeyframe = true)
        val t = workerThread
        workerThread = null
        val owned = ownedCodec
        ownedCodec = null
        return DetachedDecoder(thread = t, ownedCodec = owned)
    }

    /**
     * Completes stop OUTSIDE `lifecycleLock` with strict single-owner codec release safety (P1-15):
     * - Interrupts and joins the detached worker up to 400ms.
     * - NEVER calls `codec.stop()` / `codec.release()` if the worker thread is STILL alive after
     *   the timed join; in that case the exiting worker thread retains exclusive ownership and
     *   releases its `MediaCodec` safely inside its `finally` block via `CodecReleaseGuard`.
     */
    private fun completeStopUnlocked(detached: DetachedDecoder) {
        val t = detached.thread
        if (t != null && t !== Thread.currentThread()) {
            t.interrupt()
            runCatching { t.join(400L) }
        }
        val workerStillAlive = t != null && t !== Thread.currentThread() && t.isAlive
        val owned = detached.ownedCodec
        if (owned != null && owned.releaseGuard.tryClaimFromTeardown(workerStillAlive = workerStillAlive)) {
            runCatching { owned.codec.stop() }
            runCatching { owned.codec.release() }
        }
    }

    private fun discardIneligibleHeadFramesLocked() {
        while (frameQueue.isNotEmpty()) {
            val head = frameQueue.first()
            if (head.generation != generation || (waitingForKeyframe && !head.isIdr)) {
                frameQueue.removeFirst()
            } else {
                break
            }
        }
    }

    private fun takeNextFrame(waitBounded: Boolean, myGen: Long): EncodedFrame? {
        queueLock.withLock {
            while (workerGate.isCurrentOwner(myGen)) {
                discardIneligibleHeadFramesLocked()
                if (frameQueue.isNotEmpty()) {
                    val frame = frameQueue.removeFirst()
                    if (frame.isIdr) {
                        inFlightIdrGen = frame.generation
                    }
                    return frame
                }
                if (waitBounded) {
                    queueNotEmpty.await(OUTPUT_DRAIN_WAIT_MS, TimeUnit.MILLISECONDS)
                    break
                } else {
                    queueNotEmpty.await()
                }
            }
            discardIneligibleHeadFramesLocked()
            return if (workerGate.isCurrentOwner(myGen) && frameQueue.isNotEmpty()) {
                val frame = frameQueue.removeFirst()
                if (frame.isIdr) {
                    inFlightIdrGen = frame.generation
                }
                frame
            } else {
                null
            }
        }
    }

    private fun hasQueuedIdr(targetGeneration: Long): Boolean = queueLock.withLock {
        frameQueue.any { it.isIdr && it.generation == targetGeneration }
    }

    private fun runDecodeLoop(initialOwned: OwnedCodec, myGen: Long) {
        var currentOwned = initialOwned
        val info = MediaCodec.BufferInfo()
        var fpsWindowStartMs = System.currentTimeMillis()
        var framesInWindow = 0
        var pendingOutputs = 0
        var lastInputQueuedMs = 0L

        fun drainOutputs(maxDrain: Int = 8) {
            val dec = currentOwned.codec
            var drained = 0
            while (workerGate.isCurrentOwner(myGen) && drained < maxDrain) {
                val outIdx = dec.dequeueOutputBuffer(info, 0L)
                when {
                    outIdx == MediaCodec.INFO_TRY_AGAIN_LATER -> break
                    outIdx == MediaCodec.INFO_OUTPUT_FORMAT_CHANGED -> {
                        val (w, h) = extractDisplayDimensions(dec.outputFormat)
                        if (w > 0 && h > 0) {
                            videoWidth = w
                            videoHeight = h
                            onVideoMetrics(w, h, framesInWindow)
                        }
                    }
                    outIdx >= 0 -> {
                        dec.releaseOutputBuffer(outIdx, true)
                        if (pendingOutputs > 0) pendingOutputs--
                        drained++
                        framesInWindow++
                        val now = System.currentTimeMillis()
                        if (now - fpsWindowStartMs >= 1000L) {
                            val fps = (framesInWindow * 1000L / (now - fpsWindowStartMs).coerceAtLeast(1L)).toInt()
                            onVideoMetrics(videoWidth, videoHeight, fps)
                            framesInWindow = 0
                            fpsWindowStartMs = now
                        }
                    }
                    else -> break
                }
            }
        }

        try {
            while (workerGate.isCurrentOwner(myGen)) {
                try {
                    val dec = currentOwned.codec
                    if (pendingOutputs > 0) {
                        drainOutputs()
                    }

                    val hasInFlightOutputs = pendingOutputs > 0 &&
                        (System.currentTimeMillis() - lastInputQueuedMs < 250L)
                    if (!hasInFlightOutputs) {
                        pendingOutputs = 0
                    }
                    val frame = takeNextFrame(waitBounded = hasInFlightOutputs, myGen = myGen)

                    if (frame != null) {
                        var submitted = false
                        var abandonedForNewerIdr = false
                        var staleGeneration = false
                        for (attempt in 0 until INPUT_RETRY_ATTEMPTS) {
                            if (!workerGate.isCurrentOwner(myGen)) break
                            val stillCurrent = queueLock.withLock { frame.generation == generation }
                            if (!stillCurrent) {
                                staleGeneration = true
                                break
                            }
                            val inIdx = dec.dequeueInputBuffer(INPUT_DEQUEUE_TIMEOUT_US)
                            if (inIdx >= 0) {
                                val currentAtSubmit = queueLock.withLock { frame.generation == generation }
                                val inBuf = dec.getInputBuffer(inIdx)
                                if (currentAtSubmit && inBuf != null && inBuf.capacity() >= frame.annexB.size) {
                                    inBuf.clear()
                                    inBuf.put(frame.annexB)
                                    val flags = if (frame.isIdr) MediaCodec.BUFFER_FLAG_KEY_FRAME else 0
                                    dec.queueInputBuffer(inIdx, 0, frame.annexB.size, frame.ptsUs, flags)
                                    queueLock.withLock {
                                        if (inFlightIdrGen == frame.generation) {
                                            inFlightIdrGen = null
                                        }
                                        if (frame.isIdr && frame.generation == generation) {
                                            waitingForKeyframe = false
                                        }
                                    }
                                    pendingOutputs = (pendingOutputs + 1).coerceAtMost(8)
                                    lastInputQueuedMs = System.currentTimeMillis()
                                    submitted = true
                                } else {
                                    dec.queueInputBuffer(inIdx, 0, 0, frame.ptsUs, 0)
                                    if (!currentAtSubmit) {
                                        staleGeneration = true
                                    }
                                }
                                break
                            }
                            drainOutputs()
                            if (!frame.isIdr && hasQueuedIdr(frame.generation)) {
                                abandonedForNewerIdr = true
                                break
                            }
                        }

                        if (!submitted) {
                            var requestKeyframe = false
                            queueLock.withLock {
                                if (inFlightIdrGen == frame.generation) {
                                    inFlightIdrGen = null
                                }
                                if (workerGate.isCurrentOwner(myGen) && !staleGeneration && frame.generation == generation) {
                                    waitingForKeyframe = true
                                    if (abandonedForNewerIdr) {
                                        val idrIdx = frameQueue.indexOfLast { it.isIdr && it.generation == generation }
                                        if (idrIdx > 0) {
                                            repeat(idrIdx) { frameQueue.removeFirst() }
                                        }
                                    } else if (frame.isIdr) {
                                        frameQueue.clear()
                                        generation++
                                        requestKeyframe = true
                                    } else {
                                        val idrIdx = frameQueue.indexOfLast { it.isIdr && it.generation == generation }
                                        if (idrIdx >= 0) {
                                            repeat(idrIdx) { frameQueue.removeFirst() }
                                        } else {
                                            frameQueue.clear()
                                            generation++
                                            requestKeyframe = true
                                        }
                                    }
                                }
                            }
                            if (requestKeyframe) {
                                onKeyframeNeeded()
                            }
                        }
                    }

                    drainOutputs()
                } catch (_: InterruptedException) {
                    clearInFlightIdrIfCurrentOwner(myGen)
                    break
                } catch (e: MediaCodec.CodecException) {
                    pendingOutputs = 0
                    // Atomic P1-15 ownership check + shared frame-queue reset inside lifecycleLock
                    // so a superseded worker can NEVER clear a replacement decoder's frame queue!
                    if (!resetFrameQueueIfCurrentOwner(myGen, rearmKeyframe = true)) break
                    if (e.isTransient) {
                        runCatching { currentOwned.codec.flush() }
                        onKeyframeNeeded()
                    } else if (e.isRecoverable) {
                        if (!usingSoftwareFallback) hardwareFailureCount++
                        val fallBackToSw = !usingSoftwareFallback && hardwareFailureCount >= 2
                        val fresh = recreateCodecOnWorker(currentOwned, myGen = myGen, forceSoftware = fallBackToSw)
                        if (fresh != null) {
                            currentOwned = fresh
                            onKeyframeNeeded()
                        } else {
                            break
                        }
                    } else if (!usingSoftwareFallback) {
                        hardwareFailureCount++
                        val swFresh = recreateCodecOnWorker(currentOwned, myGen = myGen, forceSoftware = true)
                        if (swFresh != null) {
                            currentOwned = swFresh
                            onKeyframeNeeded()
                        } else {
                            onError("Decoder codec error: ${e.diagnosticInfo}")
                            break
                        }
                    } else {
                        onError("Decoder codec error: ${e.diagnosticInfo}")
                        break
                    }
                } catch (t: Throwable) {
                    clearInFlightIdrIfCurrentOwner(myGen)
                    if (workerGate.isCurrentOwner(myGen)) {
                        onError("Decoder error: ${t.message}")
                    }
                    break
                }
            }
        } finally {
            // ALWAYS finalize running=false when still owner AND exclusively release our owned
            // MediaCodec via atomic CodecReleaseGuard OUTSIDE lifecycleLock (P1-14, P1-15).
            clearInFlightIdrIfCurrentOwner(myGen)
            synchronized(lifecycleLock) {
                if (workerGate.finalizeWorkerExit(myGen)) {
                    if (workerThread === Thread.currentThread()) {
                        workerThread = null
                    }
                    if (ownedCodec === currentOwned) {
                        ownedCodec = null
                    }
                }
            }
            if (currentOwned.releaseGuard.tryClaimFromWorker()) {
                runCatching { currentOwned.codec.stop() }
                runCatching { currentOwned.codec.release() }
            }
        }
    }
}
