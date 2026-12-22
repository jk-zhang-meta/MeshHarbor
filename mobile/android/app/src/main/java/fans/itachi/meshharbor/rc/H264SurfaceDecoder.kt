package fans.itachi.meshharbor.rc

import android.media.MediaCodec
import android.media.MediaFormat
import android.os.Build
import android.view.Surface
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.locks.ReentrantLock
import kotlin.concurrent.withLock

/**
 * Low-latency hardware H.264 Annex-B decoder bound directly to an Android Surface
 * (TextureView/SurfaceView) fed from `NativeCallbacks.onVideoFrame`.
 *
 * Key invariants:
 * - Bounded 3-frame input queue: on overflow retains a valid IDR + clean tail if present,
 *   otherwise clears the queue, arms `waitingForKeyframe`, and invokes `onKeyframeNeeded`.
 * - NEVER clears `waitingForKeyframe` on SPS/PPS alone or before confirmed submission
 *   to `MediaCodec.queueInputBuffer`.
 * - Handles temporary input-buffer starvation via bounded output-draining retries instead
 *   of silently dropping a reference frame.
 * - Cleanly recreates the decoder on recoverable `MediaCodec.CodecException` and triggers
 *   an immediate IDR recovery request.
 * - Extracts display dimensions from inclusive `crop-left/right/top/bottom` keys so
 *   macroblock-padded streams (e.g. 1080p in 1088p) render at exact aspect ratio.
 */
class H264SurfaceDecoder(
    private val onVideoMetrics: (width: Int, height: Int, fps: Int) -> Unit,
    private val onError: (String) -> Unit,
    private val onKeyframeNeeded: () -> Unit = {},
) {
    companion object {
        private const val MAX_QUEUE_CAPACITY = 3
        private const val INPUT_RETRY_ATTEMPTS = 6
        private const val INPUT_DEQUEUE_TIMEOUT_US = 5_000L
        private const val OUTPUT_DRAIN_WAIT_MS = 4L

        internal fun containsIdr(data: ByteArray): Boolean {
            var i = 0
            while (i + 3 < data.size) {
                val sc = when {
                    i + 4 < data.size &&
                        data[i] == 0.toByte() &&
                        data[i + 1] == 0.toByte() &&
                        data[i + 2] == 0.toByte() &&
                        data[i + 3] == 1.toByte() -> 4
                    data[i] == 0.toByte() &&
                        data[i + 1] == 0.toByte() &&
                        data[i + 2] == 1.toByte() -> 3
                    else -> 0
                }
                if (sc > 0) {
                    val nal = data[i + sc].toInt() and 0x1F
                    if (nal == 5) return true
                    i += sc + 1
                } else {
                    i++
                }
            }
            return false
        }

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

    private val queueLock = ReentrantLock()
    private val queueNotEmpty = queueLock.newCondition()
    private val frameQueue = ArrayDeque<EncodedFrame>(MAX_QUEUE_CAPACITY)
    private var waitingForKeyframe = true
    private var generation = 0L
    private var inFlightIdrGen: Long? = null

    private val running = AtomicBoolean(false)
    private val lifecycleLock = Any()

    private var surface: Surface? = null
    private var codec: MediaCodec? = null
    private var workerThread: Thread? = null

    @Volatile
    private var videoWidth = 1920

    @Volatile
    private var videoHeight = 1080

    fun attachSurface(newSurface: Surface) {
        val started = synchronized(lifecycleLock) {
            surface = newSurface
            resetQueueLocked(rearmKeyframe = true)
            startDecoderLocked(newSurface)
        }
        if (started) {
            onKeyframeNeeded()
        }
    }

    fun detachSurface() {
        synchronized(lifecycleLock) {
            stopDecoderLocked()
            surface = null
        }
    }

    /**
     * Re-arms IDR gating (e.g. on foreground resume) and immediately asks the remote
     * sender for a fresh keyframe without waiting for an idle timer.
     */
    fun requestKeyframeRecovery() {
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
        onKeyframeNeeded()
    }

    private fun hasPendingIdrForCurrentGenLocked(): Boolean {
        return inFlightIdrGen == generation ||
            frameQueue.any { it.isIdr && it.generation == generation }
    }

    fun submitFrame(annexB: ByteArray, ptsUs: Long, isKeyframe: Boolean) {
        if (!running.get() || annexB.isEmpty()) return
        // Require an actual IDR slice (NAL type 5); SPS/PPS alone must NEVER clear waitingForKeyframe.
        val hasIdr = containsIdr(annexB)

        var requestKeyframe = false
        queueLock.withLock {
            if (!running.get()) return
            // While waiting for an IDR, accept a bounded contiguous tail of delta frames
            // ONLY if an IDR for the current generation is already queued or in flight.
            if (waitingForKeyframe && !hasIdr && !hasPendingIdrForCurrentGenLocked()) {
                return
            }

            val item = EncodedFrame(annexB, ptsUs, hasIdr, generation)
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

    private fun createAndStartCodec(targetSurface: Surface): MediaCodec {
        val dec = MediaCodec.createDecoderByType(MediaFormat.MIMETYPE_VIDEO_AVC)
        try {
            val format = MediaFormat.createVideoFormat(MediaFormat.MIMETYPE_VIDEO_AVC, videoWidth, videoHeight).apply {
                setInteger(MediaFormat.KEY_PRIORITY, 0)
                if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
                    setInteger(MediaFormat.KEY_LOW_LATENCY, 1)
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

    private fun startDecoderLocked(targetSurface: Surface): Boolean {
        stopDecoderLocked()
        return try {
            val dec = createAndStartCodec(targetSurface)
            codec = dec
            running.set(true)

            val thread = Thread({ runDecodeLoop(dec) }, "mh-h264-decoder").apply { isDaemon = true }
            workerThread = thread
            thread.start()
            true
        } catch (t: Throwable) {
            onError("H.264 decoder init failed: ${t.message}")
            stopDecoderLocked()
            false
        }
    }

    private fun recreateCodecOnWorker(failedCodec: MediaCodec): MediaCodec? {
        return synchronized(lifecycleLock) {
            if (!running.get()) return null
            val targetSurface = surface
            if (targetSurface == null || !targetSurface.isValid) return null
            runCatching { failedCodec.stop() }
            runCatching { failedCodec.release() }
            if (codec === failedCodec) {
                codec = null
            }
            try {
                val fresh = createAndStartCodec(targetSurface)
                codec = fresh
                fresh
            } catch (t: Throwable) {
                onError("H.264 decoder recreate failed: ${t.message}")
                null
            }
        }
    }

    private fun stopDecoderLocked() {
        running.set(false)
        resetQueueLocked(rearmKeyframe = true)
        val t = workerThread
        workerThread = null
        if (t != null && t !== Thread.currentThread()) {
            t.interrupt()
            runCatching { t.join(400L) }
        }
        val dec = codec
        codec = null
        if (dec != null) {
            runCatching { dec.stop() }
            runCatching { dec.release() }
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

    private fun takeNextFrame(waitBounded: Boolean): EncodedFrame? {
        queueLock.withLock {
            while (running.get()) {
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
            return if (running.get() && frameQueue.isNotEmpty()) {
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

    private fun runDecodeLoop(initialCodec: MediaCodec) {
        var dec = initialCodec
        val info = MediaCodec.BufferInfo()
        var fpsWindowStartMs = System.currentTimeMillis()
        var framesInWindow = 0
        var pendingOutputs = 0
        var lastInputQueuedMs = 0L

        fun drainOutputs(maxDrain: Int = 8) {
            var drained = 0
            while (running.get() && drained < maxDrain) {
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

        while (running.get()) {
            try {
                // Drain ready outputs before waiting so input buffers free up promptly.
                if (pendingOutputs > 0) {
                    drainOutputs()
                }

                // Event-driven wait: block completely (0 CPU wakeups) whenever no output frames
                // are in flight; while draining in-flight outputs wait bounded on queueNotEmpty
                // (wakes immediately on frame arrival instead of blind sleep jitter).
                val hasInFlightOutputs = pendingOutputs > 0 &&
                    (System.currentTimeMillis() - lastInputQueuedMs < 250L)
                if (!hasInFlightOutputs) {
                    pendingOutputs = 0
                }
                val frame = takeNextFrame(waitBounded = hasInFlightOutputs)

                if (frame != null) {
                    // Bounded backpressure retries interleaving output draining so transient
                    // input-buffer starvation never silently corrupts the reference chain.
                    var submitted = false
                    var abandonedForNewerIdr = false
                    var staleGeneration = false
                    for (attempt in 0 until INPUT_RETRY_ATTEMPTS) {
                        if (!running.get()) break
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
                                // Clear `waitingForKeyframe` ONLY after confirmed MediaCodec submission
                                // for the current generation!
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
                            if (running.get() && !staleGeneration && frame.generation == generation) {
                                waitingForKeyframe = true
                                if (abandonedForNewerIdr) {
                                    // Jump directly to the newer IDR already queued.
                                    val idrIdx = frameQueue.indexOfLast { it.isIdr && it.generation == generation }
                                    if (idrIdx > 0) {
                                        repeat(idrIdx) { frameQueue.removeFirst() }
                                    }
                                } else if (frame.isIdr) {
                                    // IDR submission failed -> discard queued trailing delta frames,
                                    // keep `waitingForKeyframe = true`, and request a fresh IDR.
                                    frameQueue.clear()
                                    generation++
                                    requestKeyframe = true
                                } else {
                                    // Delta submission failed -> keep newer queued IDR if any, else reset & request IDR.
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
                queueLock.withLock { inFlightIdrGen = null }
                break
            } catch (e: MediaCodec.CodecException) {
                pendingOutputs = 0
                resetQueueLocked(rearmKeyframe = true)
                if (e.isTransient) {
                    runCatching { dec.flush() }
                    onKeyframeNeeded()
                } else if (e.isRecoverable) {
                    val fresh = recreateCodecOnWorker(dec)
                    if (fresh != null) {
                        dec = fresh
                        onKeyframeNeeded()
                    } else {
                        break
                    }
                } else {
                    onError("Decoder codec error: ${e.diagnosticInfo}")
                    break
                }
            } catch (t: Throwable) {
                queueLock.withLock { inFlightIdrGen = null }
                if (running.get()) {
                    onError("Decoder error: ${t.message}")
                }
                break
            }
        }
        queueLock.withLock { inFlightIdrGen = null }
    }
}
