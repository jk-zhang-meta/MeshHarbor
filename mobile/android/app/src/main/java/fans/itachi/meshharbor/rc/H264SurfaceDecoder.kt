package fans.itachi.meshharbor.rc

import android.media.MediaCodec
import android.media.MediaFormat
import android.os.Build
import android.view.Surface
import java.util.concurrent.ArrayBlockingQueue
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicBoolean

/**
 * Low-latency hardware H.264 Annex-B decoder bound directly to an Android Surface
 * (TextureView/SurfaceView) fed from `NativeCallbacks.onVideoFrame`.
 *
 * Key invariants:
 * - Waits for an IDR keyframe before feeding decoder after start or reset.
 * - Drops stale non-keyframes under queue pressure so viewer latency stays near real-time.
 * - Reports dynamic output resolution & live FPS to the Compose viewer HUD.
 */
class H264SurfaceDecoder(
    private val onVideoMetrics: (width: Int, height: Int, fps: Int) -> Unit,
    private val onError: (String) -> Unit,
) {
    private data class EncodedFrame(
        val annexB: ByteArray,
        val ptsUs: Long,
        val isKeyframe: Boolean,
    )

    private val frameQueue = ArrayBlockingQueue<EncodedFrame>(32)
    private val running = AtomicBoolean(false)
    private val waitingForKeyframe = AtomicBoolean(true)
    private val lock = Any()

    private var surface: Surface? = null
    private var codec: MediaCodec? = null
    private var workerThread: Thread? = null

    @Volatile
    private var videoWidth = 1920

    @Volatile
    private var videoHeight = 1080

    fun attachSurface(newSurface: Surface) {
        synchronized(lock) {
            surface = newSurface
            waitingForKeyframe.set(true)
            startDecoderLocked(newSurface)
        }
    }

    fun detachSurface() {
        synchronized(lock) {
            stopDecoderLocked()
            surface = null
        }
    }

    fun submitFrame(annexB: ByteArray, ptsUs: Long, isKeyframe: Boolean) {
        if (!running.get() || annexB.isEmpty()) return
        val waiting = waitingForKeyframe.get()
        var hasIdrOrConfig = isKeyframe
        if (!hasIdrOrConfig && waiting) {
            hasIdrOrConfig = containsIdrOrSps(annexB)
        }
        if (waiting && !hasIdrOrConfig) {
            return
        }
        val item = EncodedFrame(annexB, ptsUs, hasIdrOrConfig)
        if (!frameQueue.offer(item)) {
            if (!hasIdrOrConfig) {
                hasIdrOrConfig = containsIdrOrSps(annexB)
            }
            // Drop oldest non-keyframes first to keep latency bounded
            if (hasIdrOrConfig) {
                frameQueue.clear()
                frameQueue.offer(EncodedFrame(annexB, ptsUs, true))
            } else {
                frameQueue.poll()
                frameQueue.offer(item)
            }
        }
    }

    fun release() {
        detachSurface()
        frameQueue.clear()
    }

    private fun startDecoderLocked(targetSurface: Surface) {
        stopDecoderLocked()
        try {
            val dec = MediaCodec.createDecoderByType(MediaFormat.MIMETYPE_VIDEO_AVC)
            val format = MediaFormat.createVideoFormat(MediaFormat.MIMETYPE_VIDEO_AVC, videoWidth, videoHeight).apply {
                setInteger(MediaFormat.KEY_PRIORITY, 0)
                if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
                    setInteger(MediaFormat.KEY_LOW_LATENCY, 1)
                }
            }
            dec.configure(format, targetSurface, null, 0)
            dec.start()
            codec = dec
            running.set(true)

            val thread = Thread({ runDecodeLoop(dec) }, "mh-h264-decoder").apply { isDaemon = true }
            workerThread = thread
            thread.start()
        } catch (t: Throwable) {
            onError("H.264 decoder init failed: ${t.message}")
            stopDecoderLocked()
        }
    }

    private fun stopDecoderLocked() {
        running.set(false)
        frameQueue.clear()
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

    private fun runDecodeLoop(dec: MediaCodec) {
        val info = MediaCodec.BufferInfo()
        var fpsWindowStartMs = System.currentTimeMillis()
        var framesInWindow = 0
        var pendingOutputs = 0
        var lastInputQueuedMs = 0L

        while (running.get()) {
            try {
                // Event-driven wait: block completely via `take()` (0 CPU wakeups!) whenever
                // no decoded output frames are in flight; only use a short poll window while
                // draining recently queued frames from the hardware decoder pipeline.
                val frame = if (pendingOutputs > 0 && System.currentTimeMillis() - lastInputQueuedMs < 250L) {
                    frameQueue.poll(10L, TimeUnit.MILLISECONDS)
                } else {
                    pendingOutputs = 0
                    frameQueue.take()
                }
                if (frame != null) {
                    if (waitingForKeyframe.get()) {
                        if (!frame.isKeyframe) continue
                        waitingForKeyframe.set(false)
                    }
                    val inIdx = dec.dequeueInputBuffer(10_000L)
                    if (inIdx >= 0) {
                        val inBuf = dec.getInputBuffer(inIdx)
                        if (inBuf != null) {
                            inBuf.clear()
                            if (inBuf.capacity() >= frame.annexB.size) {
                                inBuf.put(frame.annexB)
                                val flags = if (frame.isKeyframe) MediaCodec.BUFFER_FLAG_KEY_FRAME else 0
                                dec.queueInputBuffer(inIdx, 0, frame.annexB.size, frame.ptsUs, flags)
                                pendingOutputs = (pendingOutputs + 1).coerceAtMost(8)
                                lastInputQueuedMs = System.currentTimeMillis()
                            } else {
                                dec.queueInputBuffer(inIdx, 0, 0, frame.ptsUs, 0)
                            }
                        }
                    }
                }

                var drained = 0
                while (running.get() && drained < 4) {
                    val outIdx = dec.dequeueOutputBuffer(info, 0L)
                    when {
                        outIdx == MediaCodec.INFO_TRY_AGAIN_LATER -> break
                        outIdx == MediaCodec.INFO_OUTPUT_FORMAT_CHANGED -> {
                            val fmt = dec.outputFormat
                            val w = fmt.getInteger(MediaFormat.KEY_WIDTH)
                            val h = fmt.getInteger(MediaFormat.KEY_HEIGHT)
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
            } catch (_: InterruptedException) {
                break
            } catch (e: MediaCodec.CodecException) {
                if (e.isRecoverable) {
                    runCatching { dec.flush() }
                    pendingOutputs = 0
                    waitingForKeyframe.set(true)
                } else {
                    onError("Decoder codec error: ${e.diagnosticInfo}")
                    break
                }
            } catch (t: Throwable) {
                if (running.get()) {
                    onError("Decoder error: ${t.message}")
                }
                break
            }
        }
    }

    private fun containsIdrOrSps(data: ByteArray): Boolean {
        var i = 0
        while (i + 4 < data.size) {
            val sc = when {
                data[i] == 0.toByte() && data[i + 1] == 0.toByte() && data[i + 2] == 0.toByte() && data[i + 3] == 1.toByte() -> 4
                data[i] == 0.toByte() && data[i + 1] == 0.toByte() && data[i + 2] == 1.toByte() -> 3
                else -> 0
            }
            if (sc > 0) {
                val nal = data[i + sc].toInt() and 0x1F
                if (nal == 5 || nal == 7) return true
                i += sc + 1
            } else {
                i++
            }
        }
        return false
    }
}
