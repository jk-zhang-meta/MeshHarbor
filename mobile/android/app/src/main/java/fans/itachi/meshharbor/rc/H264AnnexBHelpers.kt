package fans.itachi.meshharbor.rc

import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicLong

/**
 * Pure-Kotlin H.264 Annex-B NAL parsing, independent SPS/PPS caching, decoder generation
 * ownership gating, and software AVC decoder selection helpers shared by `H264SurfaceDecoder`
 * and JVM unit tests (K-05, P1-13..P1-15).
 */
object H264AnnexBHelpers {

    fun findNalRanges(data: ByteArray): List<Triple<Int, Int, Int>> {
        val starts = ArrayList<Pair<Int, Int>>()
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
                starts.add(i to sc)
                i += sc + 1
            } else {
                i++
            }
        }
        if (starts.isEmpty()) return emptyList()
        return buildList(starts.size) {
            for (idx in starts.indices) {
                val (pos, scLen) = starts[idx]
                val end = if (idx + 1 < starts.size) starts[idx + 1].first else data.size
                if (pos + scLen < data.size) {
                    val nalType = data[pos + scLen].toInt() and 0x1F
                    add(Triple(pos, end, nalType))
                }
            }
        }
    }

    fun containsNalType(data: ByteArray, targetNalType: Int): Boolean =
        findNalRanges(data).any { it.third == targetNalType }

    fun containsIdr(data: ByteArray): Boolean = containsNalType(data, 5)

    fun containsSps(data: ByteArray): Boolean = containsNalType(data, 7)

    fun containsPps(data: ByteArray): Boolean = containsNalType(data, 8)

    fun extractNalType(data: ByteArray, targetNalType: Int): ByteArray? {
        val ranges = findNalRanges(data).filter { it.third == targetNalType }
        if (ranges.isEmpty()) return null
        val totalLen = ranges.sumOf { it.second - it.first }
        val out = ByteArray(totalLen)
        var offset = 0
        for ((start, end, _) in ranges) {
            val len = end - start
            System.arraycopy(data, start, out, offset, len)
            offset += len
        }
        return out
    }

    fun extractSps(data: ByteArray): ByteArray? = extractNalType(data, 7)

    fun extractPps(data: ByteArray): ByteArray? = extractNalType(data, 8)

    fun extractSpsPps(data: ByteArray): ByteArray? {
        val ranges = findNalRanges(data).filter { it.third == 7 || it.third == 8 }
        if (ranges.isEmpty()) return null
        val totalLen = ranges.sumOf { it.second - it.first }
        val out = ByteArray(totalLen)
        var offset = 0
        for ((start, end, _) in ranges) {
            val len = end - start
            System.arraycopy(data, start, out, offset, len)
            offset += len
        }
        return out
    }

    /**
     * Independent SPS & PPS cache (P1-13):
     * - Updating with a standalone PPS packet NEVER overwrites a previously cached SPS.
     * - Updating with a standalone SPS packet NEVER overwrites a previously cached PPS.
     * - Prepends whichever of SPS and/or PPS is missing before an IDR in canonical `SPS -> PPS -> IDR` order.
     */
    class SpsPpsCache(
        val sps: ByteArray? = null,
        val pps: ByteArray? = null,
    ) {
        fun updateFrom(data: ByteArray): SpsPpsCache {
            val newSps = extractSps(data)
            val newPps = extractPps(data)
            if (newSps == null && newPps == null) return this
            return SpsPpsCache(
                sps = newSps ?: sps,
                pps = newPps ?: pps,
            )
        }

        fun prependMissingTo(frame: ByteArray): ByteArray {
            val ranges = findNalRanges(frame)
            if (ranges.isEmpty()) {
                val spsBytes = sps?.takeIf { it.isNotEmpty() }
                val ppsBytes = pps?.takeIf { it.isNotEmpty() }
                if (spsBytes == null && ppsBytes == null) return frame
                val total = (spsBytes?.size ?: 0) + (ppsBytes?.size ?: 0) + frame.size
                val out = ByteArray(total)
                var offset = 0
                if (spsBytes != null) {
                    System.arraycopy(spsBytes, 0, out, offset, spsBytes.size)
                    offset += spsBytes.size
                }
                if (ppsBytes != null) {
                    System.arraycopy(ppsBytes, 0, out, offset, ppsBytes.size)
                    offset += ppsBytes.size
                }
                System.arraycopy(frame, 0, out, offset, frame.size)
                return out
            }

            val spsRanges = ranges.filter { it.third == 7 }
            val ppsRanges = ranges.filter { it.third == 8 }
            val idrRanges = ranges.filter { it.third == 5 }
            val hasSps = spsRanges.isNotEmpty()
            val hasPps = ppsRanges.isNotEmpty()
            val needSps = !hasSps && sps != null && sps.isNotEmpty()
            val needPps = !hasPps && pps != null && pps.isNotEmpty()

            // Verify canonical ordering (`SPS -> PPS -> IDR`) even when both SPS and PPS are
            // already present in the incoming packet (handles malformed `PPS -> SPS -> IDR` or
            // `IDR -> SPS -> PPS` packets cleanly, P1-13).
            val lastSpsEnd = spsRanges.lastOrNull()?.second
            val firstPpsStart = ppsRanges.firstOrNull()?.first
            val lastPpsEnd = ppsRanges.lastOrNull()?.second
            val firstIdrStart = idrRanges.firstOrNull()?.first
            val spsAfterPps = lastSpsEnd != null && firstPpsStart != null && lastSpsEnd > firstPpsStart
            val spsAfterIdr = lastSpsEnd != null && firstIdrStart != null && lastSpsEnd > firstIdrStart
            val ppsAfterIdr = lastPpsEnd != null && firstIdrStart != null && lastPpsEnd > firstIdrStart
            val outOfOrder = spsAfterPps || spsAfterIdr || ppsAfterIdr

            if (!needSps && !needPps && !outOfOrder) return frame

            val effectiveSps = if (hasSps) extractSps(frame) else sps?.takeIf { it.isNotEmpty() }
            val effectivePps = if (hasPps) extractPps(frame) else pps?.takeIf { it.isNotEmpty() }
            val otherRanges = ranges.filter { it.third != 7 && it.third != 8 }
            val totalLen = (effectiveSps?.size ?: 0) +
                (effectivePps?.size ?: 0) +
                otherRanges.sumOf { it.second - it.first }
            val out = ByteArray(totalLen)
            var offset = 0
            if (effectiveSps != null) {
                System.arraycopy(effectiveSps, 0, out, offset, effectiveSps.size)
                offset += effectiveSps.size
            }
            if (effectivePps != null) {
                System.arraycopy(effectivePps, 0, out, offset, effectivePps.size)
                offset += effectivePps.size
            }
            for ((start, end, _) in otherRanges) {
                val len = end - start
                System.arraycopy(frame, start, out, offset, len)
                offset += len
            }
            return out
        }
    }

    fun prependSpsPpsIfMissing(frame: ByteArray, cachedSpsPps: ByteArray?): ByteArray {
        if (cachedSpsPps == null || cachedSpsPps.isEmpty()) return frame
        return SpsPpsCache().updateFrom(cachedSpsPps).prependMissingTo(frame)
    }

    fun chooseSoftwareAvcDecoderName(candidateNames: List<String>): String? {
        val preferred = listOf("c2.android.avc.decoder", "OMX.google.h264.decoder")
        for (pref in preferred) {
            candidateNames.firstOrNull { it.equals(pref, ignoreCase = true) }?.let { return it }
        }
        return candidateNames.firstOrNull { name ->
            val lower = name.lowercase()
            lower.startsWith("c2.android.") || lower.startsWith("omx.google.") || lower.contains(".sw.")
        }
    }
}

/**
 * Pure-Kotlin monotonic generation & running-state coordinator for `H264SurfaceDecoder` (P1-14, P1-15).
 * Ensures:
 * - Teardown invalidates `currentGen` BEFORE joining any worker.
 * - Superseded workers cannot install a codec or clear a newer worker's `running` flag.
 * - Every worker exit finalizes `running = false` for its owning generation so recovery restarts cleanly.
 */
class DecoderWorkerGenerationGate {
    private val currentGen = AtomicLong(0L)
    private val running = AtomicBoolean(false)

    val isRunning: Boolean
        get() = running.get()

    val generation: Long
        get() = currentGen.get()

    fun invalidateBeforeTeardown(): Long {
        val next = currentGen.incrementAndGet()
        running.set(false)
        return next
    }

    fun beginStart(): Long {
        val gen = currentGen.incrementAndGet()
        running.set(true)
        return gen
    }

    fun isCurrentOwner(workerGen: Long): Boolean = running.get() && currentGen.get() == workerGen

    /**
     * Atomically verifies `isCurrentOwner(workerGen)` AND executes [action] while holding
     * [lifecycleLock] (P1-15), preventing any TOCTOU window where a stale worker passes an
     * ownership check, loses ownership to teardown/restart, and then resets the replacement
     * decoder's shared frame queue.
     */
    inline fun runIfCurrentOwnerLocked(
        lifecycleLock: Any,
        workerGen: Long,
        action: () -> Unit,
    ): Boolean = synchronized(lifecycleLock) {
        if (!isCurrentOwner(workerGen)) {
            false
        } else {
            action()
            true
        }
    }

    fun finalizeWorkerExit(workerGen: Long): Boolean {
        return if (currentGen.get() == workerGen) {
            running.set(false)
            true
        } else {
            false
        }
    }
}

/**
 * Single-release atomic ownership guard for a `MediaCodec` instance (P1-15).
 *
 * Prevents concurrent `codec.stop()` / `codec.release()` while a decoder worker thread is still
 * alive after a timed `join()`:
 * - The worker thread exclusively releases its codec in `finally` via [tryClaimFromWorker].
 * - External teardown (`completeStopUnlocked`) may claim release ONLY when `!workerStillAlive`
 *   via [tryClaimFromTeardown].
 */
class CodecReleaseGuard {
    private val released = AtomicBoolean(false)

    val isReleased: Boolean
        get() = released.get()

    fun tryClaimFromWorker(): Boolean = released.compareAndSet(false, true)

    fun tryClaimFromTeardown(workerStillAlive: Boolean): Boolean {
        if (workerStillAlive) return false
        return released.compareAndSet(false, true)
    }
}
