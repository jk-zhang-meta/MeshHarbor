package fans.itachi.meshharbor.rc

import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

class H264DecoderHelpersTest {

    @Test
    fun extractsSpsPpsAndPrependsBeforeBareIdrWithoutDuplicating() {
        val sps = byteArrayOf(0, 0, 0, 1, 0x67, 0x42, 0x00, 0x1E)
        val pps = byteArrayOf(0, 0, 0, 1, 0x68, 0xCE.toByte(), 0x3C, 0x80.toByte())
        val spsPpsPacket = sps + pps
        val bareIdr = byteArrayOf(0, 0, 0, 1, 0x65, 0x88.toByte(), 0x84.toByte(), 0x01)
        val deltaSlice = byteArrayOf(0, 0, 1, 0x41, 0x9A.toByte(), 0x11)

        // SPS/PPS alone MUST NOT be treated as an IDR keyframe
        assertFalse(H264AnnexBHelpers.containsIdr(spsPpsPacket))
        assertTrue(H264AnnexBHelpers.containsSps(spsPpsPacket))
        assertFalse(H264AnnexBHelpers.containsIdr(deltaSlice))
        assertTrue(H264AnnexBHelpers.containsIdr(bareIdr))

        // Extract SPS/PPS and prepend to bare IDR (handles remote resolution/SPS split packets)
        val extracted = H264AnnexBHelpers.extractSpsPps(spsPpsPacket)
        assertNotNull(extracted)
        assertArrayEquals(spsPpsPacket, extracted)

        val combined = H264AnnexBHelpers.prependSpsPpsIfMissing(bareIdr, extracted)
        assertTrue(H264AnnexBHelpers.containsSps(combined))
        assertTrue(H264AnnexBHelpers.containsIdr(combined))
        assertArrayEquals(spsPpsPacket + bareIdr, combined)

        // Already-prefixed IDR must NOT duplicate SPS/PPS
        val notDuplicated = H264AnnexBHelpers.prependSpsPpsIfMissing(combined, extracted)
        assertArrayEquals(combined, notDuplicated)
    }

    @Test
    fun p113SeparateSpsThenPpsThenIdrMaintainsBothParameterSetsIndependently() {
        val sps = byteArrayOf(0, 0, 0, 1, 0x67, 0x42, 0x00, 0x1E)
        val pps = byteArrayOf(0, 0, 0, 1, 0x68, 0xCE.toByte(), 0x3C, 0x80.toByte())
        val bareIdr = byteArrayOf(0, 0, 0, 1, 0x65, 0x88.toByte(), 0x84.toByte(), 0x01)

        // 1. Standalone SPS arrives, followed by standalone PPS (MUST NOT overwrite SPS!)
        var cache = H264AnnexBHelpers.SpsPpsCache()
        cache = cache.updateFrom(sps)
        assertNotNull(cache.sps)
        assertNull(cache.pps)

        cache = cache.updateFrom(pps)
        assertArrayEquals("Standalone PPS MUST NOT overwrite cached SPS", sps, cache.sps)
        assertArrayEquals("Standalone PPS MUST be cached independently", pps, cache.pps)

        // 2. Bare IDR arrives -> prepends BOTH SPS and PPS in canonical SPS -> PPS -> IDR order
        val hydrated = cache.prependMissingTo(bareIdr)
        assertTrue(H264AnnexBHelpers.containsSps(hydrated))
        assertTrue(H264AnnexBHelpers.containsPps(hydrated))
        assertTrue(H264AnnexBHelpers.containsIdr(hydrated))
        assertArrayEquals(sps + pps + bareIdr, hydrated)

        // 3. IDR containing SPS only (missing PPS) -> inserts missing PPS right after SPS!
        val spsOnlyIdr = sps + bareIdr
        val hydratedMissingPps = cache.prependMissingTo(spsOnlyIdr)
        assertArrayEquals(sps + pps + bareIdr, hydratedMissingPps)

        // 4. IDR containing PPS only (missing SPS) -> prepends missing SPS!
        val ppsOnlyIdr = pps + bareIdr
        val hydratedMissingSps = cache.prependMissingTo(ppsOnlyIdr)
        assertArrayEquals(sps + pps + bareIdr, hydratedMissingSps)

        // 5. Malformed out-of-order packets (`PPS -> SPS -> IDR`, `IDR -> PPS -> SPS`, `SPS -> IDR -> PPS`)
        //    MUST be canonicalized to `SPS -> PPS -> IDR` (P1-13)!
        assertArrayEquals(sps + pps + bareIdr, cache.prependMissingTo(pps + sps + bareIdr))
        assertArrayEquals(sps + pps + bareIdr, cache.prependMissingTo(bareIdr + pps + sps))
        assertArrayEquals(sps + pps + bareIdr, cache.prependMissingTo(sps + bareIdr + pps))
    }

    @Test
    fun p115CodecReleaseGuardBlocksTeardownWhileWorkerAliveAndReleasesExactlyOnce() {
        // Case 1: join(400L) timed out and worker thread is STILL alive -> teardown MUST NOT touch codec!
        val guardLive = CodecReleaseGuard()
        assertFalse(guardLive.isReleased)
        assertFalse(
            "Teardown MUST NOT claim MediaCodec release while worker thread is still alive",
            guardLive.tryClaimFromTeardown(workerStillAlive = true),
        )
        assertFalse(guardLive.isReleased)

        // Worker exits into finally -> exclusively claims and releases codec
        assertTrue(guardLive.tryClaimFromWorker())
        assertTrue(guardLive.isReleased)
        // Neither worker nor teardown can double-release
        assertFalse(guardLive.tryClaimFromWorker())
        assertFalse(guardLive.tryClaimFromTeardown(workerStillAlive = false))

        // Case 2: Worker never started / already dead before reaching finally -> teardown releases cleanly once
        val guardDead = CodecReleaseGuard()
        assertTrue(guardDead.tryClaimFromTeardown(workerStillAlive = false))
        assertTrue(guardDead.isReleased)
        assertFalse(guardDead.tryClaimFromWorker())
    }

    @Test
    fun p114AndP115DecoderGenerationGateFinalizesRunningAndBlocksStaleWorker() {
        val gate = DecoderWorkerGenerationGate()
        assertFalse(gate.isRunning)

        // Worker 1 starts
        val gen1 = gate.beginStart()
        assertTrue(gate.isRunning)
        assertTrue(gate.isCurrentOwner(gen1))

        // Worker 1 exits on fatal error -> finally clears running so recovery can restart (P1-14)
        assertTrue(gate.finalizeWorkerExit(gen1))
        assertFalse(gate.isRunning)
        assertFalse(gate.isCurrentOwner(gen1))

        // Worker 2 starts after recovery
        val gen2 = gate.beginStart()
        assertTrue(gen2 > gen1)
        assertTrue(gate.isRunning)
        assertTrue(gate.isCurrentOwner(gen2))
        assertFalse(gate.isCurrentOwner(gen1))

        // Teardown invalidates gen2 BEFORE join, then Worker 3 starts on reattached Surface (P1-15)
        gate.invalidateBeforeTeardown()
        assertFalse(gate.isRunning)
        assertFalse(gate.isCurrentOwner(gen2))

        val gen3 = gate.beginStart()
        assertTrue(gate.isCurrentOwner(gen3))
        // Surviving old Worker 2 CANNOT claim ownership or clear Worker 3's running state!
        assertFalse(gate.isCurrentOwner(gen2))
        assertFalse(gate.finalizeWorkerExit(gen2))
        assertTrue("Stale worker exit MUST NOT clear newer worker running state", gate.isRunning)
        assertTrue(gate.isCurrentOwner(gen3))
    }

    @Test
    fun selectsAndroidSoftwareAvcDecoderFallbackCleanly() {
        val onePlus8tCodecs = listOf(
            "c2.qti.avc.decoder",
            "c2.qti.avc.decoder.low_latency",
            "c2.android.avc.decoder",
            "OMX.google.h264.decoder",
        )
        assertEquals("c2.android.avc.decoder", H264AnnexBHelpers.chooseSoftwareAvcDecoderName(onePlus8tCodecs))

        val legacyCodecs = listOf("OMX.qcom.video.decoder.avc", "OMX.google.h264.decoder")
        assertEquals("OMX.google.h264.decoder", H264AnnexBHelpers.chooseSoftwareAvcDecoderName(legacyCodecs))

        assertNull(H264AnnexBHelpers.chooseSoftwareAvcDecoderName(listOf("c2.qti.avc.decoder")))
    }

    @Test
    fun p115AtomicRunIfCurrentOwnerLockedPreventsStaleWorkerFromClearingReplacementQueue() {
        val gate = DecoderWorkerGenerationGate()
        val lifecycleLock = Any()
        val sharedQueue = ArrayDeque<String>()

        // 1. Direct sequential TOCTOU check: stale gen1 loses ownership during teardown/restart -> MUST NOT clear gen2's frames
        val gen1 = gate.beginStart()
        sharedQueue.addLast("gen1-frame")
        val gen2 = synchronized(lifecycleLock) {
            gate.invalidateBeforeTeardown()
            sharedQueue.clear()
            val next = gate.beginStart()
            sharedQueue.addLast("gen2-idr")
            next
        }
        val staleResetRan = gate.runIfCurrentOwnerLocked(lifecycleLock, gen1) {
            sharedQueue.clear()
        }
        assertFalse("Superseded gen1 MUST NOT reset shared queue", staleResetRan)
        assertEquals(listOf("gen2-idr"), sharedQueue.toList())

        // Current owner gen2 resets cleanly
        val ownerResetRan = gate.runIfCurrentOwnerLocked(lifecycleLock, gen2) {
            sharedQueue.clear()
        }
        assertTrue("Current owner gen2 MUST be allowed to reset shared queue", ownerResetRan)
        assertTrue(sharedQueue.isEmpty())

        // 2. Multithreaded contention across 200 iterations: stale worker racing teardown+restart
        //    on lifecycleLock can NEVER clear replacement worker's queued IDR frames!
        for (iter in 0 until 200) {
            val iterGate = DecoderWorkerGenerationGate()
            val iterLock = Any()
            val queue = ArrayDeque<String>()
            val oldGen = iterGate.beginStart()
            queue.addLast("old-$iter")

            val startBarrier = java.util.concurrent.CountDownLatch(1)
            val staleThread = Thread {
                startBarrier.await()
                iterGate.runIfCurrentOwnerLocked(iterLock, oldGen) {
                    queue.clear()
                }
            }
            val restartThread = Thread {
                startBarrier.await()
                synchronized(iterLock) {
                    iterGate.invalidateBeforeTeardown()
                    queue.clear()
                    iterGate.beginStart()
                    queue.addLast("new-idr-$iter")
                }
            }
            staleThread.start()
            restartThread.start()
            startBarrier.countDown()
            staleThread.join(5000)
            restartThread.join(5000)

            assertEquals(
                "Replacement decoder IDR frame MUST NEVER be cleared by racing stale worker (iter=$iter)",
                listOf("new-idr-$iter"),
                queue.toList(),
            )
        }
    }
}
