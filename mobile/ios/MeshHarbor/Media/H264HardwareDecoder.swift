import AVFoundation
import CoreMedia
import Foundation
import UIKit
import VideoToolbox

/// Hardware-accelerated H.264 Annex-B -> `AVSampleBufferDisplayLayer` decoder
/// for the MeshHarbor Meeting-Style View-Only PC Viewer.
///
/// Key invariants:
/// - Runs Annex-B parsing, AVCC packing, and `AVSampleBufferVideoRenderer.enqueue`
///   strictly off `DispatchQueue.main` on a dedicated bounded high-QoS serial queue
///   (UI/layer attachment stays on `@MainActor`).
/// - Flushes & rearms (`waitingForIDR = true`) ONLY when SPS/PPS bytes actually change,
///   never on repeated identical IDR parameter sets.
/// - Clears `waitingForIDR` ONLY after confirmed enqueue of an IDR sample buffer.
/// - Observes `UIApplication.willEnterForegroundNotification`, renderer `.failed`, and
///   queue/renderer backpressure drops to flush, rearm, and immediately trigger `onKeyframeNeeded`.
/// - Uses `CMVideoFormatDescriptionGetPresentationDimensions` with clean aperture & PAR.
final class H264HardwareDecoder: @unchecked Sendable {
    private struct PendingFrame {
        let annexB: Data
        let ptsUs: UInt64
        let isIDR: Bool
        let generation: UInt64
    }

    private static let maxQueueCapacity = 3

    private let lock = NSLock()
    private let decodeQueue = DispatchQueue(
        label: "fans.itachi.meshharbor.h264.decode",
        qos: .userInteractive
    )

    private weak var displayLayer: AVSampleBufferDisplayLayer?
    private weak var videoRenderer: AVSampleBufferVideoRenderer?
    private var pendingFlushRenderers: [AVSampleBufferVideoRenderer] = []

    private var pendingFrames: [PendingFrame] = []
    private var drainScheduled = false
    private var generation: UInt64 = 0
    private var flushedGeneration: UInt64 = 0
    private var inFlightIDRGeneration: UInt64?

    private var spsData: Data?
    private var ppsData: Data?
    private var formatDescription: CMVideoFormatDescription?
    private var waitingForIDR = true
    private var lastDimensions: CGSize = .zero
    private var foregroundObserver: NSObjectProtocol?

    private var _onVideoSizeChanged: (@Sendable (CGSize) -> Void)?
    private var _onFrameDecoded: (@Sendable () -> Void)?
    private var _onKeyframeNeeded: (@Sendable () -> Void)?

    var onVideoSizeChanged: (@Sendable (CGSize) -> Void)? {
        get {
            lock.lock()
            defer { lock.unlock() }
            return _onVideoSizeChanged
        }
        set {
            lock.lock()
            _onVideoSizeChanged = newValue
            lock.unlock()
        }
    }

    var onFrameDecoded: (@Sendable () -> Void)? {
        get {
            lock.lock()
            defer { lock.unlock() }
            return _onFrameDecoded
        }
        set {
            lock.lock()
            _onFrameDecoded = newValue
            lock.unlock()
        }
    }

    var onKeyframeNeeded: (@Sendable () -> Void)? {
        get {
            lock.lock()
            defer { lock.unlock() }
            return _onKeyframeNeeded
        }
        set {
            lock.lock()
            _onKeyframeNeeded = newValue
            lock.unlock()
        }
    }

    init() {
        foregroundObserver = NotificationCenter.default.addObserver(
            forName: UIApplication.willEnterForegroundNotification,
            object: nil,
            queue: nil
        ) { [weak self] _ in
            self?.handleWillEnterForeground()
        }
    }

    deinit {
        if let observer = foregroundObserver {
            NotificationCenter.default.removeObserver(observer)
        }
    }

    /// Attach or detach the UI-owned `AVSampleBufferDisplayLayer` (call on MainActor).
    func attach(layer: AVSampleBufferDisplayLayer?) {
        let renderer = layer?.sampleBufferRenderer
        var notifyKeyframe: (@Sendable () -> Void)?
        var shouldScheduleDrain = false

        lock.lock()
        if displayLayer === layer {
            lock.unlock()
            return
        }
        if let oldRenderer = videoRenderer, oldRenderer !== renderer,
           !pendingFlushRenderers.contains(where: { $0 === oldRenderer }) {
            pendingFlushRenderers.append(oldRenderer)
        }
        displayLayer = layer
        videoRenderer = renderer
        generation &+= 1
        waitingForIDR = true
        inFlightIDRGeneration = nil
        pendingFrames.removeAll(keepingCapacity: true)
        shouldScheduleDrain = scheduleDrainLocked()
        if layer != nil {
            notifyKeyframe = _onKeyframeNeeded
        }
        lock.unlock()

        scheduleDecodeDrainIfNeeded(shouldScheduleDrain)
        notifyKeyframe?()
    }

    /// Safely detach `layer` and schedule its renderer flush strictly on `decodeQueue`.
    func detach(layer: AVSampleBufferDisplayLayer) {
        let renderer = layer.sampleBufferRenderer
        var shouldScheduleDrain = false

        lock.lock()
        if displayLayer === layer {
            displayLayer = nil
            videoRenderer = nil
            generation &+= 1
            waitingForIDR = true
            inFlightIDRGeneration = nil
            pendingFrames.removeAll(keepingCapacity: true)
        }
        if !pendingFlushRenderers.contains(where: { $0 === renderer }) {
            pendingFlushRenderers.append(renderer)
        }
        shouldScheduleDrain = scheduleDrainLocked()
        lock.unlock()

        scheduleDecodeDrainIfNeeded(shouldScheduleDrain)
    }

    func reset() {
        var shouldScheduleDrain = false
        lock.lock()
        generation &+= 1
        waitingForIDR = true
        inFlightIDRGeneration = nil
        spsData = nil
        ppsData = nil
        formatDescription = nil
        pendingFrames.removeAll(keepingCapacity: true)
        shouldScheduleDrain = scheduleDrainLocked()
        lock.unlock()

        scheduleDecodeDrainIfNeeded(shouldScheduleDrain)
    }

    func enqueueAnnexBFrame(_ annexB: Data, ptsUs: UInt64, isKeyframeHint: Bool) {
        guard !annexB.isEmpty else { return }
        let hasIDR = Self.containsIDR(annexB)

        var shouldScheduleDrain = false
        var keyframeCallback: (@Sendable () -> Void)?

        lock.lock()
        // While awaiting an IDR, accept a bounded contiguous tail of delta frames
        // ONLY if an IDR for the current generation is already queued or in flight.
        if waitingForIDR && !hasIDR && !hasPendingIDRForCurrentGenerationLocked() {
            lock.unlock()
            return
        }

        let item = PendingFrame(annexB: annexB, ptsUs: ptsUs, isIDR: hasIDR, generation: generation)
        if pendingFrames.count >= Self.maxQueueCapacity {
            if item.isIDR {
                pendingFrames.removeAll(keepingCapacity: true)
                pendingFrames.append(item)
            } else if let idrIdx = pendingFrames.lastIndex(where: { $0.isIDR && $0.generation == generation }), idrIdx > 0 {
                // Retain valid IDR + clean contiguous tail under backpressure.
                pendingFrames.removeFirst(idrIdx)
                pendingFrames.append(item)
            } else {
                // Queue overflow cannot preserve a valid reference chain -> drop, fence & request IDR.
                pendingFrames.removeAll(keepingCapacity: true)
                generation &+= 1
                waitingForIDR = true
                inFlightIDRGeneration = nil
                keyframeCallback = _onKeyframeNeeded
            }
        } else {
            pendingFrames.append(item)
        }

        if !pendingFrames.isEmpty || flushedGeneration < generation || !pendingFlushRenderers.isEmpty {
            shouldScheduleDrain = scheduleDrainLocked()
        }
        lock.unlock()

        keyframeCallback?()
        scheduleDecodeDrainIfNeeded(shouldScheduleDrain)
    }

    // MARK: - Foreground Recovery & Serial Decode Loop

    private func scheduleDrainLocked() -> Bool {
        if !drainScheduled {
            drainScheduled = true
            return true
        }
        return false
    }

    private func scheduleDecodeDrainIfNeeded(_ shouldSchedule: Bool) {
        guard shouldSchedule else { return }
        decodeQueue.async { [weak self] in
            self?.drainPendingFrames()
        }
    }

    private func hasPendingIDRForCurrentGenerationLocked() -> Bool {
        if inFlightIDRGeneration == generation {
            return true
        }
        return pendingFrames.contains { $0.isIDR && $0.generation == generation }
    }

    private func handleWillEnterForeground() {
        var shouldScheduleDrain = false
        lock.lock()
        generation &+= 1
        waitingForIDR = true
        inFlightIDRGeneration = nil
        pendingFrames.removeAll(keepingCapacity: true)
        let keyframeCallback = _onKeyframeNeeded
        shouldScheduleDrain = scheduleDrainLocked()
        lock.unlock()

        scheduleDecodeDrainIfNeeded(shouldScheduleDrain)
        keyframeCallback?()
    }

    private func drainPendingFrames() {
        while true {
            var detachRenderers: [AVSampleBufferVideoRenderer] = []
            var flushCurrentRenderer: AVSampleBufferVideoRenderer?
            var nextFrame: PendingFrame?

            lock.lock()
            if !pendingFlushRenderers.isEmpty {
                detachRenderers = pendingFlushRenderers
                pendingFlushRenderers.removeAll(keepingCapacity: true)
            }
            if flushedGeneration < generation {
                flushCurrentRenderer = videoRenderer
                flushedGeneration = generation
            }
            if detachRenderers.isEmpty && flushCurrentRenderer == nil {
                while let first = pendingFrames.first,
                      first.generation != generation || (waitingForIDR && !first.isIDR) {
                    pendingFrames.removeFirst()
                }
                if pendingFrames.isEmpty {
                    drainScheduled = false
                    lock.unlock()
                    return
                }
                let frame = pendingFrames.removeFirst()
                if frame.isIDR {
                    inFlightIDRGeneration = frame.generation
                }
                nextFrame = frame
            }
            lock.unlock()

            for renderer in detachRenderers {
                renderer.flush()
            }
            flushCurrentRenderer?.flush()
            if let frame = nextFrame {
                processFrameOnDecodeQueue(frame)
            }
        }
    }

    private func processFrameOnDecodeQueue(_ frame: PendingFrame) {
        let nalus = Self.splitAnnexBNALUs(frame.annexB)
        guard !nalus.isEmpty else {
            handleFrameSubmissionFailure(
                failedGeneration: frame.generation,
                wasIDR: frame.isIDR,
                flushRenderer: false
            )
            return
        }

        var containsIDR = false
        var sliceNALUs: [Data] = []
        var spsCandidate: Data?
        var ppsCandidate: Data?

        for nalu in nalus {
            guard let firstByte = nalu.first else { continue }
            let nalType = firstByte & 0x1F
            switch nalType {
            case 7: // SPS
                spsCandidate = nalu
            case 8: // PPS
                ppsCandidate = nalu
            case 5: // IDR slice
                containsIDR = true
                sliceNALUs.append(nalu)
            case 1: // Non-IDR coded slice
                sliceNALUs.append(nalu)
            default:
                // Skip AUD (9), SEI (6), filler (12), etc.
                break
            }
        }

        var effectiveGen = frame.generation
        var paramsContentChanged = false
        var needFlushBeforeDecode = false
        var formatDesc: CMVideoFormatDescription?
        var renderer: AVSampleBufferVideoRenderer?
        var decodedCallback: (@Sendable () -> Void)?
        var keyframeCallback: (@Sendable () -> Void)?
        var sizeChangedDispatch: ((@Sendable (CGSize) -> Void), CGSize)?
        var shouldDropStale = false
        var shouldDropForGate = false

        lock.lock()
        if frame.generation != generation {
            if inFlightIDRGeneration == frame.generation {
                inFlightIDRGeneration = nil
            }
            shouldDropStale = true
        } else {
            let hadFormatDescription = (formatDescription != nil)
            if let sps = spsCandidate, spsData != sps {
                spsData = sps
                paramsContentChanged = true
            }
            if let pps = ppsCandidate, ppsData != pps {
                ppsData = pps
                paramsContentChanged = true
            }

            if paramsContentChanged || formatDescription == nil {
                sizeChangedDispatch = rebuildFormatDescriptionLocked()
                if paramsContentChanged && hadFormatDescription {
                    // Flush & rearm ONLY when SPS/PPS bytes genuinely changed (e.g. resolution change),
                    // never on identical repeated IDR parameter sets.
                    needFlushBeforeDecode = true
                    waitingForIDR = true
                    generation &+= 1
                    let newGen = generation
                    if containsIDR {
                        // Preserve any contiguous delta tail queued right behind this new-config IDR.
                        for idx in pendingFrames.indices where pendingFrames[idx].generation == effectiveGen {
                            let old = pendingFrames[idx]
                            pendingFrames[idx] = PendingFrame(
                                annexB: old.annexB,
                                ptsUs: old.ptsUs,
                                isIDR: old.isIDR,
                                generation: newGen
                            )
                        }
                        inFlightIDRGeneration = newGen
                    } else {
                        inFlightIDRGeneration = nil
                        pendingFrames.removeAll(keepingCapacity: true)
                    }
                    effectiveGen = newGen
                }
            }

            formatDesc = formatDescription
            renderer = videoRenderer
            decodedCallback = _onFrameDecoded
            keyframeCallback = _onKeyframeNeeded

            if waitingForIDR && !containsIDR {
                shouldDropForGate = true
            }
        }
        lock.unlock()

        if let (cb, newSize) = sizeChangedDispatch {
            DispatchQueue.main.async {
                cb(newSize)
            }
        }

        if shouldDropStale {
            return
        }

        if needFlushBeforeDecode {
            renderer?.flush()
            lock.lock()
            if flushedGeneration < effectiveGen {
                flushedGeneration = effectiveGen
            }
            lock.unlock()
            if !containsIDR {
                keyframeCallback?()
                return
            }
        }

        if shouldDropForGate {
            clearInFlightIDR(effectiveGen)
            return
        }

        guard let renderer else {
            clearInFlightIDR(effectiveGen)
            return
        }

        guard let formatDesc, !sliceNALUs.isEmpty else {
            handleFrameSubmissionFailure(
                failedGeneration: effectiveGen,
                wasIDR: containsIDR || frame.isIDR,
                flushRenderer: false
            )
            return
        }

        if renderer.status == .failed {
            renderer.flush()
            handleFrameSubmissionFailure(
                failedGeneration: effectiveGen,
                wasIDR: true,
                flushRenderer: true
            )
            return
        }

        guard renderer.isReadyForMoreMediaData else {
            // Backpressure drop: rearm IDR gate, discard trailing deltas, and ask sender for a fresh keyframe.
            handleFrameSubmissionFailure(
                failedGeneration: effectiveGen,
                wasIDR: true,
                flushRenderer: false
            )
            return
        }

        guard let sampleBuffer = Self.makeAVCCSampleBuffer(
            sliceNALUs: sliceNALUs,
            formatDescription: formatDesc,
            ptsUs: frame.ptsUs
        ) else {
            handleFrameSubmissionFailure(
                failedGeneration: effectiveGen,
                wasIDR: true,
                flushRenderer: false
            )
            return
        }

        // Verify generation is still current right before enqueuing.
        lock.lock()
        let stillCurrentBeforeEnqueue = (generation == effectiveGen)
        if !stillCurrentBeforeEnqueue && inFlightIDRGeneration == effectiveGen {
            inFlightIDRGeneration = nil
        }
        lock.unlock()
        guard stillCurrentBeforeEnqueue else { return }

        renderer.enqueue(sampleBuffer)

        if renderer.status == .failed {
            renderer.flush()
            handleFrameSubmissionFailure(
                failedGeneration: effectiveGen,
                wasIDR: true,
                flushRenderer: true
            )
            return
        }

        // Clear `waitingForIDR` ONLY after confirmed enqueue of an IDR sample buffer
        // belonging to the CURRENT generation (never clear for a newer generation!).
        var frameAccepted = false
        lock.lock()
        if inFlightIDRGeneration == effectiveGen {
            inFlightIDRGeneration = nil
        }
        if generation == effectiveGen {
            if containsIDR {
                waitingForIDR = false
            }
            frameAccepted = true
        }
        lock.unlock()

        if frameAccepted {
            decodedCallback?()
        }
    }

    private func clearInFlightIDR(_ targetGeneration: UInt64) {
        lock.lock()
        if inFlightIDRGeneration == targetGeneration {
            inFlightIDRGeneration = nil
        }
        lock.unlock()
    }

    private func handleFrameSubmissionFailure(
        failedGeneration: UInt64,
        wasIDR: Bool,
        flushRenderer: Bool
    ) {
        var keyframeCallback: (@Sendable () -> Void)?
        lock.lock()
        if inFlightIDRGeneration == failedGeneration {
            inFlightIDRGeneration = nil
        }
        if generation == failedGeneration && (wasIDR || !waitingForIDR) {
            waitingForIDR = true
            pendingFrames.removeAll(keepingCapacity: true)
            generation &+= 1
            if flushRenderer {
                flushedGeneration = generation
            }
            keyframeCallback = _onKeyframeNeeded
        }
        lock.unlock()
        keyframeCallback?()
    }

    // MARK: - Format Description & AVCC Packing

    private func rebuildFormatDescriptionLocked() -> ((@Sendable (CGSize) -> Void), CGSize)? {
        guard let sps = spsData, let pps = ppsData, !sps.isEmpty, !pps.isEmpty else {
            return nil
        }
        var descOut: CMVideoFormatDescription?
        let status: OSStatus = sps.withUnsafeBytes { spsRaw in
            pps.withUnsafeBytes { ppsRaw in
                guard let spsPtr = spsRaw.baseAddress?.assumingMemoryBound(to: UInt8.self),
                      let ppsPtr = ppsRaw.baseAddress?.assumingMemoryBound(to: UInt8.self) else {
                    return kCMFormatDescriptionError_InvalidParameter
                }
                let pointers: [UnsafePointer<UInt8>] = [spsPtr, ppsPtr]
                let sizes: [Int] = [sps.count, pps.count]
                return pointers.withUnsafeBufferPointer { ptrBuf in
                    sizes.withUnsafeBufferPointer { sizeBuf in
                        CMVideoFormatDescriptionCreateFromH264ParameterSets(
                            allocator: kCFAllocatorDefault,
                            parameterSetCount: 2,
                            parameterSetPointers: ptrBuf.baseAddress!,
                            parameterSetSizes: sizeBuf.baseAddress!,
                            nalUnitHeaderLength: 4,
                            formatDescriptionOut: &descOut
                        )
                    }
                }
            }
        }

        guard status == noErr, let desc = descOut else { return nil }
        formatDescription = desc
        let newSize = CMVideoFormatDescriptionGetPresentationDimensions(
            desc,
            usePixelAspectRatio: true,
            useCleanAperture: true
        )
        if newSize.width > 0 && newSize.height > 0 && newSize != lastDimensions {
            lastDimensions = newSize
            if let cb = _onVideoSizeChanged {
                return (cb, newSize)
            }
        }
        return nil
    }

    private static func makeAVCCSampleBuffer(
        sliceNALUs: [Data],
        formatDescription: CMVideoFormatDescription,
        ptsUs: UInt64
    ) -> CMSampleBuffer? {
        var totalSize = 0
        for nalu in sliceNALUs {
            totalSize += 4 + nalu.count
        }
        guard totalSize > 4 else { return nil }

        // Allocate owned CMBlockBuffer memory so buffer remains valid asynchronously on GPU thread.
        var blockBuffer: CMBlockBuffer?
        let allocStatus = CMBlockBufferCreateWithMemoryBlock(
            allocator: kCFAllocatorDefault,
            memoryBlock: nil,
            blockLength: totalSize,
            blockAllocator: kCFAllocatorDefault,
            customBlockSource: nil,
            offsetToData: 0,
            dataLength: totalSize,
            flags: 0,
            blockBufferOut: &blockBuffer
        )
        guard allocStatus == kCMBlockBufferNoErr, let blockBuffer else { return nil }

        var offset = 0
        for nalu in sliceNALUs {
            var bigEndianLength = UInt32(nalu.count).bigEndian
            let lenStatus = withUnsafeBytes(of: &bigEndianLength) { rawLen in
                CMBlockBufferReplaceDataBytes(
                    with: rawLen.baseAddress!,
                    blockBuffer: blockBuffer,
                    offsetIntoDestination: offset,
                    dataLength: 4
                )
            }
            guard lenStatus == kCMBlockBufferNoErr else { return nil }
            offset += 4

            let payloadStatus = nalu.withUnsafeBytes { rawNalu in
                CMBlockBufferReplaceDataBytes(
                    with: rawNalu.baseAddress!,
                    blockBuffer: blockBuffer,
                    offsetIntoDestination: offset,
                    dataLength: nalu.count
                )
            }
            guard payloadStatus == kCMBlockBufferNoErr else { return nil }
            offset += nalu.count
        }

        var timing = CMSampleTimingInfo(
            duration: .invalid,
            presentationTimeStamp: ptsUs > 0 ? CMTime(value: Int64(ptsUs), timescale: 1_000_000) : .invalid,
            decodeTimeStamp: .invalid
        )
        var sampleSize = totalSize
        var sampleBuffer: CMSampleBuffer?

        let sampleStatus = CMSampleBufferCreateReady(
            allocator: kCFAllocatorDefault,
            dataBuffer: blockBuffer,
            formatDescription: formatDescription,
            sampleCount: 1,
            sampleTimingEntryCount: 1,
            sampleTimingArray: &timing,
            sampleSizeEntryCount: 1,
            sampleSizeArray: &sampleSize,
            sampleBufferOut: &sampleBuffer
        )
        guard sampleStatus == noErr, let sampleBuffer else { return nil }

        // Mark DisplayImmediately for minimal glass-to-glass remote viewing latency.
        if let attachments = CMSampleBufferGetSampleAttachmentsArray(sampleBuffer, createIfNecessary: true),
           CFArrayGetCount(attachments) > 0 {
            let dict = unsafeBitCast(CFArrayGetValueAtIndex(attachments, 0), to: CFMutableDictionary.self)
            CFDictionarySetValue(
                dict,
                Unmanaged.passUnretained(kCMSampleAttachmentKey_DisplayImmediately).toOpaque(),
                Unmanaged.passUnretained(kCFBooleanTrue).toOpaque()
            )
        }

        return sampleBuffer
    }

    // MARK: - Annex-B Start Code Scanner (3-byte & 4-byte)

    private static func containsIDR(_ data: Data) -> Bool {
        let count = data.count
        guard count >= 4 else { return false }
        return data.withUnsafeBytes { rawBuf in
            guard let bytes = rawBuf.baseAddress?.assumingMemoryBound(to: UInt8.self) else {
                return false
            }
            var i = 0
            while i + 3 < count {
                var sc = 0
                if i + 4 < count && bytes[i] == 0x00 && bytes[i + 1] == 0x00 && bytes[i + 2] == 0x00 && bytes[i + 3] == 0x01 {
                    sc = 4
                } else if bytes[i] == 0x00 && bytes[i + 1] == 0x00 && bytes[i + 2] == 0x01 {
                    sc = 3
                }
                if sc > 0 {
                    if (bytes[i + sc] & 0x1F) == 5 {
                        return true
                    }
                    i += sc + 1
                } else {
                    i += 1
                }
            }
            return false
        }
    }

    static func splitAnnexBNALUs(_ data: Data) -> [Data] {
        var result: [Data] = []
        let count = data.count
        guard count >= 4 else { return result }

        data.withUnsafeBytes { rawBuf in
            guard let bytes = rawBuf.baseAddress?.assumingMemoryBound(to: UInt8.self) else { return }

            var i = 0
            var naluStart: Int?

            while i < count {
                var startCodeLen = 0
                if i + 3 < count && bytes[i] == 0x00 && bytes[i + 1] == 0x00 && bytes[i + 2] == 0x00 && bytes[i + 3] == 0x01 {
                    startCodeLen = 4
                } else if i + 2 < count && bytes[i] == 0x00 && bytes[i + 1] == 0x00 && bytes[i + 2] == 0x01 {
                    startCodeLen = 3
                }

                if startCodeLen > 0 {
                    if let start = naluStart, i > start {
                        result.append(Data(bytes: bytes.advanced(by: start), count: i - start))
                    }
                    naluStart = i + startCodeLen
                    i += startCodeLen
                } else {
                    i += 1
                }
            }

            if let start = naluStart, start < count {
                result.append(Data(bytes: bytes.advanced(by: start), count: count - start))
            }
        }

        return result
    }
}
