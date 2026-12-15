import CoreMedia
import CoreVideo
import Foundation
import VideoToolbox

/// Hardware-accelerated H.264 Constrained Baseline encoder using Apple `VideoToolbox`.
///
/// Converts `CVPixelBuffer` frames from ReplayKit into Annex-B NALUs with SPS/PPS
/// explicitly prepended before every IDR keyframe, ready for `mh_mobile_rc_host_push_h264`.
final class H264HardwareEncoder: @unchecked Sendable {
    typealias EncodedFrameHandler = @Sendable (_ annexB: Data, _ ptsUs: UInt64, _ isKeyframe: Bool) -> Void

    private let lock = NSLock()
    private var session: VTCompressionSession?
    private var encodedWidth: Int32 = 0
    private var encodedHeight: Int32 = 0
    private var forceKeyframePending = true
    private var isInvalidated = false
    private var maxDimension: Int32
    private var targetBitrate: Int32
    private var targetFps: Int32
    private var onEncodedFrame: EncodedFrameHandler?

    private static let annexBStartCode: [UInt8] = [0x00, 0x00, 0x00, 0x01]

    init(
        maxDimension: Int32 = 1280,
        targetBitrate: Int32 = 2_400_000,
        targetFps: Int32 = 30,
        onEncodedFrame: @escaping EncodedFrameHandler
    ) {
        self.maxDimension = maxDimension
        self.targetBitrate = targetBitrate
        self.targetFps = targetFps
        self.onEncodedFrame = onEncodedFrame
    }

    deinit {
        invalidate()
    }

    var currentDimensions: (width: UInt32, height: UInt32) {
        lock.lock()
        defer { lock.unlock() }
        return (UInt32(max(encodedWidth, 0)), UInt32(max(encodedHeight, 0)))
    }

    /// Requests that the next encoded frame be an IDR keyframe with SPS/PPS headers.
    func requestKeyframe() {
        lock.lock()
        forceKeyframePending = true
        lock.unlock()
    }

    func encode(sampleBuffer: CMSampleBuffer) {
        guard let pixelBuffer = CMSampleBufferGetImageBuffer(sampleBuffer) else { return }

        let srcW = Int32(CVPixelBufferGetWidth(pixelBuffer))
        let srcH = Int32(CVPixelBufferGetHeight(pixelBuffer))
        guard srcW > 0, srcH > 0 else { return }

        let (dstW, dstH) = scaledEvenDimensions(width: srcW, height: srcH, maxSide: maxDimension)

        lock.lock()
        if isInvalidated {
            lock.unlock()
            return
        }
        let needsRecreate = (session == nil || encodedWidth != dstW || encodedHeight != dstH)
        if needsRecreate {
            // Detach old session under lock, then flush/invalidate AFTER unlocking so the
            // synchronous VideoToolbox output callback can acquire `lock` without deadlocking.
            let oldSession = detachSessionLocked()
            lock.unlock()
            teardownDetachedSession(oldSession)

            lock.lock()
            if isInvalidated {
                lock.unlock()
                return
            }
            if session == nil || encodedWidth != dstW || encodedHeight != dstH {
                if createSessionLocked(width: dstW, height: dstH) != noErr {
                    lock.unlock()
                    return
                }
                forceKeyframePending = true
            }
        }
        guard let activeSession = session else {
            lock.unlock()
            return
        }
        let shouldForceIDR = forceKeyframePending
        forceKeyframePending = false
        lock.unlock()

        let pts = CMSampleBufferGetPresentationTimeStamp(sampleBuffer)
        let duration = CMSampleBufferGetDuration(sampleBuffer)
        var frameProps: CFDictionary?
        if shouldForceIDR {
            frameProps = [kVTEncodeFrameOptionKey_ForceKeyFrame: kCFBooleanTrue!] as CFDictionary
        }

        var flagsOut = VTEncodeInfoFlags()
        _ = VTCompressionSessionEncodeFrame(
            activeSession,
            imageBuffer: pixelBuffer,
            presentationTimeStamp: pts,
            duration: duration,
            frameProperties: frameProps,
            sourceFrameRefcon: nil,
            infoFlagsOut: &flagsOut
        )
    }

    /// Releases the underlying VideoToolbox hardware session while keeping the encoder reusable
    /// (e.g. when the last viewer disconnects and the broadcast is waiting for a new viewer).
    func pause() {
        lock.lock()
        let oldSession = detachSessionLocked()
        forceKeyframePending = true
        lock.unlock()
        teardownDetachedSession(oldSession)
    }

    func invalidate() {
        lock.lock()
        isInvalidated = true
        let oldSession = detachSessionLocked()
        onEncodedFrame = nil
        lock.unlock()
        teardownDetachedSession(oldSession)
    }

    // MARK: - Session Lifecycle (Must Hold `lock`)

    private func createSessionLocked(width: Int32, height: Int32) -> OSStatus {
        var newSession: VTCompressionSession?
        let refcon = Unmanaged.passUnretained(self).toOpaque()
        let status = VTCompressionSessionCreate(
            allocator: kCFAllocatorDefault,
            width: width,
            height: height,
            codecType: kCMVideoCodecType_H264,
            encoderSpecification: nil,
            imageBufferAttributes: nil,
            compressedDataAllocator: nil,
            outputCallback: Self.compressionOutputCallback,
            refcon: refcon,
            compressionSessionOut: &newSession
        )
        guard status == noErr, let vtSession = newSession else {
            return status
        }

        VTSessionSetProperty(vtSession, key: kVTCompressionPropertyKey_RealTime, value: kCFBooleanTrue)
        VTSessionSetProperty(
            vtSession,
            key: kVTCompressionPropertyKey_ProfileLevel,
            value: kVTProfileLevel_H264_ConstrainedBaseline_AutoLevel
        )
        VTSessionSetProperty(
            vtSession,
            key: kVTCompressionPropertyKey_AllowFrameReordering,
            value: kCFBooleanFalse
        )
        VTSessionSetProperty(
            vtSession,
            key: kVTCompressionPropertyKey_MaxKeyFrameInterval,
            value: NSNumber(value: targetFps * 2)
        )
        VTSessionSetProperty(
            vtSession,
            key: kVTCompressionPropertyKey_MaxKeyFrameIntervalDuration,
            value: NSNumber(value: 2.0)
        )
        VTSessionSetProperty(
            vtSession,
            key: kVTCompressionPropertyKey_ExpectedFrameRate,
            value: NSNumber(value: targetFps)
        )
        VTSessionSetProperty(
            vtSession,
            key: kVTCompressionPropertyKey_AverageBitRate,
            value: NSNumber(value: targetBitrate)
        )
        let peakBytesPerSec = Int(Double(targetBitrate) * 1.35 / 8.0)
        let dataRateLimits: [NSNumber] = [NSNumber(value: peakBytesPerSec), NSNumber(value: 1.0)]
        VTSessionSetProperty(
            vtSession,
            key: kVTCompressionPropertyKey_DataRateLimits,
            value: dataRateLimits as CFArray
        )

        VTCompressionSessionPrepareToEncodeFrames(vtSession)
        self.session = vtSession
        self.encodedWidth = width
        self.encodedHeight = height
        return noErr
    }

    private func detachSessionLocked() -> VTCompressionSession? {
        let old = session
        session = nil
        encodedWidth = 0
        encodedHeight = 0
        return old
    }

    /// Completes & invalidates a detached VideoToolbox session WITHOUT holding `lock`.
    private func teardownDetachedSession(_ vtSession: VTCompressionSession?) {
        guard let vtSession else { return }
        VTCompressionSessionCompleteFrames(vtSession, untilPresentationTimeStamp: .invalid)
        VTCompressionSessionInvalidate(vtSession)
    }

    private func scaledEvenDimensions(width: Int32, height: Int32, maxSide: Int32) -> (Int32, Int32) {
        let longest = max(width, height)
        var w = width
        var h = height
        if longest > maxSide {
            let ratio = Double(maxSide) / Double(longest)
            w = Int32((Double(width) * ratio).rounded())
            h = Int32((Double(height) * ratio).rounded())
        }
        // H.264 requires even dimensions >= 16.
        w = max(16, w & ~1)
        h = max(16, h & ~1)
        return (w, h)
    }

    // MARK: - VTCompressionOutputCallback (AVCC -> Annex-B + SPS/PPS)

    private static let compressionOutputCallback: VTCompressionOutputCallback = { refcon, _, status, _, sampleBuffer in
        guard status == noErr,
              let refcon,
              let sampleBuffer,
              CMSampleBufferDataIsReady(sampleBuffer) else {
            return
        }

        let encoder = Unmanaged<H264HardwareEncoder>.fromOpaque(refcon).takeUnretainedValue()
        encoder.handleCompressedSampleBuffer(sampleBuffer)
    }

    private func handleCompressedSampleBuffer(_ sampleBuffer: CMSampleBuffer) {
        let isKeyframe = isSyncSample(sampleBuffer)
        var annexB = Data()
        var nalHeaderLength: Int32 = 4

        // Extract SPS/PPS from CMFormatDescription and prepend before every IDR keyframe.
        if let formatDesc = CMSampleBufferGetFormatDescription(sampleBuffer) {
            var paramCount: Int = 0
            let countStatus = CMVideoFormatDescriptionGetH264ParameterSetAtIndex(
                formatDesc,
                parameterSetIndex: 0,
                parameterSetPointerOut: nil,
                parameterSetSizeOut: nil,
                parameterSetCountOut: &paramCount,
                nalUnitHeaderLengthOut: &nalHeaderLength
            )

            if isKeyframe && countStatus == noErr && paramCount > 0 {
                for idx in 0..<paramCount {
                    var paramPtr: UnsafePointer<UInt8>?
                    var paramSize: Int = 0
                    let paramStatus = CMVideoFormatDescriptionGetH264ParameterSetAtIndex(
                        formatDesc,
                        parameterSetIndex: idx,
                        parameterSetPointerOut: &paramPtr,
                        parameterSetSizeOut: &paramSize,
                        parameterSetCountOut: nil,
                        nalUnitHeaderLengthOut: nil
                    )
                    if paramStatus == noErr, let paramPtr, paramSize > 0 {
                        annexB.append(contentsOf: Self.annexBStartCode)
                        annexB.append(paramPtr, count: paramSize)
                    }
                }
            }
        }

        // Convert AVCC length-prefixed NALUs in CMBlockBuffer to Annex-B start-code NALUs.
        guard let blockBuffer = CMSampleBufferGetDataBuffer(sampleBuffer) else { return }
        var totalLength: Int = 0
        var dataPointer: UnsafeMutablePointer<Int8>?
        let dataStatus = CMBlockBufferGetDataPointer(
            blockBuffer,
            atOffset: 0,
            lengthAtOffsetOut: nil,
            totalLengthOut: &totalLength,
            dataPointerOut: &dataPointer
        )
        guard dataStatus == kCMBlockBufferNoErr, let basePtr = dataPointer, totalLength > 0 else {
            return
        }

        let headerLen = max(1, min(Int(nalHeaderLength), 4))
        var offset = 0
        basePtr.withMemoryRebound(to: UInt8.self, capacity: totalLength) { u8Ptr in
            while offset + headerLen <= totalLength {
                var nalLength = 0
                for b in 0..<headerLen {
                    nalLength = (nalLength << 8) | Int(u8Ptr[offset + b])
                }
                offset += headerLen
                guard nalLength > 0, offset + nalLength <= totalLength else { break }

                annexB.append(contentsOf: Self.annexBStartCode)
                annexB.append(u8Ptr.advanced(by: offset), count: nalLength)
                offset += nalLength
            }
        }

        guard !annexB.isEmpty else { return }

        let pts = CMSampleBufferGetPresentationTimeStamp(sampleBuffer)
        let seconds = CMTimeGetSeconds(pts)
        let ptsUs: UInt64 = (seconds.isFinite && seconds > 0) ? UInt64(seconds * 1_000_000.0) : 0

        lock.lock()
        let handler = onEncodedFrame
        lock.unlock()
        handler?(annexB, ptsUs, isKeyframe)
    }

    private func isSyncSample(_ sampleBuffer: CMSampleBuffer) -> Bool {
        guard let attachments = CMSampleBufferGetSampleAttachmentsArray(sampleBuffer, createIfNecessary: false) as? [[CFString: Any]],
              let first = attachments.first else {
            return true
        }
        let notSync = (first[kCMSampleAttachmentKey_NotSync] as? Bool) ?? false
        return !notSync
    }
}
