import CoreMedia
import Foundation
import QuartzCore
import ReplayKit
import os.log

/// MeshHarbor iOS ReplayKit Broadcast Upload Extension (`RPBroadcastSampleHandler`).
///
/// Strictly READ-ONLY screen broadcast (`allow_input: false`, `os: "ios"`):
/// - Connects a temporary broadcast host session ONLY while the user-initiated ReplayKit
///   broadcast is active, avoiding idle agent WS contention with `MeshHarborTunnel`.
/// - Encodes screen video via hardware `VideoToolbox` (`H264HardwareEncoder`) into Annex-B
///   H.264 NALUs (with SPS/PPS prepended before every IDR) and streams via
///   `mh_mobile_rc_host_push_h264`.
/// - Responds to `rc_host_keyframe_requested` with `kVTEncodeFrameOptionKey_ForceKeyFrame`.
final class SampleHandler: RPBroadcastSampleHandler {
    private let logger = Logger(subsystem: AppGroupConstants.broadcastBundleID, category: "Broadcast")
    private let stateLock = NSLock()

    private var coreBridge: MobileCoreBridge?
    private var encoder: H264HardwareEncoder?
    private var isPaused = false
    private var isStopped = false
    private var lastFrameWallTime: CFTimeInterval = 0
    private let minFrameInterval: CFTimeInterval = 1.0 / 30.0
    private var framesEncoded: UInt64 = 0
    private var startedAtMs: Int64 = 0
    private var viewerConnected = false

    override func broadcastStarted(withSetupInfo setupInfo: [String: NSObject]?) {
        stateLock.lock()
        isStopped = false
        isPaused = false
        framesEncoded = 0
        startedAtMs = Int64(Date().timeIntervalSince1970 * 1000)
        viewerConnected = false
        lastFrameWallTime = 0
        stateLock.unlock()

        logger.info("ReplayKit read-only broadcast started")

        guard let account = KeychainStore.shared.loadActiveAccount(), account.isSignedIn else {
            let err = NSError(
                domain: AppGroupConstants.broadcastBundleID,
                code: 401,
                userInfo: [
                    NSLocalizedDescriptionKey: "请先在 MeshHarbor 主应用中登录账号后再开启只读投屏 / Sign in to MeshHarbor before starting screen broadcast."
                ]
            )
            publishBroadcastStatus(isBroadcasting: false, error: err.localizedDescription)
            finishBroadcastWithError(err)
            return
        }

        do {
            let storageDir = AppGroupConstants.coreStorageDirectory(scope: "broadcast")
            KeychainStore.shared.hydrateCoreRuntimeConfig(in: storageDir, vpnConfig: VpnStartConfig())
            let bridge = try MobileCoreBridge(
                storageDir: storageDir,
                memoryProfile: .iosExtension,
                protectFd: nil,
                onEvent: { [weak self] eventJSON in
                    self?.handleCoreEvent(eventJSON)
                }
            )
            KeychainStore.shared.scrubCoreRuntimeConfig(in: storageDir)
            self.coreBridge = bridge

            // iOS broadcast is strictly read-only — never attach an input injection handler.
            bridge.setHostInputHandler(nil)

            // Start read-only WebRTC host session (`allow_input: false`, `os: "ios"`) and
            // strictly validate the JSON-RPC envelope BEFORE allocating the hardware encoder.
            var hostParams: [String: Any] = [
                "os": "ios",
                "width_px": 720,
                "height_px": 1280,
                "allow_input": false,
                "server_url": account.serverURL,
                "device_name": account.deviceName
            ]
            if let agentToken = account.agentToken { hostParams["agent_token"] = agentToken }
            if let tenantID = account.tenantID { hostParams["tenant_id"] = tenantID }
            let hostData = try JSONSerialization.data(withJSONObject: hostParams)
            let hostJSON = String(data: hostData, encoding: .utf8) ?? "{}"
            let startRaw = try bridge.invokeSync(method: "rc.start_host", paramsJSON: hostJSON)
            try validateStartHostEnvelope(startRaw)

            // VideoToolbox session is created lazily on the first encoded frame AFTER a viewer connects.
            let hwEncoder = H264HardwareEncoder(
                maxDimension: 1280,
                targetBitrate: 2_400_000,
                targetFps: 30
            ) { [weak self] annexB, ptsUs, isKeyframe in
                guard let self else { return }
                self.stateLock.lock()
                let active = !self.isStopped && self.viewerConnected
                self.stateLock.unlock()
                guard active else { return }

                _ = self.coreBridge?.pushHostH264Frame(
                    annexB: annexB,
                    ptsUs: ptsUs,
                    isKeyframe: isKeyframe
                )
                self.stateLock.lock()
                self.framesEncoded += 1
                let count = self.framesEncoded
                self.stateLock.unlock()
                if count == 1 || count % 60 == 0 {
                    self.publishBroadcastStatus(isBroadcasting: true, error: nil)
                }
            }
            self.encoder = hwEncoder

            publishBroadcastStatus(isBroadcasting: true, error: nil)
        } catch {
            logger.error("Failed to start broadcast host: \(error.localizedDescription, privacy: .public)")
            teardown()
            publishBroadcastStatus(isBroadcasting: false, error: error.localizedDescription)
            finishBroadcastWithError(error)
        }
    }

    override func broadcastPaused() {
        stateLock.lock()
        isPaused = true
        stateLock.unlock()
        encoder?.pause()
    }

    override func broadcastResumed() {
        stateLock.lock()
        isPaused = false
        let connected = viewerConnected
        stateLock.unlock()
        if connected {
            encoder?.requestKeyframe()
        }
    }

    override func broadcastFinished() {
        logger.info("ReplayKit broadcast finished cleanly")
        teardown()
        publishBroadcastStatus(isBroadcasting: false, error: nil)
    }

    override func processSampleBuffer(_ sampleBuffer: CMSampleBuffer, with sampleBufferType: RPSampleBufferType) {
        guard sampleBufferType == .video else { return }

        // Gate VideoToolbox encoding strictly on an active viewer: 0% GPU/encoder cost while waiting.
        stateLock.lock()
        let shouldEncode = !isStopped && !isPaused && viewerConnected
        stateLock.unlock()
        guard shouldEncode else { return }

        // Pace capture to <= 30 fps to respect ReplayKit 50 MiB extension memory ceiling.
        let now = CACurrentMediaTime()
        if now - lastFrameWallTime < minFrameInterval {
            return
        }
        lastFrameWallTime = now

        encoder?.encode(sampleBuffer: sampleBuffer)
    }

    // MARK: - Core Events & Teardown

    private func validateStartHostEnvelope(_ raw: String) throws {
        guard let data = raw.data(using: .utf8),
              let parsed = try JSONSerialization.jsonObject(with: data) as? [String: Any] else {
            throw MobileCoreError.invalidJSON(raw)
        }
        if let ok = parsed["ok"] as? Bool, !ok {
            let errMsg = extractRpcErrorMessage(parsed["error"])
                ?? (parsed["message"] as? String)
                ?? "rc.start_host failed"
            throw MobileCoreError.rpcFailed(method: "rc.start_host", message: errMsg)
        }
        if let errMsg = extractRpcErrorMessage(parsed["error"]), !errMsg.isEmpty {
            throw MobileCoreError.rpcFailed(method: "rc.start_host", message: errMsg)
        }
    }

    private func extractRpcErrorMessage(_ rawError: Any?) -> String? {
        if let s = rawError as? String, !s.isEmpty { return s }
        if let obj = rawError as? [String: Any] {
            if let msg = obj["message"] as? String, !msg.isEmpty { return msg }
            if let code = obj["code"] as? String, !code.isEmpty { return code }
        }
        return nil
    }

    private func handleCoreEvent(_ eventJSON: String) {
        guard let data = eventJSON.data(using: .utf8),
              let obj = try? JSONSerialization.jsonObject(with: data) as? [String: Any] else {
            return
        }
        let type = (obj["t"] as? String)
            ?? (obj["type"] as? String)
            ?? (obj["event"] as? String)
            ?? ""

        switch type {
        case "rc_host_keyframe_requested", "keyframe_requested":
            encoder?.requestKeyframe()

        case "rc_host_session_connected", "rc_host_viewer_connected", "rc_session_started":
            stateLock.lock()
            viewerConnected = true
            stateLock.unlock()
            encoder?.requestKeyframe()
            publishBroadcastStatus(isBroadcasting: true, error: nil)

        case "rc_host_session_ended", "rc_host_viewer_disconnected", "rc_host_stopped", "rc_session_ended":
            stateLock.lock()
            viewerConnected = false
            stateLock.unlock()
            encoder?.pause()
            publishBroadcastStatus(isBroadcasting: true, error: nil)

        case "rc_host_error", "error":
            let msg = (obj["message"] as? String) ?? (obj["error"] as? String) ?? "Broadcast error"
            logger.error("Broadcast core error: \(msg, privacy: .public)")
            publishBroadcastStatus(isBroadcasting: true, error: msg)

        default:
            break
        }
    }

    private func teardown() {
        stateLock.lock()
        isStopped = true
        viewerConnected = false
        stateLock.unlock()
        encoder?.invalidate()
        encoder = nil
        if let bridge = coreBridge {
            _ = try? bridge.invokeSync(method: "rc.stop_host", paramsJSON: "{}")
            bridge.shutdown()
            coreBridge = nil
        }
        KeychainStore.shared.scrubCoreRuntimeConfig(
            in: AppGroupConstants.coreStorageDirectory(scope: "broadcast")
        )
    }

    private func publishBroadcastStatus(isBroadcasting: Bool, error: String?) {
        let dims = encoder?.currentDimensions ?? (width: 0, height: 0)
        stateLock.lock()
        let started = startedAtMs
        let frames = framesEncoded
        let connected = viewerConnected
        stateLock.unlock()
        let status = BroadcastSharedStatus(
            isBroadcasting: isBroadcasting,
            startedAtMs: isBroadcasting ? started : nil,
            widthPx: dims.0,
            heightPx: dims.1,
            framesEncoded: frames,
            viewerConnected: connected,
            lastError: error
        )
        SharedSnapshotStore.shared.writeBroadcastStatus(status)
    }
}
