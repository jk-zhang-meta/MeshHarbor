import CoreFoundation
import CoreMedia
import Foundation
import QuartzCore
import ReplayKit
import os.log

private final class YieldSignalBox: @unchecked Sendable {
    let semaphore = DispatchSemaphore(value: 0)
}

/// MeshHarbor iOS ReplayKit Broadcast Upload Extension (`RPBroadcastSampleHandler`).
///
/// Strictly READ-ONLY screen broadcast (`allow_input: false`, `os: "ios"`):
/// - Coordinates single-owner `role=agent` WebSocket handoff with `MeshHarborTunnel` via
///   App Group `TunnelRuntimeState` + Darwin notifications so zero WS stealing occurs!
/// - Encodes screen video via hardware `VideoToolbox` (`H264HardwareEncoder`) into Annex-B
///   H.264 NALUs (with SPS/PPS prepended before every IDR) and streams via
///   `mh_mobile_rc_host_push_h264`.
/// - Responds to `rc_host_keyframe_requested` with `kVTEncodeFrameOptionKey_ForceKeyFrame`.
final class SampleHandler: RPBroadcastSampleHandler {
    private let logger = Logger(subsystem: AppGroupConstants.broadcastBundleID, category: "Broadcast")
    private let stateLock = NSLock()
    private let leaseHeartbeatQueue = DispatchQueue(label: "fans.itachi.meshharbor.broadcast.lease", qos: .utility)

    private var coreBridge: MobileCoreBridge?
    private var encoder: H264HardwareEncoder?
    private var leaseHeartbeatTimer: DispatchSourceTimer?
    private var isPaused = false
    private var isStopped = false
    private var lastFrameWallTime: CFTimeInterval = 0
    private let minFrameInterval: CFTimeInterval = 1.0 / 30.0
    private var framesEncoded: UInt64 = 0
    private var startedAtMs: Int64 = 0
    private var viewerConnected = false
    private var broadcastLeaseID: String?
    private var didAcquireAgentWsFromTunnel = false

    private static func nowMs() -> Int64 {
        Int64(Date().timeIntervalSince1970 * 1000)
    }

    private static let darwinTunnelYieldedCallback: CFNotificationCallback = { _, observer, _, _, _ in
        guard let observer else { return }
        let box = Unmanaged<YieldSignalBox>.fromOpaque(observer).takeUnretainedValue()
        box.semaphore.signal()
    }

    override func broadcastStarted(withSetupInfo setupInfo: [String: NSObject]?) {
        stateLock.lock()
        isStopped = false
        isPaused = false
        framesEncoded = 0
        startedAtMs = Int64(Date().timeIntervalSince1970 * 1000)
        viewerConnected = false
        lastFrameWallTime = 0
        broadcastLeaseID = nil
        didAcquireAgentWsFromTunnel = false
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
            // Coordinate single-owner `role=agent` WS handoff if `MeshHarborTunnel` is active.
            try coordinateAgentWsHandoffIfTunnelActive()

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
            stateLock.lock()
            self.coreBridge = bridge
            stateLock.unlock()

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
                let activeBridge = self.coreBridge
                self.stateLock.unlock()
                guard active, let activeBridge else { return }

                _ = activeBridge.pushHostH264Frame(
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
            stateLock.lock()
            let stoppedBeforeEncoder = self.isStopped
            if !stoppedBeforeEncoder {
                self.encoder = hwEncoder
            }
            stateLock.unlock()

            if stoppedBeforeEncoder {
                hwEncoder.invalidate()
                return
            }

            startLeaseHeartbeatTimer()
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
        let activeEncoder = isStopped ? nil : encoder
        stateLock.unlock()
        activeEncoder?.pause()
    }

    override func broadcastResumed() {
        stateLock.lock()
        isPaused = false
        let activeEncoder = (!isStopped && viewerConnected) ? encoder : nil
        stateLock.unlock()
        activeEncoder?.requestKeyframe()
    }

    override func broadcastFinished() {
        logger.info("ReplayKit broadcast finished cleanly")
        teardown()
        publishBroadcastStatus(isBroadcasting: false, error: nil)
    }

    override func processSampleBuffer(_ sampleBuffer: CMSampleBuffer, with sampleBufferType: RPSampleBufferType) {
        guard sampleBufferType == .video else { return }

        // Gate VideoToolbox encoding strictly on an active viewer and guard encoder + frame pacing
        // under `stateLock` so ReplayKit callbacks NEVER race with teardown invalidation.
        let now = CACurrentMediaTime()
        stateLock.lock()
        guard !isStopped, !isPaused, viewerConnected, let activeEncoder = encoder else {
            stateLock.unlock()
            return
        }
        if now - lastFrameWallTime < minFrameInterval {
            stateLock.unlock()
            return
        }
        lastFrameWallTime = now
        stateLock.unlock()

        activeEncoder.encode(sampleBuffer: sampleBuffer)
    }

    // MARK: - Single-Owner Agent WS Coordination with `MeshHarborTunnel`

    private func startLeaseHeartbeatTimer() {
        let timer = DispatchSource.makeTimerSource(queue: leaseHeartbeatQueue)
        timer.schedule(deadline: .now() + .seconds(10), repeating: .seconds(10))
        timer.setEventHandler { [weak self] in
            self?.renewBroadcastLeaseHeartbeat()
        }
        stateLock.lock()
        let old = leaseHeartbeatTimer
        let stopped = isStopped
        if !stopped {
            leaseHeartbeatTimer = timer
        }
        stateLock.unlock()
        old?.cancel()
        if stopped {
            timer.cancel()
        } else {
            timer.resume()
        }
    }

    private func stopLeaseHeartbeatTimer() {
        stateLock.lock()
        let timer = leaseHeartbeatTimer
        leaseHeartbeatTimer = nil
        stateLock.unlock()
        timer?.cancel()
    }

    private func renewBroadcastLeaseHeartbeat() {
        stateLock.lock()
        guard !isStopped, let leaseID = broadcastLeaseID, !leaseID.isEmpty else {
            stateLock.unlock()
            return
        }
        stateLock.unlock()

        let nowMs = Self.nowMs()
        _ = try? SharedSnapshotStore.shared.mutateTunnelRuntimeStateThrowing { state in
            if state.broadcastOwnerID == leaseID || state.pausedForLeaseID == leaseID {
                state.leaseHeartbeatMs = nowMs
                state.leaseExpiresAtMs = nowMs + AppGroupConstants.broadcastLeaseTtlMs
            }
        }
    }

    private func coordinateAgentWsHandoffIfTunnelActive() throws {
        let leaseID = UUID().uuidString
        let nowMs = Self.nowMs()
        let expiresAtMs = nowMs + AppGroupConstants.broadcastLeaseTtlMs

        var tunnelWasActive = false
        var conflictingLeaseID: String?
        _ = try SharedSnapshotStore.shared.mutateTunnelRuntimeStateThrowing { state in
            if let activeOther = state.activeBroadcastLeaseID(nowMs: nowMs), activeOther != leaseID {
                conflictingLeaseID = activeOther
                return
            }
            tunnelWasActive = state.tunnelActive
            state.broadcastOwnerID = leaseID
            state.leaseHeartbeatMs = nowMs
            state.leaseExpiresAtMs = expiresAtMs
            if state.tunnelActive {
                state.broadcastRequestingAgentWs = true
                state.requestedLeaseID = leaseID
            } else {
                state.broadcastRequestingAgentWs = false
                state.requestedLeaseID = nil
                state.pausedForLeaseID = leaseID
            }
        }

        if let conflictingLeaseID {
            throw NSError(
                domain: AppGroupConstants.broadcastBundleID,
                code: 409,
                userInfo: [
                    NSLocalizedDescriptionKey: "Another ReplayKit broadcast lease (\(conflictingLeaseID.prefix(8))) is currently active."
                ]
            )
        }

        stateLock.lock()
        broadcastLeaseID = leaseID
        stateLock.unlock()

        guard tunnelWasActive else { return }

        let signalBox = YieldSignalBox()
        let observerPtr = Unmanaged.passUnretained(signalBox).toOpaque()
        let center = CFNotificationCenterGetDarwinNotifyCenter()
        if let center {
            CFNotificationCenterAddObserver(
                center,
                observerPtr,
                Self.darwinTunnelYieldedCallback,
                AppGroupConstants.darwinNotifyTunnelAgentWsYielded as CFString,
                nil,
                .deliverImmediately
            )
        }
        defer {
            if let center {
                CFNotificationCenterRemoveObserver(
                    center,
                    observerPtr,
                    CFNotificationName(rawValue: AppGroupConstants.darwinNotifyTunnelAgentWsYielded as CFString),
                    nil
                )
            }
        }

        if let center {
            CFNotificationCenterPostNotification(
                center,
                CFNotificationName(rawValue: AppGroupConstants.darwinNotifyBroadcastAcquireAgentWs as CFString),
                nil,
                nil,
                true
            )
        }

        let deadline = Date().addingTimeInterval(2.5)
        var lastReadError: Error?
        while Date() < deadline {
            let latestOpt: TunnelRuntimeState?
            do {
                latestOpt = try SharedSnapshotStore.shared.readTunnelRuntimeStateThrowing()
                lastReadError = nil
            } catch {
                // Fail closed (P1-07a): NEVER treat a lock, I/O, or JSON decode failure as an
                // inactive tunnel! Wait and retry until deadline, aborting cleanly if unresolved.
                lastReadError = error
                logger.error("Failed to read tunnel runtime state while waiting for yield: \(error.localizedDescription, privacy: .public)")
                _ = signalBox.semaphore.wait(timeout: .now() + .milliseconds(50))
                continue
            }
            guard let latest = latestOpt else {
                // Runtime state file vanished after we registered our lease (e.g. concurrent wipe);
                // fail closed instead of assuming the tunnel safely yielded.
                _ = signalBox.semaphore.wait(timeout: .now() + .milliseconds(50))
                continue
            }
            if !latest.tunnelActive {
                _ = try SharedSnapshotStore.shared.mutateTunnelRuntimeStateThrowing { state in
                    if state.requestedLeaseID == leaseID {
                        state.broadcastRequestingAgentWs = false
                        state.requestedLeaseID = nil
                    }
                    if state.broadcastOwnerID == leaseID {
                        let refreshNow = Self.nowMs()
                        state.pausedForLeaseID = leaseID
                        state.leaseHeartbeatMs = refreshNow
                        state.leaseExpiresAtMs = refreshNow + AppGroupConstants.broadcastLeaseTtlMs
                    }
                }
                return
            }
            if latest.agentWsPausedForBroadcast && latest.pausedForLeaseID == leaseID {
                stateLock.lock()
                didAcquireAgentWsFromTunnel = true
                stateLock.unlock()
                logger.info("MeshHarborTunnel yielded role=agent WebSocket for ReplayKit broadcast lease \(leaseID.prefix(8), privacy: .public)")
                return
            }
            _ = signalBox.semaphore.wait(timeout: .now() + .milliseconds(50))
        }

        // Fail closed on timeout: clean up our request atomically so a delayed acquire notification
        // can NEVER orphan-pause the tunnel; if the tunnel raced and yielded right at timeout,
        // immediately notify it to resume!
        var tunnelPausedForOurLease = false
        _ = try? SharedSnapshotStore.shared.mutateTunnelRuntimeStateThrowing { state in
            if state.requestedLeaseID == leaseID {
                state.broadcastRequestingAgentWs = false
                state.requestedLeaseID = nil
            }
            if state.pausedForLeaseID == leaseID && state.agentWsPausedForBroadcast {
                tunnelPausedForOurLease = true
            }
            if state.broadcastOwnerID == leaseID {
                state.broadcastOwnerID = nil
                state.leaseExpiresAtMs = 0
                state.leaseHeartbeatMs = 0
            }
        }
        stateLock.lock()
        if broadcastLeaseID == leaseID {
            broadcastLeaseID = nil
            didAcquireAgentWsFromTunnel = false
        }
        stateLock.unlock()

        if tunnelPausedForOurLease, let center {
            CFNotificationCenterPostNotification(
                center,
                CFNotificationName(rawValue: AppGroupConstants.darwinNotifyBroadcastReleaseAgentWs as CFString),
                nil,
                nil,
                true
            )
        }

        let detail = lastReadError.map { " (\($0.localizedDescription))" } ?? ""
        throw NSError(
            domain: AppGroupConstants.broadcastBundleID,
            code: 409,
            userInfo: [
                NSLocalizedDescriptionKey: "MeshHarbor VPN 隧道未能及时让出设备连接，请重试或先暂停 VPN / MeshHarbor VPN tunnel did not yield the active agent WebSocket in time; retry or pause VPN first.\(detail)"
            ]
        )
    }

    private func releaseAgentWsBackToTunnelIfNeeded() {
        stopLeaseHeartbeatTimer()

        stateLock.lock()
        let shouldReleaseHint = didAcquireAgentWsFromTunnel
        let leaseID = broadcastLeaseID
        didAcquireAgentWsFromTunnel = false
        broadcastLeaseID = nil
        stateLock.unlock()

        var tunnelNeedsResume = shouldReleaseHint
        if let leaseID {
            _ = try? SharedSnapshotStore.shared.mutateTunnelRuntimeStateThrowing { state in
                if state.requestedLeaseID == leaseID {
                    state.broadcastRequestingAgentWs = false
                    state.requestedLeaseID = nil
                }
                if state.pausedForLeaseID == leaseID && state.agentWsPausedForBroadcast {
                    tunnelNeedsResume = true
                }
                if state.broadcastOwnerID == leaseID {
                    state.broadcastOwnerID = nil
                    state.leaseExpiresAtMs = 0
                    state.leaseHeartbeatMs = 0
                }
                if !state.tunnelActive && state.pausedForLeaseID == leaseID {
                    state.pausedForLeaseID = nil
                }
            }
        }
        guard tunnelNeedsResume, let center = CFNotificationCenterGetDarwinNotifyCenter() else { return }
        CFNotificationCenterPostNotification(
            center,
            CFNotificationName(rawValue: AppGroupConstants.darwinNotifyBroadcastReleaseAgentWs as CFString),
            nil,
            nil,
            true
        )
        logger.info("Notified MeshHarborTunnel to resume role=agent WebSocket")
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
            stateLock.lock()
            let activeEncoder = isStopped ? nil : encoder
            stateLock.unlock()
            activeEncoder?.requestKeyframe()

        case "rc_host_session_connected", "rc_host_viewer_connected", "rc_session_started":
            stateLock.lock()
            guard !isStopped else {
                stateLock.unlock()
                return
            }
            viewerConnected = true
            let activeEncoder = encoder
            stateLock.unlock()
            activeEncoder?.requestKeyframe()
            publishBroadcastStatus(isBroadcasting: true, error: nil)

        case "rc_host_session_ended", "rc_host_viewer_disconnected", "rc_host_stopped", "rc_session_ended":
            stateLock.lock()
            guard !isStopped else {
                stateLock.unlock()
                return
            }
            viewerConnected = false
            let activeEncoder = encoder
            stateLock.unlock()
            activeEncoder?.pause()
            publishBroadcastStatus(isBroadcasting: true, error: nil)

        case "rc_host_error", "error":
            stateLock.lock()
            let stopped = isStopped
            stateLock.unlock()
            guard !stopped else { return }
            let msg = (obj["message"] as? String) ?? (obj["error"] as? String) ?? "Broadcast error"
            logger.error("Broadcast core error: \(msg, privacy: .public)")
            publishBroadcastStatus(isBroadcasting: true, error: msg)

        default:
            break
        }
    }

    private func teardown() {
        stopLeaseHeartbeatTimer()

        stateLock.lock()
        isStopped = true
        viewerConnected = false
        let bridge = coreBridge
        coreBridge = nil
        let detachedEncoder = encoder
        encoder = nil
        stateLock.unlock()

        detachedEncoder?.invalidate()
        if let bridge {
            _ = try? bridge.invokeSync(method: "rc.stop_host", paramsJSON: "{}")
            bridge.shutdown()
        }
        KeychainStore.shared.scrubCoreRuntimeConfig(
            in: AppGroupConstants.coreStorageDirectory(scope: "broadcast")
        )
        // Return `role=agent` WS ownership back to `MeshHarborTunnel` ONLY after Broadcast's WS is closed.
        releaseAgentWsBackToTunnelIfNeeded()
    }

    private func publishBroadcastStatus(isBroadcasting: Bool, error: String?) {
        stateLock.lock()
        let started = startedAtMs
        let frames = framesEncoded
        let connected = viewerConnected
        let activeEncoder = encoder
        stateLock.unlock()
        let dims = activeEncoder?.currentDimensions ?? (width: 0, height: 0)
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
