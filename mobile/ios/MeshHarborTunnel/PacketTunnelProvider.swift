import CoreFoundation
import Darwin
import Foundation
import Network
import NetworkExtension
import os.log

/// MeshHarbor iOS `NEPacketTunnelProvider`.
///
/// Enforced invariants:
/// 1. Links ONLY `libmeshharbor_mobile_vpn.a` (`--no-default-features --features vpn-core`) — ZERO WebRTC!
/// 2. Instantiates `mh_mobile_create(..., "ios", "ios_extension", ...)` for strict Jetsam RSS budget (<20 MiB).
/// 3. Reads credentials exclusively from Shared Keychain and compiled VPN rules from atomic App Group snapshot;
///    NEVER parses Clash YAML or Shadowrocket URIs inside the extension process.
/// 4. Owns the single `role=agent` WebSocket while VPN is active (Main App uses `role=user`).
/// 5. Fail-closed `IP_BOUND_IF` / `IPV6_BOUND_IF` socket protection prevents routing loops.
final class PacketTunnelProvider: NEPacketTunnelProvider {
    private static let protoIPv4 = NSNumber(value: AF_INET)
    private static let protoIPv6 = NSNumber(value: AF_INET6)
    private static let maxOutboundBatchPackets = 64
    private static let maxOutboundQueuePackets = 256
    private static let maxOutboundQueueBytes = 512 * 1024

    private let logger = Logger(subsystem: AppGroupConstants.tunnelBundleID, category: "Tunnel")
    private let logDateFormatter = ISO8601DateFormatter()
    private let stateQueue = DispatchQueue(label: "fans.itachi.meshharbor.tunnel.state", qos: .userInitiated)
    private let pathQueue = DispatchQueue(label: "fans.itachi.meshharbor.tunnel.path", qos: .utility)
    private let egressQueue = DispatchQueue(label: "fans.itachi.meshharbor.tunnel.egress", qos: .userInteractive)

    private let ifLock = NSLock()
    private var activePhysicalIfIndex: UInt32 = 0
    private var activePhysicalIfName: String = "unknown"

    private let egressLock = NSLock()
    private var egressPackets: [Data] = []
    private var egressProtocols: [NSNumber] = []
    private var egressQueuedBytes: Int = 0
    private var egressDrainScheduled = false

    private let logLock = NSLock()
    private var recentLogs: [String] = []
    private let maxLogEntries = 80

    private let bridgeLock = NSLock()
    private var coreBridge: MobileCoreBridge?
    private var isStopping = false
    private var currentStartGen: UInt64 = 0
    private var activeTunnelAccountID: String?
    private var darwinObserversRegistered = false
    private var broadcastLeaseExpiryTimer: DispatchSourceTimer?

    private var pathMonitor: NWPathMonitor?
    private var activeSnapshot = VpnCompiledSnapshot()
    private let rollbackLock = NSLock()
    private var activeSnapshotHadCompiledProfile = false
    private var activeRollbackProfileURL: URL?
    private var inFlightRollbackProfileURLs: [UInt64: URL] = [:]
    private var currentOverlayIP: String = AppGroupConstants.defaultOverlayFallbackIP
    private var startedAt = Date()
    private var hasCompletedInitialPath = false
    private var lastPathStatus: Network.NWPath.Status?
    private var lastPathLowPower: Bool?
    private var lastSelectionSeqBySession: [String: UInt64] = [:]
    private var lastSelectionProfileRev: UInt64 = 0
    private var lastSelectionAccountID: String?
    /// Monotonic network-settings generation owned by `stateQueue` so a late failure from an
    /// earlier `setTunnelNetworkSettings` call can NEVER roll back a newer route-mode switch (P1-19).
    private var currentSettingsGen: UInt64 = 0

    deinit {
        stopBroadcastLeaseExpiryTimer()
        unregisterBroadcastDarwinObservers()
    }

    private func currentBridge() -> MobileCoreBridge? {
        bridgeLock.lock()
        defer { bridgeLock.unlock() }
        return coreBridge
    }

    private func setBridge(_ bridge: MobileCoreBridge?) {
        bridgeLock.lock()
        coreBridge = bridge
        bridgeLock.unlock()
    }

    private func takeBridge() -> MobileCoreBridge? {
        bridgeLock.lock()
        let b = coreBridge
        coreBridge = nil
        bridgeLock.unlock()
        return b
    }

    private func isTunnelStopping() -> Bool {
        bridgeLock.lock()
        defer { bridgeLock.unlock() }
        return isStopping
    }

    private func beginStartGeneration() -> UInt64 {
        bridgeLock.lock()
        defer { bridgeLock.unlock() }
        isStopping = false
        currentStartGen &+= 1
        return currentStartGen
    }

    private func isStartGenerationActive(_ gen: UInt64) -> Bool {
        bridgeLock.lock()
        defer { bridgeLock.unlock() }
        return !isStopping && currentStartGen == gen
    }

    private func markStoppingAndAdvanceStartGeneration() {
        bridgeLock.lock()
        isStopping = true
        currentStartGen &+= 1
        bridgeLock.unlock()
    }

    private static func nowMs() -> Int64 {
        Int64(Date().timeIntervalSince1970 * 1000)
    }

    private func currentTunnelAccountID() -> String? {
        bridgeLock.lock()
        defer { bridgeLock.unlock() }
        return activeTunnelAccountID
    }

    private func setTunnelAccountID(_ id: String?) {
        bridgeLock.lock()
        activeTunnelAccountID = id
        bridgeLock.unlock()
    }

    private struct SelectGroupMemberParams: Encodable {
        let group: String
        let member: String
        let profileRevision: UInt64?
        let activateGroup: Bool

        enum CodingKeys: String, CodingKey {
            case group
            case member
            case profileRevision = "profile_revision"
            case activateGroup = "activate_group"
        }
    }

    private struct SelectGroupMemberResult: Decodable {
        let ok: Bool?
        let stale: Bool?
        let superseded: Bool?
        let error: String?
        let group: String?
        let member: String?
        let currentRevision: UInt64?
        let activePath: SelectedPathSummary?

        enum CodingKeys: String, CodingKey {
            case ok
            case stale
            case superseded
            case error
            case group
            case member
            case currentRevision = "current_revision"
            case activePath = "active_path"
        }
    }

    // MARK: - NEPacketTunnelProvider Lifecycle

    override func startTunnel(options: [String: NSObject]?, completionHandler: @escaping (Error?) -> Void) {
        let startGen = beginStartGeneration()
        startedAt = Date()
        appendLog("startTunnel requested (gen=\(startGen))")

        // 1. Resolve physical uplink interface before opening any sockets.
        refreshPhysicalInterfaceFromBSD()
        startPathMonitoring()

        // 2. Load credentials strictly from Shared Keychain (fail-closed on WG repair lock/write error)
        //    and pre-compiled snapshot from App Group.
        let activeAccount: AccountProfile?
        do {
            activeAccount = try KeychainStore.shared.loadActiveAccountThrowing()
        } catch let repairErr as KeychainRepairError {
            appendLog("startTunnel failed closed: Keychain WG repair error (\(repairErr.nonSecretSummary))")
            stopPathMonitoring()
            completionHandler(repairErr)
            return
        } catch {
            appendLog("startTunnel failed closed: Keychain load error: \(error.localizedDescription)")
            stopPathMonitoring()
            completionHandler(error)
            return
        }
        let rawSnapshot = SharedSnapshotStore.shared.readVpnSnapshot()
        let snapshot: VpnCompiledSnapshot
        if let activeID = activeAccount?.id, !activeID.isEmpty {
            if let rawSnapshot, rawSnapshot.belongsStrictly(toAccountID: activeID) {
                snapshot = rawSnapshot
            } else {
                if rawSnapshot != nil {
                    appendLog("Rejected ownerless or foreign-account VPN snapshot fail-closed")
                }
                snapshot = VpnCompiledSnapshot(activeAccountID: activeID)
            }
        } else {
            // Fail closed: NEVER reuse an ownerless VPN snapshot when no authenticated account is active.
            if rawSnapshot != nil {
                appendLog("Rejected ownerless VPN snapshot with no active account")
            }
            snapshot = VpnCompiledSnapshot(activeAccountID: nil)
        }
        activeSnapshot = snapshot
        lastSelectionSeqBySession.removeAll()
        lastSelectionProfileRev = 0
        let resolvedAccountID = activeAccount?.id
        lastSelectionAccountID = resolvedAccountID
        setTunnelAccountID(resolvedAccountID)

        for issue in KeychainStore.shared.wireGuardKeyIssues() {
            appendLog("Keychain WG key warning for '\(issue.accountLabel)': \(issue.reason)")
        }

        guard activeAccount != nil else {
            let err = NSError(
                domain: AppGroupConstants.tunnelBundleID,
                code: 401,
                userInfo: [NSLocalizedDescriptionKey: "No active MeshHarbor account in Keychain."]
            )
            appendLog("startTunnel aborted: missing authenticated account")
            stopPathMonitoring()
            completionHandler(err)
            return
        }

        // 3. Hydrate committed credentials strictly inside extension sandbox from Shared Keychain,
        //    initialize lean WebRTC-free Rust core (`ios_extension`), then scrub transient file.
        let storageDir = AppGroupConstants.coreStorageDirectory(scope: "tunnel")
        do {
            try KeychainStore.shared.hydrateCommittedCoreRuntimeConfig(in: storageDir, vpnConfig: snapshot.vpnConfig)
            let bridge = try MobileCoreBridge(
                storageDir: storageDir,
                memoryProfile: .iosExtension,
                maxClipboardEventWireBytes: AppGroupConstants.tunnelClipboardEventWireLimit,
                protectFd: { [weak self] fd in
                    self?.protectSocketFd(fd) ?? false
                },
                onEvent: { [weak self] eventJSON in
                    self?.handleCoreEvent(eventJSON)
                }
            )
            // Core has loaded credentials into memory; remove transient sandbox file immediately.
            KeychainStore.shared.scrubCoreRuntimeConfig(in: storageDir)
            guard isStartGenerationActive(startGen) else {
                bridge.shutdown()
                let cancelled = NSError(
                    domain: AppGroupConstants.tunnelBundleID,
                    code: Int(ECANCELED),
                    userInfo: [NSLocalizedDescriptionKey: "Tunnel start cancelled during initialization"]
                )
                completionHandler(cancelled)
                return
            }
            setBridge(bridge)

            if let account = activeAccount {
                appendLog("Loaded Keychain profile (\(account.label)) for role=agent overlay")
            }

            // 5. Apply initial NEPacketTunnelNetworkSettings before starting packet loop.
            let settings = buildNetworkSettings(
                overlayIP: currentOverlayIP,
                snapshot: snapshot
            )

            setTunnelNetworkSettings(settings) { [weak self] settingsError in
                guard let self else { return }
                self.stateQueue.async { [weak self] in
                    guard let self else { return }
                    guard self.isStartGenerationActive(startGen), self.currentBridge() === bridge else {
                        self.appendLog("Ignoring stale initial setTunnelNetworkSettings completion (gen=\(startGen))")
                        let cancelled = NSError(
                            domain: AppGroupConstants.tunnelBundleID,
                            code: Int(ECANCELED),
                            userInfo: [NSLocalizedDescriptionKey: "Tunnel stopped before startup completed"]
                        )
                        completionHandler(cancelled)
                        return
                    }
                    if let settingsError {
                        self.appendLog("setTunnelNetworkSettings failed: \(settingsError.localizedDescription)")
                        self.teardownCore()
                        completionHandler(settingsError)
                        return
                    }

                    // 6. Wire batched NEPacketTunnelFlow write callback BEFORE starting the VPN engine.
                    bridge.setTunWriteHandler { [weak self] packetData, ipVersion in
                        self?.enqueueOutboundPacket(packetData, ipVersion: ipVersion)
                    }

                    do {
                        try bridge.startVpn(
                            tunFd: -1,
                            mtu: AppGroupConstants.defaultMTU,
                            config: snapshot.vpnConfig
                        )
                        guard self.isStartGenerationActive(startGen), self.currentBridge() === bridge else {
                            self.appendLog("Tunnel stopped while mh_mobile_vpn_start_fd was completing (gen=\(startGen))")
                            self.teardownCore()
                            let cancelled = NSError(
                                domain: AppGroupConstants.tunnelBundleID,
                                code: Int(ECANCELED),
                                userInfo: [NSLocalizedDescriptionKey: "Tunnel stopped during engine startup"]
                            )
                            completionHandler(cancelled)
                            return
                        }
                        // Rust has compiled and loaded the profile; persist a disk-only rollback copy
                        // (zero steady-state Swift RAM) and drop redundant JSON from RAM immediately
                        // to stay well beneath the iOS NEPacketTunnelProvider Jetsam cap!
                        let startupRollbackURL = try self.persistRollbackCompiledProfile(
                            snapshot.vpnConfig.compiledProfileJSON,
                            gen: 0
                        )
                        self.setActiveRollbackState(hadCompiledProfile: startupRollbackURL != nil, url: startupRollbackURL)
                        self.activeSnapshot.vpnConfig.compiledProfileJSON = nil
                        // Sync Universal Clipboard single toggle into the running tunnel core.
                        let clipEnabled = UniversalClipboardCache.shared.isEnabled
                        _ = try? bridge.invokeSync(
                            method: "clipboard.config_set",
                            paramsJSON: "{\"enabled\":\(clipEnabled ? "true" : "false"),\"skip_concealed\":true}"
                        )
                        // Direct tunnel Quick Drop materialization into shared App Group Downloads so
                        // accepted offers are durably accessible to the Main App.
                        if let qdDir = try? SharedSnapshotStore.shared.quickDropDownloadsDirectory(),
                           let qdData = try? JSONSerialization.data(withJSONObject: ["download_dir": qdDir.path]),
                           let qdJSON = String(data: qdData, encoding: .utf8) {
                            _ = try? bridge.invokeSync(method: "quickdrop.config_set", paramsJSON: qdJSON)
                        }

                        // Publish tunnel ownership state while PRESERVING any active non-expired
                        // ReplayKit Broadcast lease instead of blindly clearing it (P1-07b).
                        // Propagate persistence errors fail-closed instead of reporting startup success.
                        let nowMs = Self.nowMs()
                        var activeBroadcastLease: String?
                        _ = try SharedSnapshotStore.shared.mutateTunnelRuntimeStateThrowing { state in
                            state.tunnelActive = true
                            state.activeAccountID = resolvedAccountID
                            if let liveLease = state.activeBroadcastLeaseID(nowMs: nowMs) {
                                activeBroadcastLease = liveLease
                            } else {
                                state.agentWsPausedForBroadcast = false
                                state.pausedForLeaseID = nil
                                state.broadcastRequestingAgentWs = false
                                state.requestedLeaseID = nil
                                state.broadcastOwnerID = nil
                                state.leaseExpiresAtMs = 0
                                state.leaseHeartbeatMs = 0
                            }
                        }

                        // If ReplayKit Broadcast already holds a live lease, yield `role=agent` WS
                        // immediately so tunnel startup never evicts an active screen broadcast.
                        // Fail tunnel startup if yielding fails (P1-07b).
                        if let liveLease = activeBroadcastLease {
                            switch self.yieldAgentWsForBroadcastOutcome(explicitLeaseID: liveLease) {
                            case .yielded, .leaseAlreadyEndedRestored:
                                break
                            case .failed(let reason):
                                throw NSError(
                                    domain: AppGroupConstants.tunnelBundleID,
                                    code: 409,
                                    userInfo: [
                                        NSLocalizedDescriptionKey: "Failed to yield role=agent WebSocket for active ReplayKit broadcast lease \(liveLease.prefix(8)): \(reason)"
                                    ]
                                )
                            }
                        }

                        guard self.isStartGenerationActive(startGen) else {
                            self.teardownCore()
                            let cancelled = NSError(
                                domain: AppGroupConstants.tunnelBundleID,
                                code: Int(ECANCELED),
                                userInfo: [NSLocalizedDescriptionKey: "Tunnel stopped before packet loop start"]
                            )
                            completionHandler(cancelled)
                            return
                        }
                        self.registerBroadcastDarwinObservers()
                        self.appendLog("VPN engine started (mode=\(snapshot.vpnConfig.routeMode.rawValue), rev=\(snapshot.revision))")
                        self.beginReadPacketsLoop()
                        completionHandler(nil)
                    } catch {
                        self.appendLog("mh_mobile_vpn_start_fd failed: \(error.localizedDescription)")
                        self.teardownCore()
                        completionHandler(error)
                    }
                }
            }
        } catch {
            appendLog("MobileCoreBridge init failed: \(error.localizedDescription)")
            teardownCore()
            completionHandler(error)
        }
    }

    override func stopTunnel(with reason: NEProviderStopReason, completionHandler: @escaping () -> Void) {
        appendLog("stopTunnel reason=\(reason.rawValue)")
        stateQueue.sync {
            markStoppingAndAdvanceStartGeneration()
            currentSettingsGen &+= 1
        }
        stopBroadcastLeaseExpiryTimer()
        unregisterBroadcastDarwinObservers()
        stopPathMonitoring()
        teardownCore()
        completionHandler()
    }

    override func sleep(completionHandler: @escaping () -> Void) {
        appendLog("Device entering sleep — switching engine to low-power mode")
        _ = currentBridge()?.rebindNetwork(lowPower: true)
        completionHandler()
    }

    override func wake() {
        appendLog("Device woke — rebinding active uplink")
        refreshPhysicalInterfaceFromBSD()
        _ = currentBridge()?.rebindNetwork(lowPower: false)
    }

    // MARK: - Main App IPC (`handleAppMessage`)

    override func handleAppMessage(_ messageData: Data, completionHandler: ((Data?) -> Void)?) {
        let reply: (TunnelIPCResponse) -> Void = { response in
            let data = try? JSONEncoder().encode(response)
            completionHandler?(data)
        }

        guard let request = try? JSONDecoder().decode(TunnelIPCRequest.self, from: messageData) else {
            reply(TunnelIPCResponse(ok: false, error: "Invalid IPC request payload"))
            return
        }

        stateQueue.async { [weak self] in
            guard let self else {
                reply(TunnelIPCResponse(ok: false, error: "Tunnel provider deallocated"))
                return
            }

            switch request.action {
            case .getStatus:
                let status = self.fetchLiveStatus()
                reply(TunnelIPCResponse(ok: true, status: status))

            case .reloadSnapshot:
                self.handleReloadSnapshot(reply: reply)

            case .setRouteMode:
                guard let newMode = request.routeMode else {
                    reply(TunnelIPCResponse(ok: false, error: "Missing routeMode"))
                    return
                }
                self.handleSetRouteMode(newMode, reply: reply)

            case .selectOutbound:
                guard let group = request.groupName, let outbound = request.outboundName else {
                    reply(TunnelIPCResponse(ok: false, error: "Missing groupName or outboundName"))
                    return
                }
                self.handleSelectOutbound(
                    group: group,
                    outbound: outbound,
                    accountID: request.accountID,
                    clientSessionID: request.clientSessionID,
                    profileRevision: request.profileRevision,
                    requestSeq: request.requestSeq,
                    activateGroup: request.activateGroup ?? false,
                    reply: reply
                )

            case .urlTest:
                let group = request.groupName ?? self.activeSnapshot.vpnConfig.activeGroup
                self.handleUrlTest(group: group, reply: reply)

            case .rebindNetwork:
                self.refreshPhysicalInterfaceFromBSD()
                _ = self.currentBridge()?.rebindNetwork(lowPower: false)
                reply(TunnelIPCResponse(ok: true, status: self.fetchLiveStatus()))

            case .getDiagnostics:
                let diag = self.collectDiagnostics()
                reply(TunnelIPCResponse(ok: true, status: diag.status, diagnostics: diag))

            case .syncClipboardConfig:
                let enabled = request.clipboardEnabled ?? UniversalClipboardCache.shared.isEnabled
                UniversalClipboardCache.shared.isEnabled = enabled
                if let bridge = self.currentBridge() {
                    _ = try? bridge.invokeSync(
                        method: "clipboard.config_set",
                        paramsJSON: "{\"enabled\":\(enabled ? "true" : "false"),\"skip_concealed\":true}"
                    )
                }
                self.appendLog("Universal Clipboard sync toggle updated (enabled=\(enabled))")
                reply(TunnelIPCResponse(ok: true, status: self.fetchLiveStatus()))

            case .clearClipboard:
                self.handleClearClipboard(reply: reply)

            case .yieldAgentWs:
                let ok = self.yieldAgentWsForBroadcast(explicitLeaseID: request.clientSessionID)
                reply(TunnelIPCResponse(
                    ok: ok,
                    error: ok ? nil : "Tunnel failed to yield agent WebSocket",
                    status: self.fetchLiveStatus()
                ))

            case .resumeAgentWs:
                let ok = self.resumeAgentWsAfterBroadcast(expectedLeaseID: request.clientSessionID)
                reply(TunnelIPCResponse(
                    ok: ok,
                    error: ok ? nil : "Tunnel failed to resume agent WebSocket",
                    status: self.fetchLiveStatus()
                ))

            case .respondQuickDrop:
                guard let transferID = request.transferID?.trimmingCharacters(in: .whitespacesAndNewlines),
                      !transferID.isEmpty,
                      let accept = request.acceptQuickDrop else {
                    reply(TunnelIPCResponse(ok: false, error: "Missing transferID or acceptQuickDrop"))
                    return
                }
                self.handleRespondQuickDrop(
                    transferID: transferID,
                    accept: accept,
                    accountID: request.accountID,
                    targetDeviceID: request.targetDeviceID,
                    kind: request.quickDropKind,
                    reply: reply
                )
            }
        }
    }

    // MARK: - IPC Command Implementations

    private struct RpcOkResult: Decodable {
        let ok: Bool?
        let updated: Bool?
        let error: String?
    }

    private struct OverlayDisconnectResult: Decodable {
        let ok: Bool?
        let stopped: Bool?
        let error: String?
    }

    private struct OverlayConnectResult: Decodable {
        let ok: Bool?
        let started: Bool?
        let error: String?
    }

    private func handleClearClipboard(reply: @escaping (TunnelIPCResponse) -> Void) {
        var errors: [String] = []
        if let bridge = currentBridge() {
            do {
                let raw = try bridge.invokeSync(method: "clipboard.clear", paramsJSON: "{}")
                let decoded = try MobileCoreBridge.decodeEnvelopeOrDirect(
                    raw,
                    method: "clipboard.clear",
                    as: RpcOkResult.self
                )
                if decoded.ok == false {
                    errors.append(decoded.error ?? "clipboard.clear returned ok=false")
                } else if let err = decoded.error, !err.isEmpty {
                    errors.append(err)
                }
            } catch {
                errors.append("tunnel native clipboard.clear failed: \(error.localizedDescription)")
            }
        } else {
            errors.append("tunnel native bridge is unavailable; tunnel clipboard ring was not cleared")
        }
        do {
            try UniversalClipboardCache.shared.clear()
        } catch {
            errors.append("shared clipboard cache clear failed: \(error.localizedDescription)")
        }
        if !errors.isEmpty {
            let msg = errors.joined(separator: "; ")
            appendLog("Tunnel clearClipboard failed: \(msg)")
            reply(TunnelIPCResponse(ok: false, error: msg, status: fetchLiveStatus()))
        } else {
            appendLog("Cleared tunnel native clipboard ring & App Group cache")
            reply(TunnelIPCResponse(ok: true, status: fetchLiveStatus()))
        }
    }

    private func handleRespondQuickDrop(
        transferID: String,
        accept: Bool,
        accountID: String?,
        targetDeviceID: String?,
        kind: String?,
        reply: @escaping (TunnelIPCResponse) -> Void
    ) {
        guard !isTunnelStopping(), let bridge = currentBridge() else {
            reply(TunnelIPCResponse(ok: false, error: "VPN engine not running"))
            return
        }
        guard let tunnelAccID = currentTunnelAccountID(), !tunnelAccID.isEmpty else {
            reply(TunnelIPCResponse(ok: false, error: "Tunnel has no authenticated active account"))
            return
        }
        let reqAcc = accountID?.trimmingCharacters(in: .whitespacesAndNewlines)
        if let reqAcc, !reqAcc.isEmpty, reqAcc != tunnelAccID {
            reply(TunnelIPCResponse(ok: false, error: "Quick Drop request account does not match active tunnel account"))
            return
        }
        guard KeychainStore.shared.activeAccountID() == tunnelAccID else {
            reply(TunnelIPCResponse(ok: false, error: "Active account changed before Quick Drop response"))
            return
        }

        // Confirm this tunnel core actually holds the buffered incoming offer BEFORE forwarding
        // either accept OR reject so untracked or foreign-account offers never reach core (P1-14b).
        do {
            let cfgRaw = try bridge.invokeSync(method: "quickdrop.config_get", paramsJSON: "{}")
            let cfg = try MobileCoreBridge.decodeEnvelopeOrDirect(
                cfgRaw,
                method: "quickdrop.config_get",
                as: QuickDropConfig.self
            )
            guard let trackedOffer = cfg.pendingRequests.first(where: { $0.transferID == transferID }) else {
                let actionWord = accept ? "accept" : "reject"
                let msg = "Quick Drop offer '\(transferID.prefix(8))' is not tracked in the VPN tunnel; cannot \(actionWord)."
                appendLog("Rejected untracked Quick Drop \(actionWord) for \(transferID.prefix(8))")
                reply(TunnelIPCResponse(ok: false, error: msg, status: fetchLiveStatus()))
                return
            }
            if let offerAcc = trackedOffer.accountID?.trimmingCharacters(in: .whitespacesAndNewlines),
               !offerAcc.isEmpty,
               offerAcc != tunnelAccID {
                let msg = "Quick Drop offer '\(transferID.prefix(8))' belongs to a different account"
                appendLog("Rejected foreign-account Quick Drop response for \(transferID.prefix(8))")
                reply(TunnelIPCResponse(ok: false, error: msg, status: fetchLiveStatus()))
                return
            }
        } catch {
            let msg = "Failed to verify Quick Drop offer state in tunnel: \(error.localizedDescription)"
            appendLog(msg)
            reply(TunnelIPCResponse(ok: false, error: msg, status: fetchLiveStatus()))
            return
        }

        var params: [String: Any] = [
            "transfer_id": transferID,
            "accept": accept
        ]
        if let targetDeviceID, !targetDeviceID.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty {
            params["target_device_id"] = targetDeviceID
        }
        if let kind, !kind.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty {
            params["kind"] = kind
        }

        do {
            let paramsData = try JSONSerialization.data(withJSONObject: params)
            let paramsJSON = String(data: paramsData, encoding: .utf8) ?? "{}"
            let raw = try bridge.invokeSync(method: "quickdrop.respond", paramsJSON: paramsJSON)
            let result = try MobileCoreBridge.decodeEnvelopeOrDirect(
                raw,
                method: "quickdrop.respond",
                as: QuickDropTransferResult.self
            )
            let st = result.status.lowercased()
            if !result.ok || st == "failed" || (result.error?.isEmpty == false) {
                let msg = result.error ?? "Tunnel quickdrop.respond failed (status=\(result.status))"
                appendLog("Quick Drop respond(\(transferID.prefix(8)), accept=\(accept)) failed: \(msg)")
                reply(TunnelIPCResponse(ok: false, error: msg, status: fetchLiveStatus(), quickDropResult: result))
                return
            }

            if accept {
                if st == "completed" {
                    let hasSavedFile = !(result.savedPath?.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty ?? true)
                    let hasText = result.text != nil
                    guard hasSavedFile || hasText else {
                        let msg = "Quick Drop completed without materialized file path or verified text"
                        appendLog("Quick Drop accept(\(transferID.prefix(8))) rejected: \(msg)")
                        reply(TunnelIPCResponse(ok: false, error: msg, status: fetchLiveStatus(), quickDropResult: result))
                        return
                    }
                    try SharedSnapshotStore.shared.removePendingQuickDropRequest(transferID: transferID)
                    postDarwinNotification(AppGroupConstants.darwinNotifyQuickDropUpdated)
                    appendLog("Quick Drop offer \(transferID.prefix(8)) materialized in tunnel")
                } else if st == "sending" {
                    // Chunked transfer accepted and now awaiting chunks; keep pending record updated until terminal status.
                    let existing = SharedSnapshotStore.shared
                        .readPendingQuickDropRequests(forAccountID: tunnelAccID)
                        .first(where: { $0.transferID == transferID })
                    if var req = existing {
                        req.status = "sending"
                        try SharedSnapshotStore.shared.upsertPendingQuickDropRequest(req)
                        postDarwinNotification(AppGroupConstants.darwinNotifyQuickDropUpdated)
                    }
                    appendLog("Quick Drop chunked offer \(transferID.prefix(8)) accepted; awaiting chunks")
                } else {
                    let msg = "Unexpected Quick Drop accept status '\(result.status)'"
                    appendLog(msg)
                    reply(TunnelIPCResponse(ok: false, error: msg, status: fetchLiveStatus(), quickDropResult: result))
                    return
                }
            } else {
                try SharedSnapshotStore.shared.removePendingQuickDropRequest(transferID: transferID)
                postDarwinNotification(AppGroupConstants.darwinNotifyQuickDropUpdated)
                appendLog("Quick Drop offer \(transferID.prefix(8)) rejected in tunnel")
            }

            reply(TunnelIPCResponse(ok: true, status: fetchLiveStatus(), quickDropResult: result))
        } catch {
            let msg = error.localizedDescription
            appendLog("Quick Drop respond(\(transferID.prefix(8))) error: \(msg)")
            reply(TunnelIPCResponse(ok: false, error: msg, status: fetchLiveStatus()))
        }
    }

    private func handleReloadSnapshot(reply: @escaping (TunnelIPCResponse) -> Void) {
        guard let latest = SharedSnapshotStore.shared.readVpnSnapshot(),
              latest.belongsStrictly(toAccountID: KeychainStore.shared.activeAccountID()) else {
            // Snapshot invalidated or ownerless/foreign (e.g. logout) — stop tunnel cleanly.
            appendLog("Snapshot invalidated or ownerless; stopping tunnel")
            reply(TunnelIPCResponse(ok: false, error: "VPN snapshot invalidated"))
            cancelTunnelWithError(nil)
            return
        }

        guard let bridge = currentBridge() else {
            reply(TunnelIPCResponse(ok: false, error: "VPN engine not running"))
            return
        }

        let previousSnapshot = activeSnapshot
        let (previousHadCompiledProfile, previousRollbackURL) = snapshotActiveRollbackState()
        let previousSelectionSeq = lastSelectionSeqBySession
        let previousSelectionProfileRev = lastSelectionProfileRev
        let previousSelectionAccountID = lastSelectionAccountID
        let previousTunnelAccountID = currentTunnelAccountID()

        let accountChanged = latest.activeAccountID != activeSnapshot.activeAccountID
        let routingChanged =
            latest.vpnConfig.routeMode != activeSnapshot.vpnConfig.routeMode
            || latest.vpnConfig.ipv6Policy != activeSnapshot.vpnConfig.ipv6Policy
            || latest.magicDomain != activeSnapshot.magicDomain

        // Persist the incoming compiled profile on disk BEFORE updating the engine so
        // any later rollback can always restore the full `compiledProfileJSON` with zero
        // steady-state Swift RAM overhead (P1-09a).
        let candidateGen = currentSettingsGen &+ 1
        let newRollbackURL: URL?
        do {
            newRollbackURL = try persistRollbackCompiledProfile(
                latest.vpnConfig.compiledProfileJSON,
                gen: candidateGen
            )
        } catch {
            let msg = "Failed to stage rollback VPN profile rev=\(latest.revision): \(error.localizedDescription)"
            appendLog(msg)
            reply(TunnelIPCResponse(ok: false, error: msg, status: fetchLiveStatus()))
            return
        }

        do {
            let cfgData = try JSONEncoder().encode(latest.vpnConfig)
            let cfgJSON = String(data: cfgData, encoding: .utf8) ?? "{}"
            let raw = try bridge.invokeSync(method: "vpn.update_config", paramsJSON: cfgJSON)
            let decoded = try MobileCoreBridge.decodeEnvelopeOrDirect(
                raw,
                method: "vpn.update_config",
                as: RpcOkResult.self
            )
            guard decoded.ok != false, decoded.updated == true else {
                removeRollbackFileIfUnreferenced(newRollbackURL)
                let msg = decoded.error ?? "Engine did not confirm vpn.update_config (updated != true)"
                appendLog("Reload snapshot rev=\(latest.revision) rejected: \(msg)")
                reply(TunnelIPCResponse(ok: false, error: msg, status: fetchLiveStatus()))
                return
            }
        } catch {
            removeRollbackFileIfUnreferenced(newRollbackURL)
            appendLog("Reload snapshot rev=\(latest.revision) failed: \(error.localizedDescription)")
            reply(TunnelIPCResponse(ok: false, error: error.localizedDescription, status: fetchLiveStatus()))
            return
        }

        // Advance `currentSettingsGen` unconditionally on EVERY committed reload (including
        // non-routing reloads) so an earlier pending `setTunnelNetworkSettings` failure can
        // NEVER overwrite a newer successful configuration update (P1-09a).
        currentSettingsGen = candidateGen
        let gen = currentSettingsGen

        activeSnapshot = latest
        activeSnapshot.vpnConfig.compiledProfileJSON = nil
        setActiveRollbackState(hadCompiledProfile: newRollbackURL != nil, url: newRollbackURL)
        if accountChanged {
            lastSelectionSeqBySession.removeAll()
            lastSelectionProfileRev = 0
            lastSelectionAccountID = latest.activeAccountID
            setTunnelAccountID(latest.activeAccountID)
        }
        appendLog("Reloaded compiled VPN snapshot rev=\(latest.revision)")

        if routingChanged {
            registerInFlightRollbackURL(previousRollbackURL, forGen: gen)
            let newSettings = buildNetworkSettings(overlayIP: currentOverlayIP, snapshot: latest)
            setTunnelNetworkSettings(newSettings) { [weak self] err in
                guard let self else { return }
                self.stateQueue.async { [weak self] in
                    guard let self else { return }
                    self.unregisterInFlightRollbackURL(forGen: gen)
                    if let err {
                        let isCurrent = !self.isTunnelStopping() && gen == self.currentSettingsGen
                        if isCurrent {
                            // P1-09a: Load, encode, and submit the FULL previous `compiledProfileJSON`
                            // inside a single `autoreleasepool` so peak temporary allocations stay
                            // strictly bounded inside the 50 MiB PacketTunnel budget.
                            let rollbackError: String? = autoreleasepool {
                                var revertConfig = previousSnapshot.vpnConfig
                                if previousHadCompiledProfile {
                                    do {
                                        revertConfig.compiledProfileJSON = try self.loadRollbackCompiledProfile(
                                            from: previousRollbackURL
                                        )
                                    } catch {
                                        return "Failed to load previous compiled VPN profile: \(error.localizedDescription)"
                                    }
                                }
                                guard let liveBridge = self.currentBridge() else {
                                    return "VPN engine unavailable during rollback"
                                }
                                do {
                                    let revertData = try JSONEncoder().encode(revertConfig)
                                    let revertJSON = String(data: revertData, encoding: .utf8) ?? "{}"
                                    let revertRaw = try liveBridge.invokeSync(method: "vpn.update_config", paramsJSON: revertJSON)
                                    let revertDecoded = try MobileCoreBridge.decodeEnvelopeOrDirect(
                                        revertRaw,
                                        method: "vpn.update_config",
                                        as: RpcOkResult.self
                                    )
                                    if revertDecoded.ok == false || revertDecoded.updated != true {
                                        return revertDecoded.error
                                            ?? "Engine did not confirm rollback vpn.update_config (updated != true)"
                                    }
                                    return nil
                                } catch {
                                    return error.localizedDescription
                                }
                            }
                            if let rollbackError {
                                // Rollback did NOT confirm previous config in core; retain active
                                // snapshot state honestly and surface the combined error.
                                self.removeRollbackFileIfUnreferenced(previousRollbackURL)
                                let combined = "Failed to update network settings: \(err.localizedDescription); core config rollback failed: \(rollbackError)"
                                self.appendLog(combined)
                                reply(TunnelIPCResponse(ok: false, error: combined, status: self.fetchLiveStatus()))
                            } else {
                                self.activeSnapshot = previousSnapshot
                                self.setActiveRollbackState(
                                    hadCompiledProfile: previousHadCompiledProfile,
                                    url: previousRollbackURL
                                )
                                if accountChanged {
                                    self.lastSelectionSeqBySession = previousSelectionSeq
                                    self.lastSelectionProfileRev = previousSelectionProfileRev
                                    self.lastSelectionAccountID = previousSelectionAccountID
                                    self.setTunnelAccountID(previousTunnelAccountID)
                                }
                                self.removeRollbackFileIfUnreferenced(newRollbackURL)
                                self.appendLog("Failed to update network settings: \(err.localizedDescription) (rolled back activeSnapshot & full core config to rev=\(previousSnapshot.revision))")
                                reply(TunnelIPCResponse(ok: false, error: err.localizedDescription, status: self.fetchLiveStatus()))
                            }
                        } else {
                            self.removeRollbackFileIfUnreferenced(previousRollbackURL)
                            self.removeRollbackFileIfUnreferenced(newRollbackURL)
                            self.appendLog("Stale reloadSnapshot settings error ignored (gen=\(gen), current=\(self.currentSettingsGen)): \(err.localizedDescription)")
                            reply(TunnelIPCResponse(ok: false, error: err.localizedDescription, status: self.fetchLiveStatus()))
                        }
                    } else {
                        self.removeRollbackFileIfUnreferenced(previousRollbackURL)
                        reply(TunnelIPCResponse(ok: true, status: self.fetchLiveStatus()))
                    }
                }
            }
        } else {
            removeRollbackFileIfUnreferenced(previousRollbackURL)
            reply(TunnelIPCResponse(ok: true, status: fetchLiveStatus()))
        }
    }

    private func snapshotActiveRollbackState() -> (Bool, URL?) {
        rollbackLock.lock()
        defer { rollbackLock.unlock() }
        return (activeSnapshotHadCompiledProfile, activeRollbackProfileURL)
    }

    private func setActiveRollbackState(hadCompiledProfile: Bool, url: URL?) {
        rollbackLock.lock()
        activeSnapshotHadCompiledProfile = hadCompiledProfile
        activeRollbackProfileURL = url
        rollbackLock.unlock()
    }

    private func registerInFlightRollbackURL(_ url: URL?, forGen gen: UInt64) {
        guard let url else { return }
        rollbackLock.lock()
        inFlightRollbackProfileURLs[gen] = url
        rollbackLock.unlock()
    }

    private func unregisterInFlightRollbackURL(forGen gen: UInt64) {
        rollbackLock.lock()
        inFlightRollbackProfileURLs.removeValue(forKey: gen)
        rollbackLock.unlock()
    }

    private func persistRollbackCompiledProfile(_ json: String?, gen: UInt64) throws -> URL? {
        guard let json, !json.isEmpty else { return nil }
        let dir = AppGroupConstants.coreStorageDirectory(scope: "tunnel")
        try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
        let url = dir.appendingPathComponent("rollback-profile-\(gen).json", isDirectory: false)
        let data = Data(json.utf8)
        try data.write(to: url, options: [.atomic, .completeFileProtectionUntilFirstUserAuthentication])
        return url
    }

    private func loadRollbackCompiledProfile(from url: URL?) throws -> String {
        guard let url else {
            throw NSError(
                domain: AppGroupConstants.tunnelBundleID,
                code: Int(ENOENT),
                userInfo: [NSLocalizedDescriptionKey: "Missing rollback compiled VPN profile path"]
            )
        }
        let data = try Data(contentsOf: url)
        guard let text = String(data: data, encoding: .utf8), !text.isEmpty else {
            throw NSError(
                domain: AppGroupConstants.tunnelBundleID,
                code: Int(EINVAL),
                userInfo: [NSLocalizedDescriptionKey: "Rollback compiled VPN profile is empty or invalid UTF-8"]
            )
        }
        return text
    }

    private func removeRollbackFileIfUnreferenced(_ url: URL?) {
        guard let url else { return }
        rollbackLock.lock()
        let stillReferenced = (activeRollbackProfileURL == url) || inFlightRollbackProfileURLs.values.contains(url)
        rollbackLock.unlock()
        if stillReferenced { return }
        try? FileManager.default.removeItem(at: url)
    }

    private func purgeAllRollbackProfileFiles() {
        rollbackLock.lock()
        activeRollbackProfileURL = nil
        activeSnapshotHadCompiledProfile = false
        inFlightRollbackProfileURLs.removeAll()
        rollbackLock.unlock()
        let dir = AppGroupConstants.coreStorageDirectory(scope: "tunnel")
        if let entries = try? FileManager.default.contentsOfDirectory(at: dir, includingPropertiesForKeys: nil) {
            for entry in entries where entry.lastPathComponent.hasPrefix("rollback-profile-") {
                try? FileManager.default.removeItem(at: entry)
            }
        }
    }

    private struct SetRouteModeParams: Encodable {
        let routeMode: String

        enum CodingKeys: String, CodingKey {
            case routeMode = "route_mode"
        }
    }

    private struct SetRouteModeResult: Decodable {
        let ok: Bool?
        let routeMode: String?
        let error: String?

        enum CodingKeys: String, CodingKey {
            case ok
            case routeMode = "route_mode"
            case error
        }
    }

    private func handleSetRouteMode(_ mode: RouteMode, reply: @escaping (TunnelIPCResponse) -> Void) {
        guard let bridge = currentBridge() else {
            reply(TunnelIPCResponse(ok: false, error: "Engine not running"))
            return
        }
        // Use narrow `vpn.set_route_mode` RPC so switching route mode NEVER wipes external
        // subscriptions (even after `compiledProfileJSON` is dropped from Swift RAM) or Fake-IP!
        do {
            let paramsData = try JSONEncoder().encode(SetRouteModeParams(routeMode: mode.rawValue))
            let paramsJSON = String(data: paramsData, encoding: .utf8) ?? "{}"
            let raw = try bridge.invokeSync(method: "vpn.set_route_mode", paramsJSON: paramsJSON)
            let decoded = try MobileCoreBridge.decodeEnvelopeOrDirect(
                raw,
                method: "vpn.set_route_mode",
                as: SetRouteModeResult.self
            )
            if decoded.ok == false {
                let msg = decoded.error ?? "Engine rejected route mode \(mode.rawValue)"
                appendLog("setRouteMode(\(mode.rawValue)) rejected: \(msg)")
                reply(TunnelIPCResponse(ok: false, error: msg, status: fetchLiveStatus()))
                return
            }
        } catch {
            appendLog("setRouteMode(\(mode.rawValue)) RPC failed: \(error.localizedDescription)")
            reply(TunnelIPCResponse(ok: false, error: error.localizedDescription, status: fetchLiveStatus()))
            return
        }

        currentSettingsGen &+= 1
        let gen = currentSettingsGen
        let prevMode = activeSnapshot.vpnConfig.routeMode
        activeSnapshot.vpnConfig.routeMode = mode
        let settings = buildNetworkSettings(overlayIP: currentOverlayIP, snapshot: activeSnapshot)
        setTunnelNetworkSettings(settings) { [weak self] err in
            guard let self else { return }
            // P1-19: Dispatch completion back to `stateQueue` and ONLY roll back Swift/Rust
            // route mode if `gen == currentSettingsGen` so a late error from an earlier switch
            // can NEVER undo a newer successful route-mode change!
            self.stateQueue.async { [weak self] in
                guard let self else { return }
                let isCurrent = !self.isTunnelStopping() && gen == self.currentSettingsGen
                if let err {
                    if isCurrent {
                        self.activeSnapshot.vpnConfig.routeMode = prevMode
                        if let revertData = try? JSONEncoder().encode(SetRouteModeParams(routeMode: prevMode.rawValue)),
                           let revertJSON = String(data: revertData, encoding: .utf8) {
                            _ = try? self.currentBridge()?.invokeSync(method: "vpn.set_route_mode", paramsJSON: revertJSON)
                        }
                        self.appendLog("setRouteMode(\(mode.rawValue)) settings error: \(err.localizedDescription)")
                    } else {
                        self.appendLog("setRouteMode(\(mode.rawValue)) stale settings error ignored (gen=\(gen), current=\(self.currentSettingsGen)): \(err.localizedDescription)")
                    }
                    reply(TunnelIPCResponse(ok: false, error: err.localizedDescription, status: self.fetchLiveStatus()))
                } else {
                    if isCurrent {
                        self.appendLog("Switched route mode to \(mode.rawValue)")
                    }
                    reply(TunnelIPCResponse(ok: true, status: self.fetchLiveStatus()))
                }
            }
        }
    }

    private func handleSelectOutbound(
        group: String,
        outbound: String,
        accountID: String?,
        clientSessionID: String?,
        profileRevision: UInt64?,
        requestSeq: UInt64?,
        activateGroup: Bool,
        reply: @escaping (TunnelIPCResponse) -> Void
    ) {
        let trimmedGroup = group.trimmingCharacters(in: .whitespacesAndNewlines)
        let trimmedOutbound = outbound.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmedGroup.isEmpty, !trimmedOutbound.isEmpty else {
            reply(TunnelIPCResponse(ok: false, error: "groupName and outboundName must be non-empty"))
            return
        }

        let normalizedAccount = accountID?.trimmingCharacters(in: .whitespacesAndNewlines)
        let reqAccount = (normalizedAccount?.isEmpty == false) ? normalizedAccount : nil
        let normalizedSession = clientSessionID?.trimmingCharacters(in: .whitespacesAndNewlines)
        let reqSession = (normalizedSession?.isEmpty == false) ? normalizedSession : nil

        // Fence stale cross-account or out-of-order rapid selections without mutating engine state.
        if let reqAccount,
           let activeAcc = activeSnapshot.activeAccountID?.trimmingCharacters(in: .whitespacesAndNewlines),
           !activeAcc.isEmpty,
           reqAccount != activeAcc {
            appendLog("Ignored stale selectOutbound for non-active account")
            reply(TunnelIPCResponse(ok: false, error: "Stale account selection"))
            return
        }
        let sessionScopeKey = "\(reqAccount ?? activeSnapshot.activeAccountID ?? "")|\(reqSession ?? "legacy")"
        if let seq = requestSeq,
           seq > 0,
           let prevSeq = lastSelectionSeqBySession[sessionScopeKey],
           seq < prevSeq {
            appendLog("Rejected superseded selectOutbound seq=\(seq) < \(prevSeq) (session=\(reqSession ?? "legacy"))")
            reply(TunnelIPCResponse(
                ok: false,
                error: "Superseded selection (seq=\(seq) < \(prevSeq))",
                status: fetchLiveStatus()
            ))
            return
        }
        if let rev = profileRevision,
           rev > 0,
           rev < lastSelectionProfileRev,
           reqAccount == nil || reqAccount == lastSelectionAccountID {
            appendLog("Rejected stale selectOutbound profileRev=\(rev) < \(lastSelectionProfileRev)")
            reply(TunnelIPCResponse(
                ok: false,
                error: "Stale selection (profileRev=\(rev) < \(lastSelectionProfileRev))",
                status: fetchLiveStatus()
            ))
            return
        }

        guard let bridge = currentBridge() else {
            reply(TunnelIPCResponse(ok: false, error: "Engine not running"))
            return
        }

        do {
            // Instant zero-stall local hot-switch: forwards `profile_revision` and `activate_group`
            // to Rust so cache + engine commit atomically and stale topology pushes cannot clobber it.
            let rpcParams = SelectGroupMemberParams(
                group: trimmedGroup,
                member: trimmedOutbound,
                profileRevision: profileRevision,
                activateGroup: activateGroup
            )
            let paramsData = try JSONEncoder().encode(rpcParams)
            let paramsJSON = String(data: paramsData, encoding: .utf8) ?? "{}"
            let raw = try bridge.invokeSync(method: "vpn.select_group_member", paramsJSON: paramsJSON)
            let decoded = try MobileCoreBridge.decodeEnvelopeOrDirect(
                raw,
                method: "vpn.select_group_member",
                as: SelectGroupMemberResult.self
            )
            if decoded.stale == true || decoded.superseded == true {
                if let currentRev = decoded.currentRevision, currentRev > lastSelectionProfileRev {
                    lastSelectionProfileRev = currentRev
                }
                var liveStatus = fetchLiveStatus()
                if let activePath = decoded.activePath {
                    liveStatus.activePath = activePath
                }
                let effectiveDetail = decoded.member.map { " (effective: '\($0)')" } ?? ""
                let msg = decoded.error ?? "Stale group member selection superseded by newer revision"
                appendLog("Rejected stale selectOutbound('\(trimmedGroup)' -> '\(trimmedOutbound)')\(effectiveDetail): \(msg)")
                reply(TunnelIPCResponse(ok: false, error: msg, status: liveStatus))
                return
            }
            guard decoded.ok != false,
                  decoded.ok == true || (decoded.group != nil && decoded.member != nil) else {
                let msg = decoded.error ?? "Group member selection was rejected by VPN engine"
                var liveStatus = fetchLiveStatus()
                if let activePath = decoded.activePath {
                    liveStatus.activePath = activePath
                }
                appendLog("selectOutbound('\(trimmedGroup)' -> '\(trimmedOutbound)') rejected: \(msg)")
                reply(TunnelIPCResponse(ok: false, error: msg, status: liveStatus))
                return
            }

            let effectiveGroup = decoded.group ?? trimmedGroup
            let effectiveMember = decoded.member ?? trimmedOutbound

            // Commit snapshot & session-scoped fencing watermarks ONLY after engine confirms success.
            if let seq = requestSeq, seq > 0 {
                if lastSelectionSeqBySession.count >= 16, lastSelectionSeqBySession[sessionScopeKey] == nil {
                    lastSelectionSeqBySession.removeAll(keepingCapacity: true)
                }
                let currentMax = lastSelectionSeqBySession[sessionScopeKey] ?? 0
                if seq > currentMax {
                    lastSelectionSeqBySession[sessionScopeKey] = seq
                }
            }
            if let rev = profileRevision, rev > lastSelectionProfileRev {
                lastSelectionProfileRev = rev
            }
            if let reqAccount {
                lastSelectionAccountID = reqAccount
            }
            if activateGroup || activeSnapshot.vpnConfig.activeGroup == effectiveGroup {
                activeSnapshot.vpnConfig.activeGroup = effectiveGroup
                activeSnapshot.vpnConfig.activeOutbound = effectiveMember
            }
            if let idx = activeSnapshot.proxyGroups.firstIndex(where: { $0.name == effectiveGroup }) {
                activeSnapshot.proxyGroups[idx].selected = effectiveMember
            }

            var liveStatus = fetchLiveStatus()
            if let activePath = decoded.activePath {
                liveStatus.activePath = activePath
            }
            appendLog("Hot-switched '\(effectiveGroup)' -> '\(effectiveMember)' (activate=\(activateGroup), zero-reset)")
            reply(TunnelIPCResponse(ok: true, status: liveStatus))
        } catch {
            appendLog("selectOutbound('\(trimmedGroup)' -> '\(trimmedOutbound)') failed: \(error.localizedDescription)")
            reply(TunnelIPCResponse(ok: false, error: error.localizedDescription))
        }
    }

    private func handleUrlTest(group: String, reply: @escaping (TunnelIPCResponse) -> Void) {
        guard let bridge = currentBridge() else {
            reply(TunnelIPCResponse(ok: false, error: "Engine not running"))
            return
        }
        do {
            let payload = try JSONEncoder().encode(["group_name": group])
            let json = String(data: payload, encoding: .utf8) ?? "{}"
            let raw = try bridge.invokeSync(method: "vpn.probe_group", paramsJSON: json)
            let latencies = parseLatencyMap(raw)
            appendLog("URL-Test completed for '\(group)' (\(latencies.count) nodes)")
            reply(TunnelIPCResponse(ok: true, status: fetchLiveStatus(), latenciesMs: latencies))
        } catch {
            reply(TunnelIPCResponse(ok: false, error: error.localizedDescription))
        }
    }

    private func fetchLiveStatus() -> EngineStatusSnapshot {
        let bridge = currentBridge()
        guard let bridge,
              let raw = try? bridge.invokeSync(method: "vpn.status", paramsJSON: "{}"),
              let decoded = try? MobileCoreBridge.decodeEnvelopeOrDirect(
                raw,
                method: "vpn.status",
                as: EngineStatusSnapshot.self
              ) else {
            let stopping = isTunnelStopping()
            return EngineStatusSnapshot(
                connected: bridge != nil && !stopping,
                phase: stopping ? "stopping" : "running",
                selfOverlayIP: currentOverlayIP,
                routeMode: activeSnapshot.vpnConfig.routeMode.rawValue,
                activeExitOrProxy: activeSnapshot.vpnConfig.activeOutbound
            )
        }
        return decoded
    }

    private func parseLatencyMap(_ raw: String) -> [String: Int] {
        guard let data = raw.data(using: .utf8),
              let obj = try? JSONSerialization.jsonObject(with: data) as? [String: Any] else {
            return [:]
        }
        if let ok = obj["ok"] as? Bool, !ok {
            return [:]
        }
        let dict = (obj["result"] as? [String: Any])
            ?? (obj["data"] as? [String: Any])
            ?? obj
        var result: [String: Int] = [:]
        if let arr = (dict["latencies"] as? [[String: Any]]) ?? (dict["results"] as? [[String: Any]]) {
            for item in arr {
                if let name = (item["name"] as? String) ?? (item["outbound"] as? String),
                   !name.isEmpty,
                   let num = (item["rtt_ms"] as? NSNumber) ?? (item["latency_ms"] as? NSNumber) {
                    result[name] = num.intValue
                }
            }
            return result
        }
        let inner = (dict["latencies"] as? [String: Any])
            ?? (dict["results"] as? [String: Any])
            ?? dict
        for (k, v) in inner {
            if k == "group_name" || k == "ok" { continue }
            if let num = v as? NSNumber {
                result[k] = num.intValue
            }
        }
        return result
    }

    // MARK: - Batched NEPacketTunnelFlow Write Pump & Read Loop

    /// Coalesces back-to-back egress packets into bounded `writePackets` batches without adding
    /// artificial timer latency on interactive single-packet flows.
    private func enqueueOutboundPacket(_ packetData: Data, ipVersion: UInt8) {
        let pktLen = packetData.count
        guard pktLen > 0, pktLen <= Self.maxOutboundQueueBytes else { return }
        let proto = (ipVersion == 6) ? Self.protoIPv6 : Self.protoIPv4
        var shouldSchedule = false

        egressLock.lock()
        if !isTunnelStopping() {
            while !egressPackets.isEmpty
                && (egressPackets.count >= Self.maxOutboundQueuePackets
                    || (egressQueuedBytes + pktLen) > Self.maxOutboundQueueBytes) {
                // Shed oldest packets under sustained backpressure to enforce both packet AND
                // hard 512 KiB byte cap (CodexDesign-4 P0.3, protecting iOS Jetsam budget).
                let dropped = egressPackets.removeFirst()
                egressProtocols.removeFirst()
                egressQueuedBytes = max(0, egressQueuedBytes - dropped.count)
            }
            egressPackets.append(packetData)
            egressProtocols.append(proto)
            egressQueuedBytes += pktLen
            if !egressDrainScheduled {
                egressDrainScheduled = true
                shouldSchedule = true
            }
        }
        egressLock.unlock()

        if shouldSchedule {
            egressQueue.async { [weak self] in
                self?.drainOutboundPackets()
            }
        }
    }

    private func drainOutboundPackets() {
        var batchPackets: [Data] = []
        var batchProtocols: [NSNumber] = []
        batchPackets.reserveCapacity(Self.maxOutboundBatchPackets)
        batchProtocols.reserveCapacity(Self.maxOutboundBatchPackets)

        while true {
            egressLock.lock()
            if isTunnelStopping() || egressPackets.isEmpty {
                egressPackets.removeAll(keepingCapacity: false)
                egressProtocols.removeAll(keepingCapacity: false)
                egressQueuedBytes = 0
                egressDrainScheduled = false
                egressLock.unlock()
                return
            }

            if egressPackets.count <= Self.maxOutboundBatchPackets {
                swap(&batchPackets, &egressPackets)
                swap(&batchProtocols, &egressProtocols)
                egressQueuedBytes = 0
            } else {
                let prefixPackets = egressPackets.prefix(Self.maxOutboundBatchPackets)
                var drainedBytes = 0
                for p in prefixPackets {
                    drainedBytes += p.count
                }
                batchPackets.append(contentsOf: prefixPackets)
                batchProtocols.append(contentsOf: egressProtocols.prefix(Self.maxOutboundBatchPackets))
                egressPackets.removeFirst(Self.maxOutboundBatchPackets)
                egressProtocols.removeFirst(Self.maxOutboundBatchPackets)
                egressQueuedBytes = max(0, egressQueuedBytes - drainedBytes)
            }
            egressLock.unlock()

            autoreleasepool {
                _ = packetFlow.writePackets(batchPackets, withProtocols: batchProtocols)
            }
            batchPackets.removeAll(keepingCapacity: true)
            batchProtocols.removeAll(keepingCapacity: true)
        }
    }

    private func clearOutboundQueue() {
        egressLock.lock()
        egressPackets.removeAll(keepingCapacity: false)
        egressProtocols.removeAll(keepingCapacity: false)
        egressQueuedBytes = 0
        egressDrainScheduled = false
        egressLock.unlock()
    }

    private func beginReadPacketsLoop() {
        packetFlow.readPackets { [weak self] packets, _ in
            guard let self, !self.isTunnelStopping() else { return }
            if let bridge = self.currentBridge() {
                autoreleasepool {
                    for packet in packets where !packet.isEmpty {
                        _ = bridge.pushTunnelPacket(packet)
                    }
                }
            }
            self.beginReadPacketsLoop()
        }
    }

    // MARK: - NEPacketTunnelNetworkSettings Construction

    private func buildNetworkSettings(
        overlayIP: String,
        snapshot: VpnCompiledSnapshot
    ) -> NEPacketTunnelNetworkSettings {
        let settings = NEPacketTunnelNetworkSettings(tunnelRemoteAddress: AppGroupConstants.defaultOverlayFallbackIP)
        settings.mtu = NSNumber(value: AppGroupConstants.defaultMTU)

        let mode = snapshot.vpnConfig.routeMode

        // IPv4 Settings
        let subnetMask = overlayIP.hasPrefix("100.") ? "255.192.0.0" : "255.255.255.255"
        let ipv4 = NEIPv4Settings(addresses: [overlayIP], subnetMasks: [subnetMask])

        switch mode {
        case .rule, .global:
            ipv4.includedRoutes = [NEIPv4Route.default()]
            // Exclude RFC1918 LAN, link-local, and multicast so local discovery, AirPlay,
            // HomeKit, and direct LAN WireGuard peers bypass the tunnel cleanly.
            ipv4.excludedRoutes = [
                NEIPv4Route(destinationAddress: "10.0.0.0", subnetMask: "255.0.0.0"),
                NEIPv4Route(destinationAddress: "172.16.0.0", subnetMask: "255.240.0.0"),
                NEIPv4Route(destinationAddress: "192.168.0.0", subnetMask: "255.255.0.0"),
                NEIPv4Route(destinationAddress: "169.254.0.0", subnetMask: "255.255.0.0"),
                NEIPv4Route(destinationAddress: "224.0.0.0", subnetMask: "240.0.0.0"),
                NEIPv4Route(destinationAddress: "255.255.255.255", subnetMask: "255.255.255.255")
            ]

        case .direct:
            // Direct mode: route ONLY MeshHarbor overlay CIDR + Fake-IP / VIP range.
            ipv4.includedRoutes = [
                NEIPv4Route(destinationAddress: "100.64.0.0", subnetMask: "255.192.0.0"),
                NEIPv4Route(destinationAddress: "198.18.0.0", subnetMask: "255.254.0.0")
            ]
            ipv4.excludedRoutes = []
        }
        settings.ipv4Settings = ipv4

        // IPv6 Settings (leak protection when active outbound is IPv4-only)
        switch (mode, snapshot.vpnConfig.ipv6Policy) {
        case (.rule, .blockOnV4Only), (.rule, .proxy), (.global, .blockOnV4Only), (.global, .proxy):
            let ipv6 = NEIPv6Settings(
                addresses: [AppGroupConstants.defaultOverlayIPv6Address],
                networkPrefixLengths: [128]
            )
            ipv6.includedRoutes = [NEIPv6Route.default()]
            ipv6.excludedRoutes = [
                NEIPv6Route(destinationAddress: "fe80::", networkPrefixLength: 10),
                NEIPv6Route(destinationAddress: "ff00::", networkPrefixLength: 8)
            ]
            settings.ipv6Settings = ipv6
        case (.direct, _), (_, .allowDirect):
            let ipv6 = NEIPv6Settings(
                addresses: [AppGroupConstants.defaultOverlayIPv6Address],
                networkPrefixLengths: [128]
            )
            ipv6.includedRoutes = [
                NEIPv6Route(destinationAddress: "fd7a:115c:a1e0::", networkPrefixLength: 48)
            ]
            settings.ipv6Settings = ipv6
        }

        // Virtual DNS Settings (`198.18.0.2`)
        let dns = NEDNSSettings(servers: [AppGroupConstants.virtualDNSAddress])
        switch mode {
        case .rule, .global:
            // Empty string captures all system DNS so Fake-IP, Split-DNS & AdBlock work globally.
            dns.matchDomains = [""]
        case .direct:
            let magic = snapshot.magicDomain.trimmingCharacters(in: .whitespacesAndNewlines)
            var domains = ["svc", "mh.internal"]
            if !magic.isEmpty {
                domains.insert(magic, at: 0)
            }
            dns.matchDomains = domains
            dns.matchDomainsNoSearch = true
        }
        settings.dnsSettings = dns

        return settings
    }

    // MARK: - Fail-Closed Socket Protector (`IP_BOUND_IF` / `IPV6_BOUND_IF`)

    private func protectSocketFd(_ fd: Int32) -> Bool {
        guard fd >= 0 else { return false }

        ifLock.lock()
        var ifIndex = activePhysicalIfIndex
        ifLock.unlock()

        if ifIndex == 0 {
            refreshPhysicalInterfaceFromBSD()
            ifLock.lock()
            ifIndex = activePhysicalIfIndex
            ifLock.unlock()
        }

        // Fail-closed: refuse to dial unprotected sockets when no physical uplink exists.
        guard ifIndex > 0 else {
            appendLog("protectSocketFd fail-closed: no active physical interface")
            return false
        }

        var addr = sockaddr_storage()
        var addrLen = socklen_t(MemoryLayout<sockaddr_storage>.size)
        let family: Int32 = withUnsafeMutablePointer(to: &addr) { ptr in
            ptr.withMemoryRebound(to: sockaddr.self, capacity: 1) { saPtr in
                if getsockname(fd, saPtr, &addrLen) == 0 {
                    return Int32(saPtr.pointee.sa_family)
                }
                return AF_UNSPEC
            }
        }

        var idx = ifIndex
        let idxLen = socklen_t(MemoryLayout<UInt32>.size)

        if family == AF_INET {
            return setsockopt(fd, IPPROTO_IP, IP_BOUND_IF, &idx, idxLen) == 0
        }
        if family == AF_INET6 {
            return setsockopt(fd, IPPROTO_IPV6, IPV6_BOUND_IF, &idx, idxLen) == 0
        }

        // Fallback when socket domain isn't exposed yet by getsockname: try IPv4, then IPv6.
        if setsockopt(fd, IPPROTO_IP, IP_BOUND_IF, &idx, idxLen) == 0 {
            return true
        }
        return setsockopt(fd, IPPROTO_IPV6, IPV6_BOUND_IF, &idx, idxLen) == 0
    }

    // MARK: - NWPathMonitor (5G <-> Wi-Fi Rebind)

    private func startPathMonitoring() {
        let monitor = NWPathMonitor()
        monitor.pathUpdateHandler = { [weak self] path in
            guard let self, !self.isTunnelStopping() else { return }
            let physical = path.availableInterfaces.first { iface in
                let name = iface.name
                let isTunnel = name.hasPrefix("utun") || name.hasPrefix("ipsec") || name.hasPrefix("lo")
                return !isTunnel && (iface.type == .wifi || iface.type == .cellular || iface.type == .wiredEthernet)
            }

            let previousName: String
            self.ifLock.lock()
            previousName = self.activePhysicalIfName
            if let physical {
                let idx = if_nametoindex(physical.name)
                if idx > 0 {
                    self.activePhysicalIfIndex = idx
                    self.activePhysicalIfName = physical.name
                }
            }
            let currentName = self.activePhysicalIfName
            self.ifLock.unlock()

            let lowPower = path.isConstrained || path.isExpensive
            if !self.hasCompletedInitialPath {
                self.hasCompletedInitialPath = true
                self.lastPathStatus = path.status
                self.lastPathLowPower = lowPower
                self.appendLog("Initial uplink path: \(currentName) (status=\(path.status))")
                return
            }

            let changed = currentName != previousName
                || path.status != self.lastPathStatus
                || lowPower != self.lastPathLowPower
            if changed {
                self.lastPathStatus = path.status
                self.lastPathLowPower = lowPower
                self.appendLog("Network path changed: \(previousName) -> \(currentName) (status=\(path.status), lowPower=\(lowPower))")
                _ = self.currentBridge()?.rebindNetwork(lowPower: lowPower)
            }
        }
        monitor.start(queue: pathQueue)
        self.pathMonitor = monitor
    }

    private func stopPathMonitoring() {
        pathMonitor?.cancel()
        pathMonitor = nil
    }

    private func refreshPhysicalInterfaceFromBSD() {
        var ifaddrPtr: UnsafeMutablePointer<ifaddrs>?
        guard getifaddrs(&ifaddrPtr) == 0, let first = ifaddrPtr else { return }
        defer { freeifaddrs(first) }

        var chosenIndex: UInt32 = 0
        var chosenName: String = "unknown"

        var cursor: UnsafeMutablePointer<ifaddrs>? = first
        while let iface = cursor?.pointee {
            let flags = Int32(iface.ifa_flags)
            let isUpRunning = (flags & (IFF_UP | IFF_RUNNING)) == (IFF_UP | IFF_RUNNING)
            let isLoopback = (flags & IFF_LOOPBACK) != 0
            if isUpRunning && !isLoopback, let cName = iface.ifa_name {
                let name = String(cString: cName)
                let isPhysical = name.hasPrefix("en") || name.hasPrefix("pdp_ip")
                if isPhysical,
                   let sa = iface.ifa_addr,
                   (Int32(sa.pointee.sa_family) == AF_INET || Int32(sa.pointee.sa_family) == AF_INET6) {
                    let idx = if_nametoindex(name)
                    if idx > 0 {
                        chosenIndex = idx
                        chosenName = name
                        if name.hasPrefix("en") { break } // Prefer Wi-Fi/Ethernet over cellular when both are up
                    }
                }
            }
            cursor = iface.ifa_next
        }

        if chosenIndex > 0 {
            ifLock.lock()
            activePhysicalIfIndex = chosenIndex
            activePhysicalIfName = chosenName
            ifLock.unlock()
        }
    }

    // MARK: - ReplayKit Broadcast Agent-WS Ownership Coordination

    private static let darwinBroadcastAcquireCallback: CFNotificationCallback = { _, observer, _, _, _ in
        guard let observer else { return }
        let provider = Unmanaged<PacketTunnelProvider>.fromOpaque(observer).takeUnretainedValue()
        provider.stateQueue.async { [weak provider] in
            _ = provider?.yieldAgentWsForBroadcast()
        }
    }

    private static let darwinBroadcastReleaseCallback: CFNotificationCallback = { _, observer, _, _, _ in
        guard let observer else { return }
        let provider = Unmanaged<PacketTunnelProvider>.fromOpaque(observer).takeUnretainedValue()
        provider.stateQueue.async { [weak provider] in
            _ = provider?.resumeAgentWsAfterBroadcast()
        }
    }

    private func registerBroadcastDarwinObservers() {
        bridgeLock.lock()
        guard !darwinObserversRegistered else {
            bridgeLock.unlock()
            return
        }
        darwinObserversRegistered = true
        bridgeLock.unlock()

        guard let center = CFNotificationCenterGetDarwinNotifyCenter() else { return }
        let observer = Unmanaged.passUnretained(self).toOpaque()
        CFNotificationCenterAddObserver(
            center,
            observer,
            Self.darwinBroadcastAcquireCallback,
            AppGroupConstants.darwinNotifyBroadcastAcquireAgentWs as CFString,
            nil,
            .deliverImmediately
        )
        CFNotificationCenterAddObserver(
            center,
            observer,
            Self.darwinBroadcastReleaseCallback,
            AppGroupConstants.darwinNotifyBroadcastReleaseAgentWs as CFString,
            nil,
            .deliverImmediately
        )
    }

    private func unregisterBroadcastDarwinObservers() {
        bridgeLock.lock()
        guard darwinObserversRegistered else {
            bridgeLock.unlock()
            return
        }
        darwinObserversRegistered = false
        bridgeLock.unlock()

        guard let center = CFNotificationCenterGetDarwinNotifyCenter() else { return }
        let observer = Unmanaged.passUnretained(self).toOpaque()
        CFNotificationCenterRemoveObserver(
            center,
            observer,
            CFNotificationName(rawValue: AppGroupConstants.darwinNotifyBroadcastAcquireAgentWs as CFString),
            nil
        )
        CFNotificationCenterRemoveObserver(
            center,
            observer,
            CFNotificationName(rawValue: AppGroupConstants.darwinNotifyBroadcastReleaseAgentWs as CFString),
            nil
        )
    }

    private func postDarwinNotification(_ name: String) {
        guard let center = CFNotificationCenterGetDarwinNotifyCenter() else { return }
        CFNotificationCenterPostNotification(center, CFNotificationName(rawValue: name as CFString), nil, nil, true)
    }

    private enum BroadcastYieldOutcome {
        case yielded
        case leaseAlreadyEndedRestored
        case failed(String)
    }

    private func startBroadcastLeaseExpiryTimer() {
        let timer = DispatchSource.makeTimerSource(queue: stateQueue)
        timer.schedule(deadline: .now() + .seconds(5), repeating: .seconds(5), leeway: .seconds(1))
        timer.setEventHandler { [weak self] in
            self?.checkBroadcastLeaseExpiry()
        }
        bridgeLock.lock()
        let old = broadcastLeaseExpiryTimer
        let stopping = isStopping
        if !stopping {
            broadcastLeaseExpiryTimer = timer
        }
        bridgeLock.unlock()
        old?.cancel()
        if stopping {
            timer.cancel()
        } else {
            timer.resume()
        }
    }

    private func stopBroadcastLeaseExpiryTimer() {
        bridgeLock.lock()
        let timer = broadcastLeaseExpiryTimer
        broadcastLeaseExpiryTimer = nil
        bridgeLock.unlock()
        timer?.cancel()
    }

    /// Periodic 5s watchdog (P1-07d) armed only while the tunnel overlay is yielded to ReplayKit.
    /// Automatically restores `role=agent` WebSocket if ReplayKit crashed or exited without posting
    /// a release notification once `leaseExpiresAtMs` elapses or `broadcastOwnerID` is cleared.
    private func checkBroadcastLeaseExpiry() {
        guard !isTunnelStopping(), currentBridge() != nil else {
            stopBroadcastLeaseExpiryTimer()
            return
        }
        let currentState: TunnelRuntimeState
        do {
            currentState = (try SharedSnapshotStore.shared.readTunnelRuntimeStateThrowing()) ?? TunnelRuntimeState()
        } catch {
            appendLog("Broadcast lease expiry check failed to read runtime state: \(error.localizedDescription)")
            return
        }
        guard currentState.agentWsPausedForBroadcast else {
            stopBroadcastLeaseExpiryTimer()
            return
        }
        let nowMs = Self.nowMs()
        if currentState.activeBroadcastLeaseID(nowMs: nowMs) == nil || currentState.broadcastOwnerID == nil {
            appendLog("Broadcast lease expired or cleared without release notification — auto-resuming role=agent WebSocket")
            if resumeAgentWsAfterBroadcast() {
                stopBroadcastLeaseExpiryTimer()
            }
        }
    }

    private func yieldAgentWsForBroadcast(explicitLeaseID: String? = nil) -> Bool {
        if case .yielded = yieldAgentWsForBroadcastOutcome(explicitLeaseID: explicitLeaseID) {
            return true
        }
        return false
    }

    private func yieldAgentWsForBroadcastOutcome(explicitLeaseID: String? = nil) -> BroadcastYieldOutcome {
        guard !isTunnelStopping(), let bridge = currentBridge() else {
            return .failed("VPN engine not running")
        }

        let nowMs = Self.nowMs()
        let currentState: TunnelRuntimeState
        do {
            currentState = (try SharedSnapshotStore.shared.readTunnelRuntimeStateThrowing()) ?? TunnelRuntimeState()
        } catch {
            let msg = "failed to read runtime state: \(error.localizedDescription)"
            appendLog("yieldAgentWsForBroadcast \(msg)")
            return .failed(msg)
        }

        let targetLeaseID: String
        let requiresMatchingPendingRequest: Bool
        if let explicit = explicitLeaseID?.trimmingCharacters(in: .whitespacesAndNewlines), !explicit.isEmpty {
            // P1-07c: Verify the explicit lease is still actively owned and unexpired before disconnecting overlay.
            guard currentState.broadcastOwnerID == explicit,
                  currentState.leaseExpiresAtMs > nowMs else {
                appendLog("Explicit broadcast lease \(explicit.prefix(8)) already ended or expired before yield")
                return .leaseAlreadyEndedRestored
            }
            targetLeaseID = explicit
            requiresMatchingPendingRequest = false
        } else {
            guard currentState.broadcastRequestingAgentWs,
                  let requested = currentState.requestedLeaseID?.trimmingCharacters(in: .whitespacesAndNewlines),
                  !requested.isEmpty,
                  currentState.broadcastOwnerID == requested,
                  currentState.leaseExpiresAtMs > nowMs else {
                appendLog("Ignored stale or expired broadcast acquireAgentWs notification")
                return .failed("stale or expired broadcast lease request")
            }
            targetLeaseID = requested
            requiresMatchingPendingRequest = true
        }

        if currentState.agentWsPausedForBroadcast
            && currentState.pausedForLeaseID == targetLeaseID
            && currentState.broadcastOwnerID == targetLeaseID
            && currentState.leaseExpiresAtMs > nowMs {
            startBroadcastLeaseExpiryTimer()
            postDarwinNotification(AppGroupConstants.darwinNotifyTunnelAgentWsYielded)
            return .yielded
        }

        do {
            let raw = try bridge.invokeSync(method: "overlay.disconnect", paramsJSON: "{}")
            let decoded = try MobileCoreBridge.decodeEnvelopeOrDirect(
                raw,
                method: "overlay.disconnect",
                as: OverlayDisconnectResult.self
            )
            guard decoded.ok != false, decoded.stopped == true else {
                let msg = decoded.error ?? "overlay.disconnect did not confirm stopped=true"
                appendLog("yieldAgentWsForBroadcast rejected by engine: \(msg)")
                return .failed(msg)
            }
        } catch {
            let msg = "overlay.disconnect failed: \(error.localizedDescription)"
            appendLog("yieldAgentWsForBroadcast \(msg)")
            return .failed(msg)
        }

        var leaseNoLongerValidInFlight = false
        do {
            _ = try SharedSnapshotStore.shared.mutateTunnelRuntimeStateThrowing { state in
                let commitNow = Self.nowMs()
                if requiresMatchingPendingRequest {
                    let stillRequested = state.broadcastRequestingAgentWs
                        && state.requestedLeaseID == targetLeaseID
                        && state.broadcastOwnerID == targetLeaseID
                        && state.leaseExpiresAtMs > commitNow
                    if !stillRequested {
                        leaseNoLongerValidInFlight = true
                        return
                    }
                } else {
                    // P1-07c: Re-validate lease ownership under lock at commit time even for
                    // explicit startup/IPC leases so a finished broadcast lease is NEVER resurrected!
                    let stillOwned = state.broadcastOwnerID == targetLeaseID
                        && state.leaseExpiresAtMs > commitNow
                    if !stillOwned {
                        leaseNoLongerValidInFlight = true
                        return
                    }
                }
                state.tunnelActive = true
                state.agentWsPausedForBroadcast = true
                state.pausedForLeaseID = targetLeaseID
                state.broadcastOwnerID = targetLeaseID
                state.broadcastRequestingAgentWs = false
                state.requestedLeaseID = nil
            }
        } catch {
            let msg = "failed to commit lease state: \(error.localizedDescription)"
            appendLog("yieldAgentWsForBroadcast \(msg)")
            _ = reconnectOverlayWithKeychainCredentials(bridge: bridge)
            return .failed(msg)
        }

        if leaseNoLongerValidInFlight {
            appendLog("Broadcast lease \(targetLeaseID.prefix(8)) ended or expired before yield commit — restoring overlay immediately")
            if reconnectOverlayWithKeychainCredentials(bridge: bridge) {
                return .leaseAlreadyEndedRestored
            }
            return .failed("broadcast lease ended in flight and overlay reconnect failed")
        }

        startBroadcastLeaseExpiryTimer()
        appendLog("Yielded role=agent WebSocket to ReplayKit Broadcast lease \(targetLeaseID.prefix(8))")
        postDarwinNotification(AppGroupConstants.darwinNotifyTunnelAgentWsYielded)
        return .yielded
    }

    private func resumeAgentWsAfterBroadcast(expectedLeaseID: String? = nil) -> Bool {
        guard !isTunnelStopping(), let bridge = currentBridge() else { return false }

        let currentState: TunnelRuntimeState
        do {
            currentState = (try SharedSnapshotStore.shared.readTunnelRuntimeStateThrowing()) ?? TunnelRuntimeState()
        } catch {
            appendLog("resumeAgentWsAfterBroadcast failed to read runtime state: \(error.localizedDescription)")
            return false
        }

        guard currentState.agentWsPausedForBroadcast else {
            stopBroadcastLeaseExpiryTimer()
            return true
        }

        let nowMs = Self.nowMs()
        if let activeLease = currentState.activeBroadcastLeaseID(nowMs: nowMs) {
            if let expected = expectedLeaseID?.trimmingCharacters(in: .whitespacesAndNewlines), !expected.isEmpty {
                if activeLease != expected {
                    appendLog("Ignored resumeAgentWs for non-owning lease \(expected.prefix(8)) while \(activeLease.prefix(8)) is active")
                    return false
                }
            } else if currentState.broadcastOwnerID != nil && currentState.leaseExpiresAtMs > nowMs {
                appendLog("Deferred resumeAgentWs while broadcast lease \(activeLease.prefix(8)) is still active")
                return false
            }
        }

        guard reconnectOverlayWithKeychainCredentials(bridge: bridge) else {
            return false
        }

        do {
            _ = try SharedSnapshotStore.shared.mutateTunnelRuntimeStateThrowing { state in
                state.tunnelActive = true
                state.agentWsPausedForBroadcast = false
                state.pausedForLeaseID = nil
                state.broadcastRequestingAgentWs = false
                state.requestedLeaseID = nil
                state.broadcastOwnerID = nil
                state.leaseExpiresAtMs = 0
                state.leaseHeartbeatMs = 0
            }
        } catch {
            appendLog("resumeAgentWsAfterBroadcast failed to commit resumed state: \(error.localizedDescription)")
            return false
        }

        stopBroadcastLeaseExpiryTimer()
        appendLog("Resumed role=agent WebSocket after ReplayKit Broadcast finished")
        return true
    }

    /// Reconnects `overlay.connect` passing verified Keychain overlay credentials in-memory
    /// (never logged) because `control.rs:397-409` clears in-memory overlay credentials on
    /// `overlay.disconnect`, and strictly validates `{ ok != false, started == true }`.
    private func reconnectOverlayWithKeychainCredentials(bridge: MobileCoreBridge) -> Bool {
        guard let tunnelAccID = currentTunnelAccountID(), !tunnelAccID.isEmpty else {
            appendLog("overlay.connect aborted: missing active tunnel account ID")
            return false
        }
        guard let account = KeychainStore.shared.loadActiveAccount(),
              account.id == tunnelAccID,
              let agentToken = account.agentToken, !agentToken.isEmpty,
              let tenantID = account.tenantID, !tenantID.isEmpty,
              let wgPriv = account.wgPrivateKeyB64, !wgPriv.isEmpty else {
            appendLog("overlay.connect failed closed: Keychain overlay credentials unavailable or account changed")
            return false
        }

        let params: [String: Any] = [
            "account_id": account.id,
            "server_url": account.serverURL,
            "agent_token": agentToken,
            "tenant_id": tenantID,
            "wg_private_key_b64": wgPriv,
            "device_name": account.deviceName,
            "is_invite_only": account.isInviteOnly
        ]
        do {
            let data = try JSONSerialization.data(withJSONObject: params)
            let paramsJSON = String(data: data, encoding: .utf8) ?? "{}"
            let raw = try bridge.invokeSync(method: "overlay.connect", paramsJSON: paramsJSON)
            let decoded = try MobileCoreBridge.decodeEnvelopeOrDirect(
                raw,
                method: "overlay.connect",
                as: OverlayConnectResult.self
            )
            guard decoded.ok != false, decoded.started == true else {
                let msg = decoded.error ?? "overlay.connect did not confirm started=true"
                appendLog("overlay.connect rejected by engine: \(msg)")
                return false
            }
            return true
        } catch {
            appendLog("overlay.connect failed: \(error.localizedDescription)")
            return false
        }
    }

    // MARK: - Rust Core Event Handling & Diagnostics

    private func handleCoreEvent(_ eventJSON: String) {
        guard !isTunnelStopping() else { return }
        autoreleasepool {
            guard let data = eventJSON.data(using: .utf8),
                  let obj = try? JSONSerialization.jsonObject(with: data) as? [String: Any] else {
                return
            }
            let eventType = (obj["t"] as? String)
                ?? (obj["type"] as? String)
                ?? (obj["event"] as? String)
                ?? "unknown"

            if eventType == "clipboard_synced_oversized" {
                let rawBytes = (obj["raw_bytes"] as? NSNumber)?.intValue ?? 0
                appendLog("Skipped oversized tunnel clipboard event (\(rawBytes) B > \(AppGroupConstants.tunnelClipboardEventWireLimit) B wire limit); Main App will pull on foreground")
                return
            }

            if eventType == "extension_event_oversized" {
                let rawBytes = (obj["raw_bytes"] as? NSNumber)?.intValue ?? 0
                appendLog("Dropped oversized tunnel core event (\(rawBytes) B) to protect Jetsam budget")
                return
            }

            if eventType == "clipboard_synced" || eventType == "clipboard.synced" {
                guard let tunnelAccID = currentTunnelAccountID(),
                      !tunnelAccID.isEmpty,
                      KeychainStore.shared.activeAccountID() == tunnelAccID else {
                    appendLog("Ignored late clipboard_synced event for non-active account")
                    return
                }
                if let cached = UniversalClipboardCache.shared.ingestSyncedEventObject(
                    obj,
                    accountID: tunnelAccID,
                    maxBytes: AppGroupConstants.tunnelClipboardCacheMaxBytes
                ) {
                    let prefix = String(cached.sha256.prefix(8))
                    let source = cached.sourceDeviceName.isEmpty ? cached.sourceDeviceID : cached.sourceDeviceName
                    appendLog("Universal Clipboard cached (\(cached.contentType), \(cached.sizeBytes) B, sha=\(prefix), from=\(source))")
                } else {
                    appendLog("Skipped tunnel clipboard hot-cache write (disabled, concealed, or > \(AppGroupConstants.tunnelClipboardCacheMaxBytes) B; Main App will pull on foreground)")
                }
                return
            }

            if eventType == "quickdrop_request" || eventType == "quickdrop.request" {
                handleIncomingQuickDropEvent(obj)
                return
            }

            if eventType == "quickdrop_status" || eventType == "quickdrop.status" {
                handleIncomingQuickDropStatusEvent(obj)
                return
            }

            if let newOverlayIP = (obj["self_overlay_ip"] as? String)
                ?? (obj["overlay_ip"] as? String)
                ?? (obj["self_ip"] as? String),
               !newOverlayIP.isEmpty {
                stateQueue.async { [weak self] in
                    guard let self, !self.isTunnelStopping(), newOverlayIP != self.currentOverlayIP else { return }
                    self.currentOverlayIP = newOverlayIP
                    self.currentSettingsGen &+= 1
                    let gen = self.currentSettingsGen
                    self.appendLog("Overlay IP assigned: \(newOverlayIP) — updating tunnel settings")
                    let settings = self.buildNetworkSettings(overlayIP: newOverlayIP, snapshot: self.activeSnapshot)
                    self.setTunnelNetworkSettings(settings) { [weak self] err in
                        guard let self else { return }
                        self.stateQueue.async { [weak self] in
                            guard let self else { return }
                            if let err {
                                if gen == self.currentSettingsGen {
                                    self.appendLog("Overlay IP re-apply failed: \(err.localizedDescription)")
                                } else {
                                    self.appendLog("Stale overlay IP settings error ignored (gen=\(gen), current=\(self.currentSettingsGen)): \(err.localizedDescription)")
                                }
                            }
                        }
                    }
                }
            } else if eventType == "error" || eventType == "vpn_error" {
                let msg = (obj["message"] as? String) ?? (obj["error"] as? String) ?? eventJSON
                appendLog("Core error: \(msg)")
            }
        }
    }

    private func handleIncomingQuickDropEvent(_ obj: [String: Any]) {
        guard !isTunnelStopping(),
              let tunnelAccID = currentTunnelAccountID(),
              !tunnelAccID.isEmpty,
              KeychainStore.shared.activeAccountID() == tunnelAccID else {
            return
        }
        let payload = (obj["payload"] as? [String: Any]) ?? obj
        guard let transferID = (payload["transfer_id"] as? String)?.trimmingCharacters(in: .whitespacesAndNewlines),
              !transferID.isEmpty else {
            return
        }
        let status = ((payload["status"] as? String) ?? "awaiting_accept").lowercased()
        if status == "completed" || status == "rejected" || status == "cancelled" || status == "failed" {
            do {
                try SharedSnapshotStore.shared.removePendingQuickDropRequest(transferID: transferID)
                postDarwinNotification(AppGroupConstants.darwinNotifyQuickDropUpdated)
            } catch {
                appendLog("Failed to remove terminal Quick Drop request \(transferID.prefix(8)): \(error.localizedDescription)")
            }
            return
        }

        let isShared: Bool
        if let own = payload["is_own_device"] as? Bool {
            isShared = !own
        } else {
            isShared = (payload["is_shared_device"] as? Bool) ?? false
        }
        let senderID = (payload["sender_device_id"] as? String) ?? ""
        let senderName = (payload["sender_device_name"] as? String) ?? "Peer"
        let senderEmail = (payload["sender_email"] as? String) ?? (payload["sender_user_id"] as? String)
        let kind = (payload["kind"] as? String) ?? "file"
        let fileName = (payload["file_name"] as? String) ?? (payload["filename"] as? String)
        let textPreview = (payload["text_preview"] as? String)
            ?? (payload["text"] as? String).map { String($0.prefix(160)) }
        let bytesTotal = (payload["bytes_total"] as? NSNumber)?.uint64Value
            ?? (payload["size_bytes"] as? NSNumber)?.uint64Value
            ?? 0
        let sha256 = payload["sha256"] as? String
        let createdAtMs = (payload["created_at_ms"] as? NSNumber)?.int64Value
            ?? Int64(Date().timeIntervalSince1970 * 1000)

        let req = QuickDropPendingRequest(
            transferID: transferID,
            accountID: tunnelAccID,
            senderDeviceID: senderID,
            senderDeviceName: senderName,
            senderEmail: senderEmail,
            isSharedDevice: isShared,
            kind: kind,
            fileName: fileName,
            textPreview: textPreview,
            bytesTotal: bytesTotal,
            sha256: sha256,
            status: status,
            createdAtMs: createdAtMs
        )
        do {
            try SharedSnapshotStore.shared.upsertPendingQuickDropRequest(req)
            postDarwinNotification(AppGroupConstants.darwinNotifyQuickDropUpdated)
            appendLog("Persisted incoming Quick Drop request \(transferID.prefix(8)) from \(senderName)")
        } catch {
            appendLog("Failed to persist incoming Quick Drop request \(transferID.prefix(8)): \(error.localizedDescription)")
        }
    }

    private func handleIncomingQuickDropStatusEvent(_ obj: [String: Any]) {
        let payload = (obj["payload"] as? [String: Any]) ?? obj
        guard let transferID = (payload["transfer_id"] as? String)?.trimmingCharacters(in: .whitespacesAndNewlines),
              !transferID.isEmpty else {
            return
        }
        let actionOrStatus = ((payload["status"] as? String)
            ?? (payload["action"] as? String)
            ?? (payload["signal_type"] as? String)
            ?? "").lowercased()
        if ["reject", "cancel", "completed", "rejected", "cancelled", "failed"].contains(actionOrStatus) {
            do {
                try SharedSnapshotStore.shared.removePendingQuickDropRequest(transferID: transferID)
                postDarwinNotification(AppGroupConstants.darwinNotifyQuickDropUpdated)
            } catch {
                appendLog("Failed to remove Quick Drop request \(transferID.prefix(8)) on status '\(actionOrStatus)': \(error.localizedDescription)")
            }
        }
    }

    private func teardownCore() {
        markStoppingAndAdvanceStartGeneration()
        stopBroadcastLeaseExpiryTimer()
        unregisterBroadcastDarwinObservers()
        clearOutboundQueue()
        if let bridge = takeBridge() {
            bridge.setTunWriteHandler(nil)
            _ = bridge.stopVpn()
            bridge.shutdown()
        }
        setTunnelAccountID(nil)
        _ = try? SharedSnapshotStore.shared.mutateTunnelRuntimeStateThrowing { state in
            state.tunnelActive = false
            state.agentWsPausedForBroadcast = false
            state.pausedForLeaseID = nil
            state.activeAccountID = nil
        }
        KeychainStore.shared.scrubCoreRuntimeConfig(
            in: AppGroupConstants.coreStorageDirectory(scope: "tunnel")
        )
        purgeAllRollbackProfileFiles()
    }

    private func collectDiagnostics() -> TunnelDiagnostics {
        let rss = currentProcessFootprintBytes()
        let uptime = Int64(Date().timeIntervalSince(startedAt))

        ifLock.lock()
        let ifaceName = activePhysicalIfName
        ifLock.unlock()

        logLock.lock()
        let logs = recentLogs
        logLock.unlock()

        return TunnelDiagnostics(
            rssBytes: rss,
            uptimeSeconds: uptime,
            physicalInterface: ifaceName,
            snapshotRevision: activeSnapshot.revision,
            status: fetchLiveStatus(),
            recentLogs: logs
        )
    }

    private func currentProcessFootprintBytes() -> UInt64 {
        var info = task_vm_info_data_t()
        var count = mach_msg_type_number_t(MemoryLayout<task_vm_info_data_t>.size / MemoryLayout<natural_t>.size)
        let kerr = withUnsafeMutablePointer(to: &info) { ptr in
            ptr.withMemoryRebound(to: integer_t.self, capacity: Int(count)) { intPtr in
                task_info(mach_task_self_, task_flavor_t(TASK_VM_INFO), intPtr, &count)
            }
        }
        return kerr == KERN_SUCCESS ? info.phys_footprint : 0
    }

    private func appendLog(_ message: String) {
        logger.info("\(message, privacy: .public)")
        logLock.lock()
        let ts = logDateFormatter.string(from: Date())
        let line = "[\(ts)] \(message)"
        recentLogs.append(line)
        if recentLogs.count > maxLogEntries {
            recentLogs.removeFirst(recentLogs.count - maxLogEntries)
        }
        logLock.unlock()
    }
}
