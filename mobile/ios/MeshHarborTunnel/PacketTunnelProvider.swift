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

    private var coreBridge: MobileCoreBridge?
    private var pathMonitor: NWPathMonitor?
    private var activeSnapshot = VpnCompiledSnapshot()
    private var currentOverlayIP: String = AppGroupConstants.defaultOverlayFallbackIP
    private var startedAt = Date()
    private var isStopping = false
    private var hasCompletedInitialPath = false
    private var lastPathStatus: Network.NWPath.Status?
    private var lastPathLowPower: Bool?
    private var lastSelectionSeqBySession: [String: UInt64] = [:]
    private var lastSelectionProfileRev: UInt64 = 0
    private var lastSelectionAccountID: String?
    /// Monotonic network-settings generation owned by `stateQueue` so a late failure from an
    /// earlier `setTunnelNetworkSettings` call can NEVER roll back a newer route-mode switch (P1-19).
    private var currentSettingsGen: UInt64 = 0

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
        isStopping = false
        startedAt = Date()
        appendLog("startTunnel requested")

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
        let snapshot = SharedSnapshotStore.shared.readVpnSnapshot() ?? VpnCompiledSnapshot()
        activeSnapshot = snapshot
        lastSelectionSeqBySession.removeAll()
        lastSelectionProfileRev = 0
        lastSelectionAccountID = activeAccount?.id ?? snapshot.activeAccountID

        for issue in KeychainStore.shared.wireGuardKeyIssues() {
            appendLog("Keychain WG key warning for '\(issue.accountLabel)': \(issue.reason)")
        }

        guard activeAccount != nil || snapshot.vpnConfig.compiledProfileJSON != nil else {
            let err = NSError(
                domain: AppGroupConstants.tunnelBundleID,
                code: 401,
                userInfo: [NSLocalizedDescriptionKey: "No active MeshHarbor account in Keychain or compiled VPN profile."]
            )
            appendLog("startTunnel aborted: missing credentials and profile")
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
                protectFd: { [weak self] fd in
                    self?.protectSocketFd(fd) ?? false
                },
                onEvent: { [weak self] eventJSON in
                    self?.handleCoreEvent(eventJSON)
                }
            )
            // Core has loaded credentials into memory; remove transient sandbox file immediately.
            KeychainStore.shared.scrubCoreRuntimeConfig(in: storageDir)
            self.coreBridge = bridge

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
                    // Rust has compiled and loaded the profile; drop redundant JSON from Swift RAM
                    // immediately to stay well beneath the iOS NEPacketTunnelProvider Jetsam cap!
                    self.activeSnapshot.vpnConfig.compiledProfileJSON = nil
                    self.appendLog("VPN engine started (mode=\(snapshot.vpnConfig.routeMode.rawValue), rev=\(snapshot.revision))")
                    self.beginReadPacketsLoop()
                    completionHandler(nil)
                } catch {
                    self.appendLog("mh_mobile_vpn_start_fd failed: \(error.localizedDescription)")
                    self.teardownCore()
                    completionHandler(error)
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
            isStopping = true
            currentSettingsGen &+= 1
        }
        stopPathMonitoring()
        teardownCore()
        completionHandler()
    }

    override func sleep(completionHandler: @escaping () -> Void) {
        appendLog("Device entering sleep — switching engine to low-power mode")
        _ = coreBridge?.rebindNetwork(lowPower: true)
        completionHandler()
    }

    override func wake() {
        appendLog("Device woke — rebinding active uplink")
        refreshPhysicalInterfaceFromBSD()
        _ = coreBridge?.rebindNetwork(lowPower: false)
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
                _ = self.coreBridge?.rebindNetwork(lowPower: false)
                reply(TunnelIPCResponse(ok: true, status: self.fetchLiveStatus()))

            case .getDiagnostics:
                let diag = self.collectDiagnostics()
                reply(TunnelIPCResponse(ok: true, status: diag.status, diagnostics: diag))
            }
        }
    }

    // MARK: - IPC Command Implementations

    private func handleReloadSnapshot(reply: @escaping (TunnelIPCResponse) -> Void) {
        guard let latest = SharedSnapshotStore.shared.readVpnSnapshot() else {
            // Snapshot invalidated (e.g. logout) — stop tunnel cleanly.
            appendLog("Snapshot invalidated; stopping tunnel")
            reply(TunnelIPCResponse(ok: false, error: "VPN snapshot invalidated"))
            cancelTunnelWithError(nil)
            return
        }

        let accountChanged = latest.activeAccountID != activeSnapshot.activeAccountID
        let routingChanged =
            latest.vpnConfig.routeMode != activeSnapshot.vpnConfig.routeMode
            || latest.vpnConfig.ipv6Policy != activeSnapshot.vpnConfig.ipv6Policy
            || latest.magicDomain != activeSnapshot.magicDomain

        activeSnapshot = latest
        if accountChanged {
            lastSelectionSeqBySession.removeAll()
            lastSelectionProfileRev = 0
            lastSelectionAccountID = latest.activeAccountID
        }

        if let bridge = coreBridge,
           let cfgData = try? JSONEncoder().encode(latest.vpnConfig),
           let cfgJSON = String(data: cfgData, encoding: .utf8) {
            _ = try? bridge.invokeSync(method: "vpn.update_config", paramsJSON: cfgJSON)
            activeSnapshot.vpnConfig.compiledProfileJSON = nil
            appendLog("Reloaded compiled VPN snapshot rev=\(latest.revision)")
        }

        if routingChanged {
            currentSettingsGen &+= 1
            let gen = currentSettingsGen
            let newSettings = buildNetworkSettings(overlayIP: currentOverlayIP, snapshot: latest)
            setTunnelNetworkSettings(newSettings) { [weak self] err in
                guard let self else { return }
                self.stateQueue.async { [weak self] in
                    guard let self else { return }
                    if let err {
                        if gen == self.currentSettingsGen {
                            self.appendLog("Failed to update network settings: \(err.localizedDescription)")
                        } else {
                            self.appendLog("Stale reloadSnapshot settings error ignored (gen=\(gen), current=\(self.currentSettingsGen)): \(err.localizedDescription)")
                        }
                        reply(TunnelIPCResponse(ok: false, error: err.localizedDescription, status: self.fetchLiveStatus()))
                    } else {
                        reply(TunnelIPCResponse(ok: true, status: self.fetchLiveStatus()))
                    }
                }
            }
        } else {
            reply(TunnelIPCResponse(ok: true, status: fetchLiveStatus()))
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
        guard let bridge = coreBridge else {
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
                let isCurrent = !self.isStopping && gen == self.currentSettingsGen
                if let err {
                    if isCurrent {
                        self.activeSnapshot.vpnConfig.routeMode = prevMode
                        if let revertData = try? JSONEncoder().encode(SetRouteModeParams(routeMode: prevMode.rawValue)),
                           let revertJSON = String(data: revertData, encoding: .utf8) {
                            _ = try? self.coreBridge?.invokeSync(method: "vpn.set_route_mode", paramsJSON: revertJSON)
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

        guard let bridge = coreBridge else {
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
        guard let bridge = coreBridge else {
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
        guard let bridge = coreBridge,
              let raw = try? bridge.invokeSync(method: "vpn.status", paramsJSON: "{}"),
              let decoded = try? MobileCoreBridge.decodeEnvelopeOrDirect(
                raw,
                method: "vpn.status",
                as: EngineStatusSnapshot.self
              ) else {
            return EngineStatusSnapshot(
                connected: coreBridge != nil && !isStopping,
                phase: isStopping ? "stopping" : "running",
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
        if !isStopping {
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
            if isStopping || egressPackets.isEmpty {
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
            guard let self, !self.isStopping else { return }
            if let bridge = self.coreBridge {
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
            guard let self, !self.isStopping else { return }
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
                _ = self.coreBridge?.rebindNetwork(lowPower: lowPower)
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

    // MARK: - Rust Core Event Handling & Diagnostics

    private func handleCoreEvent(_ eventJSON: String) {
        guard let data = eventJSON.data(using: .utf8),
              let obj = try? JSONSerialization.jsonObject(with: data) as? [String: Any] else {
            return
        }
        let eventType = (obj["t"] as? String)
            ?? (obj["type"] as? String)
            ?? (obj["event"] as? String)
            ?? "unknown"

        if let newOverlayIP = (obj["self_overlay_ip"] as? String)
            ?? (obj["overlay_ip"] as? String)
            ?? (obj["self_ip"] as? String),
           !newOverlayIP.isEmpty {
            stateQueue.async { [weak self] in
                guard let self, !self.isStopping, newOverlayIP != self.currentOverlayIP else { return }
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

    private func teardownCore() {
        clearOutboundQueue()
        if let bridge = coreBridge {
            bridge.setTunWriteHandler(nil)
            _ = bridge.stopVpn()
            bridge.shutdown()
            coreBridge = nil
        }
        KeychainStore.shared.scrubCoreRuntimeConfig(
            in: AppGroupConstants.coreStorageDirectory(scope: "tunnel")
        )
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
