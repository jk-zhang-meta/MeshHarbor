import Foundation
import NetworkExtension
import Observation

/// Manages the iOS `NETunnelProviderManager`, On-Demand Wi-Fi/Cellular rules,
/// VPN status notifications, and live IPC with `MeshHarborTunnel`.
@MainActor
@Observable
public final class TunnelManager {
    public var vpnStatus: NEVPNStatus = .disconnected
    public var liveStatus = EngineStatusSnapshot()
    public var lastError: String?
    public private(set) var lastLoadError: String?
    public private(set) var hasLoadedManagers = false
    public var isBusy = false

    private var manager: NETunnelProviderManager?
    @ObservationIgnored nonisolated(unsafe) private var statusObserver: NSObjectProtocol?
    @ObservationIgnored nonisolated(unsafe) private var pollingTask: Task<Void, Never>?
    @ObservationIgnored private var pollingEnabled = false
    @ObservationIgnored private var disconnectWaiters: [UUID: CheckedContinuation<Bool, Never>] = [:]

    public var isConnected: Bool { vpnStatus == .connected }
    public var isTransitioning: Bool { vpnStatus == .connecting || vpnStatus == .disconnecting || vpnStatus == .reasserting }
    /// True when the tunnel is active, transitioning, or preferences have not loaded cleanly yet.
    public var requiresConfirmedDisconnect: Bool {
        isConnected || isTransitioning || !hasLoadedManagers || lastLoadError != nil
    }

    public init() {
        statusObserver = NotificationCenter.default.addObserver(
            forName: .NEVPNStatusDidChange,
            object: nil,
            queue: .main
        ) { [weak self] notification in
            guard let self else { return }
            if let conn = notification.object as? NEVPNConnection {
                Task { @MainActor in
                    self.handleVPNStatusChange(conn.status)
                }
            }
        }
    }

    deinit {
        if let observer = statusObserver {
            NotificationCenter.default.removeObserver(observer)
        }
        pollingTask?.cancel()
    }

    // MARK: - Load & Configure Manager

    @discardableResult
    public func loadOrPrepareManager() async -> Bool {
        do {
            let managers = try await NETunnelProviderManager.loadAllFromPreferences()
            self.hasLoadedManagers = true
            self.lastLoadError = nil
            if let existing = managers.first(where: {
                ($0.protocolConfiguration as? NETunnelProviderProtocol)?.providerBundleIdentifier == AppGroupConstants.tunnelBundleID
            }) {
                self.manager = existing
                handleVPNStatusChange(existing.connection.status)
            } else {
                self.manager = nil
                self.vpnStatus = .disconnected
            }
            return true
        } catch {
            self.hasLoadedManagers = false
            self.lastLoadError = error.localizedDescription
            self.lastError = error.localizedDescription
            return false
        }
    }

    public func connect(onDemand: OnDemandConfig) async {
        isBusy = true
        lastError = nil
        defer { isBusy = false }

        do {
            let mgr = try await ensureConfiguredManager(onDemand: onDemand)
            try mgr.connection.startVPNTunnel()
            handleVPNStatusChange(mgr.connection.status)
        } catch {
            lastError = error.localizedDescription
        }
    }

    public func disconnect(disableOnDemandTemporarily: Bool = true) async {
        isBusy = true
        lastError = nil
        defer { isBusy = false }

        if let mgr = manager {
            if disableOnDemandTemporarily && mgr.isOnDemandEnabled {
                mgr.isOnDemandEnabled = false
                do {
                    try await mgr.saveToPreferences()
                    try await mgr.loadFromPreferences()
                } catch {
                    lastError = error.localizedDescription
                }
            }
            mgr.connection.stopVPNTunnel()
            handleVPNStatusChange(mgr.connection.status)
        }
        pollingTask?.cancel()
        pollingTask = nil
        liveStatus.connected = false
        liveStatus.phase = "disconnected"
        liveStatus.txBps = 0
        liveStatus.rxBps = 0
    }

    /// Stops the VPN tunnel and awaits actual `NEVPNStatus.disconnected` (bounded timeout)
    /// so account switching or logout NEVER wipes App Group state while the prior tunnel
    /// provider is still processing WebSocket/clipboard events.
    /// Strictly fail-closed (P1-06a): if preferences failed to load or remain unknown, returns `false`.
    public func disconnectAndWait(
        disableOnDemandTemporarily: Bool = true,
        timeoutSeconds: TimeInterval = 5.0
    ) async -> Bool {
        if manager == nil || !hasLoadedManagers || lastLoadError != nil {
            let loaded = await loadOrPrepareManager()
            guard loaded, hasLoadedManagers, lastLoadError == nil else {
                lastError = lastLoadError ?? "Failed to load VPN tunnel preferences; cannot confirm disconnection"
                return false
            }
        }
        guard let mgr = manager else {
            // Preferences loaded cleanly and no MeshHarbor tunnel profile is installed.
            await disconnect(disableOnDemandTemporarily: disableOnDemandTemporarily)
            return true
        }
        await disconnect(disableOnDemandTemporarily: disableOnDemandTemporarily)

        let conn = mgr.connection
        if conn.status == .disconnected || conn.status == .invalid {
            handleVPNStatusChange(conn.status)
            return true
        }

        let waiterID = UUID()
        let clampedTimeout = max(timeoutSeconds, 0.25)
        let disconnected: Bool = await withCheckedContinuation { continuation in
            if conn.status == .disconnected || conn.status == .invalid {
                handleVPNStatusChange(conn.status)
                continuation.resume(returning: true)
                return
            }
            disconnectWaiters[waiterID] = continuation

            Task { @MainActor [weak self] in
                let deadline = Date().addingTimeInterval(clampedTimeout)
                while Date() < deadline {
                    guard let self else { return }
                    if self.disconnectWaiters[waiterID] == nil { return }
                    if let status = self.manager?.connection.status,
                       status == .disconnected || status == .invalid {
                        self.handleVPNStatusChange(status)
                        return
                    }
                    try? await Task.sleep(for: .milliseconds(100))
                }
                guard let self, let pending = self.disconnectWaiters.removeValue(forKey: waiterID) else {
                    return
                }
                guard let finalStatus = self.manager?.connection.status else {
                    pending.resume(returning: false)
                    return
                }
                if finalStatus == .disconnected || finalStatus == .invalid {
                    self.handleVPNStatusChange(finalStatus)
                    pending.resume(returning: true)
                } else {
                    pending.resume(returning: false)
                }
            }
        }
        if !disconnected {
            lastError = "VPN tunnel did not disconnect within \(Int(clampedTimeout.rounded()))s"
        }
        return disconnected
    }

    public func toggle(onDemand: OnDemandConfig) async {
        if isConnected || isTransitioning {
            await disconnect()
        } else {
            await connect(onDemand: onDemand)
        }
    }

    /// Persists `NEOnDemandRuleConnect` / `NEOnDemandRuleDisconnect` onto the system VPN profile.
    public func applyOnDemandConfig(_ config: OnDemandConfig) async throws {
        try SharedSnapshotStore.shared.writeOnDemandConfig(config)
        let mgr = try await ensureConfiguredManager(onDemand: config)
        self.manager = mgr
    }

    private func ensureConfiguredManager(onDemand: OnDemandConfig) async throws -> NETunnelProviderManager {
        let mgr: NETunnelProviderManager
        if let existing = manager {
            mgr = existing
        } else {
            let existingList = try await NETunnelProviderManager.loadAllFromPreferences()
            if let found = existingList.first(where: {
                ($0.protocolConfiguration as? NETunnelProviderProtocol)?.providerBundleIdentifier == AppGroupConstants.tunnelBundleID
            }) {
                mgr = found
            } else {
                mgr = NETunnelProviderManager()
            }
        }

        let proto = (mgr.protocolConfiguration as? NETunnelProviderProtocol) ?? NETunnelProviderProtocol()
        proto.providerBundleIdentifier = AppGroupConstants.tunnelBundleID
        proto.serverAddress = "MeshHarbor Overlay"
        proto.disconnectOnSleep = false
        mgr.protocolConfiguration = proto
        mgr.localizedDescription = "MeshHarbor VPN"
        mgr.isEnabled = true

        // Build On-Demand rules:
        // 1. Trusted Wi-Fi SSIDs -> explicit disconnect rule (highest precedence)
        // 2. Cellular -> connect rule if enabled
        // 3. Untrusted Wi-Fi -> connect rule if enabled
        var rules: [NEOnDemandRule] = []
        let cleanedSSIDs = onDemand.excludedSSIDs
            .map { $0.trimmingCharacters(in: .whitespacesAndNewlines) }
            .filter { !$0.isEmpty }

        if !cleanedSSIDs.isEmpty {
            let disconnectWiFi = NEOnDemandRuleDisconnect()
            disconnectWiFi.interfaceTypeMatch = .wiFi
            disconnectWiFi.ssidMatch = cleanedSSIDs
            rules.append(disconnectWiFi)
        }

        if onDemand.connectOnCellular {
            let connectCellular = NEOnDemandRuleConnect()
            connectCellular.interfaceTypeMatch = .cellular
            rules.append(connectCellular)
        }

        if onDemand.connectOnUntrustedWiFi {
            let connectWiFi = NEOnDemandRuleConnect()
            connectWiFi.interfaceTypeMatch = .wiFi
            rules.append(connectWiFi)
        }

        mgr.onDemandRules = rules
        mgr.isOnDemandEnabled = onDemand.enabled && !rules.isEmpty

        try await mgr.saveToPreferences()
        try await mgr.loadFromPreferences()
        self.manager = mgr
        self.hasLoadedManagers = true
        self.lastLoadError = nil
        return mgr
    }

    // MARK: - Provider IPC (`sendProviderMessage`)

    public func sendIPC(_ request: TunnelIPCRequest) async -> TunnelIPCResponse? {
        guard let session = manager?.connection as? NETunnelProviderSession,
              vpnStatus == .connected || vpnStatus == .reasserting else {
            return nil
        }
        guard let encoded = try? JSONEncoder().encode(request) else { return nil }

        return await withCheckedContinuation { continuation in
            do {
                try session.sendProviderMessage(encoded) { data in
                    guard let data,
                          let decoded = try? JSONDecoder().decode(TunnelIPCResponse.self, from: data) else {
                        continuation.resume(returning: nil)
                        return
                    }
                    continuation.resume(returning: decoded)
                }
            } catch {
                continuation.resume(returning: nil)
            }
        }
    }

    public func notifySnapshotReload() async throws {
        guard isConnected else { return }
        guard let resp = await sendIPC(TunnelIPCRequest(action: .reloadSnapshot)) else {
            let msg = "VPN tunnel did not respond to snapshot reload request"
            lastError = msg
            throw MobileCoreError.rpcFailed(method: "tunnel.reloadSnapshot", message: msg)
        }
        if let status = resp.status {
            liveStatus = status
        }
        if !resp.ok {
            let msg = resp.error ?? "VPN tunnel rejected snapshot reload"
            lastError = msg
            throw MobileCoreError.rpcFailed(method: "tunnel.reloadSnapshot", message: msg)
        }
        lastError = nil
    }

    public func setRouteModeLive(_ mode: RouteMode) async {
        guard isConnected else { return }
        if let resp = await sendIPC(TunnelIPCRequest(action: .setRouteMode, routeMode: mode)) {
            if let status = resp.status {
                liveStatus = status
            }
            if !resp.ok, let err = resp.error {
                lastError = err
            }
        }
    }

    @discardableResult
    public func selectOutboundLive(
        group: String,
        outbound: String,
        accountID: String? = nil,
        clientSessionID: String? = nil,
        profileRevision: UInt64? = nil,
        requestSeq: UInt64? = nil,
        activateGroup: Bool? = nil
    ) async -> TunnelIPCResponse? {
        guard isConnected else { return nil }
        let resp = await sendIPC(
            TunnelIPCRequest(
                action: .selectOutbound,
                groupName: group,
                outboundName: outbound,
                accountID: accountID,
                clientSessionID: clientSessionID,
                profileRevision: profileRevision,
                requestSeq: requestSeq,
                activateGroup: activateGroup
            )
        )
        if let resp {
            if let status = resp.status {
                liveStatus = status
            }
            if !resp.ok, let err = resp.error {
                lastError = err
            } else if resp.ok {
                lastError = nil
            }
        }
        return resp
    }

    public func runUrlTest(group: String) async -> [String: Int]? {
        guard isConnected else { return nil }
        let resp = await sendIPC(TunnelIPCRequest(action: .urlTest, groupName: group))
        if let status = resp?.status {
            liveStatus = status
        }
        if let resp, !resp.ok, let err = resp.error {
            lastError = err
        }
        return resp?.latenciesMs
    }

    public func fetchDiagnostics() async -> TunnelDiagnostics? {
        guard isConnected else { return nil }
        let resp = await sendIPC(TunnelIPCRequest(action: .getDiagnostics))
        return resp?.diagnostics
    }

    public func syncClipboardConfig(enabled: Bool) async {
        UniversalClipboardCache.shared.isEnabled = enabled
        guard isConnected else { return }
        _ = await sendIPC(TunnelIPCRequest(action: .syncClipboardConfig, clipboardEnabled: enabled))
    }

    public func clearClipboardLive() async throws {
        if vpnStatus == .disconnected || vpnStatus == .invalid {
            return
        }
        guard let resp = await sendIPC(TunnelIPCRequest(action: .clearClipboard)) else {
            let msg = "VPN tunnel did not respond to clipboard clear request"
            lastError = msg
            throw MobileCoreError.rpcFailed(method: "tunnel.clearClipboard", message: msg)
        }
        if let status = resp.status {
            liveStatus = status
        }
        if !resp.ok {
            let msg = resp.error ?? "VPN tunnel failed to clear clipboard ring"
            lastError = msg
            throw MobileCoreError.rpcFailed(method: "tunnel.clearClipboard", message: msg)
        }
    }

    /// Forwards Quick Drop accept/reject directly to `MeshHarborTunnel` where the active
    /// `role=agent` WebSocket and buffered incoming offer reside, verifying the materialized result.
    public func respondQuickDropLive(
        transferID: String,
        accept: Bool,
        accountID: String?,
        targetDeviceID: String? = nil,
        kind: String? = nil
    ) async throws -> QuickDropTransferResult {
        guard isConnected else {
            throw MobileCoreError.rpcFailed(
                method: "tunnel.respondQuickDrop",
                message: "VPN tunnel is not connected"
            )
        }
        guard let resp = await sendIPC(
            TunnelIPCRequest(
                action: .respondQuickDrop,
                accountID: accountID,
                transferID: transferID,
                acceptQuickDrop: accept,
                quickDropKind: kind,
                targetDeviceID: targetDeviceID
            )
        ) else {
            let msg = "VPN tunnel did not respond to Quick Drop action"
            lastError = msg
            throw MobileCoreError.rpcFailed(method: "tunnel.respondQuickDrop", message: msg)
        }
        if let status = resp.status {
            liveStatus = status
        }
        guard resp.ok, let result = resp.quickDropResult else {
            let msg = resp.error ?? "VPN tunnel rejected Quick Drop action"
            lastError = msg
            throw MobileCoreError.rpcFailed(method: "tunnel.respondQuickDrop", message: msg)
        }
        lastError = nil
        return result
    }

    /// Performs a one-shot status reconciliation with `MeshHarborTunnel` so `liveStatus`
    /// reflects the active tunnel's authoritative state even when dashboard polling is inactive.
    public func refreshStatus() async {
        if let conn = manager?.connection, conn.status != vpnStatus {
            handleVPNStatusChange(conn.status)
        }
        guard isConnected else { return }
        if let resp = await sendIPC(TunnelIPCRequest(action: .getStatus)),
           let status = resp.status,
           liveStatus != status {
            liveStatus = status
        }
    }

    // MARK: - Live Telemetry Polling

    /// Gates 1s XPC `sendProviderMessage` polling strictly on active foreground + visible telemetry UI
    /// so the `<20 MiB` PacketTunnel extension incurs 0 background XPC/JSON wakeups.
    public func setPollingEnabled(_ enabled: Bool) {
        guard pollingEnabled != enabled else { return }
        pollingEnabled = enabled
        if enabled && vpnStatus == .connected {
            startPollingStatus()
        } else if !enabled {
            pollingTask?.cancel()
            pollingTask = nil
        }
    }

    private func handleVPNStatusChange(_ newStatus: NEVPNStatus) {
        vpnStatus = newStatus
        switch newStatus {
        case .connected:
            liveStatus.connected = true
            liveStatus.phase = "connected"
            if pollingEnabled {
                startPollingStatus()
            }
        case .connecting, .reasserting:
            liveStatus.connected = false
            liveStatus.phase = "connecting"
        case .disconnecting:
            liveStatus.phase = "disconnecting"
        case .disconnected, .invalid:
            pollingTask?.cancel()
            pollingTask = nil
            liveStatus.connected = false
            liveStatus.phase = "disconnected"
            liveStatus.txBps = 0
            liveStatus.rxBps = 0
            SharedSnapshotStore.shared.mutateTunnelRuntimeState { state in
                state.tunnelActive = false
                state.agentWsPausedForBroadcast = false
                state.pausedForLeaseID = nil
            }
            let waiters = disconnectWaiters
            disconnectWaiters.removeAll()
            for (_, cont) in waiters {
                cont.resume(returning: true)
            }
        @unknown default:
            break
        }
    }

    private func startPollingStatus() {
        pollingTask?.cancel()
        guard pollingEnabled, vpnStatus == .connected else {
            pollingTask = nil
            return
        }
        pollingTask = Task { [weak self] in
            while !Task.isCancelled {
                guard let self else { break }
                if !self.pollingEnabled || self.vpnStatus != .connected { break }
                if let resp = await self.sendIPC(TunnelIPCRequest(action: .getStatus)),
                   let status = resp.status,
                   self.liveStatus != status {
                    self.liveStatus = status
                }
                try? await Task.sleep(for: .seconds(1))
            }
        }
    }
}
