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
    public var isBusy = false

    private var manager: NETunnelProviderManager?
    @ObservationIgnored nonisolated(unsafe) private var statusObserver: NSObjectProtocol?
    @ObservationIgnored nonisolated(unsafe) private var pollingTask: Task<Void, Never>?
    @ObservationIgnored private var pollingEnabled = false

    public var isConnected: Bool { vpnStatus == .connected }
    public var isTransitioning: Bool { vpnStatus == .connecting || vpnStatus == .disconnecting || vpnStatus == .reasserting }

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

    public func loadOrPrepareManager() async {
        do {
            let managers = try await NETunnelProviderManager.loadAllFromPreferences()
            if let existing = managers.first(where: {
                ($0.protocolConfiguration as? NETunnelProviderProtocol)?.providerBundleIdentifier == AppGroupConstants.tunnelBundleID
            }) {
                self.manager = existing
                handleVPNStatusChange(existing.connection.status)
            } else {
                self.manager = nil
                self.vpnStatus = .disconnected
            }
        } catch {
            self.lastError = error.localizedDescription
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
                try? await mgr.saveToPreferences()
                try? await mgr.loadFromPreferences()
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

    public func notifySnapshotReload() async {
        guard isConnected else { return }
        if let resp = await sendIPC(TunnelIPCRequest(action: .reloadSnapshot)) {
            if let status = resp.status {
                liveStatus = status
            }
            if !resp.ok, let err = resp.error {
                lastError = err
            }
        }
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
