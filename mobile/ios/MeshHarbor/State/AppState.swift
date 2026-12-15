import Foundation
import Observation
import UIKit

/// Central `@MainActor @Observable` state for the MeshHarbor iOS Main App.
///
/// Architectural invariants (Codex P0-1, P0-2, P1):
/// - Main App runs ONLY `role=user` HTTP/WS operations (fleet list, services, GPU telemetry,
///   PC view-only WebRTC viewer, SSH terminal, SFTP upload, Clash/Shadowrocket subscription compilation).
/// - `MeshHarborTunnel` owns the `role=agent` WS while VPN is active — ZERO agent WS eviction!
/// - Sensitive credentials live strictly in `KeychainStore`; compiled non-secret VPN rules live
///   in atomic `SharedSnapshotStore` (`vpn-snapshot.json`).
@MainActor
@Observable
public final class AppState {
    public let tunnelManager = TunnelManager()
    public let authCoordinator = AuthCoordinator()

    // Accounts (secrets read from Shared Keychain)
    public var accounts: [AccountProfile] = []
    public var activeAccount: AccountProfile?
    public var serverURLInput: String = AppGroupConstants.defaultServerURL

    // Compiled VPN Snapshot & On-Demand Config
    public var snapshot: VpnCompiledSnapshot = VpnCompiledSnapshot()
    public var onDemandConfig: OnDemandConfig = OnDemandConfig()
    public var broadcastStatus: BroadcastSharedStatus = BroadcastSharedStatus()

    // Fleet, Services, GPU Telemetry, Exit Nodes
    public var devices: [FleetDevice] = []
    public var filteredDevices: [FleetDevice]? = nil
    public var baseDeviceOwners: [DeviceOwnerFacet] = []
    public var baseDeviceFacets: DeviceListFacets? = nil
    public var deviceOwners: [DeviceOwnerFacet] { baseDeviceOwners }
    public var deviceFacets: DeviceListFacets? { baseDeviceFacets }
    public var services: [ExposedService] = []
    public var gpuMetrics: [GpuNodeMetric] = []
    public var exitNodes: [ExitNodeCandidate] = []
    public var pendingShares: [PendingShareItem] = []

    // Zero-Subscription Native Smart Mesh VPN & Router Gateways
    public var smartTopology: VpnSmartTopology?
    public var nativeTemplateGroups: [ProxyGroupItem] = []
    public var selectedPaths: [SelectedPathSummary] = []
    public var activeSmartPath: SelectedPathSummary?
    public var isSyncingTopology = false

    // UI transient state
    public var isRefreshingFleet = false
    public var isRefreshingDevices = false
    public var isRunningUrlTest = false
    public var isAuthenticating = false
    public var bannerError: String?
    public var bannerNotice: String?
    public var appLogs: [String] = []

    // Main App core handle (with `rc-webrtc` for PC viewing, SSH, SFTP, subscription compiling)
    public private(set) var coreBridge: MobileCoreBridge?

    @ObservationIgnored private var broadcastPollTask: Task<Void, Never>?
    @ObservationIgnored private var isSceneActive = true
    @ObservationIgnored private var isOverviewTabVisible = true
    @ObservationIgnored private var unfilteredDeviceGen: UInt64 = 0
    @ObservationIgnored private var filteredDeviceGen: UInt64 = 0
    @ObservationIgnored private var activeDeviceQueryCount = 0
    @ObservationIgnored private let clientSessionID: String = UUID().uuidString
    @ObservationIgnored private var selectionRequestSeq: UInt64 = 0
    @ObservationIgnored private var topologySyncSeq: UInt64 = 0
    private static let logDateFormatter = ISO8601DateFormatter()

    public init() {
        bootstrapCore()
        reloadLocalState()
    }

    // MARK: - Initialization & Lifecycle

    private func bootstrapCore() {
        do {
            let storageDir = AppGroupConstants.coreStorageDirectory(scope: "main-app")
            let initialSnap = SharedSnapshotStore.shared.readVpnSnapshot() ?? VpnCompiledSnapshot()
            do {
                try KeychainStore.shared.hydrateCommittedCoreRuntimeConfig(in: storageDir, vpnConfig: initialSnap.vpnConfig)
            } catch let repairErr as KeychainRepairError {
                bannerError = repairErr.localizedDescription
                appendLog("Keychain WG repair failed closed during bootstrap (\(repairErr.nonSecretSummary))")
                // Hydrate ONLY already-committed Keychain records (never uncommitted generated WG keys).
                KeychainStore.shared.hydrateCoreRuntimeConfig(in: storageDir, vpnConfig: initialSnap.vpnConfig)
            }
            let bridge = try MobileCoreBridge(
                storageDir: storageDir,
                memoryProfile: .android, // Main App has normal foreground iOS memory budget
                protectFd: nil,
                onEvent: { [weak self] eventJSON in
                    Task { @MainActor in
                        self?.handleCoreEvent(eventJSON)
                    }
                }
            )
            self.coreBridge = bridge
            appendLog("Main App MobileCoreBridge initialized (rc-webrtc enabled, role=user)")
        } catch {
            bannerError = error.localizedDescription
            appendLog("MobileCoreBridge init failed: \(error.localizedDescription)")
        }
    }

    public func onAppLaunch() async {
        await tunnelManager.loadOrPrepareManager()
        reloadLocalState()
        await syncActiveAccountToCore()
        if activeAccount?.hasUserIdentity == true {
            if activeAccount?.isInviteOnly == false {
                await syncVpnTopology()
            }
            await refreshFleetAndServices()
            await drainPendingShareQueue()
        }
        updatePollingState()
    }

    public func setSceneActive(_ active: Bool) {
        isSceneActive = active
        updatePollingState()
    }

    public func setOverviewTabVisible(_ visible: Bool) {
        isOverviewTabVisible = visible
        updatePollingState()
    }

    public func onSceneBecomeActive() async {
        isSceneActive = true
        await tunnelManager.loadOrPrepareManager()
        let latestBroadcast = SharedSnapshotStore.shared.readBroadcastStatus()
        if broadcastStatus != latestBroadcast {
            broadcastStatus = latestBroadcast
        }
        pendingShares = SharedSnapshotStore.shared.readPendingShares()
        updatePollingState()
        if activeAccount?.hasUserIdentity == true {
            await drainPendingShareQueue()
        }
    }

    public func reloadLocalState() {
        accounts = KeychainStore.shared.loadAccounts()
        activeAccount = KeychainStore.shared.loadActiveAccount()
        let keyIssues = KeychainStore.shared.wireGuardKeyIssues()
        for issue in keyIssues {
            appendLog("Keychain WG identity warning (\(issue.accountLabel)): \(issue.reason)")
        }
        if let repairErr = KeychainStore.shared.lastRepairError() {
            appendLog("Keychain WG repair error: \(repairErr.nonSecretSummary)")
            bannerError = repairErr.localizedDescription
        } else if let activeID = activeAccount?.id,
           let activeIssue = keyIssues.first(where: { $0.accountID == activeID }) {
            bannerError = L10n.shared.t(
                "账号“\(activeIssue.accountLabel)”的 WireGuard 密钥格式损坏（\(activeIssue.reason)），请重新登录以恢复身份。",
                "WireGuard key for '\(activeIssue.accountLabel)' is malformed (\(activeIssue.reason)). Sign out and sign in again to recover."
            )
        }
        if let active = activeAccount {
            serverURLInput = active.serverURL
        }
        snapshot = SharedSnapshotStore.shared.readVpnSnapshot() ?? VpnCompiledSnapshot()
        if snapshot.vpnConfig.activeGroup == "MeshHarbor Exit Nodes" {
            snapshot.vpnConfig.activeGroup = SmartPathDisplayHelper.meshHarborExitGroupName
        }
        for idx in snapshot.proxyGroups.indices where snapshot.proxyGroups[idx].name == "MeshHarbor Exit Nodes" {
            snapshot.proxyGroups[idx].name = SmartPathDisplayHelper.meshHarborExitGroupName
        }
        onDemandConfig = SharedSnapshotStore.shared.readOnDemandConfig()
        broadcastStatus = SharedSnapshotStore.shared.readBroadcastStatus()
        pendingShares = SharedSnapshotStore.shared.readPendingShares()
        if devices.isEmpty {
            devices = SharedSnapshotStore.shared.readCachedFleet()
        }
    }

    private func syncActiveAccountToCore() async {
        let storageDir = AppGroupConstants.coreStorageDirectory(scope: "main-app")
        do {
            try KeychainStore.shared.hydrateCommittedCoreRuntimeConfig(in: storageDir, vpnConfig: snapshot.vpnConfig)
        } catch let repairErr as KeychainRepairError {
            bannerError = repairErr.localizedDescription
            appendLog("Keychain WG repair failed closed during sync (\(repairErr.nonSecretSummary))")
            KeychainStore.shared.hydrateCoreRuntimeConfig(in: storageDir, vpnConfig: snapshot.vpnConfig)
        } catch {
            appendLog("Core runtime config hydration warning: \(error.localizedDescription)")
        }
    }

    // MARK: - Auth, Multi-Account & Atomic Sign Out

    public func signInWithPKCE(serverURL: String) async {
        guard let bridge = coreBridge else { return }
        isAuthenticating = true
        bannerError = nil
        defer { isAuthenticating = false }

        do {
            let deviceName = UIDevice.current.name
            let profile = try await authCoordinator.signInWithPKCE(
                serverURL: serverURL,
                deviceName: deviceName,
                bridge: bridge
            )
            activeAccount = profile
            accounts = KeychainStore.shared.loadAccounts()
            serverURLInput = profile.serverURL

            // Bind snapshot to active account and persist atomically to App Group.
            snapshot.activeAccountID = profile.id
            snapshot = try SharedSnapshotStore.shared.writeVpnSnapshot(snapshot)

            await syncActiveAccountToCore()
            if !profile.isInviteOnly {
                await syncVpnTopology()
            }
            await refreshFleetAndServices()
            appendLog("Signed in as \(profile.email ?? profile.label) on \(profile.serverURL)")
        } catch {
            bannerError = error.localizedDescription
            appendLog("PKCE sign-in failed: \(error.localizedDescription)")
        }
    }

    public func switchAccount(to account: AccountProfile) async {
        do {
            let wasConnected = tunnelManager.isConnected
            if wasConnected {
                await tunnelManager.disconnect(disableOnDemandTemporarily: false)
            }
            try KeychainStore.shared.setActiveAccountID(account.id)
            activeAccount = account
            serverURLInput = account.serverURL
            snapshot.activeAccountID = account.id
            snapshot = try SharedSnapshotStore.shared.writeVpnSnapshot(snapshot)
            if let bridge = coreBridge {
                _ = try? await bridge.invokeJSONObject(method: "auth.switch_account", params: ["account_id": account.id])
            }
            await syncActiveAccountToCore()
            clearNativeSmartVpnState()
            unfilteredDeviceGen &+= 1
            filteredDeviceGen &+= 1
            selectionRequestSeq &+= 1
            topologySyncSeq &+= 1
            filteredDevices = nil
            baseDeviceOwners = []
            baseDeviceFacets = nil
            if account.hasUserIdentity && !account.isInviteOnly {
                await syncVpnTopology()
            }
            await refreshFleetAndServices()
            if wasConnected {
                await tunnelManager.connect(onDemand: onDemandConfig)
            }
            appendLog("Switched active account to \(account.label)")
        } catch {
            bannerError = error.localizedDescription
        }
    }

    public func joinInvite(serverURL: String, inviteCode: String) async {
        guard let bridge = coreBridge else { return }
        isAuthenticating = true
        bannerError = nil
        defer { isAuthenticating = false }

        do {
            let profile = try await authCoordinator.joinInvite(
                serverURL: serverURL,
                inviteCodeOrURL: inviteCode,
                deviceName: UIDevice.current.name,
                bridge: bridge
            )
            activeAccount = profile
            accounts = KeychainStore.shared.loadAccounts()
            snapshot.activeAccountID = profile.id
            snapshot = try SharedSnapshotStore.shared.writeVpnSnapshot(snapshot)
            await syncActiveAccountToCore()
            await refreshFleetAndServices()
            bannerNotice = L10n.shared.t("已加入临时邀请访问", "Joined invite workspace")
        } catch {
            bannerError = error.localizedDescription
        }
    }

    public func leaveCurrentInvite() async {
        guard let bridge = coreBridge, let account = activeAccount, account.isInviteOnly else { return }
        do {
            try await authCoordinator.leaveInvite(account: account, bridge: bridge)
            await signOutActiveAccount()
        } catch {
            bannerError = error.localizedDescription
        }
    }

    /// Codex P0-1 / P1 Logout Hygiene:
    /// Stops VPN tunnel, invokes `auth.logout`, removes credentials from Keychain,
    /// AND atomically invalidates/wipes App Group VPN snapshot & cached data.
    public func signOutActiveAccount() async {
        await tunnelManager.disconnect()
        if let bridge = coreBridge {
            _ = try? await bridge.invoke(method: "auth.sign_out", paramsJSON: "{}")
        }

        if let current = activeAccount {
            let remaining = try? KeychainStore.shared.removeAccount(id: current.id)
            accounts = KeychainStore.shared.loadAccounts()
            activeAccount = remaining
        }

        unfilteredDeviceGen &+= 1
        filteredDeviceGen &+= 1
        selectionRequestSeq &+= 1
        topologySyncSeq &+= 1

        if activeAccount == nil {
            KeychainStore.shared.wipeAllCredentials()
            KeychainStore.shared.scrubCoreRuntimeConfig(
                in: AppGroupConstants.coreStorageDirectory(scope: "main-app")
            )
            SharedSnapshotStore.shared.wipeOnLogout()
            snapshot = VpnCompiledSnapshot()
            devices = []
            filteredDevices = nil
            baseDeviceOwners = []
            baseDeviceFacets = nil
            services = []
            gpuMetrics = []
            exitNodes = []
            pendingShares = []
            clearNativeSmartVpnState()
        } else {
            SharedSnapshotStore.shared.invalidateVpnSnapshot()
            clearNativeSmartVpnState()
            filteredDevices = nil
            baseDeviceOwners = []
            baseDeviceFacets = nil
            snapshot.activeAccountID = activeAccount?.id
            if let updated = try? SharedSnapshotStore.shared.writeVpnSnapshot(snapshot) {
                snapshot = updated
            }
            await syncActiveAccountToCore()
            if activeAccount?.hasUserIdentity == true && activeAccount?.isInviteOnly == false {
                await syncVpnTopology()
            }
            await refreshFleetAndServices()
        }
        appendLog("Signed out cleanly — Keychain & App Group snapshot wiped")
    }

    // MARK: - VPN Mode, Subscriptions, Rules & Proxy Groups

    public func setRouteMode(_ mode: RouteMode) async {
        snapshot.vpnConfig.routeMode = mode
        do {
            snapshot = try SharedSnapshotStore.shared.writeVpnSnapshot(snapshot)
            if let bridge = coreBridge {
                _ = try? await bridge.invoke(method: "vpn.update_config", params: snapshot.vpnConfig)
            }
        } catch {
            bannerError = error.localizedDescription
        }
        await tunnelManager.setRouteModeLive(mode)
    }

    public func updateVpnConfig(_ mutate: (inout VpnStartConfig) -> Void) async {
        mutate(&snapshot.vpnConfig)
        await persistSnapshotAndNotifyTunnel()
    }

    @discardableResult
    public func selectProxyOutbound(
        group: String,
        outbound: String,
        activateGroup: Bool = false
    ) async -> Bool {
        let rawGroup = group.trimmingCharacters(in: .whitespacesAndNewlines)
        let trimmedGroup = (rawGroup == "MeshHarbor Exit Nodes")
            ? SmartPathDisplayHelper.meshHarborExitGroupName
            : rawGroup
        let trimmedOutbound = outbound.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmedGroup.isEmpty, !trimmedOutbound.isEmpty else { return false }

        selectionRequestSeq &+= 1
        let seq = selectionRequestSeq
        let targetAccountID = activeAccount?.id

        var effectiveGroup = trimmedGroup
        var effectiveMember = trimmedOutbound

        if tunnelManager.isConnected {
            let resp = await tunnelManager.selectOutboundLive(
                group: trimmedGroup,
                outbound: trimmedOutbound,
                accountID: targetAccountID,
                clientSessionID: clientSessionID,
                requestSeq: seq,
                activateGroup: activateGroup
            )
            guard seq == selectionRequestSeq, activeAccount?.id == targetAccountID else { return false }
            guard let resp, resp.ok else {
                bannerError = resp?.error ?? L10n.shared.t(
                    "VPN 隧道未能确认节点切换",
                    "VPN tunnel failed to acknowledge outbound selection"
                )
                return false
            }
            if let bridge = coreBridge, trimmedGroup != SmartPathDisplayHelper.meshHarborExitGroupName {
                _ = try? await bridge.invokeJSONObject(
                    method: "vpn.select_group_member",
                    params: [
                        "group": trimmedGroup,
                        "member": trimmedOutbound,
                        "activate_group": activateGroup
                    ]
                )
            }
        } else {
            guard let bridge = coreBridge else {
                bannerError = MobileCoreError.handleClosed.localizedDescription
                return false
            }
            do {
                let resp = try await bridge.invokeJSONObject(
                    method: "vpn.select_group_member",
                    params: [
                        "group": trimmedGroup,
                        "member": trimmedOutbound,
                        "activate_group": activateGroup
                    ]
                )
                guard seq == selectionRequestSeq, activeAccount?.id == targetAccountID else { return false }
                if let ok = resp["ok"] as? Bool, !ok {
                    let msg = (resp["error"] as? String) ?? "Group member selection was rejected by VPN engine"
                    bannerError = msg
                    return false
                }
                if let g = resp["group"] as? String, !g.isEmpty {
                    effectiveGroup = g
                }
                if let m = resp["member"] as? String, !m.isEmpty {
                    effectiveMember = m
                }
            } catch {
                if seq == selectionRequestSeq {
                    bannerError = error.localizedDescription
                }
                return false
            }
        }

        guard seq == selectionRequestSeq, activeAccount?.id == targetAccountID else { return false }

        if activateGroup || snapshot.vpnConfig.activeGroup == effectiveGroup {
            snapshot.vpnConfig.activeGroup = effectiveGroup
            snapshot.vpnConfig.activeOutbound = effectiveMember
        }
        if let idx = snapshot.proxyGroups.firstIndex(where: { $0.name == effectiveGroup }) {
            snapshot.proxyGroups[idx].selected = effectiveMember
        }
        if let updated = try? SharedSnapshotStore.shared.writeVpnSnapshot(snapshot) {
            snapshot = updated
        }
        bannerError = nil
        return true
    }

    public func setDeviceAsExitNode(_ device: FleetDevice) async {
        // When Zero-Subscription Native Smart Mesh VPN is active, route through the canonical
        // `"🚀 节点选择"` exit entry so Smart Path & Pickers stay 100% consistent.
        if let topo = smartTopology,
           snapshot.subscriptions.isEmpty,
           let matchedExit = topo.exits.first(where: {
               $0.agentID == device.id || $0.nodeID == device.id || $0.name == device.name
           }) {
            let ok = await selectTemplateGroup(
                group: SmartPathDisplayHelper.mainGroupName,
                member: matchedExit.displayName,
                activateGroup: true
            )
            if ok {
                bannerNotice = L10n.shared.t("已设为出口节点：\(device.name)", "Exit node set: \(device.name)")
                appendLog("Selected Smart VPN exit node '\(matchedExit.displayName)' for \(device.name)")
            }
            return
        }

        let groupName = SmartPathDisplayHelper.meshHarborExitGroupName
        let memberName = device.name

        // Require live engine acknowledgement BEFORE persisting snapshot or announcing success.
        let ok = await selectProxyOutbound(group: groupName, outbound: memberName, activateGroup: true)
        guard ok else { return }
        // Fence any in-flight older topology sync so it cannot undo this generic exit activation.
        topologySyncSeq &+= 1

        if let idx = snapshot.proxyGroups.firstIndex(where: { $0.type == "mesh-exit" || $0.name == groupName }) {
            snapshot.proxyGroups[idx].name = groupName
            if !snapshot.proxyGroups[idx].members.contains(where: { $0.name == memberName }) {
                snapshot.proxyGroups[idx].members.append(
                    ProxyNodeItem(
                        name: memberName,
                        protocolType: "wireguard-exit",
                        server: device.overlayIP,
                        port: nil,
                        latencyMs: device.rttMs.map { Int($0) },
                        isMeshExitNode: true
                    )
                )
            }
            snapshot.proxyGroups[idx].selected = memberName
        } else {
            let group = ProxyGroupItem(
                name: groupName,
                type: "mesh-exit",
                selected: memberName,
                members: [
                    ProxyNodeItem(
                        name: memberName,
                        protocolType: "wireguard-exit",
                        server: device.overlayIP,
                        port: nil,
                        latencyMs: device.rttMs.map { Int($0) },
                        isMeshExitNode: true
                    )
                ]
            )
            snapshot.proxyGroups.insert(group, at: 0)
        }
        if let updated = try? SharedSnapshotStore.shared.writeVpnSnapshot(snapshot) {
            snapshot = updated
        }

        bannerNotice = L10n.shared.t("已设为出口节点：\(device.name)", "Exit node set: \(device.name)")
        appendLog("Selected MeshHarbor exit node exit:\(device.name) (\(device.id))")
    }

    /// Imports & compiles Clash YAML or Shadowrocket URI subscriptions strictly inside
    /// the Main App (NEVER in `MeshHarborTunnel`), writes atomic `vpn-snapshot.json`,
    /// and signals `MeshHarborTunnel` to hot-reload.
    public func importSubscription(
        name: String,
        sourceURL: String?,
        rawContent: String?,
        format: String
    ) async throws {
        guard let bridge = coreBridge else {
            throw MobileCoreError.handleClosed
        }

        var params: [String: Any] = [
            "name": name,
            "format": format
        ]
        if let sourceURL, !sourceURL.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty {
            params["url"] = sourceURL.trimmingCharacters(in: .whitespacesAndNewlines)
        }
        if let rawContent, !rawContent.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty {
            params["input"] = rawContent
        }

        let compiled = try await bridge.invokeJSONObject(method: "vpn.import_subscription", params: params)

        let compiledJSON: String
        if let serialized = compiled["compiled_profile_json"] as? String {
            compiledJSON = serialized
        } else {
            let data = try JSONSerialization.data(withJSONObject: compiled)
            compiledJSON = String(data: data, encoding: .utf8) ?? "{}"
        }

        let nodeCount = (compiled["node_count"] as? Int) ?? 0
        let ruleCount = (compiled["rule_count"] as? Int) ?? 0

        // Parse proxy groups returned by compiler if available.
        if let groupsRaw = compiled["proxy_groups"],
           let groupsData = try? JSONSerialization.data(withJSONObject: groupsRaw),
           let decodedGroups = try? JSONDecoder().decode([ProxyGroupItem].self, from: groupsData) {
            mergeCompiledProxyGroups(decodedGroups)
        }

        let summary = SubscriptionSummary(
            name: name,
            sourceURL: sourceURL,
            format: format,
            nodeCount: nodeCount,
            ruleCount: ruleCount
        )
        snapshot.subscriptions.removeAll { $0.name == name }
        snapshot.subscriptions.insert(summary, at: 0)
        snapshot.vpnConfig.compiledProfileJSON = compiledJSON

        await persistSnapshotAndNotifyTunnel()
        appendLog("Compiled subscription '\(name)' (\(nodeCount) nodes, \(ruleCount) rules) -> snapshot rev \(snapshot.revision)")
    }

    public func deleteSubscription(_ sub: SubscriptionSummary) async {
        snapshot.subscriptions.removeAll { $0.id == sub.id }
        if snapshot.subscriptions.isEmpty {
            snapshot.vpnConfig.compiledProfileJSON = nil
            snapshot.proxyGroups.removeAll { $0.type != "mesh-exit" }
        }
        await persistSnapshotAndNotifyTunnel()
    }

    public func runUrlTest(for groupName: String) async {
        isRunningUrlTest = true
        defer { isRunningUrlTest = false }

        var latencies: [String: Int?]?
        if tunnelManager.isConnected,
           let liveMap = await tunnelManager.runUrlTest(group: groupName),
           !liveMap.isEmpty {
            latencies = liveMap.mapValues { Optional($0) }
        }
        if (latencies == nil || latencies?.isEmpty == true), let bridge = coreBridge {
            if let resp = try? await bridge.invokeJSONObject(method: "vpn.probe_group", params: ["group_name": groupName]) {
                var parsed: [String: Int?] = [:]
                if let arr = resp["latencies"] as? [[String: Any]] {
                    for item in arr {
                        if let name = (item["name"] as? String) ?? (item["outbound"] as? String), !name.isEmpty {
                            if let num = (item["rtt_ms"] as? NSNumber) ?? (item["latency_ms"] as? NSNumber) {
                                parsed[name] = num.intValue
                            } else {
                                parsed[name] = nil
                            }
                        }
                    }
                } else {
                    let inner = (resp["results"] as? [String: Any])
                        ?? (resp["latencies"] as? [String: Any])
                        ?? resp
                    for (k, v) in inner {
                        if k == "group_name" || k == "ok" { continue }
                        if let num = v as? NSNumber {
                            parsed[k] = num.intValue
                        } else if v is NSNull {
                            parsed[k] = nil
                        }
                    }
                }
                latencies = parsed
            }
        }

        guard let latencies, !latencies.isEmpty else { return }
        if let gIdx = nativeTemplateGroups.firstIndex(where: { $0.name == groupName }) {
            for mIdx in nativeTemplateGroups[gIdx].members.indices {
                let name = nativeTemplateGroups[gIdx].members[mIdx].name
                if let entry = latencies[name] {
                    nativeTemplateGroups[gIdx].members[mIdx].latencyMs = entry
                }
            }
        }
        if groupName == SmartPathDisplayHelper.mainGroupName, let topo = smartTopology {
            for exit in topo.exits {
                let matchedRttEntry: (found: Bool, rtt: Int?) = {
                    for key in [exit.displayName, exit.name, exit.nodeID] {
                        if let entry = latencies[key] {
                            return (true, entry)
                        }
                    }
                    return (false, nil)
                }()
                guard matchedRttEntry.found else { continue }
                let measured = matchedRttEntry.rtt.flatMap { $0 >= 0 ? UInt32($0) : nil }
                if let pIdx = selectedPaths.firstIndex(where: { $0.exitID == exit.nodeID }) {
                    selectedPaths[pIdx].rttMs = measured
                }
                if activeSmartPath?.exitID == exit.nodeID {
                    activeSmartPath?.rttMs = measured
                }
            }
        }
        if let gIdx = snapshot.proxyGroups.firstIndex(where: { $0.name == groupName }) {
            for mIdx in snapshot.proxyGroups[gIdx].members.indices {
                let name = snapshot.proxyGroups[gIdx].members[mIdx].name
                if let entry = latencies[name] {
                    snapshot.proxyGroups[gIdx].members[mIdx].latencyMs = entry
                }
            }
            if let updated = try? SharedSnapshotStore.shared.writeVpnSnapshot(snapshot) {
                snapshot = updated
            }
        }
    }

    // MARK: - Zero-Subscription Native Smart Mesh VPN & Remote Router Gateways

    private func clearNativeSmartVpnState() {
        smartTopology = nil
        nativeTemplateGroups = []
        selectedPaths = []
        activeSmartPath = nil
    }

    public func syncVpnTopology() async {
        guard let bridge = coreBridge,
              let account = activeAccount,
              account.hasUserIdentity,
              !account.isInviteOnly else {
            clearNativeSmartVpnState()
            return
        }
        topologySyncSeq &+= 1
        let syncSeq = topologySyncSeq
        let syncAccountID = account.id
        isSyncingTopology = true
        defer {
            if syncSeq == topologySyncSeq {
                isSyncingTopology = false
            }
        }

        let hasExternalSubAtStart = !(snapshot.vpnConfig.compiledProfileJSON?
            .trimmingCharacters(in: .whitespacesAndNewlines).isEmpty ?? true)
            || !snapshot.subscriptions.isEmpty

        do {
            let resp = try await bridge.invokeJSONObject(
                method: "vpn.sync_topology",
                params: ["apply_native_profile": !hasExternalSubAtStart]
            )
            guard activeAccount?.id == syncAccountID, syncSeq == topologySyncSeq else {
                return
            }
            if let topoRaw = resp["topology"],
               let data = try? JSONSerialization.data(withJSONObject: topoRaw),
               var decoded = try? JSONDecoder().decode(VpnSmartTopology.self, from: data) {
                if let profRaw = resp["profile"],
                   let profData = try? JSONSerialization.data(withJSONObject: profRaw),
                   let profDecoded = try? JSONDecoder().decode(VpnUserProfileWire.self, from: profData) {
                    decoded.profile = profDecoded
                }
                // Fence late topology responses carrying an older profile revision than an already-committed selection.
                if let currentRev = smartTopology?.profile.revision,
                   decoded.profile.revision > 0,
                   decoded.profile.revision < currentRev {
                    return
                }
                smartTopology = decoded
            }
            let hasExternalSubNow = !(snapshot.vpnConfig.compiledProfileJSON?
                .trimmingCharacters(in: .whitespacesAndNewlines).isEmpty ?? true)
                || !snapshot.subscriptions.isEmpty
            if !hasExternalSubAtStart && !hasExternalSubNow {
                applyNativeVpnResponse(resp)
                if snapshot.subscriptions.isEmpty, !nativeTemplateGroups.isEmpty {
                    let meshExitGroupName = SmartPathDisplayHelper.meshHarborExitGroupName
                    let isGenericExitActive = snapshot.vpnConfig.activeGroup == meshExitGroupName
                    let nativeMeshExit = nativeTemplateGroups.first(where: {
                        $0.name == meshExitGroupName
                    })
                    let snapshotMeshExit = snapshot.proxyGroups.first(where: {
                        $0.name == meshExitGroupName || $0.type == "mesh-exit"
                    })
                    let chosenGenericExit: String? = {
                        if let outbound = snapshot.vpnConfig.activeOutbound?
                            .trimmingCharacters(in: .whitespacesAndNewlines),
                           !outbound.isEmpty {
                            return outbound
                        }
                        if let snapSel = snapshotMeshExit?.selected?
                            .trimmingCharacters(in: .whitespacesAndNewlines),
                           !snapSel.isEmpty {
                            return snapSel
                        }
                        if let nativeSel = nativeMeshExit?.selected?
                            .trimmingCharacters(in: .whitespacesAndNewlines),
                           !nativeSel.isEmpty {
                            return nativeSel
                        }
                        return nil
                    }()
                    let genericExitStillValid: Bool = {
                        guard isGenericExitActive,
                              let chosen = chosenGenericExit,
                              !chosen.isEmpty else {
                            return false
                        }
                        let inNative = nativeMeshExit?.members.contains(where: { $0.name == chosen }) == true
                            || nativeMeshExit?.selected == chosen
                        let inSnapshot = snapshotMeshExit?.members.contains(where: { $0.name == chosen }) == true
                            || snapshotMeshExit?.selected == chosen
                        let inFleet = exitNodes.contains(where: { $0.name == chosen || $0.id == chosen })
                            || devices.contains(where: { $0.isExitNode && ($0.name == chosen || $0.id == chosen) })
                        return inNative || inSnapshot || inFleet
                    }()

                    if genericExitStillValid, let chosen = chosenGenericExit {
                        snapshot.vpnConfig.activeGroup = meshExitGroupName
                        snapshot.vpnConfig.activeOutbound = chosen
                        if let idx = snapshot.proxyGroups.firstIndex(where: {
                            $0.name == meshExitGroupName || $0.type == "mesh-exit"
                        }) {
                            snapshot.proxyGroups[idx].selected = chosen
                        }
                    } else {
                        snapshot.vpnConfig.activeGroup = SmartPathDisplayHelper.mainGroupName
                        snapshot.vpnConfig.activeOutbound = nil
                    }
                    if let updated = try? SharedSnapshotStore.shared.writeVpnSnapshot(snapshot) {
                        snapshot = updated
                    }
                }
            }
            if let topo = smartTopology {
                appendLog("Synced Smart VPN topology (exits=\(topo.exits.count), regions=\(topo.regions.count), gateways=\(topo.manageableGateways.count))")
            }
        } catch {
            appendLog("vpn.sync_topology warning: \(error.localizedDescription)")
        }
    }

    @discardableResult
    public func selectTemplateGroup(
        group: String,
        member: String,
        activateGroup: Bool? = nil
    ) async -> Bool {
        guard let bridge = coreBridge else { return false }
        let shouldActivate = activateGroup ?? (group == SmartPathDisplayHelper.mainGroupName)
        selectionRequestSeq &+= 1
        let seq = selectionRequestSeq
        let targetAccountID = activeAccount?.id

        do {
            // Single server-side profile persistence + Main App in-place group selection.
            let resp = try await bridge.invokeJSONObject(
                method: "vpn.select_template_group",
                params: [
                    "group": group,
                    "member": member,
                    "activate_group": shouldActivate
                ]
            )
            guard seq == selectionRequestSeq, activeAccount?.id == targetAccountID else {
                return false
            }
            // Fence any in-flight older topology sync so it cannot overwrite this user selection.
            topologySyncSeq &+= 1

            let decodedProfile: VpnUserProfileWire? = {
                if let profRaw = resp["profile"],
                   let profData = try? JSONSerialization.data(withJSONObject: profRaw) {
                    return try? JSONDecoder().decode(VpnUserProfileWire.self, from: profData)
                }
                return nil
            }()
            let committedProfileRev: UInt64? = decodedProfile?.revision ?? smartTopology?.profile.revision

            // Local-only zero-stall hot-switch inside PacketTunnelProvider (no second server write, no Fake-IP reset).
            // Defer persisting snapshot/UI state until the live tunnel acknowledges the selection so a stale
            // rejection can never leave the shared App Group snapshot diverged from the active tunnel.
            var acknowledgedLivePath: SelectedPathSummary? = nil
            if tunnelManager.isConnected {
                let ipcResp = await tunnelManager.selectOutboundLive(
                    group: group,
                    outbound: member,
                    accountID: targetAccountID,
                    clientSessionID: clientSessionID,
                    profileRevision: committedProfileRev,
                    requestSeq: seq,
                    activateGroup: shouldActivate
                )
                guard seq == selectionRequestSeq, activeAccount?.id == targetAccountID else {
                    return false
                }
                guard let ipcResp, ipcResp.ok else {
                    bannerError = ipcResp?.error ?? L10n.shared.t(
                        "VPN 隧道未能确认策略组切换",
                        "VPN tunnel failed to acknowledge group selection"
                    )
                    if let livePath = ipcResp?.status?.activePath {
                        activeSmartPath = livePath
                    }
                    await tunnelManager.refreshStatus()
                    await syncVpnTopology()
                    return false
                }
                acknowledgedLivePath = ipcResp.status?.activePath
            }

            if let profDecoded = decodedProfile {
                smartTopology?.profile = profDecoded
            } else {
                smartTopology?.profile.groupSelections[group] = member
            }
            applyNativeVpnResponse(resp)
            if shouldActivate || group == SmartPathDisplayHelper.mainGroupName {
                snapshot.vpnConfig.activeGroup = group
                snapshot.vpnConfig.activeOutbound = nil
                if let updated = try? SharedSnapshotStore.shared.writeVpnSnapshot(snapshot) {
                    snapshot = updated
                }
            }
            if let livePath = acknowledgedLivePath {
                activeSmartPath = livePath
            }
            bannerError = nil
            return true
        } catch {
            if seq == selectionRequestSeq {
                bannerError = error.localizedDescription
            }
            return false
        }
    }

    public func setTemplatePreset(_ preset: TemplatePreset) async {
        guard let bridge = coreBridge else { return }
        let hasExternalSub = !(snapshot.vpnConfig.compiledProfileJSON?
            .trimmingCharacters(in: .whitespacesAndNewlines).isEmpty ?? true)
            || !snapshot.subscriptions.isEmpty
        do {
            let resp = try await bridge.invokeJSONObject(
                method: "vpn.set_template_preset",
                params: [
                    "preset": preset.rawValue,
                    "apply_native_profile": !hasExternalSub
                ]
            )
            if !hasExternalSub {
                applyNativeVpnResponse(resp)
            }
            if let profRaw = resp["profile"],
               let profData = try? JSONSerialization.data(withJSONObject: profRaw),
               let profDecoded = try? JSONDecoder().decode(VpnUserProfileWire.self, from: profData) {
                smartTopology?.profile = profDecoded
            } else {
                smartTopology?.profile.templatePreset = preset
            }
        } catch {
            bannerError = error.localizedDescription
        }
    }

    public func fetchGatewayStatus(agentID: String) async throws -> VpnGatewayStatus {
        guard let bridge = coreBridge else {
            throw MobileCoreError.handleClosed
        }
        return try await bridge.invokeDecoded(
            method: "vpn.gateway_get",
            params: ["agent_id": agentID],
            as: VpnGatewayStatus.self
        )
    }

    public func updateGatewayConfig(_ status: VpnGatewayStatus) async throws -> VpnGatewayStatus {
        guard let bridge = coreBridge else {
            throw MobileCoreError.handleClosed
        }
        let updated = try await bridge.invokeDecoded(
            method: "vpn.gateway_update",
            params: status.toUpdateParams(),
            as: VpnGatewayStatus.self
        )
        if var topo = smartTopology,
           let idx = topo.manageableGateways.firstIndex(where: { $0.agentID == updated.agentID }) {
            topo.manageableGateways[idx].online = updated.online
            topo.manageableGateways[idx].enabled = updated.enabled
            topo.manageableGateways[idx].gatewayMode = updated.gatewayMode
            topo.manageableGateways[idx].desiredRev = updated.desiredRev
            topo.manageableGateways[idx].appliedRev = updated.appliedRev
            topo.manageableGateways[idx].applyState = updated.applyState
            smartTopology = topo
        }
        return updated
    }

    public func probeGateway(
        agentID: String,
        groupOrExits: [String] = [],
        timeoutMs: Int = 5000
    ) async throws -> VpnGatewayProbeResult {
        guard let bridge = coreBridge else {
            throw MobileCoreError.handleClosed
        }
        return try await bridge.invokeDecoded(
            method: "vpn.gateway_probe",
            params: [
                "agent_id": agentID,
                "group_or_exits": groupOrExits,
                "timeout_ms": timeoutMs
            ],
            as: VpnGatewayProbeResult.self
        )
    }

    private func applyNativeVpnResponse(_ resp: [String: Any]) {
        let proxiesObj = resp["proxies"] as? [String: Any]
        if let groupsRaw = resp["groups"] ?? proxiesObj?["groups"],
           let groupsData = try? JSONSerialization.data(withJSONObject: groupsRaw),
           let decodedGroups = try? JSONDecoder().decode([ProxyGroupItem].self, from: groupsData),
           !decodedGroups.isEmpty {
            nativeTemplateGroups = decodedGroups
        }
        if let pathsRaw = resp["selected_paths"] ?? proxiesObj?["selected_paths"],
           let pathsData = try? JSONSerialization.data(withJSONObject: pathsRaw),
           let decodedPaths = try? JSONDecoder().decode([SelectedPathSummary].self, from: pathsData) {
            selectedPaths = decodedPaths
        }
        var reportedActive: SelectedPathSummary? = nil
        if let activeRaw = resp["active_path"],
           !(activeRaw is NSNull),
           let activeData = try? JSONSerialization.data(withJSONObject: activeRaw),
           let decodedActive = try? JSONDecoder().decode(SelectedPathSummary.self, from: activeData) {
            reportedActive = decodedActive
        }
        activeSmartPath = SmartPathDisplayHelper.resolveActiveSmartPath(
            topology: smartTopology,
            nativeGroups: nativeTemplateGroups,
            selectedPaths: selectedPaths,
            reportedActivePath: reportedActive
        )
    }

    public func saveOnDemandConfig(_ config: OnDemandConfig) async {
        onDemandConfig = config
        do {
            try await tunnelManager.applyOnDemandConfig(config)
            bannerNotice = L10n.shared.t("已更新按需连接规则", "On-Demand rules updated")
        } catch {
            bannerError = error.localizedDescription
        }
    }

    private func persistSnapshotAndNotifyTunnel() async {
        do {
            snapshot = try SharedSnapshotStore.shared.writeVpnSnapshot(snapshot)
            if let bridge = coreBridge {
                _ = try? await bridge.invoke(method: "vpn.update_config", params: snapshot.vpnConfig)
            }
            await tunnelManager.notifySnapshotReload()
        } catch {
            bannerError = error.localizedDescription
        }
    }

    private func mergeCompiledProxyGroups(_ compiledGroups: [ProxyGroupItem]) {
        let existingMesh = snapshot.proxyGroups.filter { $0.type == "mesh-exit" }
        snapshot.proxyGroups = existingMesh + compiledGroups
        if snapshot.vpnConfig.activeOutbound == nil,
           let firstGroup = compiledGroups.first {
            snapshot.vpnConfig.activeGroup = firstGroup.name
            snapshot.vpnConfig.activeOutbound = firstGroup.selected ?? firstGroup.members.first?.name
        }
    }

    // MARK: - Fleet, Services, GPU Telemetry & Share Queue

    private func sortAndAnnotateDevices(_ list: [FleetDevice]) -> [FleetDevice] {
        let selfAgentID = activeAccount?.agentID?.trimmingCharacters(in: .whitespacesAndNewlines)
        return list.map { raw in
            var item = raw
            if !item.isSelf, let selfAgentID, !selfAgentID.isEmpty, item.id == selfAgentID {
                item.isSelf = true
            }
            return item
        }.sorted { lhs, rhs in
            if lhs.online != rhs.online { return lhs.online && !rhs.online }
            return lhs.name.localizedCaseInsensitiveCompare(rhs.name) == .orderedAscending
        }
    }

    private func parseDevicesEnvelope(_ rawJSON: String) throws -> (
        items: [FleetDevice],
        owners: [DeviceOwnerFacet]?,
        facets: DeviceListFacets?
    ) {
        guard let data = rawJSON.data(using: .utf8) else {
            throw MobileCoreError.invalidJSON(rawJSON)
        }
        let decoder = JSONDecoder()
        if let bare = try? decoder.decode([FleetDevice].self, from: data) {
            return (bare, nil, nil)
        }
        guard let root = try JSONSerialization.jsonObject(with: data) as? [String: Any] else {
            throw MobileCoreError.invalidJSON(rawJSON)
        }
        if let ok = root["ok"] as? Bool, !ok {
            let msg = (root["error"] as? String)
                ?? ((root["error"] as? [String: Any])?["message"] as? String)
                ?? "fleet.devices failed"
            throw MobileCoreError.rpcFailed(method: "fleet.devices", message: msg)
        }
        let payload: Any = root["result"] ?? root["data"] ?? root
        if let arr = payload as? [Any] {
            let arrData = try JSONSerialization.data(withJSONObject: arr)
            let items = try decoder.decode([FleetDevice].self, from: arrData)
            return (items, nil, nil)
        }
        guard let obj = payload as? [String: Any] else {
            return ([], nil, nil)
        }

        var items: [FleetDevice] = []
        for key in ["items", "devices", "agents"] {
            if let arr = obj[key] as? [Any] {
                let arrData = try JSONSerialization.data(withJSONObject: arr)
                items = try decoder.decode([FleetDevice].self, from: arrData)
                break
            }
        }

        var owners: [DeviceOwnerFacet]? = nil
        if let ownersRaw = obj["owners"] as? [Any] {
            let ownersData = try JSONSerialization.data(withJSONObject: ownersRaw)
            owners = try? decoder.decode([DeviceOwnerFacet].self, from: ownersData)
        }

        var facets: DeviceListFacets? = nil
        if let facetsRaw = obj["facets"] as? [String: Any] {
            let facetsData = try JSONSerialization.data(withJSONObject: facetsRaw)
            facets = try? decoder.decode(DeviceListFacets.self, from: facetsData)
        }
        return (items, owners, facets)
    }

    public func clearDeviceFilters() {
        filteredDeviceGen &+= 1
        filteredDevices = nil
    }

    public func refreshDevices(
        filter: DeviceFilterState = DeviceFilterState(),
        searchQuery: String = ""
    ) async {
        guard let bridge = coreBridge else { return }
        let targetAccountID = activeAccount?.id
        let trimmedQuery = searchQuery.trimmingCharacters(in: .whitespacesAndNewlines)
        let isUnfiltered = filter.isEmpty && trimmedQuery.isEmpty

        let myUnfilteredGen: UInt64
        let myFilteredGen: UInt64
        if isUnfiltered {
            unfilteredDeviceGen &+= 1
            myUnfilteredGen = unfilteredDeviceGen
            myFilteredGen = filteredDeviceGen
        } else {
            myUnfilteredGen = unfilteredDeviceGen
            filteredDeviceGen &+= 1
            myFilteredGen = filteredDeviceGen
        }

        activeDeviceQueryCount += 1
        isRefreshingDevices = true
        defer {
            activeDeviceQueryCount = max(0, activeDeviceQueryCount - 1)
            isRefreshingDevices = activeDeviceQueryCount > 0
        }

        do {
            let params = filter.toRpcParams(searchQuery: trimmedQuery)
            let paramsData = try JSONSerialization.data(withJSONObject: params, options: [])
            let paramsJSON = String(data: paramsData, encoding: .utf8) ?? "{}"
            let raw = try await bridge.invoke(method: "fleet.devices", paramsJSON: paramsJSON)
            guard activeAccount?.id == targetAccountID else { return }

            let envelope = try parseDevicesEnvelope(raw)
            let annotated = sortAndAnnotateDevices(envelope.items)

            if isUnfiltered {
                guard myUnfilteredGen == unfilteredDeviceGen else { return }
                devices = annotated
                if myFilteredGen == filteredDeviceGen {
                    filteredDevices = nil
                }
                SharedSnapshotStore.shared.writeCachedFleet(devices)
                baseDeviceFacets = envelope.facets ?? DeviceListFacets.computeLocally(from: devices)
                if let serverOwners = envelope.owners, !serverOwners.isEmpty {
                    baseDeviceOwners = serverOwners
                } else {
                    baseDeviceOwners = DeviceListFacets.computeOwnersLocally(from: devices)
                }
                rebuildMeshExitNodeGroup()
            } else {
                guard myFilteredGen == filteredDeviceGen else { return }
                // Apply local fallback filter as well so older servers that ignore query params
                // still return exact multi-dimensional filter results.
                // NEVER overwrite `baseDeviceFacets` or `baseDeviceOwners` from a filtered query!
                filteredDevices = annotated.filter { filter.matches($0, searchQuery: trimmedQuery) }
            }
        } catch {
            appendLog("fleet.devices warning: \(error.localizedDescription)")
            guard activeAccount?.id == targetAccountID else { return }
            if !isUnfiltered && myFilteredGen == filteredDeviceGen {
                filteredDevices = devices.filter { filter.matches($0, searchQuery: trimmedQuery) }
            }
        }
    }

    public func refreshFleetAndServices() async {
        guard let bridge = coreBridge else { return }
        isRefreshingFleet = true
        defer { isRefreshingFleet = false }

        await refreshDevices()

        if let fetchedServices = try? await bridge.invokeDecodedList(
            method: "fleet.services",
            collectionKeys: ["services", "items"],
            as: ExposedService.self
        ) {
            services = fetchedServices
        }

        if let fetchedGPUs = try? await bridge.invokeDecodedList(
            method: "fleet.gpu",
            collectionKeys: ["gpus", "nodes", "items"],
            as: GpuNodeMetric.self
        ) {
            gpuMetrics = fetchedGPUs
        }

        if let fetchedExits = try? await bridge.invokeDecodedList(
            method: "fleet.exit_nodes",
            collectionKeys: ["exit_nodes", "nodes", "items"],
            as: ExitNodeCandidate.self
        ) {
            exitNodes = fetchedExits
            rebuildMeshExitNodeGroup()
        }

        if activeAccount?.hasUserIdentity == true && activeAccount?.isInviteOnly == false {
            await syncVpnTopology()
        }

        if let fetchedGroups = try? await bridge.invokeDecodedList(
            method: "vpn.list_proxies",
            collectionKeys: ["groups", "policy_groups", "proxies"],
            as: ProxyGroupItem.self
        ), !fetchedGroups.isEmpty {
            if smartTopology == nil || !snapshot.subscriptions.isEmpty {
                mergeCompiledProxyGroups(fetchedGroups)
            }
        }
    }

    private func rebuildMeshExitNodeGroup() {
        var candidates: [ProxyNodeItem] = exitNodes.map { node in
            ProxyNodeItem(
                name: node.name,
                protocolType: "wireguard-exit",
                server: node.overlayIP,
                port: nil,
                latencyMs: node.rttMs.map { Int($0) },
                isMeshExitNode: true
            )
        }
        if candidates.isEmpty {
            candidates = devices.filter(\.isExitNode).map { dev in
                ProxyNodeItem(
                    name: dev.name,
                    protocolType: "wireguard-exit",
                    server: dev.overlayIP,
                    port: nil,
                    latencyMs: dev.rttMs.map { Int($0) },
                    isMeshExitNode: true
                )
            }
        }

        let groupName = SmartPathDisplayHelper.meshHarborExitGroupName
        let activeGenericSelected = (snapshot.vpnConfig.activeGroup == groupName)
            ? snapshot.vpnConfig.activeOutbound?.trimmingCharacters(in: .whitespacesAndNewlines)
            : nil
        let previousSelected = (activeGenericSelected?.isEmpty == false ? activeGenericSelected : nil)
            ?? snapshot.proxyGroups.first(where: {
                $0.type == "mesh-exit" || $0.name == groupName || $0.name == "MeshHarbor Exit Nodes"
            })?.selected
        let currentSelected = previousSelected.flatMap { sel in
            candidates.contains(where: { $0.name == sel }) ? sel : nil
        } ?? candidates.first?.name
        let exitGroup = ProxyGroupItem(
            name: groupName,
            type: "mesh-exit",
            selected: currentSelected,
            members: candidates
        )

        snapshot.proxyGroups.removeAll {
            $0.type == "mesh-exit" || $0.name == groupName || $0.name == "MeshHarbor Exit Nodes"
        }
        if !candidates.isEmpty {
            snapshot.proxyGroups.insert(exitGroup, at: 0)
        }
    }

    // MARK: - Bidirectional SFTP File Transfer (`sftp.list_dir` / `sftp.download` / `sftp.upload`)

    public func listRemoteDirectory(
        device: FleetDevice,
        path: String = "."
    ) async throws -> SftpDirectoryListing {
        guard let bridge = coreBridge else {
            throw MobileCoreError.handleClosed
        }
        let cleanedPath = path.trimmingCharacters(in: .whitespacesAndNewlines)
        var params: [String: Any] = [
            "agent_id": device.id,
            "path": cleanedPath.isEmpty ? "." : cleanedPath
        ]
        if let tenantID = activeAccount?.tenantID, !tenantID.isEmpty {
            params["tenant_id"] = tenantID
        }
        return try await bridge.invokeDecoded(
            method: "sftp.list_dir",
            params: params,
            as: SftpDirectoryListing.self
        )
    }

    public func downloadRemoteFile(
        device: FleetDevice,
        remotePath: String,
        fileName: String
    ) async throws -> (fileURL: URL, stagingDir: URL, result: SftpDownloadResult) {
        guard let bridge = coreBridge else {
            throw MobileCoreError.handleClosed
        }
        let safeFileName = Self.sanitizeTransferFileName(fileName)
        let stagingDir = FileManager.default.temporaryDirectory
            .appendingPathComponent("mh-sftp-\(UUID().uuidString)", isDirectory: true)
        try FileManager.default.createDirectory(at: stagingDir, withIntermediateDirectories: true)
        let localFileURL = stagingDir.appendingPathComponent(safeFileName)

        var params: [String: Any] = [
            "agent_id": device.id,
            "remote_path": remotePath,
            "local_path": localFileURL.path
        ]
        if let tenantID = activeAccount?.tenantID, !tenantID.isEmpty {
            params["tenant_id"] = tenantID
        }

        do {
            let result = try await bridge.invokeDecoded(
                method: "sftp.download",
                params: params,
                as: SftpDownloadResult.self
            )
            guard FileManager.default.fileExists(atPath: localFileURL.path) else {
                throw MobileCoreError.rpcFailed(
                    method: "sftp.download",
                    message: "Downloaded file was not written to local sandbox"
                )
            }
            return (localFileURL, stagingDir, result)
        } catch {
            try? FileManager.default.removeItem(at: stagingDir)
            throw error
        }
    }

    public func uploadFile(
        localURL: URL,
        to device: FleetDevice,
        remoteDirectory: String = ".",
        remoteFileName: String? = nil,
        overwrite: Bool = false
    ) async throws {
        guard let bridge = coreBridge else {
            throw MobileCoreError.handleClosed
        }
        let targetName = Self.sanitizeTransferFileName(remoteFileName ?? localURL.lastPathComponent)
        let trimmedDir = remoteDirectory.trimmingCharacters(in: .whitespacesAndNewlines)

        var params: [String: Any] = [
            "agent_id": device.id,
            "local_path": localURL.path,
            "overwrite": overwrite
        ]
        if let tenantID = activeAccount?.tenantID, !tenantID.isEmpty {
            params["tenant_id"] = tenantID
        }
        let remotePath: String
        if trimmedDir.isEmpty || trimmedDir == "." {
            remotePath = "./\(targetName)"
        } else if trimmedDir == "/" {
            remotePath = "/\(targetName)"
        } else if trimmedDir.hasSuffix("/") || trimmedDir.hasSuffix("\\") {
            remotePath = "\(trimmedDir)\(targetName)"
        } else if trimmedDir.contains("\\") && !trimmedDir.contains("/") {
            remotePath = "\(trimmedDir)\\\(targetName)"
        } else {
            remotePath = "\(trimmedDir)/\(targetName)"
        }
        params["remote_path"] = remotePath

        _ = try await bridge.invokeJSONObject(
            method: "sftp.upload",
            params: params
        )
    }

    public static func isRemoteFileExistsError(_ error: Error) -> Bool {
        let desc = error.localizedDescription.lowercased()
        return desc.contains("remote file already exists") || desc.contains("already exists")
    }

    public static func sanitizeTransferFileName(_ raw: String) -> String {
        let trimmed = raw.trimmingCharacters(in: .whitespacesAndNewlines)
        let baseComponent = trimmed
            .split(whereSeparator: { $0 == "/" || $0 == "\\" })
            .last
            .map(String.init) ?? ""
        let filteredScalars = baseComponent.unicodeScalars.filter { scalar in
            !CharacterSet.controlCharacters.contains(scalar) && scalar != "\u{0}"
        }
        var cleaned = String(String.UnicodeScalarView(filteredScalars))
            .trimmingCharacters(in: .whitespacesAndNewlines)
        while cleaned.hasPrefix(".") {
            cleaned.removeFirst()
        }
        if cleaned.isEmpty || cleaned == "." || cleaned == ".." {
            return "download.bin"
        }
        if cleaned.count > 180 {
            let ns = cleaned as NSString
            let ext = ns.pathExtension
            if !ext.isEmpty && ext.count < 24 {
                let stemMax = max(1, 180 - ext.count - 1)
                let stem = String(ns.deletingPathExtension.prefix(stemMax))
                return "\(stem).\(ext)"
            }
            return String(cleaned.prefix(180))
        }
        return cleaned
    }

    public func drainPendingShareQueue() async {
        let queued = SharedSnapshotStore.shared.readPendingShares()
        pendingShares = queued
        guard !queued.isEmpty, let bridge = coreBridge else { return }

        let staging = SharedSnapshotStore.shared.shareStagingDirectory()
        for item in queued {
            let fileURL = staging.appendingPathComponent(item.stagedRelativePath)
            guard FileManager.default.fileExists(atPath: fileURL.path) else {
                SharedSnapshotStore.shared.removeShareItem(id: item.id)
                continue
            }
            do {
                _ = try await bridge.invokeJSONObject(
                    method: "sftp.upload",
                    params: [
                        "agent_id": item.targetDeviceID,
                        "local_path": fileURL.path,
                        "remote_path": "~/Downloads/\(item.fileName)"
                    ]
                )
                SharedSnapshotStore.shared.removeShareItem(id: item.id)
                appendLog("Completed queued share upload: \(item.fileName) -> \(item.targetDeviceName)")
            } catch {
                appendLog("Deferred queued share \(item.fileName): \(error.localizedDescription)")
            }
        }
        pendingShares = SharedSnapshotStore.shared.readPendingShares()
    }

    // MARK: - Core Events & Broadcast Polling

    private func handleCoreEvent(_ eventJSON: String) {
        appendLog("Event: \(eventJSON.prefix(180))")
        if let data = eventJSON.data(using: .utf8),
           let obj = try? JSONSerialization.jsonObject(with: data) as? [String: Any],
           (obj["type"] as? String) == "vpn.topology" {
            Task { [weak self] in
                await self?.syncVpnTopology()
            }
        }
    }

    private func updatePollingState() {
        let shouldPollDashboard = isSceneActive && isOverviewTabVisible
        tunnelManager.setPollingEnabled(shouldPollDashboard)
        if shouldPollDashboard {
            startBroadcastStatusMonitor()
        } else {
            stopBroadcastStatusMonitor()
        }
    }

    private func startBroadcastStatusMonitor() {
        guard broadcastPollTask == nil else { return }
        broadcastPollTask = Task { [weak self] in
            while !Task.isCancelled {
                guard let self else { break }
                if !self.isSceneActive || !self.isOverviewTabVisible { break }
                let latest = await Task.detached(priority: .utility) {
                    SharedSnapshotStore.shared.readBroadcastStatus()
                }.value
                if self.broadcastStatus != latest {
                    self.broadcastStatus = latest
                }
                try? await Task.sleep(for: .seconds(2))
            }
            self?.broadcastPollTask = nil
        }
    }

    private func stopBroadcastStatusMonitor() {
        broadcastPollTask?.cancel()
        broadcastPollTask = nil
    }

    public func appendLog(_ line: String) {
        let ts = Self.logDateFormatter.string(from: Date())
        appLogs.append("[\(ts)] \(line)")
        if appLogs.count > 120 {
            appLogs.removeFirst(appLogs.count - 120)
        }
    }
}
