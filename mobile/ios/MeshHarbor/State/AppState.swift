import CoreFoundation
import Foundation
import Observation
import UIKit
import UniformTypeIdentifiers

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

    // MeshHarbor 8.0.0: 1-Account-1-Sub, Independent Game Boost, Sharing, Quick Drop, Universal Clipboard
    public var subscriptionsView: VpnSubscriptionsView?
    public var isSyncingSubscriptions = false
    public var gameBoostConfig: VpnGameBoostConfig = VpnGameBoostConfig()
    public var isSavingGameBoost = false
    public var sharedWithMe: [DeviceShareRecord] = []
    public var sharedByMe: [DeviceShareRecord] = []
    public var temporaryInvites: [TemporaryInviteRecord] = []
    public var isLoadingShares = false
    public var quickDropConfig: QuickDropConfig = QuickDropConfig()
    public var clipboardConfig: UniversalClipboardConfig = UniversalClipboardConfig(
        enabled: UniversalClipboardCache.shared.isEnabled
    )
    public var clipboardHistory: [UniversalClipboardItem] = []
    public var latestClipboardItem: UniversalClipboardCacheItem?
    public var lastClipboardSyncNote: String?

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
    @ObservationIgnored private var authEpoch: UInt64 = 0
    @ObservationIgnored private var unfilteredDeviceGen: UInt64 = 0
    @ObservationIgnored private var filteredDeviceGen: UInt64 = 0
    @ObservationIgnored private var activeDeviceQueryCount = 0
    @ObservationIgnored private let clientSessionID: String = UUID().uuidString
    @ObservationIgnored private var selectionRequestSeq: UInt64 = 0
    @ObservationIgnored private var topologySyncSeq: UInt64 = 0
    @ObservationIgnored nonisolated(unsafe) private var quickDropDarwinRegistered = false
    /// Thread-safe snapshot of `(accountID, authEpoch)` captured synchronously on the Rust event
    /// thread before hopping to `MainActor` so delayed callbacks NEVER attribute to a new account.
    @ObservationIgnored nonisolated(unsafe) private let eventSessionLock = NSLock()
    @ObservationIgnored nonisolated(unsafe) private var eventSessionAccountID: String?
    @ObservationIgnored nonisolated(unsafe) private var eventSessionAuthEpoch: UInt64 = 0
    /// Background polling tasks & durable staging directories handed off when `QuickDropSheet`
    /// dismisses while one or more outgoing transfers are still nonterminal.
    @ObservationIgnored private var backgroundQuickDropStagingDirs: [String: URL] = [:]
    @ObservationIgnored private var backgroundQuickDropPollTasks: [String: Task<Void, Never>] = [:]
    private static let logDateFormatter = ISO8601DateFormatter()

    private func syncEventSessionSnapshot(accountID: String?, epoch: UInt64) {
        eventSessionLock.lock()
        eventSessionAccountID = accountID
        eventSessionAuthEpoch = epoch
        eventSessionLock.unlock()
    }

    nonisolated private func currentEventSession() -> (accountID: String?, authEpoch: UInt64) {
        eventSessionLock.lock()
        defer { eventSessionLock.unlock() }
        return (eventSessionAccountID, eventSessionAuthEpoch)
    }

    private static let darwinQuickDropUpdatedCallback: CFNotificationCallback = { _, observer, _, _, _ in
        guard let observer else { return }
        let appState = Unmanaged<AppState>.fromOpaque(observer).takeUnretainedValue()
        Task { @MainActor [weak appState] in
            await appState?.refreshQuickDropConfig()
        }
    }

    public init() {
        bootstrapCore()
        reloadLocalState()
        registerQuickDropDarwinObserver()
    }

    deinit {
        unregisterQuickDropDarwinObserver()
    }

    private func registerQuickDropDarwinObserver() {
        guard !quickDropDarwinRegistered,
              let center = CFNotificationCenterGetDarwinNotifyCenter() else { return }
        quickDropDarwinRegistered = true
        let observer = Unmanaged.passUnretained(self).toOpaque()
        CFNotificationCenterAddObserver(
            center,
            observer,
            Self.darwinQuickDropUpdatedCallback,
            AppGroupConstants.darwinNotifyQuickDropUpdated as CFString,
            nil,
            .deliverImmediately
        )
    }

    nonisolated private func unregisterQuickDropDarwinObserver() {
        guard quickDropDarwinRegistered,
              let center = CFNotificationCenterGetDarwinNotifyCenter() else { return }
        quickDropDarwinRegistered = false
        let observer = Unmanaged.passUnretained(self).toOpaque()
        CFNotificationCenterRemoveObserver(
            center,
            observer,
            CFNotificationName(rawValue: AppGroupConstants.darwinNotifyQuickDropUpdated as CFString),
            nil
        )
    }

    /// True ONLY when both SwiftUI scene phase and UIApplication state are actively foregrounded.
    private var isAppForegroundActive: Bool {
        isSceneActive && UIApplication.shared.applicationState == .active
    }

    private func mergeSharedQuickDropRequests(
        into base: [QuickDropPendingRequest],
        accountID explicitAccountID: String? = nil
    ) -> [QuickDropPendingRequest] {
        guard let accountID = (explicitAccountID ?? activeAccount?.id)?.trimmingCharacters(in: .whitespacesAndNewlines),
              !accountID.isEmpty,
              activeAccount?.id == accountID else {
            return []
        }
        let shared = SharedSnapshotStore.shared.readPendingQuickDropRequests(forAccountID: accountID)
        var byID: [String: QuickDropPendingRequest] = [:]
        for req in shared {
            byID[req.transferID] = req
        }
        for req in base {
            if let reqAcc = req.accountID?.trimmingCharacters(in: .whitespacesAndNewlines),
               !reqAcc.isEmpty,
               reqAcc != accountID {
                continue
            }
            var tagged = req
            tagged.accountID = accountID
            byID[tagged.transferID] = tagged
        }
        return byID.values.sorted { $0.createdAtMs > $1.createdAtMs }
    }

    private func resetAccountScopedState(forAccountID newAccountID: String?) {
        authEpoch &+= 1
        syncEventSessionSnapshot(accountID: newAccountID, epoch: authEpoch)
        unfilteredDeviceGen &+= 1
        filteredDeviceGen &+= 1
        selectionRequestSeq &+= 1
        topologySyncSeq &+= 1

        for (_, task) in backgroundQuickDropPollTasks {
            task.cancel()
        }
        backgroundQuickDropPollTasks.removeAll()
        for (_, dir) in backgroundQuickDropStagingDirs {
            try? FileManager.default.removeItem(at: dir)
        }
        backgroundQuickDropStagingDirs.removeAll()

        clearNativeSmartVpnState()
        devices = []
        filteredDevices = nil
        baseDeviceOwners = []
        baseDeviceFacets = nil
        services = []
        gpuMetrics = []
        exitNodes = []
        subscriptionsView = nil
        gameBoostConfig = VpnGameBoostConfig()
        sharedWithMe = []
        sharedByMe = []
        temporaryInvites = []
        quickDropConfig = QuickDropConfig()
        clipboardHistory = []
        latestClipboardItem = nil
        lastClipboardSyncNote = nil

        // Always start from a fresh snapshot owned strictly by `newAccountID` — NEVER relabel
        // a previous account's compiled VPN snapshot onto another account.
        snapshot = VpnCompiledSnapshot(activeAccountID: newAccountID)
        pendingShares = SharedSnapshotStore.shared.readPendingShares(forAccountID: newAccountID)
    }

    // MARK: - Initialization & Lifecycle

    private func bootstrapCore() {
        do {
            let storageDir = AppGroupConstants.coreStorageDirectory(scope: "main-app")
            let storedSnap = SharedSnapshotStore.shared.readVpnSnapshot()
            let activeID = KeychainStore.shared.activeAccountID()
            syncEventSessionSnapshot(accountID: activeID, epoch: authEpoch)
            let initialSnap: VpnCompiledSnapshot = {
                if let storedSnap, storedSnap.belongsStrictly(toAccountID: activeID) {
                    return storedSnap
                }
                return VpnCompiledSnapshot(activeAccountID: activeID)
            }()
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
                    guard let self else { return }
                    let captured = self.currentEventSession()
                    Task { @MainActor [weak self] in
                        self?.handleCoreEvent(
                            eventJSON,
                            capturedAccountID: captured.accountID,
                            capturedEpoch: captured.authEpoch
                        )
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
                await refreshSubscriptions()
                await refreshGameBoost()
                await refreshSharesAndInvites()
            }
            await refreshFleetAndServices()
            await refreshQuickDropConfig()
            await refreshClipboardState()
            await drainPendingShareQueue()
            await reconcilePendingQuickDropTransfers()
        }
        applyCachedClipboardToPasteboardIfNeeded()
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
        let accountID = activeAccount?.id
        pendingShares = SharedSnapshotStore.shared.readPendingShares(forAccountID: accountID)
        latestClipboardItem = UniversalClipboardCache.shared.readLatest(forAccountID: accountID)
        clipboardConfig.enabled = UniversalClipboardCache.shared.isEnabled
        quickDropConfig.pendingRequests = mergeSharedQuickDropRequests(into: quickDropConfig.pendingRequests)
        applyCachedClipboardToPasteboardIfNeeded()
        updatePollingState()
        if activeAccount?.hasUserIdentity == true {
            await drainPendingShareQueue()
            await reconcilePendingQuickDropTransfers()
            await refreshQuickDropConfig()
            if UniversalClipboardCache.shared.isEnabled {
                await reconcileLatestClipboardFromCore()
            }
        }
    }

    public func reloadLocalState() {
        accounts = KeychainStore.shared.loadAccounts()
        activeAccount = KeychainStore.shared.loadActiveAccount()
        syncEventSessionSnapshot(accountID: activeAccount?.id, epoch: authEpoch)
        if activeAccount != nil {
            _ = KeychainStore.shared.ensureAuthSessionNonce()
        }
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
        let activeID = activeAccount?.id
        let storedSnapshot = SharedSnapshotStore.shared.readVpnSnapshot()
        if let storedSnapshot, storedSnapshot.belongsStrictly(toAccountID: activeID) {
            snapshot = storedSnapshot
        } else {
            snapshot = VpnCompiledSnapshot(activeAccountID: activeID)
        }
        if snapshot.vpnConfig.activeGroup == "MeshHarbor Exit Nodes" {
            snapshot.vpnConfig.activeGroup = SmartPathDisplayHelper.meshHarborExitGroupName
        }
        for idx in snapshot.proxyGroups.indices where snapshot.proxyGroups[idx].name == "MeshHarbor Exit Nodes" {
            snapshot.proxyGroups[idx].name = SmartPathDisplayHelper.meshHarborExitGroupName
        }
        onDemandConfig = SharedSnapshotStore.shared.readOnDemandConfig()
        broadcastStatus = SharedSnapshotStore.shared.readBroadcastStatus()
        pendingShares = SharedSnapshotStore.shared.readPendingShares(forAccountID: activeID)
        latestClipboardItem = UniversalClipboardCache.shared.readLatest(forAccountID: activeID)
        clipboardConfig.enabled = UniversalClipboardCache.shared.isEnabled
        quickDropConfig.pendingRequests = mergeSharedQuickDropRequests(into: quickDropConfig.pendingRequests)
        if devices.isEmpty && activeID != nil {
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

        // P1-06b: Disconnect VPN tunnel BEFORE starting login or mutating Keychain/core credentials.
        let disconnectedBeforeAuth = await tunnelManager.disconnectAndWait(disableOnDemandTemporarily: true)
        guard disconnectedBeforeAuth else {
            bannerError = L10n.shared.t(
                "VPN 隧道未能在超时内断开，已中止登录。请先手动断开 VPN 后重试。",
                "VPN tunnel did not disconnect in time; sign-in aborted before modifying credentials. Disconnect VPN and retry."
            )
            appendLog("Aborted signInWithPKCE: tunnel failed to disconnect before authentication")
            return
        }

        do {
            let previousID = activeAccount?.id
            let deviceName = UIDevice.current.name
            let profile = try await authCoordinator.signInWithPKCE(
                serverURL: serverURL,
                deviceName: deviceName,
                bridge: bridge,
                confirmTunnelDisconnected: { [weak self] in
                    guard let self else { return false }
                    return await self.tunnelManager.disconnectAndWait(disableOnDemandTemporarily: true)
                }
            )
            if previousID != profile.id {
                try KeychainStore.shared.rotateAuthSessionNonce()
                try UniversalClipboardCache.shared.clear()
                SharedSnapshotStore.shared.invalidateVpnSnapshot()
                SharedSnapshotStore.shared.writeCachedFleet([])
                resetAccountScopedState(forAccountID: profile.id)
            } else {
                authEpoch &+= 1
                syncEventSessionSnapshot(accountID: profile.id, epoch: authEpoch)
                try KeychainStore.shared.rotateAuthSessionNonce()
            }
            activeAccount = profile
            accounts = KeychainStore.shared.loadAccounts()
            serverURLInput = profile.serverURL

            // Bind fresh account snapshot and persist atomically to App Group.
            snapshot.activeAccountID = profile.id
            snapshot = try SharedSnapshotStore.shared.writeVpnSnapshot(snapshot)

            await syncActiveAccountToCore()
            if !profile.isInviteOnly {
                await syncVpnTopology()
                await refreshSubscriptions()
                await refreshGameBoost()
                await refreshSharesAndInvites()
            }
            await refreshFleetAndServices()
            await refreshQuickDropConfig()
            await refreshClipboardState()
            appendLog("Signed in as \(profile.email ?? profile.label) on \(profile.serverURL)")
        } catch {
            if let authErr = error as? AuthCoordinatorError, authErr == .tunnelDisconnectFailed {
                // Rehydrate sandbox config from untouched committed Keychain if tunnel re-connected mid-flow.
                await syncActiveAccountToCore()
            }
            bannerError = error.localizedDescription
            appendLog("PKCE sign-in failed: \(error.localizedDescription)")
        }
    }

    public func switchAccount(to account: AccountProfile) async {
        do {
            let previousAccountID = activeAccount?.id
            if !tunnelManager.hasLoadedManagers || tunnelManager.lastLoadError != nil {
                _ = await tunnelManager.loadOrPrepareManager()
            }
            let wasConnected = tunnelManager.isConnected || tunnelManager.isTransitioning
            let disconnected = await tunnelManager.disconnectAndWait(disableOnDemandTemporarily: true)
            guard disconnected else {
                bannerError = L10n.shared.t(
                    "VPN 隧道未能在超时内断开，已中止账号切换。请先手动断开 VPN 后重试。",
                    "VPN tunnel did not disconnect in time; account switch aborted. Disconnect VPN and retry."
                )
                appendLog("Aborted switchAccount(\(account.label)): tunnel failed to disconnect")
                return
            }
            if let bridge = coreBridge {
                try? await bridge.clipboardClear()
            }
            try KeychainStore.shared.rotateAuthSessionNonce()
            try UniversalClipboardCache.shared.clear()
            SharedSnapshotStore.shared.invalidateVpnSnapshot()
            SharedSnapshotStore.shared.writeCachedFleet([])
            try SharedSnapshotStore.shared.clearPendingQuickDropRequests(forAccountID: previousAccountID)
            try KeychainStore.shared.setActiveAccountID(account.id)

            activeAccount = account
            serverURLInput = account.serverURL

            resetAccountScopedState(forAccountID: account.id)
            snapshot = try SharedSnapshotStore.shared.writeVpnSnapshot(snapshot)

            if let bridge = coreBridge {
                _ = try? await bridge.invokeJSONObject(method: "auth.switch_account", params: ["account_id": account.id])
            }
            await syncActiveAccountToCore()
            if account.hasUserIdentity && !account.isInviteOnly {
                await syncVpnTopology()
                await refreshSubscriptions()
                await refreshGameBoost()
                await refreshSharesAndInvites()
            }
            await refreshFleetAndServices()
            await refreshQuickDropConfig()
            await refreshClipboardState()
            await drainPendingShareQueue()
            await reconcilePendingQuickDropTransfers()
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

        // P1-06b: Disconnect VPN tunnel BEFORE redeeming invite or mutating Keychain/core credentials.
        let disconnectedBeforeInvite = await tunnelManager.disconnectAndWait(disableOnDemandTemporarily: true)
        guard disconnectedBeforeInvite else {
            bannerError = L10n.shared.t(
                "VPN 隧道未能在超时内断开，已中止加入邀请。请先手动断开 VPN 后重试。",
                "VPN tunnel did not disconnect in time; invite join aborted before modifying credentials. Disconnect VPN and retry."
            )
            appendLog("Aborted joinInvite: tunnel failed to disconnect before invite redemption")
            return
        }

        do {
            let previousID = activeAccount?.id
            let profile = try await authCoordinator.joinInvite(
                serverURL: serverURL,
                inviteCodeOrURL: inviteCode,
                deviceName: UIDevice.current.name,
                bridge: bridge,
                confirmTunnelDisconnected: { [weak self] in
                    guard let self else { return false }
                    return await self.tunnelManager.disconnectAndWait(disableOnDemandTemporarily: true)
                }
            )
            if previousID != profile.id {
                try KeychainStore.shared.rotateAuthSessionNonce()
                try UniversalClipboardCache.shared.clear()
                SharedSnapshotStore.shared.invalidateVpnSnapshot()
                SharedSnapshotStore.shared.writeCachedFleet([])
                resetAccountScopedState(forAccountID: profile.id)
            } else {
                authEpoch &+= 1
                syncEventSessionSnapshot(accountID: profile.id, epoch: authEpoch)
                try KeychainStore.shared.rotateAuthSessionNonce()
            }
            activeAccount = profile
            accounts = KeychainStore.shared.loadAccounts()
            snapshot.activeAccountID = profile.id
            snapshot = try SharedSnapshotStore.shared.writeVpnSnapshot(snapshot)
            await syncActiveAccountToCore()
            await refreshFleetAndServices()
            await refreshQuickDropConfig()
            bannerNotice = L10n.shared.t("已加入临时邀请访问", "Joined invite workspace")
        } catch {
            if let authErr = error as? AuthCoordinatorError, authErr == .tunnelDisconnectFailed {
                await syncActiveAccountToCore()
            }
            bannerError = error.localizedDescription
        }
    }

    public func leaveCurrentInvite() async {
        guard let bridge = coreBridge, let account = activeAccount, account.isInviteOnly else { return }
        let disconnected = await tunnelManager.disconnectAndWait(disableOnDemandTemporarily: true)
        guard disconnected else {
            bannerError = L10n.shared.t(
                "VPN 隧道未能在超时内断开，已中止退出邀请。请先手动断开 VPN 后重试。",
                "VPN tunnel did not disconnect in time; leaving invite aborted. Disconnect VPN and retry."
            )
            return
        }
        do {
            try await authCoordinator.leaveInvite(account: account, bridge: bridge)
            await signOutActiveAccount()
        } catch {
            bannerError = error.localizedDescription
        }
    }

    /// Codex P0-1 / P1 Logout Hygiene:
    /// Awaits actual `NEVPNStatus.disconnected` BEFORE removing credentials and wiping
    /// App Group VPN snapshot, clipboard cache, Quick Drop queue, and account staging files.
    /// Aborts fail-closed if the tunnel refuses to disconnect within timeout (P1-06) and
    /// surfaces every core / App Group / Keychain cleanup failure explicitly (P1-19b).
    public func signOutActiveAccount() async {
        let disconnected = await tunnelManager.disconnectAndWait(disableOnDemandTemporarily: true)
        guard disconnected else {
            bannerError = L10n.shared.t(
                "VPN 隧道未能在超时内断开，已中止退出登录与本地凭据清理。请先手动断开 VPN 后重试。",
                "VPN tunnel did not disconnect in time; sign-out and credential wipe aborted. Disconnect VPN and retry."
            )
            appendLog("Aborted signOutActiveAccount: tunnel failed to disconnect in time")
            return
        }

        let signedOutAccountID = activeAccount?.id
        var cleanupErrors: [String] = []

        do {
            try KeychainStore.shared.clearAuthSessionNonce()
        } catch {
            cleanupErrors.append("auth session nonce clear: \(error.localizedDescription)")
        }

        if let bridge = coreBridge {
            do {
                try await bridge.clipboardClear()
            } catch {
                cleanupErrors.append("native clipboard clear: \(error.localizedDescription)")
            }
            do {
                let signOutResp = try await bridge.invokeJSONObject(method: "auth.sign_out", params: [:])
                if let ok = signOutResp["ok"] as? Bool, !ok {
                    let msg = (signOutResp["error"] as? String)
                        ?? ((signOutResp["error"] as? [String: Any])?["message"] as? String)
                        ?? "auth.sign_out returned ok=false"
                    cleanupErrors.append("auth.sign_out: \(msg)")
                }
            } catch {
                cleanupErrors.append("auth.sign_out: \(error.localizedDescription)")
            }
        } else {
            cleanupErrors.append("core bridge unavailable; native clipboard clear and core sign-out were not executed")
        }

        do {
            try UniversalClipboardCache.shared.clear()
        } catch {
            cleanupErrors.append("shared clipboard cache clear: \(error.localizedDescription)")
        }
        do {
            try SharedSnapshotStore.shared.removePendingSharesThrowing(forAccountID: signedOutAccountID)
        } catch {
            cleanupErrors.append("pending shares wipe: \(error.localizedDescription)")
        }
        do {
            try SharedSnapshotStore.shared.clearPendingQuickDropRequests(forAccountID: signedOutAccountID)
        } catch {
            cleanupErrors.append("pending Quick Drop requests wipe: \(error.localizedDescription)")
        }
        do {
            try SharedSnapshotStore.shared.clearPendingQuickDropTransfers(forAccountID: signedOutAccountID)
        } catch {
            cleanupErrors.append("pending Quick Drop transfers wipe: \(error.localizedDescription)")
        }
        do {
            try SharedSnapshotStore.shared.invalidateVpnSnapshotThrowing()
        } catch {
            cleanupErrors.append("VPN snapshot invalidation: \(error.localizedDescription)")
        }
        do {
            try SharedSnapshotStore.shared.writeCachedFleetThrowing([])
        } catch {
            cleanupErrors.append("cached fleet wipe: \(error.localizedDescription)")
        }

        var removeSucceeded = true
        var remainingAccount: AccountProfile? = nil
        if let current = activeAccount {
            do {
                remainingAccount = try KeychainStore.shared.removeAccount(id: current.id)
                accounts = KeychainStore.shared.loadAccounts()
                activeAccount = remainingAccount
            } catch {
                // P1-19b: NEVER treat a thrown `removeAccount` as "no remaining accounts" and
                // NEVER call `wipeAllCredentials()` (which would delete unrelated accounts!).
                removeSucceeded = false
                cleanupErrors.append("Keychain removeAccount: \(error.localizedDescription)")
                accounts = KeychainStore.shared.loadAccounts()
                activeAccount = KeychainStore.shared.loadActiveAccount()
            }
        }

        if removeSucceeded {
            if let remainingAccount {
                resetAccountScopedState(forAccountID: remainingAccount.id)
                serverURLInput = remainingAccount.serverURL
                do {
                    snapshot = try SharedSnapshotStore.shared.writeVpnSnapshot(snapshot)
                } catch {
                    cleanupErrors.append("remaining account VPN snapshot write: \(error.localizedDescription)")
                }
                if let bridge = coreBridge {
                    do {
                        _ = try await bridge.invokeJSONObject(
                            method: "auth.switch_account",
                            params: ["account_id": remainingAccount.id]
                        )
                    } catch {
                        cleanupErrors.append("auth.switch_account: \(error.localizedDescription)")
                    }
                }
                await syncActiveAccountToCore()
                if remainingAccount.hasUserIdentity && !remainingAccount.isInviteOnly {
                    await syncVpnTopology()
                    await refreshSubscriptions()
                    await refreshGameBoost()
                    await refreshSharesAndInvites()
                }
                await refreshFleetAndServices()
                await refreshQuickDropConfig()
                await refreshClipboardState()
                await drainPendingShareQueue()
                await reconcilePendingQuickDropTransfers()
            } else {
                do {
                    try KeychainStore.shared.wipeAllCredentials()
                } catch {
                    cleanupErrors.append("Keychain credential wipe: \(error.localizedDescription)")
                }
                KeychainStore.shared.scrubCoreRuntimeConfig(
                    in: AppGroupConstants.coreStorageDirectory(scope: "main-app")
                )
                do {
                    try SharedSnapshotStore.shared.wipeOnLogout()
                } catch {
                    cleanupErrors.append("App Group logout wipe: \(error.localizedDescription)")
                }
                resetAccountScopedState(forAccountID: nil)
            }
        } else {
            KeychainStore.shared.scrubCoreRuntimeConfig(
                in: AppGroupConstants.coreStorageDirectory(scope: "main-app")
            )
            resetAccountScopedState(forAccountID: activeAccount?.id)
        }

        if !cleanupErrors.isEmpty {
            bannerNotice = nil
            bannerError = cleanupErrors.joined(separator: "; ")
            appendLog("Sign-out completed with errors: \(cleanupErrors.joined(separator: "; "))")
        } else {
            bannerError = nil
            appendLog("Signed out cleanly — Keychain, App Group snapshot & cached clipboard wiped")
        }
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
        let previousDiskSnapshot = SharedSnapshotStore.shared.readVpnSnapshot()
        do {
            snapshot.activeAccountID = activeAccount?.id
            let persisted = try SharedSnapshotStore.shared.writeVpnSnapshot(snapshot)
            if let bridge = coreBridge {
                _ = try? await bridge.invoke(method: "vpn.update_config", params: persisted.vpnConfig)
            }
            do {
                try await tunnelManager.notifySnapshotReload()
                snapshot = persisted
            } catch let reloadError {
                if let previousDiskSnapshot,
                   previousDiskSnapshot.belongsStrictly(toAccountID: activeAccount?.id) {
                    do {
                        snapshot = try SharedSnapshotStore.shared.writeVpnSnapshot(previousDiskSnapshot)
                    } catch let rollbackError {
                        let combined = "\(reloadError.localizedDescription); failed to roll back persisted VPN snapshot: \(rollbackError.localizedDescription)"
                        bannerError = combined
                        appendLog("persistSnapshotAndNotifyTunnel rollback failed: \(combined)")
                        return
                    }
                }
                throw reloadError
            }
        } catch {
            bannerError = error.localizedDescription
        }
    }

    /// Harvests the compiled VPN profile JSON persisted by `mobile-core` after a subscription
    /// mutation, writes an atomic App Group VPN snapshot, and reloads `MeshHarborTunnel` with
    /// explicit error propagation (never silently publishing `nil` or swallowing reload errors).
    private func publishCoreSubscriptionSnapshotAndReloadTunnel(view: VpnSubscriptionsView) async throws {
        let storageDir = AppGroupConstants.coreStorageDirectory(scope: "main-app")
        let coreVpn = try KeychainStore.shared.readCoreRuntimeVpnConfigThrowing(from: storageDir)
        let activeSubID = view.activeSubscriptionID?.trimmingCharacters(in: .whitespacesAndNewlines)
            ?? VpnAutoProfileSummary.canonicalSelectionID
        let isCustomActive = !activeSubID.isEmpty && activeSubID != VpnAutoProfileSummary.canonicalSelectionID
        let compiledTrimmed = coreVpn.compiledProfileJSON?.trimmingCharacters(in: .whitespacesAndNewlines) ?? ""
        if isCustomActive && compiledTrimmed.isEmpty {
            throw MobileCoreError.rpcFailed(
                method: "vpn.subscriptions",
                message: "Compiled runtime profile is missing for active custom subscription '\(activeSubID)'"
            )
        }

        var nextSnapshot = snapshot
        let previousSnapshot = snapshot
        nextSnapshot.activeAccountID = activeAccount?.id
        nextSnapshot.vpnConfig.compiledProfileJSON = compiledTrimmed.isEmpty ? nil : coreVpn.compiledProfileJSON

        if let bridge = coreBridge, !compiledTrimmed.isEmpty {
            if let fetchedGroups = try? await bridge.invokeDecodedList(
                method: "vpn.list_proxies",
                collectionKeys: ["groups", "policy_groups", "proxies"],
                as: ProxyGroupItem.self
            ), !fetchedGroups.isEmpty {
                let existingMesh = nextSnapshot.proxyGroups.filter { $0.type == "mesh-exit" }
                nextSnapshot.proxyGroups = existingMesh + fetchedGroups
                if nextSnapshot.vpnConfig.activeOutbound == nil,
                   let firstGroup = fetchedGroups.first {
                    nextSnapshot.vpnConfig.activeGroup = firstGroup.name
                    nextSnapshot.vpnConfig.activeOutbound = firstGroup.selected ?? firstGroup.members.first?.name
                }
            }
        } else if !isCustomActive {
            nextSnapshot.proxyGroups.removeAll { $0.type != "mesh-exit" }
        }

        let persisted = try SharedSnapshotStore.shared.writeVpnSnapshot(nextSnapshot)
        do {
            try await tunnelManager.notifySnapshotReload()
        } catch let reloadError {
            // P1-09a: Roll back on-disk snapshot if the live tunnel rejected reload so disk matches
            // running state, and explicitly surface any rollback persistence failure instead of ignoring it.
            do {
                _ = try SharedSnapshotStore.shared.writeVpnSnapshot(previousSnapshot)
            } catch let rollbackError {
                let combined = "\(reloadError.localizedDescription); failed to roll back persisted VPN snapshot: \(rollbackError.localizedDescription)"
                appendLog("publishCoreSubscriptionSnapshotAndReloadTunnel rollback failed: \(combined)")
                throw MobileCoreError.rpcFailed(method: "tunnel.reloadSnapshot", message: combined)
            }
            throw reloadError
        }
        snapshot = persisted
        if !isCustomActive && compiledTrimmed.isEmpty {
            await syncVpnTopology()
        }
        appendLog("Published subscription VPN snapshot rev=\(snapshot.revision) (active=\(activeSubID))")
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
        guard let targetAccountID = activeAccount?.id, !targetAccountID.isEmpty else {
            pendingShares = []
            return
        }
        let expectedEpoch = authEpoch
        let queued = SharedSnapshotStore.shared.readPendingShares(forAccountID: targetAccountID)
        pendingShares = queued
        guard !queued.isEmpty, let bridge = coreBridge else { return }

        let staging = SharedSnapshotStore.shared.shareStagingDirectory()
        for item in queued {
            guard activeAccount?.id == targetAccountID, authEpoch == expectedEpoch else { break }
            // Strictly SFTP-only queue: NEVER route Quick Drop transfers through SFTP (P1-15).
            guard item.transportKind.lowercased() == "sftp" else { continue }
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
        pendingShares = SharedSnapshotStore.shared.readPendingShares(forAccountID: activeAccount?.id)
    }

    /// Reconciles durable outgoing Quick Drop transfers persisted by `MeshHarborShare` without
    /// EVER uploading them via SFTP; deletes durable staging dirs ONLY once transfers become terminal.
    public func reconcilePendingQuickDropTransfers() async {
        guard let targetAccountID = activeAccount?.id,
              !targetAccountID.isEmpty,
              let bridge = coreBridge else {
            return
        }
        let expectedEpoch = authEpoch
        let pending = SharedSnapshotStore.shared.readPendingQuickDropTransfers(forAccountID: targetAccountID)
        guard !pending.isEmpty else { return }

        let terminalStates: Set<String> = ["completed", "rejected", "cancelled", "failed"]
        for transfer in pending {
            guard activeAccount?.id == targetAccountID, authEpoch == expectedEpoch else { break }
            if let status = try? await bridge.quickDropStatus(transferID: transfer.transferID) {
                guard activeAccount?.id == targetAccountID, authEpoch == expectedEpoch else { break }
                let st = status.status.lowercased()
                if terminalStates.contains(st) {
                    try? SharedSnapshotStore.shared.removePendingQuickDropTransfer(
                        transferID: transfer.transferID,
                        deleteStagingDir: true
                    )
                    appendLog("Cleaned up terminal Quick Drop transfer \(transfer.transferID.prefix(8)) (\(st))")
                }
            }
        }
    }

    /// Retains a nonterminal `QuickDropSheet` staging directory after sheet dismissal and polls
    /// until terminal state before deleting the directory (P1-15).
    public func trackBackgroundQuickDropStaging(transferID: String, stagingDir: URL) {
        let tid = transferID.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !tid.isEmpty else {
            try? FileManager.default.removeItem(at: stagingDir)
            return
        }
        backgroundQuickDropStagingDirs[tid] = stagingDir
        guard backgroundQuickDropPollTasks[tid] == nil else { return }

        let expectedAccountID = activeAccount?.id
        let expectedEpoch = authEpoch
        let terminalStates: Set<String> = ["completed", "rejected", "cancelled", "failed"]
        backgroundQuickDropPollTasks[tid] = Task { @MainActor [weak self] in
            defer { self?.backgroundQuickDropPollTasks.removeValue(forKey: tid) }
            while !Task.isCancelled {
                try? await Task.sleep(for: .seconds(2))
                guard let self, !Task.isCancelled else { return }
                guard self.activeAccount?.id == expectedAccountID, self.authEpoch == expectedEpoch else {
                    if let dir = self.backgroundQuickDropStagingDirs.removeValue(forKey: tid) {
                        try? FileManager.default.removeItem(at: dir)
                    }
                    return
                }
                if let status = try? await self.fetchQuickDropStatus(transferID: tid) {
                    if terminalStates.contains(status.status.lowercased()) {
                        if let dir = self.backgroundQuickDropStagingDirs.removeValue(forKey: tid) {
                            try? FileManager.default.removeItem(at: dir)
                        }
                        return
                    }
                }
            }
        }
    }

    // MARK: - Core Events & Broadcast Polling

    private func handleCoreEvent(
        _ eventJSON: String,
        capturedAccountID: String?,
        capturedEpoch: UInt64
    ) {
        appendLog("Event: \(eventJSON.prefix(180))")
        guard let data = eventJSON.data(using: .utf8),
              let obj = try? JSONSerialization.jsonObject(with: data) as? [String: Any] else {
            return
        }
        guard capturedEpoch == authEpoch,
              let currentAccountID = activeAccount?.id,
              !currentAccountID.isEmpty,
              capturedAccountID == currentAccountID,
              KeychainStore.shared.activeAccountID() == currentAccountID else {
            appendLog("Dropped delayed core event from superseded account session")
            return
        }
        if let payloadAccountID = (obj["account_id"] as? String)?.trimmingCharacters(in: .whitespacesAndNewlines),
           !payloadAccountID.isEmpty,
           payloadAccountID != currentAccountID {
            appendLog("Dropped core event targeting foreign account")
            return
        }

        let eventType = (obj["t"] as? String)
            ?? (obj["type"] as? String)
            ?? (obj["event"] as? String)
            ?? ""

        if eventType == "vpn.topology" {
            Task { [weak self] in
                await self?.syncVpnTopology()
            }
        } else if eventType == "clipboard_synced" || eventType == "clipboard.synced" {
            if let cached = UniversalClipboardCache.shared.ingestSyncedEventObject(obj, accountID: currentAccountID) {
                guard activeAccount?.id == currentAccountID, authEpoch == capturedEpoch else { return }
                latestClipboardItem = cached
                if isAppForegroundActive {
                    applyCachedClipboardToPasteboardIfNeeded()
                }
            }
        } else if eventType == "quickdrop_request" || eventType == "quickdrop.request"
                    || eventType == "quickdrop_status" || eventType == "quickdrop.status" {
            Task { [weak self] in
                await self?.refreshQuickDropConfig()
            }
        }
    }

    // MARK: - MeshHarbor 8.0.0: 1-Account-1-Sub & Independent Game Boost

    private func subscriptionOperationError(
        in view: VpnSubscriptionsView,
        targetProfileID: String? = nil
    ) -> String? {
        if let syncErr = view.lastSyncError?.trimmingCharacters(in: .whitespacesAndNewlines),
           !syncErr.isEmpty {
            return syncErr
        }
        var candidateIDs: [String] = []
        if let target = targetProfileID?.trimmingCharacters(in: .whitespacesAndNewlines),
           !target.isEmpty,
           target != VpnAutoProfileSummary.canonicalSelectionID {
            candidateIDs.append(target)
        }
        if let active = view.activeSubscriptionID?.trimmingCharacters(in: .whitespacesAndNewlines),
           !active.isEmpty,
           active != VpnAutoProfileSummary.canonicalSelectionID,
           !candidateIDs.contains(active) {
            candidateIDs.append(active)
        }
        for candidateID in candidateIDs {
            if let rec = view.customSubscriptions.first(where: { $0.id == candidateID }),
               let recErr = rec.lastError?.trimmingCharacters(in: .whitespacesAndNewlines),
               !recErr.isEmpty {
                return recErr
            }
        }
        return nil
    }

    public func refreshSubscriptions() async {
        guard let bridge = coreBridge else { return }
        isSyncingSubscriptions = true
        defer { isSyncingSubscriptions = false }
        do {
            let view = try await bridge.vpnSubscriptionsList()
            subscriptionsView = view
        } catch {
            appendLog("vpn.subscriptions_list warning: \(error.localizedDescription)")
        }
    }

    public func syncSubscriptionProfile(profileID: String? = nil) async {
        guard let bridge = coreBridge else { return }
        isSyncingSubscriptions = true
        defer { isSyncingSubscriptions = false }
        do {
            let view = try await bridge.vpnSubscriptionsSync(profileID: profileID)
            subscriptionsView = view
            if let syncErr = subscriptionOperationError(in: view, targetProfileID: profileID ?? view.activeSubscriptionID) {
                bannerError = syncErr
                appendLog("vpn.subscriptions_sync reported error: \(syncErr)")
                return
            }
            try await publishCoreSubscriptionSnapshotAndReloadTunnel(view: view)
            bannerError = nil
            bannerNotice = L10n.shared.t("订阅已同步", "Subscription synced")
        } catch {
            bannerError = error.localizedDescription
        }
    }

    public func selectSubscriptionProfile(profileID: String) async {
        guard let bridge = coreBridge else { return }
        isSyncingSubscriptions = true
        defer { isSyncingSubscriptions = false }
        do {
            var view = try await bridge.vpnSubscriptionsSelect(profileID: profileID)
            subscriptionsView = view
            if let selectErr = subscriptionOperationError(in: view, targetProfileID: profileID) {
                bannerError = selectErr
                appendLog("vpn.subscriptions_select reported error: \(selectErr)")
                return
            }
            // If selecting a custom subscription that has not been compiled yet, sync & compile it now.
            if profileID != VpnAutoProfileSummary.canonicalSelectionID,
               let chosen = view.customSubscriptions.first(where: { $0.id == profileID }),
               chosen.nodeCount == 0 {
                view = try await bridge.vpnSubscriptionsSync(profileID: profileID)
                subscriptionsView = view
                if let syncErr = subscriptionOperationError(in: view, targetProfileID: profileID) {
                    bannerError = syncErr
                    appendLog("vpn.subscriptions_sync after select reported error: \(syncErr)")
                    return
                }
            }
            try await publishCoreSubscriptionSnapshotAndReloadTunnel(view: view)
            bannerError = nil
            bannerNotice = L10n.shared.t("已切换活动订阅", "Active subscription switched")
        } catch {
            bannerError = error.localizedDescription
        }
    }

    public func upsertCustomSubscription(
        id: String? = nil,
        name: String,
        url: String,
        enabled: Bool = true,
        updateIntervalHours: UInt32 = 24
    ) async throws {
        guard let bridge = coreBridge else {
            throw MobileCoreError.handleClosed
        }
        var view = try await bridge.vpnSubscriptionsUpsert(
            id: id,
            name: name,
            url: url,
            enabled: enabled,
            updateIntervalHours: updateIntervalHours
        )
        subscriptionsView = view
        let resolvedTargetID = id ?? view.customSubscriptions.first(where: { $0.url == url && $0.name == name })?.id
        if let upsertErr = subscriptionOperationError(in: view, targetProfileID: resolvedTargetID) {
            bannerError = upsertErr
            throw MobileCoreError.rpcFailed(method: "vpn.subscriptions_upsert", message: upsertErr)
        }
        // If the upserted subscription is active (or newly added), compile its feed so the tunnel
        // receives an up-to-date compiled profile snapshot immediately.
        let targetSyncID: String? = {
            if let activeID = view.activeSubscriptionID,
               activeID != VpnAutoProfileSummary.canonicalSelectionID,
               (id == nil || id == activeID) {
                return activeID
            }
            if let matched = view.customSubscriptions.first(where: { $0.url == url && $0.name == name }),
               matched.enabled {
                return matched.id
            }
            return nil
        }()
        if enabled, let syncID = targetSyncID {
            view = try await bridge.vpnSubscriptionsSync(profileID: syncID)
            subscriptionsView = view
            if let syncErr = subscriptionOperationError(in: view, targetProfileID: syncID) {
                bannerError = syncErr
                throw MobileCoreError.rpcFailed(method: "vpn.subscriptions_sync", message: syncErr)
            }
        }
        try await publishCoreSubscriptionSnapshotAndReloadTunnel(view: view)
        bannerError = nil
        bannerNotice = L10n.shared.t("已保存自定义订阅", "Custom subscription saved")
    }

    public func removeCustomSubscription(profileID: String) async {
        guard let bridge = coreBridge else { return }
        do {
            let view = try await bridge.vpnSubscriptionsRemove(profileID: profileID)
            subscriptionsView = view
            if let removeErr = subscriptionOperationError(in: view, targetProfileID: profileID) {
                bannerError = removeErr
                appendLog("vpn.subscriptions_remove reported error: \(removeErr)")
                return
            }
            if view.customSubscriptions.contains(where: { $0.id == profileID }) {
                let msg = L10n.shared.t("自定义订阅删除未生效", "Custom subscription removal did not take effect")
                bannerError = msg
                appendLog("vpn.subscriptions_remove did not remove profile \(profileID)")
                return
            }
            try await publishCoreSubscriptionSnapshotAndReloadTunnel(view: view)
            bannerError = nil
            bannerNotice = L10n.shared.t("已删除自定义订阅", "Custom subscription removed")
        } catch {
            bannerError = error.localizedDescription
        }
    }

    public func refreshGameBoost() async {
        guard let bridge = coreBridge else { return }
        do {
            gameBoostConfig = try await bridge.vpnGameBoostGet()
        } catch {
            appendLog("vpn.game_boost_get warning: \(error.localizedDescription)")
        }
    }

    @discardableResult
    public func saveGameBoost(_ config: VpnGameBoostConfig) async -> String? {
        guard let bridge = coreBridge else {
            let msg = MobileCoreError.handleClosed.localizedDescription
            bannerError = msg
            return msg
        }
        isSavingGameBoost = true
        defer { isSavingGameBoost = false }
        do {
            gameBoostConfig = try await bridge.vpnGameBoostSet(config)
            bannerError = nil
            bannerNotice = gameBoostConfig.enabled
                ? L10n.shared.t("游戏加速已更新", "Game Boost updated")
                : L10n.shared.t("已关闭游戏加速", "Game Boost disabled")
            return nil
        } catch {
            let msg = error.localizedDescription
            bannerError = msg
            return msg
        }
    }

    // MARK: - MeshHarbor 8.0.0: Standalone Sharing & Invitations

    public func refreshSharesAndInvites() async {
        guard let bridge = coreBridge,
              let account = activeAccount,
              account.hasUserIdentity,
              !account.isInviteOnly else {
            return
        }
        let expectedAccountID = account.id
        let expectedEpoch = authEpoch
        isLoadingShares = true
        defer { isLoadingShares = false }
        let tenantID = account.tenantID

        if let shares = try? await bridge.sharesList(tenantID: tenantID) {
            guard activeAccount?.id == expectedAccountID, authEpoch == expectedEpoch else { return }
            sharedWithMe = shares.sharedWithMe
            sharedByMe = shares.sharedByMe
        }
        if let invitesResp = try? await bridge.sharesInvitesList(tenantID: tenantID) {
            guard activeAccount?.id == expectedAccountID, authEpoch == expectedEpoch else { return }
            temporaryInvites = invitesResp.invites
        }
    }

    public func createDeviceShare(
        agentID: String,
        targetEmail: String,
        permissions: SharePermissionSet,
        sshAccount: String? = nil,
        expiresAtMs: UInt64? = nil
    ) async throws {
        guard let bridge = coreBridge else { throw MobileCoreError.handleClosed }
        let created = try await bridge.sharesCreate(
            tenantID: activeAccount?.tenantID,
            agentID: agentID,
            targetEmail: targetEmail,
            permissions: permissions,
            sshAccount: sshAccount,
            expiresAtMs: expiresAtMs
        )
        sharedByMe.insert(created, at: 0)
        bannerNotice = L10n.shared.t("设备已共享给 \(targetEmail)", "Device shared with \(targetEmail)")
        await refreshSharesAndInvites()
    }

    public func revokeDeviceShare(shareID: String) async {
        guard let bridge = coreBridge else { return }
        do {
            try await bridge.sharesRevoke(tenantID: activeAccount?.tenantID, shareID: shareID)
            sharedByMe.removeAll { $0.id == shareID }
            sharedWithMe.removeAll { $0.id == shareID }
            bannerNotice = L10n.shared.t("已撤销设备共享", "Device share revoked")
        } catch {
            bannerError = error.localizedDescription
        }
    }

    @discardableResult
    public func createTemporaryInvite(
        agentID: String,
        permissions: SharePermissionSet,
        expiresInSecs: UInt64
    ) async throws -> TemporaryInviteRecord {
        guard let bridge = coreBridge else { throw MobileCoreError.handleClosed }
        let deviceName = devices.first(where: { $0.id == agentID })?.name
        var invite = try await bridge.sharesInvitesCreate(
            tenantID: activeAccount?.tenantID,
            agentID: agentID,
            label: deviceName,
            permissions: permissions,
            expiresInSecs: expiresInSecs
        )
        if invite.agentID == nil || invite.agentID?.isEmpty == true {
            invite.agentID = agentID
        }
        if invite.agentName == nil || invite.agentName?.isEmpty == true {
            invite.agentName = deviceName ?? agentID
        }
        if !invite.permissions.hasAnyInvitePermission {
            invite.permissions = permissions
        }
        temporaryInvites.insert(invite, at: 0)
        bannerNotice = L10n.shared.t("已创建临时邀请", "Temporary invite created")
        return invite
    }

    public func revokeTemporaryInvite(inviteID: String) async {
        guard let bridge = coreBridge else { return }
        do {
            try await bridge.sharesInvitesRevoke(tenantID: activeAccount?.tenantID, inviteID: inviteID)
            temporaryInvites.removeAll { $0.inviteID == inviteID }
            bannerNotice = L10n.shared.t("已撤销临时邀请", "Temporary invite revoked")
        } catch {
            bannerError = error.localizedDescription
        }
    }

    // MARK: - MeshHarbor 8.0.0: Quick Drop

    public func refreshQuickDropConfig() async {
        let expectedAccountID = activeAccount?.id
        let expectedEpoch = authEpoch
        guard let expectedAccountID, !expectedAccountID.isEmpty else {
            quickDropConfig = QuickDropConfig()
            return
        }
        var nextConfig: QuickDropConfig
        if let bridge = coreBridge,
           let cfg = try? await bridge.quickDropConfigGet() {
            guard activeAccount?.id == expectedAccountID, authEpoch == expectedEpoch else { return }
            nextConfig = cfg
        } else {
            // Re-verify epoch + account on the error/fallback path too so a failed stale refresh
            // NEVER republishes a previous account's config or pending requests (P1-16).
            guard activeAccount?.id == expectedAccountID, authEpoch == expectedEpoch else { return }
            nextConfig = quickDropConfig
        }
        guard activeAccount?.id == expectedAccountID, authEpoch == expectedEpoch else { return }
        nextConfig.pendingRequests = mergeSharedQuickDropRequests(
            into: nextConfig.pendingRequests,
            accountID: expectedAccountID
        )
        quickDropConfig = nextConfig
    }

    public func sendQuickDropText(to device: FleetDevice, text: String) async throws -> QuickDropTransferResult {
        guard let bridge = coreBridge else { throw MobileCoreError.handleClosed }
        let res = try await bridge.quickDropSendText(targetDeviceID: device.id, text: text)
        let st = res.status.lowercased()
        if !res.ok || st == "failed" || st == "rejected" || st == "cancelled" {
            let msg = res.error ?? L10n.shared.t("快传失败（状态：\(res.status)）", "Quick Drop failed (\(res.status))")
            throw MobileCoreError.rpcFailed(method: "quickdrop.send", message: msg)
        }
        if st == "completed" {
            bannerNotice = L10n.shared.t("已通过快传发送到 \(device.name)", "Sent via Quick Drop to \(device.name)")
        } else if st == "awaiting_accept" {
            bannerNotice = L10n.shared.t("等待 \(device.name) 确认接收…", "Waiting for \(device.name) to accept…")
        } else {
            bannerNotice = L10n.shared.t("快传正在发送到 \(device.name)…", "Quick Drop sending to \(device.name)…")
        }
        return res
    }

    public func sendQuickDropFile(
        to device: FleetDevice,
        localURL: URL,
        filename: String
    ) async throws -> QuickDropTransferResult {
        guard let bridge = coreBridge else { throw MobileCoreError.handleClosed }
        let attrs = try? FileManager.default.attributesOfItem(atPath: localURL.path)
        let sizeBytes = (attrs?[.size] as? NSNumber)?.uint64Value
        var inlineB64: String? = nil
        var shaHex: String? = nil
        if let size = sizeBytes, size <= UInt64(AppGroupConstants.quickDropInlineMaxBytes),
           let data = try? Data(contentsOf: localURL),
           Int64(data.count) <= AppGroupConstants.quickDropInlineMaxBytes {
            shaHex = UniversalClipboardCache.sha256Hex(of: data)
            inlineB64 = data.base64EncodedString()
        }
        let res = try await bridge.quickDropSendFile(
            targetDeviceID: device.id,
            filePath: localURL.path,
            filename: filename,
            inlineContentB64: inlineB64,
            sha256: shaHex,
            sizeBytes: sizeBytes
        )
        let st = res.status.lowercased()
        if !res.ok || st == "failed" || st == "rejected" || st == "cancelled" {
            let msg = res.error ?? L10n.shared.t("快传失败（状态：\(res.status)）", "Quick Drop failed (\(res.status))")
            throw MobileCoreError.rpcFailed(method: "quickdrop.send", message: msg)
        }
        if st == "completed" {
            bannerNotice = L10n.shared.t("已通过快传发送到 \(device.name)：\(filename)", "Sent via Quick Drop to \(device.name): \(filename)")
        } else if st == "awaiting_accept" {
            bannerNotice = L10n.shared.t("等待 \(device.name) 确认接收：\(filename)", "Waiting for \(device.name) to accept: \(filename)")
        } else {
            bannerNotice = L10n.shared.t("快传正在传输：\(filename)", "Quick Drop sending: \(filename)")
        }
        return res
    }

    public func fetchQuickDropStatus(transferID: String) async throws -> QuickDropTransferResult {
        guard let bridge = coreBridge else { throw MobileCoreError.handleClosed }
        return try await bridge.quickDropStatus(transferID: transferID)
    }

    public func respondQuickDrop(
        transferID: String,
        accept: Bool,
        targetDeviceID: String? = nil,
        kind: String? = nil
    ) async {
        guard let expectedAccountID = activeAccount?.id, !expectedAccountID.isEmpty else { return }
        let expectedEpoch = authEpoch
        do {
            let result: QuickDropTransferResult
            if tunnelManager.isConnected {
                // Tunnel holds the active `role=agent` WS & buffered incoming Quick Drop offer —
                // forward accept/reject over `.respondQuickDrop` IPC and verify materialization (P1-14).
                result = try await tunnelManager.respondQuickDropLive(
                    transferID: transferID,
                    accept: accept,
                    accountID: expectedAccountID,
                    targetDeviceID: targetDeviceID,
                    kind: kind
                )
            } else {
                guard let bridge = coreBridge else {
                    throw MobileCoreError.handleClosed
                }
                // P1-14b: Validate offer tracking and account ownership for BOTH accept AND reject
                // before forwarding to core.
                let coreCfg = try await bridge.quickDropConfigGet()
                guard activeAccount?.id == expectedAccountID, authEpoch == expectedEpoch else { return }
                guard let trackedOffer = coreCfg.pendingRequests.first(where: { $0.transferID == transferID }) else {
                    throw MobileCoreError.rpcFailed(
                        method: "quickdrop.respond",
                        message: accept
                            ? L10n.shared.t(
                                "该快传请求由 VPN 隧道接收缓存，当前隧道未连接，无法完成接收。请重新连接 VPN 或让对方重发。",
                                "This Quick Drop offer was buffered by the VPN tunnel and is unavailable while disconnected. Reconnect VPN or ask the sender to resend."
                            )
                            : L10n.shared.t(
                                "该快传请求未在当前引擎中跟踪（可能由 VPN 隧道缓存），当前无法执行拒绝操作。请重新连接 VPN 后重试。",
                                "This Quick Drop offer is not tracked by the app engine (it may belong to the disconnected VPN tunnel). Reconnect VPN to respond."
                            )
                    )
                }
                if let offerAcc = trackedOffer.accountID?.trimmingCharacters(in: .whitespacesAndNewlines),
                   !offerAcc.isEmpty,
                   offerAcc != expectedAccountID {
                    throw MobileCoreError.rpcFailed(
                        method: "quickdrop.respond",
                        message: "Quick Drop offer belongs to a different account"
                    )
                }
                result = try await bridge.quickDropRespond(
                    transferID: transferID,
                    accept: accept,
                    targetDeviceID: targetDeviceID,
                    kind: kind
                )
                let st = result.status.lowercased()
                if !result.ok || st == "failed" || (result.error?.isEmpty == false) {
                    throw MobileCoreError.rpcFailed(
                        method: "quickdrop.respond",
                        message: result.error ?? "Quick Drop respond failed (status=\(result.status))"
                    )
                }
                if accept {
                    if st == "completed" {
                        let hasSavedFile = !(result.savedPath?.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty ?? true)
                        let hasText = result.text != nil
                        guard hasSavedFile || hasText else {
                            throw MobileCoreError.rpcFailed(
                                method: "quickdrop.respond",
                                message: "Quick Drop completed without materialized payload"
                            )
                        }
                        try SharedSnapshotStore.shared.removePendingQuickDropRequest(transferID: transferID)
                    } else if st != "sending" {
                        throw MobileCoreError.rpcFailed(
                            method: "quickdrop.respond",
                            message: "Unexpected Quick Drop accept status '\(result.status)'"
                        )
                    }
                } else {
                    try SharedSnapshotStore.shared.removePendingQuickDropRequest(transferID: transferID)
                }
            }

            guard activeAccount?.id == expectedAccountID, authEpoch == expectedEpoch else { return }
            let st = result.status.lowercased()
            if !accept {
                quickDropConfig.pendingRequests.removeAll { $0.transferID == transferID }
                bannerError = nil
                bannerNotice = L10n.shared.t("已拒绝快传请求", "Quick Drop declined")
            } else if st == "completed" {
                quickDropConfig.pendingRequests.removeAll { $0.transferID == transferID }
                bannerError = nil
                bannerNotice = L10n.shared.t("已接收快传内容", "Quick Drop received")
            } else if st == "sending" {
                if let idx = quickDropConfig.pendingRequests.firstIndex(where: { $0.transferID == transferID }) {
                    quickDropConfig.pendingRequests[idx].status = "sending"
                }
                bannerError = nil
                bannerNotice = L10n.shared.t("正在接收快传数据…", "Receiving Quick Drop…")
            }
        } catch {
            if activeAccount?.id == expectedAccountID, authEpoch == expectedEpoch {
                bannerError = error.localizedDescription
            }
        }
    }

    @discardableResult
    public func cancelQuickDrop(
        transferID: String,
        targetDeviceID: String? = nil,
        kind: String? = nil
    ) async throws -> QuickDropTransferResult {
        guard let bridge = coreBridge else { throw MobileCoreError.handleClosed }
        let cancelResp = try await bridge.quickDropCancel(
            transferID: transferID,
            targetDeviceID: targetDeviceID,
            kind: kind
        )
        if !cancelResp.ok {
            let msg = cancelResp.error ?? "Quick Drop cancel rejected"
            throw MobileCoreError.rpcFailed(method: "quickdrop.cancel", message: msg)
        }
        // Reconcile authoritative transfer status from `quickdrop.status` rather than assuming "cancelled".
        if let reconciled = try? await bridge.quickDropStatus(transferID: transferID) {
            return reconciled
        }
        return cancelResp
    }

    // MARK: - MeshHarbor 8.0.0: Universal Encrypted Clipboard (Apple-Compliant K-07)

    public func refreshClipboardState() async {
        guard let bridge = coreBridge,
              let expectedAccountID = activeAccount?.id,
              !expectedAccountID.isEmpty else {
            return
        }
        let expectedEpoch = authEpoch

        if let cfg = try? await bridge.clipboardConfigGet() {
            guard activeAccount?.id == expectedAccountID, authEpoch == expectedEpoch else { return }
            clipboardConfig = cfg
            UniversalClipboardCache.shared.isEnabled = cfg.enabled
        }
        if let hist = try? await bridge.clipboardHistory(limit: 20) {
            guard activeAccount?.id == expectedAccountID, authEpoch == expectedEpoch else { return }
            clipboardHistory = hist.items
        }
        if UniversalClipboardCache.shared.isEnabled {
            await reconcileLatestClipboardFromCore()
        }
        guard activeAccount?.id == expectedAccountID, authEpoch == expectedEpoch else { return }
        latestClipboardItem = UniversalClipboardCache.shared.readLatest(forAccountID: expectedAccountID)
    }

    public func setUniversalClipboardEnabled(_ enabled: Bool) async {
        clipboardConfig.enabled = enabled
        UniversalClipboardCache.shared.isEnabled = enabled
        await tunnelManager.syncClipboardConfig(enabled: enabled)
        if let bridge = coreBridge {
            do {
                clipboardConfig = try await bridge.clipboardConfigSet(
                    enabled: enabled,
                    skipConcealed: clipboardConfig.skipConcealed
                )
            } catch {
                appendLog("clipboard.config_set warning: \(error.localizedDescription)")
            }
        }
        if enabled {
            applyCachedClipboardToPasteboardIfNeeded()
        }
        bannerNotice = enabled
            ? L10n.shared.t("通用剪贴板已开启", "Universal Clipboard enabled")
            : L10n.shared.t("通用剪贴板已关闭", "Universal Clipboard paused")
    }

    /// Reconciles latest remote clipboard item via `clipboard.pull_latest` into App Group hot cache
    /// and applies it zero-prompt to `UIPasteboard.general` ONLY when foregrounded and still authenticated
    /// to the same account & auth epoch.
    public func reconcileLatestClipboardFromCore() async {
        guard let bridge = coreBridge,
              UniversalClipboardCache.shared.isEnabled,
              let expectedAccountID = activeAccount?.id,
              !expectedAccountID.isEmpty else {
            return
        }
        let expectedEpoch = authEpoch

        guard let pulled = try? await bridge.clipboardPullLatest(),
              let item = pulled.item else {
            return
        }
        guard activeAccount?.id == expectedAccountID,
              authEpoch == expectedEpoch,
              UniversalClipboardCache.shared.isEnabled else {
            return
        }
        if let cached = try? UniversalClipboardCache.shared.writeLatest(item.toCacheItem(accountID: expectedAccountID)) {
            guard activeAccount?.id == expectedAccountID, authEpoch == expectedEpoch else { return }
            latestClipboardItem = cached
            if isAppForegroundActive {
                applyCachedClipboardToPasteboardIfNeeded()
            }
        }
    }

    /// PC -> iPhone zero-prompt apply:
    /// Independently verifies foreground active state (`UIApplication.shared.applicationState == .active`)
    /// AND matching authenticated `accountID` right BEFORE writing `UIPasteboard.general` or updating digest!
    @discardableResult
    public func applyCachedClipboardToPasteboardIfNeeded(force: Bool = false) -> Bool {
        guard UniversalClipboardCache.shared.isEnabled else { return false }
        guard isAppForegroundActive else { return false }
        guard let currentAccountID = activeAccount?.id, !currentAccountID.isEmpty else { return false }
        let currentEpoch = authEpoch

        guard let cached = UniversalClipboardCache.shared.readLatest(forAccountID: currentAccountID) else { return false }
        latestClipboardItem = cached

        let sha = cached.sha256.lowercased()
        if !force {
            if sha == UniversalClipboardCache.shared.lastAppliedDigest
                || sha == UniversalClipboardCache.shared.lastPushedDigest {
                return false
            }
        }

        let options: [UIPasteboard.OptionsKey: Any] = [
            .localOnly: true,
            .expirationDate: Date().addingTimeInterval(AppGroupConstants.universalClipboardPasteboardExpirySeconds)
        ]

        guard isAppForegroundActive, activeAccount?.id == currentAccountID, authEpoch == currentEpoch else {
            return false
        }

        if cached.contentType == "image/png",
           let b64 = cached.inlineB64,
           let pngData = Data(base64Encoded: b64),
           !pngData.isEmpty,
           pngData.count <= AppGroupConstants.universalClipboardMaxBytes {
            UIPasteboard.general.setItems([[UTType.png.identifier: pngData]], options: options)
        } else if let text = cached.text,
                  !text.isEmpty,
                  text.utf8.count <= AppGroupConstants.universalClipboardMaxBytes {
            UIPasteboard.general.setItems([[UTType.utf8PlainText.identifier: text]], options: options)
        } else {
            return false
        }

        UniversalClipboardCache.shared.lastAppliedDigest = sha
        let source = cached.sourceDeviceName.isEmpty
            ? L10n.shared.t("其他设备", "remote peer")
            : cached.sourceDeviceName
        lastClipboardSyncNote = L10n.shared.t("已同步来自 \(source) 的剪贴板", "Applied clipboard from \(source)")
        appendLog("Applied App Group clipboard item sha=\(sha.prefix(8)) from \(source) (zero-prompt)")
        return true
    }

    /// iPhone -> PC push invoked by SwiftUI's official zero-prompt `PasteButton(payloadType: String.self)`.
    public func pushClipboardText(_ text: String) async {
        let trimmed = text
        guard !trimmed.isEmpty else { return }
        let rawBytes = Data(trimmed.utf8)
        guard rawBytes.count <= AppGroupConstants.universalClipboardMaxBytes else {
            bannerError = L10n.shared.t("剪贴板内容超过 5 MiB 上限", "Clipboard item exceeds 5 MiB limit")
            return
        }
        guard let bridge = coreBridge,
              let expectedAccountID = activeAccount?.id,
              !expectedAccountID.isEmpty else {
            bannerError = MobileCoreError.handleClosed.localizedDescription
            return
        }
        let expectedEpoch = authEpoch

        let sha = UniversalClipboardCache.sha256Hex(of: rawBytes)
        do {
            let resp = try await bridge.clipboardPushText(trimmed, concealed: false)
            guard activeAccount?.id == expectedAccountID, authEpoch == expectedEpoch else { return }

            let finalSha = (resp.sha256?.isEmpty == false ? resp.sha256! : sha).lowercased()
            UniversalClipboardCache.shared.lastPushedDigest = finalSha
            let cacheItem = UniversalClipboardCacheItem(
                id: resp.itemID ?? UUID().uuidString,
                accountID: expectedAccountID,
                contentType: "text/plain",
                text: trimmed,
                sha256: finalSha,
                sourceDeviceID: activeAccount?.agentID ?? "iphone",
                sourceDeviceName: UIDevice.current.name,
                sizeBytes: rawBytes.count
            )
            latestClipboardItem = (try? UniversalClipboardCache.shared.writeLatest(cacheItem)) ?? cacheItem
            lastClipboardSyncNote = L10n.shared.t("已发送到您的设备", "Sent to your MeshHarbor devices")
            bannerNotice = L10n.shared.t("已同步本机剪贴板到电脑", "Clipboard synced to PC")
            if let hist = try? await bridge.clipboardHistory(limit: 20),
               activeAccount?.id == expectedAccountID,
               authEpoch == expectedEpoch {
                clipboardHistory = hist.items
            }
        } catch {
            if activeAccount?.id == expectedAccountID, authEpoch == expectedEpoch {
                bannerError = error.localizedDescription
            }
        }
    }

    public func clearUniversalClipboard() async {
        var clearErrors: [String] = []
        if let bridge = coreBridge {
            do {
                try await bridge.clipboardClear()
            } catch {
                clearErrors.append(
                    L10n.shared.t(
                        "主应用剪贴板清空失败：\(error.localizedDescription)",
                        "App clipboard clear failed: \(error.localizedDescription)"
                    )
                )
            }
        } else {
            clearErrors.append(
                L10n.shared.t(
                    "主应用核心引擎未初始化，未能清空主应用剪贴板环",
                    "Main app core bridge is unavailable; native clipboard ring was not cleared"
                )
            )
        }

        let tunnelRunning = tunnelManager.isConnected || tunnelManager.isTransitioning
        if tunnelRunning {
            do {
                try await tunnelManager.clearClipboardLive()
            } catch {
                clearErrors.append(
                    L10n.shared.t(
                        "隧道剪贴板清空失败：\(error.localizedDescription)",
                        "Tunnel clipboard clear failed: \(error.localizedDescription)"
                    )
                )
            }
        }

        var sharedCleared = false
        do {
            try UniversalClipboardCache.shared.clear()
            sharedCleared = true
        } catch {
            clearErrors.append(
                L10n.shared.t(
                    "共享剪贴板缓存删除失败：\(error.localizedDescription)",
                    "Shared clipboard cache clear failed: \(error.localizedDescription)"
                )
            )
        }

        if sharedCleared {
            latestClipboardItem = nil
            lastClipboardSyncNote = nil
        } else {
            latestClipboardItem = UniversalClipboardCache.shared.readLatest(forAccountID: activeAccount?.id)
        }

        if clearErrors.isEmpty {
            clipboardHistory = []
            bannerError = nil
            bannerNotice = tunnelRunning
                ? L10n.shared.t("已清空主应用、隧道与共享剪贴板缓存", "Cleared app, tunnel & shared clipboard cache")
                : L10n.shared.t("已清空主应用与共享剪贴板缓存", "Cleared app & shared clipboard cache")
        } else {
            bannerNotice = nil
            bannerError = clearErrors.joined(separator: "; ")
        }
    }

    // MARK: - MeshHarbor 8.0.0: Wake-on-LAN & Safe Power Control

    public func wakeDevice(_ device: FleetDevice, mac: String? = nil) async {
        guard let bridge = coreBridge else { return }
        do {
            let resp = try await bridge.wolWake(
                tenantID: activeAccount?.tenantID,
                agentID: device.id,
                mac: mac ?? device.macAddress
            )
            if resp.ok {
                let relayNote = resp.relayAgentID.map { " (via \($0.prefix(8)))" } ?? ""
                bannerNotice = L10n.shared.t(
                    "已发送唤醒魔术包到 \(device.name)\(relayNote)",
                    "Wake-on-LAN packet sent to \(device.name)\(relayNote)"
                )
                appendLog("Sent WoL wake for \(device.name) (\(device.id))")
            } else {
                bannerError = resp.error ?? resp.message ?? L10n.shared.t("唤醒失败", "Wake-on-LAN failed")
            }
        } catch {
            bannerError = error.localizedDescription
        }
    }

    public func sendDevicePowerAction(_ device: FleetDevice, action: DevicePowerAction) async {
        guard device.online, device.isOwned, !device.isSelf else {
            bannerError = L10n.shared.t("仅支持对在线自有设备执行电源操作", "Power actions are restricted to online owned devices")
            return
        }
        guard let bridge = coreBridge else { return }
        do {
            let resp = try await bridge.devicesPower(
                tenantID: activeAccount?.tenantID,
                agentID: device.id,
                action: action,
                confirm: true
            )
            if resp.ok {
                let actionLabel: String = switch action {
                case .lock: L10n.shared.t("锁屏", "Lock")
                case .sleep: L10n.shared.t("睡眠", "Sleep")
                case .reboot: L10n.shared.t("重启", "Reboot")
                }
                bannerNotice = L10n.shared.t(
                    "已向 \(device.name) 发送\(actionLabel)指令",
                    "Sent \(actionLabel) command to \(device.name)"
                )
                appendLog("Executed safe power action '\(action.rawValue)' on \(device.name) (\(device.id))")
            } else {
                bannerError = resp.error ?? resp.message ?? L10n.shared.t("电源指令执行失败", "Power command failed")
            }
        } catch {
            bannerError = error.localizedDescription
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
