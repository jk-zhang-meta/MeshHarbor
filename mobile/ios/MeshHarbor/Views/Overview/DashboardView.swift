import NetworkExtension
import SwiftUI

/// Overview Tab (`DashboardView`):
/// Apple-native inset-grouped layout with Hero VPN status card, Connect/Disconnect toggle,
/// Route Mode segmented picker (Rule / Global / Direct), active Exit Node / Proxy Group picker,
/// live TX/RX traffic metrics, and ReplayKit Read-Only Broadcast launcher.
struct DashboardView: View {
    @Environment(AppState.self) private var appState
    private let l10n = L10n.shared

    @State private var showGameBoostSheet = false
    @State private var selectedRecentDevice: FleetDevice?
    @State private var viewerDevice: FleetDevice?
    @State private var fileTransferDevice: FleetDevice?
    @State private var quickDropDevice: FleetDevice?
    @State private var sshNavigationDevice: FleetDevice?

    var body: some View {
        NavigationStack {
            List {
                if let error = appState.bannerError ?? appState.tunnelManager.lastError {
                    Section {
                        HStack(alignment: .top, spacing: 10) {
                            Image(systemName: "exclamationmark.triangle.fill")
                                .foregroundStyle(.orange)
                            Text(error)
                                .font(.callout)
                                .foregroundStyle(.primary)
                            Spacer()
                            Button {
                                appState.bannerError = nil
                                appState.tunnelManager.lastError = nil
                            } label: {
                                Image(systemName: "xmark.circle.fill")
                                    .foregroundStyle(.secondary)
                            }
                            .buttonStyle(.plain)
                        }
                    }
                }

                heroStatusSection
                gameBoostQuickSection
                universalClipboardSection
                recentDevicesSection
                routeModeSection
                activeOutboundSection
                trafficMetricsSection
                broadcastSection
            }
            .listStyle(.insetGrouped)
            .navigationTitle("MeshHarbor")
            .navigationDestination(item: $sshNavigationDevice) { device in
                SshTerminalView(device: device)
            }
            .refreshable {
                await appState.tunnelManager.loadOrPrepareManager()
                if appState.activeAccount?.hasUserIdentity == true {
                    await appState.refreshFleetAndServices()
                    await appState.refreshGameBoost()
                    await appState.refreshClipboardState()
                }
            }
            .sheet(isPresented: $showGameBoostSheet) {
                GameBoostSheet()
            }
            .sheet(item: $selectedRecentDevice) { device in
                DeviceDetailSheet(
                    device: device,
                    onOpenScreenViewer: { viewerDevice = $0 },
                    onOpenSSH: { sshNavigationDevice = $0 },
                    onOpenFileTransfer: { fileTransferDevice = $0 },
                    onOpenQuickDrop: { quickDropDevice = $0 }
                )
            }
            .sheet(item: $fileTransferDevice) { device in
                FileTransferSheet(device: device)
            }
            .sheet(item: $quickDropDevice) { device in
                QuickDropSheet(device: device)
            }
            .fullScreenCover(item: $viewerDevice) { device in
                ScreenViewerView(device: device)
            }
        }
    }

    // MARK: - Hero Status & Connect Toggle

    private var heroStatusSection: some View {
        Section {
            VStack(alignment: .leading, spacing: 14) {
                ViewThatFits(in: .horizontal) {
                    HStack(alignment: .center, spacing: 12) {
                        statusIconBadge
                        heroStatusTextBlock
                            .layoutPriority(1)
                            .frame(maxWidth: .infinity, alignment: .leading)
                        vpnConnectToggle
                            .fixedSize()
                    }

                    VStack(alignment: .leading, spacing: 10) {
                        HStack(alignment: .center, spacing: 12) {
                            statusIconBadge
                            Spacer(minLength: 8)
                            vpnConnectToggle
                                .fixedSize()
                        }
                        heroStatusTextBlock
                            .frame(maxWidth: .infinity, alignment: .leading)
                    }
                }

                if let smartPillText = activeSmartPathPillText {
                    Text(smartPillText)
                        .font(.caption.weight(.medium))
                        .foregroundStyle(Color.accentColor)
                        .lineLimit(2)
                        .multilineTextAlignment(.leading)
                        .fixedSize(horizontal: false, vertical: true)
                        .padding(.horizontal, 10)
                        .padding(.vertical, 6)
                        .background(
                            Color.accentColor.opacity(0.11),
                            in: RoundedRectangle(cornerRadius: 12, style: .continuous)
                        )
                }

                Divider()

                HStack(spacing: 16) {
                    metricPill(
                        icon: "network",
                        label: l10n.t("内网 IP", "Overlay IP"),
                        value: appState.tunnelManager.liveStatus.selfOverlayIP ?? "—"
                    )
                    Spacer()
                    metricPill(
                        icon: "person.2.wave.2",
                        label: l10n.t("在线节点", "Peers"),
                        value: "\(max(appState.tunnelManager.liveStatus.meshPeersOnline, appState.devices.filter(\.online).count))"
                    )
                    Spacer()
                    metricPill(
                        icon: "bolt.shield",
                        label: "DERP",
                        value: appState.tunnelManager.liveStatus.derpConnected
                            ? l10n.t("已就绪", "Ready")
                            : (appState.tunnelManager.isConnected ? l10n.t("直连", "Direct") : "—")
                    )
                }
            }
            .padding(.vertical, 6)
        }
    }

    private var statusIconBadge: some View {
        ZStack {
            Circle()
                .fill(statusTint.opacity(0.15))
                .frame(width: 46, height: 46)
            Image(systemName: statusIcon)
                .font(.title3.weight(.semibold))
                .foregroundStyle(statusTint)
                .symbolEffect(.pulse, isActive: appState.tunnelManager.isTransitioning)
        }
        .fixedSize()
    }

    private var heroStatusTextBlock: some View {
        VStack(alignment: .leading, spacing: 4) {
            HStack(spacing: 6) {
                Text(statusHeadline)
                    .font(.headline)
                    .lineLimit(1)
                    .minimumScaleFactor(0.85)
                if appState.activeAccount != nil || appState.snapshot.vpnConfig.compiledProfileJSON != nil {
                    Text(l10n.routeModeTitle(appState.snapshot.vpnConfig.routeMode))
                        .font(.caption2.weight(.semibold))
                        .foregroundStyle(statusTint)
                        .lineLimit(1)
                        .padding(.horizontal, 7)
                        .padding(.vertical, 2)
                        .background(statusTint.opacity(0.13), in: Capsule())
                        .fixedSize()
                }
            }
            Text(statusSubtitle)
                .font(.subheadline)
                .foregroundStyle(.secondary)
                .lineLimit(appState.activeAccount == nil ? 2 : 1)
                .truncationMode(.middle)
        }
    }

    private var vpnConnectToggle: some View {
        Toggle(
            isOn: Binding(
                get: { appState.tunnelManager.isConnected || appState.tunnelManager.vpnStatus == .connecting },
                set: { shouldConnect in
                    Task {
                        if shouldConnect {
                            await appState.tunnelManager.connect(onDemand: appState.onDemandConfig)
                        } else {
                            await appState.tunnelManager.disconnect()
                        }
                    }
                }
            )
        ) {
            EmptyView()
        }
        .labelsHidden()
        .tint(Color.accentColor)
        .disabled(appState.tunnelManager.isBusy || (appState.activeAccount == nil && appState.snapshot.vpnConfig.compiledProfileJSON == nil))
    }

    // MARK: - Independent Game Boost Quick Card (8.0.0)

    private var gameBoostQuickSection: some View {
        let cfg = appState.gameBoostConfig
        let presetName = VpnGameBoostPreset.catalog.first(where: { $0.id == cfg.activePresetID })?.name ?? cfg.activePresetID
        return Section(l10n.t("独立游戏加速", "Independent Game Boost")) {
            HStack(spacing: 12) {
                ZStack {
                    RoundedRectangle(cornerRadius: 10, style: .continuous)
                        .fill((cfg.enabled ? Color.purple : Color.secondary).opacity(0.14))
                        .frame(width: 40, height: 40)
                    Image(systemName: "gamecontroller.fill")
                        .font(.title3)
                        .foregroundStyle(cfg.enabled ? Color.purple : Color.secondary)
                }

                VStack(alignment: .leading, spacing: 3) {
                    HStack(spacing: 6) {
                        Text(presetName)
                            .font(.subheadline.weight(.semibold))
                        Text(cfg.enabled ? l10n.t("加速中", "ACTIVE") : l10n.t("已关闭", "OFF"))
                            .font(.caption2.weight(.bold))
                            .padding(.horizontal, 6)
                            .padding(.vertical, 2)
                            .background((cfg.enabled ? Color.purple : Color.secondary).opacity(0.15), in: Capsule())
                            .foregroundStyle(cfg.enabled ? Color.purple : Color.secondary)
                    }

                    let entryLabel: String = (cfg.entryMode == "manual")
                        ? (cfg.primaryEntryID ?? l10n.t("手动入口", "Manual Entry"))
                        : l10n.t("自动入口", "Auto Entry")
                    let exitLabel = cfg.exitNodeID ?? cfg.exitRegion.uppercased()
                    Text("\(entryLabel) → \(exitLabel) · FEC \(cfg.fecPolicy)")
                        .font(.caption)
                        .foregroundStyle(.secondary)
                        .lineLimit(1)

                    if let tel = cfg.telemetry, let rtt = tel.rttMs {
                        let lossText = (tel.effectiveLossPct ?? tel.lossPct).map { String(format: " · %.1f%% loss", $0) } ?? ""
                        Text("RTT \(rtt) ms\(lossText)")
                            .font(.caption2.monospacedDigit())
                            .foregroundStyle(.purple)
                    }
                }

                Spacer()

                Toggle(
                    isOn: Binding(
                        get: { appState.gameBoostConfig.enabled },
                        set: { enabled in
                            var next = appState.gameBoostConfig
                            next.enabled = enabled
                            Task { await appState.saveGameBoost(next) }
                        }
                    )
                ) {
                    EmptyView()
                }
                .labelsHidden()
                .tint(.purple)
                .disabled(appState.isSavingGameBoost || appState.activeAccount == nil)
            }
            .contentShape(Rectangle())
            .onTapGesture {
                showGameBoostSheet = true
            }

            Button {
                showGameBoostSheet = true
            } label: {
                Label(
                    l10n.t("配置独立游戏入口与出口", "Configure Game Entry & Exit"),
                    systemImage: "slider.horizontal.3"
                )
                .font(.subheadline)
            }
        }
    }

    // MARK: - Universal Encrypted Clipboard Quick Card (Apple-Compliant K-07)

    private var universalClipboardSection: some View {
        Section {
            Toggle(
                isOn: Binding(
                    get: { appState.clipboardConfig.enabled },
                    set: { enabled in
                        Task { await appState.setUniversalClipboardEnabled(enabled) }
                    }
                )
            ) {
                Label {
                    VStack(alignment: .leading, spacing: 2) {
                        Text(l10n.t("通用加密剪贴板", "Universal Clipboard"))
                            .font(.body.weight(.medium))
                        Text(
                            l10n.t(
                                "PC 复制自动同步到本机缓存，回到应用免弹窗写入系统剪贴板",
                                "PC copies sync via App Group cache and apply zero-prompt on foreground"
                            )
                        )
                        .font(.caption)
                        .foregroundStyle(.secondary)
                    }
                } icon: {
                    Image(systemName: "doc.on.clipboard.fill")
                        .foregroundStyle(appState.clipboardConfig.enabled ? Color.accentColor : Color.secondary)
                }
            }

            if appState.clipboardConfig.enabled {
                if let latest = appState.latestClipboardItem {
                    VStack(alignment: .leading, spacing: 6) {
                        HStack {
                            Text(
                                latest.sourceDeviceName.isEmpty
                                    ? l10n.t("最新同步内容", "Latest Synced Item")
                                    : l10n.t("来自 \(latest.sourceDeviceName)", "From \(latest.sourceDeviceName)")
                            )
                            .font(.caption.weight(.semibold))
                            .foregroundStyle(.secondary)
                            Spacer()
                            Text(ByteFormat.bytes(UInt64(max(latest.sizeBytes, 0))))
                                .font(.caption2.monospacedDigit())
                                .foregroundStyle(.tertiary)
                        }

                        Text(latest.textPreview)
                            .font(.footnote)
                            .foregroundStyle(.primary)
                            .lineLimit(3)

                        if let note = appState.lastClipboardSyncNote {
                            Text(note)
                                .font(.caption2)
                                .foregroundStyle(.green)
                        }
                    }
                    .padding(.vertical, 2)
                }

                HStack(spacing: 10) {
                    PasteButton(payloadType: String.self) { items in
                        if let text = items.first, !text.isEmpty {
                            Task { await appState.pushClipboardText(text) }
                        }
                    }
                    .buttonBorderShape(.capsule)
                    .disabled(appState.activeAccount == nil)

                    Spacer()

                    if appState.latestClipboardItem != nil {
                        Button {
                            if appState.applyCachedClipboardToPasteboardIfNeeded(force: true) {
                                appState.bannerNotice = l10n.t("已写入 iPhone 剪贴板", "Copied to iPhone clipboard")
                            }
                        } label: {
                            Label(l10n.t("写入本机", "Copy"), systemImage: "arrow.down.doc")
                                .font(.caption.weight(.medium))
                        }
                        .buttonStyle(.bordered)
                        .controlSize(.small)
                    }

                    Button {
                        Task { await appState.refreshClipboardState() }
                    } label: {
                        Image(systemName: "arrow.clockwise")
                            .font(.caption.weight(.semibold))
                    }
                    .buttonStyle(.bordered)
                    .controlSize(.small)
                    .disabled(appState.activeAccount == nil)
                }
            }
        } header: {
            Text(l10n.t("通用剪贴板", "Universal Clipboard"))
        } footer: {
            Text(
                l10n.t(
                    "支持通过系统“快捷指令 / 操作按钮 / 轻点背面”绑定 Sync Clipboard 快捷指令实现免切应用同步。",
                    "Bind 'Sync Clipboard' in Apple Shortcuts, Action Button, or Back Tap for zero-app-switch sync."
                )
            )
        }
    }

    // MARK: - Recent Devices Quick Access (8.0.0)

    private var recentDevicesSection: some View {
        let recent = Array(appState.devices.filter { !$0.isSelf }.prefix(4))
        return Group {
            if !recent.isEmpty {
                Section(l10n.t("最近设备", "Recent Devices")) {
                    ForEach(recent) { device in
                        Button {
                            selectedRecentDevice = device
                        } label: {
                            HStack(spacing: 12) {
                                Image(systemName: device.sfSymbolName)
                                    .font(.body)
                                    .foregroundStyle(device.online ? Color.accentColor : Color.secondary)
                                    .frame(width: 24)
                                VStack(alignment: .leading, spacing: 2) {
                                    Text(device.name)
                                        .font(.subheadline.weight(.medium))
                                        .foregroundStyle(.primary)
                                        .lineLimit(1)
                                    HStack(spacing: 5) {
                                        Circle()
                                            .fill(device.online ? Color.green : Color.secondary)
                                            .frame(width: 6, height: 6)
                                        Text(device.overlayIP ?? (device.online ? l10n.t("在线", "Online") : l10n.t("离线", "Offline")))
                                            .font(.caption2.monospacedDigit())
                                            .foregroundStyle(.secondary)
                                    }
                                }
                                Spacer()
                                if !device.online && device.supportsWol {
                                    Button {
                                        Task { await appState.wakeDevice(device) }
                                    } label: {
                                        Label(l10n.t("唤醒", "Wake"), systemImage: "power.circle")
                                            .font(.caption2.weight(.semibold))
                                    }
                                    .buttonStyle(.bordered)
                                    .controlSize(.mini)
                                } else {
                                    Image(systemName: "chevron.right")
                                        .font(.caption2.weight(.semibold))
                                        .foregroundStyle(.tertiary)
                                }
                            }
                        }
                        .buttonStyle(.plain)
                    }
                }
            }
        }
    }

    // MARK: - Route Mode Segmented Control

    private var routeModeSection: some View {
        Section {
            Picker(
                l10n.t("分流模式", "Route Mode"),
                selection: Binding(
                    get: { appState.snapshot.vpnConfig.routeMode },
                    set: { newMode in
                        Task { await appState.setRouteMode(newMode) }
                    }
                )
            ) {
                ForEach(RouteMode.allCases) { mode in
                    Text(l10n.routeModeTitle(mode)).tag(mode)
                }
            }
            .pickerStyle(.segmented)
            .listRowBackground(Color.clear)
            .listRowInsets(EdgeInsets(top: 4, leading: 0, bottom: 4, trailing: 0))
        } header: {
            Text(l10n.t("路由模式", "Routing Mode"))
        } footer: {
            Text(l10n.routeModeDescription(appState.snapshot.vpnConfig.routeMode))
        }
    }

    // MARK: - Active Exit Node / Proxy Group Picker

    private var isSignedInPersonalAccount: Bool {
        appState.activeAccount?.hasUserIdentity == true && appState.activeAccount?.isInviteOnly == false
    }

    private func deduplicatedGroups(_ groups: [ProxyGroupItem]) -> [ProxyGroupItem] {
        var seen = Set<String>()
        return groups.filter { !$0.name.isEmpty && seen.insert($0.name).inserted }
    }

    private func deduplicatedMembers(_ members: [ProxyNodeItem]) -> [ProxyNodeItem] {
        var seen = Set<String>()
        return members.filter { !$0.name.isEmpty && seen.insert($0.name).inserted }
    }

    private func resolveValidOutboundSelection(
        for group: ProxyGroupItem,
        uniqueMembers: [ProxyNodeItem]
    ) -> String {
        guard let fallback = uniqueMembers.first?.name else { return "" }
        let validNames = Set(uniqueMembers.map(\.name))

        if let activeOutbound = appState.snapshot.vpnConfig.activeOutbound {
            if validNames.contains(activeOutbound) {
                return activeOutbound
            }
            // Gracefully map legacy device-ID / node-ID selections to their rendered member name.
            if group.type == "mesh-exit" {
                if let matchedExit = appState.exitNodes.first(where: { $0.nodeID == activeOutbound }),
                   validNames.contains(matchedExit.name) {
                    return matchedExit.name
                }
                if let matchedDev = appState.devices.first(where: { $0.id == activeOutbound }),
                   validNames.contains(matchedDev.name) {
                    return matchedDev.name
                }
            }
        }
        if let selected = group.selected, validNames.contains(selected) {
            return selected
        }
        return fallback
    }

    private var activeOutboundSection: some View {
        Section(l10n.t("当前出口 / 策略组", "Active Exit & Policy Group")) {
            if appState.snapshot.subscriptions.isEmpty && isSignedInPersonalAccount {
                if let mainNativeGroup = appState.nativeTemplateGroups.first(where: { $0.name == SmartPathDisplayHelper.mainGroupName }) {
                    let uniqueMembers = deduplicatedMembers(mainNativeGroup.members)
                    if uniqueMembers.isEmpty {
                        HStack(spacing: 10) {
                            if appState.isSyncingTopology {
                                ProgressView()
                                    .controlSize(.small)
                            }
                            Text(l10n.t("暂无可用出口节点", "No exit nodes available yet"))
                                .font(.subheadline)
                                .foregroundStyle(.secondary)
                        }
                    } else {
                        let validNames = Set(uniqueMembers.map(\.name))
                        let currentSelection: String = {
                            if let selected = mainNativeGroup.selected, validNames.contains(selected) {
                                return selected
                            }
                            return uniqueMembers[0].name
                        }()
                        Picker(
                            l10n.t("节点选择", "Node Select"),
                            selection: Binding(
                                get: { currentSelection },
                                set: { newMember in
                                    guard newMember != currentSelection, validNames.contains(newMember) else { return }
                                    Task {
                                        await appState.selectTemplateGroup(
                                            group: mainNativeGroup.name,
                                            member: newMember,
                                            activateGroup: true
                                        )
                                    }
                                }
                            )
                        ) {
                            ForEach(uniqueMembers, id: \.name) { node in
                                HStack {
                                    Text(node.name)
                                    if let rtt = node.latencyMs {
                                        Text("(\(rtt) ms)")
                                    }
                                }
                                .tag(node.name)
                            }
                        }
                    }
                } else if appState.isSyncingTopology || appState.smartTopology == nil {
                    // Cold launch before `syncVpnTopology()` completes: avoid rendering a Picker
                    // whose persisted `"🚀 节点选择"` selection is absent from cached legacy groups.
                    HStack(spacing: 10) {
                        ProgressView()
                            .controlSize(.small)
                        Text(l10n.t("正在同步智能节点拓扑…", "Syncing Smart VPN topology…"))
                            .font(.subheadline)
                            .foregroundStyle(.secondary)
                    }
                } else {
                    Label(
                        l10n.t("默认直连（当前账号暂未分配出口节点）", "Direct (no exit nodes granted to this account)"),
                        systemImage: "arrow.triangle.branch"
                    )
                    .font(.subheadline)
                    .foregroundStyle(.secondary)
                }
            } else {
                let uniqueGroups = deduplicatedGroups(appState.snapshot.proxyGroups)
                if uniqueGroups.isEmpty {
                    HStack {
                        Label(
                            l10n.t("默认直连（未配置出口节点或订阅）", "Direct (no exit nodes or subscriptions yet)"),
                            systemImage: "arrow.triangle.branch"
                        )
                        .font(.subheadline)
                        .foregroundStyle(.secondary)
                    }
                } else {
                    let validGroupNames = Set(uniqueGroups.map(\.name))
                    let resolvedGroupName = validGroupNames.contains(appState.snapshot.vpnConfig.activeGroup)
                        ? appState.snapshot.vpnConfig.activeGroup
                        : uniqueGroups[0].name

                    Picker(
                        l10n.t("策略组", "Policy Group"),
                        selection: Binding(
                            get: { resolvedGroupName },
                            set: { newGroup in
                                guard newGroup != resolvedGroupName, validGroupNames.contains(newGroup) else { return }
                                let targetGroup = uniqueGroups.first(where: { $0.name == newGroup })
                                let targetMembers = deduplicatedMembers(targetGroup?.members ?? [])
                                let defaultNode = targetGroup.map {
                                    resolveValidOutboundSelection(for: $0, uniqueMembers: targetMembers)
                                }.flatMap { $0.isEmpty ? nil : $0 } ?? "DIRECT"
                                Task {
                                    await appState.selectProxyOutbound(
                                        group: newGroup,
                                        outbound: defaultNode,
                                        activateGroup: true
                                    )
                                }
                            }
                        )
                    ) {
                        ForEach(uniqueGroups, id: \.name) { group in
                            Text(group.name).tag(group.name)
                        }
                    }

                    if let selectedGroup = uniqueGroups.first(where: { $0.name == resolvedGroupName }) {
                        let uniqueMembers = deduplicatedMembers(selectedGroup.members)
                        if !uniqueMembers.isEmpty {
                            let validMemberNames = Set(uniqueMembers.map(\.name))
                            let resolvedOutbound = resolveValidOutboundSelection(
                                for: selectedGroup,
                                uniqueMembers: uniqueMembers
                            )
                            Picker(
                                l10n.t("节点", "Outbound"),
                                selection: Binding(
                                    get: { resolvedOutbound },
                                    set: { newNode in
                                        guard newNode != resolvedOutbound, validMemberNames.contains(newNode) else { return }
                                        Task {
                                            await appState.selectProxyOutbound(
                                                group: selectedGroup.name,
                                                outbound: newNode,
                                                activateGroup: true
                                            )
                                        }
                                    }
                                )
                            ) {
                                ForEach(uniqueMembers, id: \.name) { node in
                                    HStack {
                                        Text(node.name)
                                        if let rtt = node.latencyMs {
                                            Text("(\(rtt) ms)")
                                        }
                                    }
                                    .tag(node.name)
                                }
                            }
                        }
                    }
                }
            }
        }
    }

    // MARK: - Live TX / RX Traffic Card

    private var trafficMetricsSection: some View {
        Section(l10n.t("实时流量", "Live Traffic")) {
            HStack(spacing: 12) {
                trafficColumn(
                    icon: "arrow.up.circle.fill",
                    tint: .blue,
                    title: l10n.t("上传速率", "Upload"),
                    rate: ByteFormat.speed(appState.tunnelManager.liveStatus.txBps),
                    total: ByteFormat.bytes(appState.tunnelManager.liveStatus.txBytes)
                )
                Divider()
                trafficColumn(
                    icon: "arrow.down.circle.fill",
                    tint: .green,
                    title: l10n.t("下载速率", "Download"),
                    rate: ByteFormat.speed(appState.tunnelManager.liveStatus.rxBps),
                    total: ByteFormat.bytes(appState.tunnelManager.liveStatus.rxBytes)
                )
            }
            .padding(.vertical, 4)

            HStack {
                Label(l10n.t("活跃连接", "Active Flows"), systemImage: "waveform.path.ecg")
                    .font(.subheadline)
                    .foregroundStyle(.secondary)
                Spacer()
                Text("TCP \(appState.tunnelManager.liveStatus.activeTcpFlows) · UDP \(appState.tunnelManager.liveStatus.activeUdpFlows)")
                    .font(.subheadline.monospacedDigit())
                    .foregroundStyle(.primary)
            }
        }
    }

    // MARK: - ReplayKit Read-Only Broadcast Section

    private var broadcastSection: some View {
        Section(l10n.t("屏幕共享", "Screen Broadcast")) {
            BroadcastLauncherCard(
                status: appState.broadcastStatus,
                isSignedIn: appState.activeAccount?.isSignedIn == true
            )
        }
    }

    // MARK: - Helpers

    private var activeSmartPathPillText: String? {
        guard let account = appState.activeAccount,
              account.hasUserIdentity,
              !account.isInviteOnly,
              let topo = appState.smartTopology else {
            return nil
        }
        guard let path = SmartPathDisplayHelper.resolveActiveSmartPath(
            topology: topo,
            nativeGroups: appState.nativeTemplateGroups,
            selectedPaths: appState.selectedPaths,
            reportedActivePath: appState.activeSmartPath ?? appState.tunnelManager.liveStatus.activePath
        ) else {
            return nil
        }
        let exitLabel: String
        if let exit = topo.exits.first(where: { $0.nodeID == path.exitID || $0.agentID == path.exitID }) {
            let region = exit.region.trimmingCharacters(in: .whitespacesAndNewlines).uppercased()
            exitLabel = (!region.isEmpty && region != "OTHER") ? "\(exit.name) (\(region))" : exit.name
        } else if let friendly = SmartPathDisplayHelper.formatFriendlyOutboundDisplay(
            raw: appState.tunnelManager.liveStatus.activeExitOrProxy,
            topology: topo,
            nativeGroups: appState.nativeTemplateGroups,
            selectedPaths: appState.selectedPaths,
            activePath: path,
            isChinese: l10n.isChinese
        ) {
            return "📍 \(friendly)"
        } else {
            exitLabel = path.exitID
        }
        return path.formatPillLabel(exitName: exitLabel, isChinese: l10n.isChinese)
    }

    private var statusTint: Color {
        switch appState.tunnelManager.vpnStatus {
        case .connected: return .green
        case .connecting, .reasserting, .disconnecting: return .orange
        case .disconnected, .invalid: return .secondary
        @unknown default: return .secondary
        }
    }

    private var statusIcon: String {
        switch appState.tunnelManager.vpnStatus {
        case .connected: return "checkmark.shield.fill"
        case .connecting, .reasserting: return "arrow.triangle.2.circlepath.circle.fill"
        case .disconnecting: return "xmark.shield"
        case .disconnected, .invalid: return "shield.slash"
        @unknown default: return "shield"
        }
    }

    private var statusHeadline: String {
        switch appState.tunnelManager.vpnStatus {
        case .connected: return l10n.t("已连接", "Connected")
        case .connecting: return l10n.t("连接中…", "Connecting…")
        case .reasserting: return l10n.t("重连中…", "Rebinding…")
        case .disconnecting: return l10n.t("断开中…", "Disconnecting…")
        case .disconnected, .invalid: return l10n.t("未连接", "Disconnected")
        @unknown default: return l10n.t("未知状态", "Unknown")
        }
    }

    private var statusSubtitle: String {
        if let account = appState.activeAccount {
            return account.label
        }
        return l10n.t("前往设置登录账号或导入代理订阅", "Sign in under Settings or import a proxy subscription")
    }

    private func metricPill(icon: String, label: String, value: String) -> some View {
        VStack(alignment: .leading, spacing: 2) {
            Label(label, systemImage: icon)
                .font(.caption2)
                .foregroundStyle(.secondary)
            Text(value)
                .font(.subheadline.weight(.medium).monospacedDigit())
                .foregroundStyle(.primary)
                .lineLimit(1)
        }
    }

    private func trafficColumn(
        icon: String,
        tint: Color,
        title: String,
        rate: String,
        total: String
    ) -> some View {
        VStack(alignment: .leading, spacing: 4) {
            Label(title, systemImage: icon)
                .font(.caption)
                .foregroundStyle(tint)
            Text(rate)
                .font(.headline.monospacedDigit())
            Text(l10n.t("累计 \(total)", "Total \(total)"))
                .font(.caption2.monospacedDigit())
                .foregroundStyle(.secondary)
        }
        .frame(maxWidth: .infinity, alignment: .leading)
    }
}
