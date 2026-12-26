import SwiftUI

enum ProxiesRoute: Hashable {
    case customRules
    case onDemandRules
}

/// Proxies & VPN Tab (`ProxiesView`):
/// - Zero-Subscription MeshHarbor Native Smart Mesh VPN (visible RBAC Regions & Exits,
///   40+ Built-in Template Policy Groups with 1-tap picker + RTT probe, Remote Router Gateways)
/// - Preserves 100% of External Clash YAML / Shadowrocket URI Subscription Management
/// - Custom Rules editor, DNS / Fake-IP / AdBlock / IPv6 leak-protection & On-Demand rules
struct ProxiesView: View {
    @Environment(AppState.self) private var appState
    private let l10n = L10n.shared

    @State private var showSubscriptionSheet = false
    @State private var showGameBoostSheet = false
    @State private var expandAllTemplates = false
    @State private var templateSearchText = ""
    @State private var pickingTemplateGroupName: String?
    @State private var selectedGatewaySummary: VpnManageableGatewaySummary?

    private var isSignedInPersonalAccount: Bool {
        appState.activeAccount?.hasUserIdentity == true && appState.activeAccount?.isInviteOnly == false
    }

    var body: some View {
        NavigationStack {
            List {
                if isSignedInPersonalAccount {
                    officialSubscriptionSection
                    gameBoostSection
                    nativeSmartVpnOverviewSection
                    if let topo = appState.smartTopology {
                        nativeRegionsAndExitsSection(topo: topo)
                        if !selectNativeGroups.isEmpty {
                            nativeTemplateGroupsSection
                        }
                        if !topo.manageableGateways.isEmpty {
                            routerGatewaysSection(gateways: topo.manageableGateways)
                        }
                    }
                } else {
                    gameBoostSection
                }
                externalPolicyGroupsSection
                subscriptionsSection
                routingAndDnsSection
                onDemandSection
            }
            .listStyle(.insetGrouped)
            .navigationTitle(l10n.t("代理与分流", "Proxies & Rules"))
            .refreshable {
                if isSignedInPersonalAccount {
                    await appState.syncVpnTopology()
                    await appState.refreshSubscriptions()
                    await appState.refreshGameBoost()
                }
                await appState.refreshFleetAndServices()
            }
            .navigationDestination(for: ProxiesRoute.self) { route in
                switch route {
                case .customRules:
                    CustomRulesEditorView()
                case .onDemandRules:
                    OnDemandRulesView()
                }
            }
            .toolbar {
                if isSignedInPersonalAccount {
                    ToolbarItem(placement: .topBarLeading) {
                        Button {
                            Task { await appState.syncVpnTopology() }
                        } label: {
                            if appState.isSyncingTopology {
                                ProgressView()
                                    .controlSize(.small)
                            } else {
                                Image(systemName: "arrow.triangle.2.circlepath")
                            }
                        }
                        .disabled(appState.isSyncingTopology)
                    }
                }
                ToolbarItem(placement: .primaryAction) {
                    Button {
                        showSubscriptionSheet = true
                    } label: {
                        Label(l10n.t("导入订阅", "Import"), systemImage: "plus")
                    }
                }
            }
            .sheet(isPresented: $showSubscriptionSheet) {
                SubscriptionEditorSheet()
            }
            .sheet(isPresented: $showGameBoostSheet) {
                GameBoostSheet()
            }
            .sheet(
                isPresented: Binding(
                    get: { pickingTemplateGroupName != nil },
                    set: { if !$0 { pickingTemplateGroupName = nil } }
                )
            ) {
                if let groupName = pickingTemplateGroupName,
                   let liveGroup = appState.nativeTemplateGroups.first(where: { $0.name == groupName }) {
                    TemplateGroupPickerSheet(group: liveGroup)
                }
            }
            .sheet(item: $selectedGatewaySummary) { summary in
                RouterGatewayDetailSheet(summary: summary)
            }
        }
    }

    // MARK: - 0A. 1-Account-1-Subscription Official Card (8.0.0)

    private var officialSubscriptionSection: some View {
        let subView = appState.subscriptionsView
        let official = subView?.autoProfile
        let officialSelectID = VpnAutoProfileSummary.canonicalSelectionID
        let activeSubID = subView?.activeSubscriptionID?.trimmingCharacters(in: .whitespacesAndNewlines)
        let isOfficialActive = activeSubID == nil
            || activeSubID?.isEmpty == true
            || activeSubID == officialSelectID
            || (official != nil && activeSubID == official?.id)
        let isOfficialAllowed = official?.enabled ?? true
        let nodeCount = official?.nodeCount ?? appState.smartTopology?.exits.count ?? 0

        return Section {
            VStack(alignment: .leading, spacing: 10) {
                HStack(alignment: .center, spacing: 10) {
                    ZStack {
                        RoundedRectangle(cornerRadius: 10, style: .continuous)
                            .fill(Color.accentColor.opacity(0.14))
                            .frame(width: 40, height: 40)
                        Image(systemName: "person.crop.circle.badge.checkmark")
                            .font(.title3)
                            .foregroundStyle(isOfficialAllowed ? Color.accentColor : Color.orange)
                    }

                    VStack(alignment: .leading, spacing: 2) {
                        HStack(spacing: 6) {
                            Text(official?.name ?? l10n.t("MeshHarbor 官方账号订阅", "MeshHarbor Official Account Subscription"))
                                .font(.subheadline.weight(.semibold))
                                .lineLimit(1)
                            if !isOfficialAllowed {
                                Text(l10n.t("未授权", "UNAVAILABLE"))
                                    .font(.caption2.weight(.bold))
                                    .padding(.horizontal, 6)
                                    .padding(.vertical, 2)
                                    .background(Color.orange.opacity(0.16), in: Capsule())
                                    .foregroundStyle(.orange)
                            } else if isOfficialActive {
                                Text(l10n.t("当前生效", "ACTIVE"))
                                    .font(.caption2.weight(.bold))
                                    .padding(.horizontal, 6)
                                    .padding(.vertical, 2)
                                    .background(Color.green.opacity(0.16), in: Capsule())
                                    .foregroundStyle(.green)
                            }
                        }
                        Text(
                            l10n.t(
                                "一账号一订阅 · 自动同步权限节点（\(nodeCount) 节点）",
                                "1-Account-1-Subscription · Auto-synced (\(nodeCount) nodes)"
                            )
                        )
                        .font(.caption)
                        .foregroundStyle(.secondary)
                    }

                    Spacer()
                }

                if let syncErr = subView?.lastSyncError ?? official?.lastError, !syncErr.isEmpty {
                    Label(syncErr, systemImage: "exclamationmark.triangle.fill")
                        .font(.caption)
                        .foregroundStyle(.orange)
                }

                HStack(spacing: 10) {
                    Button {
                        Task { await appState.syncSubscriptionProfile(profileID: officialSelectID) }
                    } label: {
                        if appState.isSyncingSubscriptions {
                            ProgressView()
                                .controlSize(.small)
                        } else {
                            Label(l10n.t("立即同步", "Sync Now"), systemImage: "arrow.triangle.2.circlepath")
                                .font(.caption.weight(.semibold))
                        }
                    }
                    .buttonStyle(.bordered)
                    .controlSize(.small)
                    .disabled(appState.isSyncingSubscriptions)

                    if !isOfficialActive {
                        Button {
                            Task { await appState.selectSubscriptionProfile(profileID: officialSelectID) }
                        } label: {
                            Text(l10n.t("切换为官方订阅", "Use Official"))
                                .font(.caption.weight(.semibold))
                        }
                        .buttonStyle(.borderedProminent)
                        .controlSize(.small)
                        .disabled(appState.isSyncingSubscriptions || !isOfficialAllowed)
                    }
                }
            }
            .padding(.vertical, 4)
        } header: {
            Text(l10n.t("官方账号订阅", "Official Subscription"))
        }
    }

    // MARK: - 0B. Independent Game Boost (Decoupled from Normal VPN)

    private var gameBoostSection: some View {
        let cfg = appState.gameBoostConfig
        let presetName = VpnGameBoostPreset.catalog.first(where: { $0.id == cfg.activePresetID })?.name ?? cfg.activePresetID
        let primaryName: String = {
            if cfg.entryMode == "manual", let id = cfg.primaryEntryID, !id.isEmpty {
                return appState.devices.first(where: { $0.id == id })?.name ?? id
            }
            return l10n.t("自动入口", "Auto Entry")
        }()
        let backupName: String? = (cfg.entryMode == "manual")
            ? cfg.backupEntryID.flatMap { id in
                appState.devices.first(where: { $0.id == id })?.name ?? id
            }
            : nil
        let exitName = cfg.exitNodeID.flatMap { id in
            appState.smartTopology?.exits.first(where: { $0.nodeID == id })?.name ?? id
        } ?? cfg.exitRegion.uppercased()

        return Section {
            VStack(alignment: .leading, spacing: 10) {
                HStack(spacing: 10) {
                    ZStack {
                        RoundedRectangle(cornerRadius: 10, style: .continuous)
                            .fill((cfg.enabled ? Color.purple : Color.secondary).opacity(0.14))
                            .frame(width: 40, height: 40)
                        Image(systemName: "gamecontroller.fill")
                            .font(.title3)
                            .foregroundStyle(cfg.enabled ? Color.purple : Color.secondary)
                    }

                    VStack(alignment: .leading, spacing: 2) {
                        HStack(spacing: 6) {
                            Text(l10n.t("独立游戏加速", "Independent Game Boost"))
                                .font(.subheadline.weight(.semibold))
                            Text(presetName)
                                .font(.caption2.weight(.semibold))
                                .padding(.horizontal, 6)
                                .padding(.vertical, 2)
                                .background(Color.purple.opacity(0.14), in: Capsule())
                                .foregroundStyle(.purple)
                        }
                        Text(
                            l10n.t(
                                "独立于日常 VPN · 主备入口 × 游戏出口",
                                "Decoupled from normal VPN · Game Entry × Game Exit"
                            )
                        )
                        .font(.caption)
                        .foregroundStyle(.secondary)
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
                    .disabled(appState.isSavingGameBoost)
                }

                HStack(spacing: 8) {
                    Label(
                        backupName.map { "\(primaryName) / \($0)" } ?? primaryName,
                        systemImage: "arrow.right.circle"
                    )
                    .font(.caption)
                    .foregroundStyle(.secondary)
                    .lineLimit(1)

                    Text("→")
                        .font(.caption)
                        .foregroundStyle(.tertiary)

                    Label(exitName, systemImage: "flag.checkered")
                        .font(.caption.weight(.medium))
                        .foregroundStyle(.purple)
                        .lineLimit(1)
                }

                HStack(spacing: 8) {
                    Text("FEC: \(cfg.fecPolicy)")
                        .font(.caption2.monospaced())
                        .padding(.horizontal, 6)
                        .padding(.vertical, 2)
                        .background(Color.secondary.opacity(0.12), in: Capsule())
                    if cfg.udpPassthrough {
                        Text("UDP Full-Cone")
                            .font(.caption2.weight(.medium))
                            .padding(.horizontal, 6)
                            .padding(.vertical, 2)
                            .background(Color.blue.opacity(0.12), in: Capsule())
                            .foregroundStyle(.blue)
                    }
                    if let rtt = cfg.telemetry?.rttMs {
                        Text("\(rtt) ms")
                            .font(.caption2.monospacedDigit().weight(.semibold))
                            .padding(.horizontal, 6)
                            .padding(.vertical, 2)
                            .background(Color.green.opacity(0.14), in: Capsule())
                            .foregroundStyle(.green)
                    }
                }

                Button {
                    showGameBoostSheet = true
                } label: {
                    HStack {
                        Label(
                            l10n.t("配置主备入口、游戏出口与抗丢包", "Configure Game Entry, Exit & FEC"),
                            systemImage: "slider.horizontal.3"
                        )
                        Spacer()
                        Image(systemName: "chevron.right")
                            .font(.caption.weight(.semibold))
                            .foregroundStyle(.tertiary)
                    }
                }
                .font(.subheadline)
            }
            .padding(.vertical, 4)
        } header: {
            Text(l10n.t("游戏加速", "Game Boost"))
        }
    }

    // MARK: - 1. Native Smart Mesh VPN Overview & Preset

    private var nativeSmartVpnOverviewSection: some View {
        Section {
            VStack(alignment: .leading, spacing: 10) {
                HStack(alignment: .center, spacing: 8) {
                    VStack(alignment: .leading, spacing: 3) {
                        Text(l10n.t("MeshHarbor 原生落地与模板分组", "MeshHarbor Native Smart VPN"))
                            .font(.headline)
                        Text(l10n.t("零订阅 · 自动选路与加密组网", "Zero-Subscription · Smart Auto-Routing"))
                            .font(.caption)
                            .foregroundStyle(.secondary)
                    }
                    Spacer()
                    Button {
                        Task { await appState.syncVpnTopology() }
                    } label: {
                        if appState.isSyncingTopology {
                            ProgressView()
                                .controlSize(.small)
                        } else {
                            Label(l10n.t("同步", "Sync"), systemImage: "arrow.clockwise")
                                .font(.caption.weight(.medium))
                        }
                    }
                    .buttonStyle(.bordered)
                    .controlSize(.small)
                    .disabled(appState.isSyncingTopology)
                }

                if let pillText = activeSmartPathPillText {
                    Text(pillText)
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

                if let topo = appState.smartTopology {
                    Picker(
                        l10n.t("模板预设", "Template Preset"),
                        selection: Binding(
                            get: { topo.profile.templatePreset },
                            set: { preset in
                                Task { await appState.setTemplatePreset(preset) }
                            }
                        )
                    ) {
                        Text(l10n.t("完整 40+", "Full 40+")).tag(TemplatePreset.full)
                        Text(l10n.t("精选", "Essential")).tag(TemplatePreset.essential)
                        Text(l10n.t("精简", "Minimal")).tag(TemplatePreset.minimal)
                    }
                    .pickerStyle(.segmented)
                }
            }
            .padding(.vertical, 4)
        } header: {
            Text(l10n.t("原生智能 VPN", "Native Smart VPN"))
        }
    }

    // MARK: - 2. Visible Regions & Granted Exit Nodes (RBAC)

    private func nativeRegionsAndExitsSection(topo: VpnSmartTopology) -> some View {
        let mainGroup = appState.nativeTemplateGroups
            .first(where: { $0.name == SmartPathDisplayHelper.mainGroupName })
        let mainSelected = mainGroup?.selected ?? topo.profile.groupSelections[SmartPathDisplayHelper.mainGroupName]

        return Section {
            if topo.exits.isEmpty {
                Text(
                    l10n.t(
                        "当前账号暂未分配出口节点，请联系管理员授权或使用下方外部订阅。",
                        "No exit nodes granted to this account yet. Contact your admin or import an external subscription below."
                    )
                )
                .font(.caption)
                .foregroundStyle(.secondary)
            } else {
                if !topo.regions.isEmpty {
                    ScrollView(.horizontal, showsIndicators: false) {
                        HStack(spacing: 8) {
                            ForEach(topo.regions) { region in
                                let targetGroup = appState.nativeTemplateGroups
                                    .first(where: { $0.name == region.label || $0.name.contains(region.label) })?
                                    .name ?? region.label
                                let isSelected = mainSelected == targetGroup
                                Button {
                                    Task {
                                        await appState.selectTemplateGroup(group: SmartPathDisplayHelper.mainGroupName, member: targetGroup)
                                    }
                                } label: {
                                    Text("\(targetGroup) (\(region.onlineCount))")
                                        .font(.caption.weight(.medium))
                                        .padding(.horizontal, 10)
                                        .padding(.vertical, 6)
                                        .background(
                                            isSelected ? Color.accentColor : Color.secondary.opacity(0.14),
                                            in: Capsule()
                                        )
                                        .foregroundStyle(isSelected ? Color.white : Color.primary)
                                }
                                .buttonStyle(.plain)
                            }
                        }
                        .padding(.vertical, 2)
                    }
                }

                ForEach(topo.exits) { exitNode in
                    let target = exitNode.displayName
                    let isSelected = mainSelected == target
                    let smartPath = appState.selectedPaths.first(where: { $0.exitID == exitNode.nodeID })
                    let measuredRtt = smartPath?.rttMs.map(Int.init)
                        ?? mainGroup?.members.first(where: { $0.name == target || $0.name == exitNode.name })?.latencyMs
                    Button {
                        Task {
                            await appState.selectTemplateGroup(group: SmartPathDisplayHelper.mainGroupName, member: target)
                        }
                    } label: {
                        HStack(spacing: 10) {
                            Circle()
                                .fill(exitNode.online ? Color.green : Color.secondary.opacity(0.45))
                                .frame(width: 8, height: 8)

                            VStack(alignment: .leading, spacing: 2) {
                                Text(target)
                                    .font(.body)
                                    .foregroundStyle(.primary)
                                let parts = [
                                    exitNode.regionLabel ?? (exitNode.region.isEmpty ? nil : exitNode.region),
                                    smartPath?.formatCompactHint(isChinese: l10n.isChinese),
                                ].compactMap { $0 }
                                if !parts.isEmpty {
                                    Text(parts.joined(separator: " · "))
                                        .font(.caption)
                                        .foregroundStyle(.secondary)
                                        .lineLimit(2)
                                }
                            }

                            Spacer()

                            latencyOrDashBadge(measuredRtt)

                            if isSelected {
                                Image(systemName: "checkmark")
                                    .foregroundStyle(Color.accentColor)
                                    .fontWeight(.semibold)
                            }
                        }
                    }
                    .buttonStyle(.plain)
                }
            }
        } header: {
            HStack(spacing: 10) {
                Text(l10n.t("可用地区与出口节点", "Visible Regions & Exit Nodes"))
                Spacer()
                Text("\(topo.exits.filter(\.online).count)/\(topo.exits.count)")
                    .font(.caption.monospacedDigit())
                    .foregroundStyle(.secondary)
                if !topo.exits.isEmpty {
                    Button {
                        Task { await appState.runUrlTest(for: SmartPathDisplayHelper.mainGroupName) }
                    } label: {
                        if appState.isRunningUrlTest {
                            ProgressView()
                                .controlSize(.mini)
                        } else {
                            Label(l10n.t("测速", "Test Latency"), systemImage: "bolt.horizontal.circle")
                                .font(.caption.weight(.medium))
                                .textCase(nil)
                        }
                    }
                    .disabled(appState.isRunningUrlTest)
                }
            }
        }
    }

    // MARK: - 3. Built-in Template Policy Groups (Featured + Expandable 40+)

    private var selectNativeGroups: [ProxyGroupItem] {
        appState.nativeTemplateGroups.filter { $0.type == "select" && $0.name != "MeshHarbor Exit" }
    }

    private var featuredNativeGroups: [ProxyGroupItem] {
        let map = Dictionary(uniqueKeysWithValues: selectNativeGroups.map { ($0.name, $0) })
        return SmartVpnCatalog.featuredGroupNames.compactMap { map[$0] }
    }

    private var extraNativeGroups: [ProxyGroupItem] {
        let featuredSet = Set(SmartVpnCatalog.featuredGroupNames)
        return selectNativeGroups.filter { !featuredSet.contains($0.name) }
    }

    private var visibleTemplateGroups: [ProxyGroupItem] {
        let base = expandAllTemplates ? (featuredNativeGroups + extraNativeGroups) : featuredNativeGroups
        let q = templateSearchText.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        guard expandAllTemplates && !q.isEmpty else { return base }
        return base.filter {
            $0.name.lowercased().contains(q)
                || ($0.selected?.lowercased().contains(q) == true)
        }
    }

    private var nativeTemplateGroupsSection: some View {
        Section {
            if expandAllTemplates {
                HStack(spacing: 8) {
                    Image(systemName: "magnifyingglass")
                        .foregroundStyle(.secondary)
                    TextField(l10n.t("搜索模板分组…", "Search template groups…"), text: $templateSearchText)
                        .textInputAutocapitalization(.never)
                        .autocorrectionDisabled()
                }
            }

            ForEach(visibleTemplateGroups) { group in
                let activeMember = group.selected ?? group.members.first?.name ?? "DIRECT"
                let activeRtt = group.members.first(where: { $0.name == activeMember })?.latencyMs
                Button {
                    pickingTemplateGroupName = group.name
                } label: {
                    HStack(spacing: 10) {
                        VStack(alignment: .leading, spacing: 2) {
                            Text(group.name)
                                .font(.body)
                                .foregroundStyle(.primary)
                            Text(activeMember)
                                .font(.caption)
                                .foregroundStyle(Color.accentColor)
                        }
                        Spacer()
                        latencyOrDashBadge(activeRtt)
                        Image(systemName: "chevron.right")
                            .font(.caption.weight(.semibold))
                            .foregroundStyle(.tertiary)
                    }
                }
                .buttonStyle(.plain)
            }

            if !extraNativeGroups.isEmpty {
                Button {
                    expandAllTemplates.toggle()
                    if !expandAllTemplates {
                        templateSearchText = ""
                    }
                } label: {
                    HStack {
                        Label(
                            expandAllTemplates
                                ? l10n.t("收起至常用分组", "Show Featured Only")
                                : l10n.t("展开全部 \(selectNativeGroups.count) 个模板分组", "Show All \(selectNativeGroups.count) Template Groups"),
                            systemImage: expandAllTemplates ? "chevron.up.circle" : "chevron.down.circle"
                        )
                        .font(.subheadline.weight(.medium))
                        Spacer()
                    }
                }
            }
        } header: {
            Text(l10n.t("内置模板策略组", "Built-in Template Policy Groups"))
        }
    }

    // MARK: - 4. Remote Router Gateways (`manageable_gateways`)

    private func routerGatewaysSection(gateways: [VpnManageableGatewaySummary]) -> some View {
        Section(l10n.t("远程路由器网关", "Remote Router Gateways")) {
            ForEach(gateways) { gw in
                Button {
                    selectedGatewaySummary = gw
                } label: {
                    HStack(spacing: 10) {
                        Image(systemName: "wifi.router")
                            .foregroundStyle(gw.online ? Color.accentColor : Color.secondary)
                            .frame(width: 22)

                        VStack(alignment: .leading, spacing: 2) {
                            Text(gw.name)
                                .font(.body.weight(.medium))
                                .foregroundStyle(.primary)
                            Text(
                                "\(gw.online ? l10n.t("在线", "Online") : l10n.t("离线", "Offline")) · \(gatewayModeLabel(gw.gatewayMode)) · rev \(gw.appliedRev)/\(gw.desiredRev)"
                            )
                            .font(.caption)
                            .foregroundStyle(.secondary)
                        }

                        Spacer()

                        gatewayStateBadge(gw.applyState)

                        Image(systemName: "chevron.right")
                            .font(.caption.weight(.semibold))
                            .foregroundStyle(.tertiary)
                    }
                }
                .buttonStyle(.plain)
            }
        }
    }

    // MARK: - 5. External Subscription Policy Groups (100% Preserved)

    private var externalOnlyProxyGroups: [ProxyGroupItem] {
        let nativeNames = Set(appState.nativeTemplateGroups.map(\.name))
        if isSignedInPersonalAccount && appState.smartTopology != nil {
            return appState.snapshot.proxyGroups.filter { !nativeNames.contains($0.name) && $0.type != "mesh-exit" }
        }
        return appState.snapshot.proxyGroups
    }

    private var externalPolicyGroupsSection: some View {
        Group {
            if externalOnlyProxyGroups.isEmpty && (!isSignedInPersonalAccount || appState.smartTopology == nil) {
                Section(l10n.t("策略组与出口节点", "Policy Groups & Exit Nodes")) {
                    VStack(alignment: .leading, spacing: 8) {
                        Text(l10n.t("暂无可用策略组", "No Policy Groups Yet"))
                            .font(.headline)
                        Text(
                            l10n.t(
                                "在设置页登录 MeshHarbor 账号启用零订阅智能 VPN，或点击右上角导入 Clash YAML / Shadowrocket 订阅。",
                                "Sign in under Settings for Zero-Subscription Smart VPN, or tap + to import a Clash YAML / Shadowrocket subscription."
                            )
                        )
                        .font(.caption)
                        .foregroundStyle(.secondary)
                    }
                    .padding(.vertical, 4)
                }
            } else {
                ForEach(externalOnlyProxyGroups) { group in
                    Section {
                        ForEach(group.members) { node in
                            Button {
                                Task {
                                    await appState.selectProxyOutbound(group: group.name, outbound: node.name)
                                }
                            } label: {
                                HStack(spacing: 10) {
                                    Image(systemName: node.isMeshExitNode ? "globe.desk" : "network")
                                        .foregroundStyle(isNodeSelected(node, in: group) ? Color.accentColor : Color.secondary)
                                        .frame(width: 22)

                                    VStack(alignment: .leading, spacing: 2) {
                                        Text(node.name)
                                            .font(.body)
                                            .foregroundStyle(.primary)
                                        Text(nodeSubtitle(node))
                                            .font(.caption)
                                            .foregroundStyle(.secondary)
                                    }

                                    Spacer()

                                    latencyOrDashBadge(node.latencyMs)

                                    if isNodeSelected(node, in: group) {
                                        Image(systemName: "checkmark")
                                            .foregroundStyle(Color.accentColor)
                                            .fontWeight(.semibold)
                                    }
                                }
                            }
                            .buttonStyle(.plain)
                        }
                    } header: {
                        HStack {
                            Text(group.name)
                            Spacer()
                            Button {
                                Task { await appState.runUrlTest(for: group.name) }
                            } label: {
                                if appState.isRunningUrlTest {
                                    ProgressView()
                                        .controlSize(.mini)
                                } else {
                                    Label("URL-Test", systemImage: "bolt.horizontal.circle")
                                        .font(.caption)
                                }
                            }
                            .disabled(appState.isRunningUrlTest)
                        }
                    }
                }
            }
        }
    }

    // MARK: - 6. Custom External Clash Subscriptions Manager

    private var subscriptionsSection: some View {
        let customSubs = appState.subscriptionsView?.customSubscriptions ?? []
        let activeSubID = appState.subscriptionsView?.activeSubscriptionID
        let snapshotMatchesAccount = appState.snapshot.belongsStrictly(toAccountID: appState.activeAccount?.id)
        let localSnapshotSubs = snapshotMatchesAccount ? appState.snapshot.subscriptions : []

        return Section {
            if customSubs.isEmpty && localSnapshotSubs.isEmpty {
                Button {
                    showSubscriptionSheet = true
                } label: {
                    Label(
                        l10n.t("添加外部 Clash URL / 订阅", "Add Custom External Clash URL"),
                        systemImage: "square.and.arrow.down"
                    )
                }
            } else {
                ForEach(customSubs) { sub in
                    let isSelected = activeSubID == sub.id
                    HStack(spacing: 10) {
                        Button {
                            Task { await appState.selectSubscriptionProfile(profileID: sub.id) }
                        } label: {
                            HStack(spacing: 8) {
                                Image(systemName: isSelected ? "checkmark.circle.fill" : "circle")
                                    .foregroundStyle(isSelected ? Color.accentColor : Color.secondary)
                                VStack(alignment: .leading, spacing: 2) {
                                    Text(sub.name)
                                        .font(.body)
                                        .foregroundStyle(.primary)
                                    Text("\(sub.nodeCount) \(l10n.t("节点", "nodes")) · \(sub.updateIntervalHours)h · \(sub.url)")
                                        .font(.caption)
                                        .foregroundStyle(.secondary)
                                        .lineLimit(1)
                                }
                            }
                        }
                        .buttonStyle(.plain)

                        Spacer()

                        Button {
                            Task { await appState.syncSubscriptionProfile(profileID: sub.id) }
                        } label: {
                            Image(systemName: "arrow.clockwise")
                        }
                        .buttonStyle(.borderless)
                    }
                    .swipeActions(edge: .trailing) {
                        Button(role: .destructive) {
                            Task { await appState.removeCustomSubscription(profileID: sub.id) }
                        } label: {
                            Label(l10n.t("删除", "Delete"), systemImage: "trash")
                        }
                    }
                }

                ForEach(localSnapshotSubs) { sub in
                    HStack {
                        VStack(alignment: .leading, spacing: 2) {
                            Text(sub.name)
                                .font(.body)
                            Text("\(sub.format) · \(sub.nodeCount) \(l10n.t("节点", "nodes")) · \(sub.ruleCount) \(l10n.t("规则", "rules"))")
                                .font(.caption)
                                .foregroundStyle(.secondary)
                        }
                        Spacer()
                        if let url = sub.sourceURL, !url.isEmpty {
                            Button {
                                Task {
                                    try? await appState.importSubscription(
                                        name: sub.name,
                                        sourceURL: url,
                                        rawContent: nil,
                                        format: sub.format
                                    )
                                }
                            } label: {
                                Image(systemName: "arrow.clockwise")
                            }
                            .buttonStyle(.borderless)
                        }
                    }
                    .swipeActions(edge: .trailing) {
                        Button(role: .destructive) {
                            Task { await appState.deleteSubscription(sub) }
                        } label: {
                            Label(l10n.t("删除", "Delete"), systemImage: "trash")
                        }
                    }
                }

                Button {
                    showSubscriptionSheet = true
                } label: {
                    Label(
                        l10n.t("添加更多外部订阅", "Add External Subscription"),
                        systemImage: "plus.circle"
                    )
                }
            }
        } header: {
            Text(l10n.t("自定义外部订阅", "Custom External Subscriptions"))
        } footer: {
            Text(
                l10n.t(
                    "已编译快照版本 rev \(appState.snapshot.revision)，通过 App Group 原子同步给隧道扩展。",
                    "Compiled snapshot rev \(appState.snapshot.revision) synced atomically to tunnel extension."
                )
            )
        }
    }

    // MARK: - 7. DNS, Fake-IP, AdBlock, IPv6 & Custom Rules

    private var routingAndDnsSection: some View {
        Section(l10n.t("DNS 与安全防护", "DNS & Leak Protection")) {
            NavigationLink(value: ProxiesRoute.customRules) {
                HStack {
                    Label(l10n.t("自定义分流规则", "Custom Rules"), systemImage: "list.bullet.rectangle")
                    Spacer()
                    Text("\(appState.snapshot.vpnConfig.customRules.count)")
                        .foregroundStyle(.secondary)
                }
            }

            Toggle(
                isOn: Binding(
                    get: { appState.snapshot.vpnConfig.enableFakeIP },
                    set: { val in Task { await appState.updateVpnConfig { $0.enableFakeIP = val } } }
                )
            ) {
                Label("Fake-IP (198.18.0.0/15)", systemImage: "bolt.fill")
            }

            Toggle(
                isOn: Binding(
                    get: { appState.snapshot.vpnConfig.enableAdblock },
                    set: { val in Task { await appState.updateVpnConfig { $0.enableAdblock = val } } }
                )
            ) {
                Label(l10n.t("DNS 广告与追踪拦截", "DNS Ad & Tracker Blocking"), systemImage: "hand.raised.fill")
            }

            Picker(
                selection: Binding(
                    get: { appState.snapshot.vpnConfig.ipv6Policy },
                    set: { policy in Task { await appState.updateVpnConfig { $0.ipv6Policy = policy } } }
                )
            ) {
                ForEach(Ipv6Policy.allCases) { policy in
                    Text(l10n.ipv6PolicyTitle(policy)).tag(policy)
                }
            } label: {
                Label(l10n.t("IPv6 防泄漏策略", "IPv6 Policy"), systemImage: "lock.shield")
            }
        }
    }

    // MARK: - 8. On-Demand Wi-Fi Rules

    private var onDemandSection: some View {
        Section(l10n.t("自动化", "Automation")) {
            NavigationLink(value: ProxiesRoute.onDemandRules) {
                HStack {
                    Label(l10n.t("按需连接与 Wi-Fi 排除", "On-Demand & Trusted Wi-Fi"), systemImage: "wifi.circle")
                    Spacer()
                    Text(appState.onDemandConfig.enabled ? l10n.t("已开启", "On") : l10n.t("关闭", "Off"))
                        .foregroundStyle(.secondary)
                }
            }
        }
    }

    // MARK: - Helpers

    private var activeSmartPathPillText: String? {
        guard let topo = appState.smartTopology,
              let path = SmartPathDisplayHelper.resolveActiveSmartPath(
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

    private func gatewayModeLabel(_ mode: VpnGatewayMode) -> String {
        switch mode {
        case .off: return l10n.t("关闭", "Off")
        case .proxy: return l10n.t("代理", "Proxy")
        case .tun: return "TUN"
        case .routerMix: return l10n.t("混合透明", "Router Mix")
        }
    }

    private func gatewayStateBadge(_ state: VpnGatewayApplyState) -> some View {
        let (title, tint): (String, Color) = switch state {
        case .applied: (l10n.t("已生效", "Applied"), .green)
        case .pending: (l10n.t("待同步", "Pending"), .orange)
        case .failed: (l10n.t("失败", "Failed"), .red)
        }
        return Text(title)
            .font(.caption2.weight(.semibold))
            .padding(.horizontal, 8)
            .padding(.vertical, 3)
            .background(tint.opacity(0.14), in: Capsule())
            .foregroundStyle(tint)
    }

    private func isNodeSelected(_ node: ProxyNodeItem, in group: ProxyGroupItem) -> Bool {
        if appState.snapshot.vpnConfig.activeGroup == group.name {
            return appState.snapshot.vpnConfig.activeOutbound == node.name
                || group.selected == node.name
        }
        return group.selected == node.name
    }

    private func nodeSubtitle(_ node: ProxyNodeItem) -> String {
        if let server = node.server {
            if let port = node.port {
                return "\(node.protocolType) · \(server):\(port)"
            }
            return "\(node.protocolType) · \(server)"
        }
        return node.protocolType
    }

    private func latencyBadge(_ rtt: Int) -> some View {
        let tint: Color = rtt < 120 ? .green : (rtt < 300 ? .orange : .red)
        return Text("\(rtt) ms")
            .font(.caption.monospacedDigit().weight(.medium))
            .padding(.horizontal, 7)
            .padding(.vertical, 2)
            .background(tint.opacity(0.14), in: Capsule())
            .foregroundStyle(tint)
    }

    @ViewBuilder
    private func latencyOrDashBadge(_ rtt: Int?) -> some View {
        if let rtt {
            latencyBadge(rtt)
        } else {
            Text("—")
                .font(.caption.monospacedDigit().weight(.medium))
                .padding(.horizontal, 7)
                .padding(.vertical, 2)
                .background(Color.secondary.opacity(0.12), in: Capsule())
                .foregroundStyle(.secondary)
        }
    }
}

// MARK: - 1-Tap Template Group Picker Sheet

private struct TemplateGroupPickerSheet: View {
    @Environment(AppState.self) private var appState
    @Environment(\.dismiss) private var dismiss
    private let l10n = L10n.shared

    let group: ProxyGroupItem

    private var liveGroup: ProxyGroupItem {
        appState.nativeTemplateGroups.first(where: { $0.name == group.name }) ?? group
    }

    var body: some View {
        NavigationStack {
            List {
                ForEach(liveGroup.members) { member in
                    let isSelected = liveGroup.selected == member.name
                    Button {
                        Task {
                            await appState.selectTemplateGroup(group: liveGroup.name, member: member.name)
                            dismiss()
                        }
                    } label: {
                        HStack(spacing: 10) {
                            Text(member.name)
                                .foregroundStyle(.primary)
                            Spacer()
                            if let rtt = member.latencyMs {
                                let tint: Color = rtt < 120 ? .green : (rtt < 300 ? .orange : .red)
                                Text("\(rtt) ms")
                                    .font(.caption.monospacedDigit().weight(.medium))
                                    .padding(.horizontal, 7)
                                    .padding(.vertical, 2)
                                    .background(tint.opacity(0.14), in: Capsule())
                                    .foregroundStyle(tint)
                            } else {
                                Text("—")
                                    .font(.caption.monospacedDigit().weight(.medium))
                                    .padding(.horizontal, 7)
                                    .padding(.vertical, 2)
                                    .background(Color.secondary.opacity(0.12), in: Capsule())
                                    .foregroundStyle(.secondary)
                            }
                            if isSelected {
                                Image(systemName: "checkmark")
                                    .foregroundStyle(Color.accentColor)
                                    .fontWeight(.semibold)
                            }
                        }
                    }
                    .buttonStyle(.plain)
                }
            }
            .listStyle(.insetGrouped)
            .navigationTitle(liveGroup.name)
            .navigationBarTitleDisplayMode(.inline)
            .toolbar {
                ToolbarItem(placement: .cancellationAction) {
                    Button(l10n.t("关闭", "Close")) { dismiss() }
                }
                ToolbarItem(placement: .primaryAction) {
                    Button {
                        Task { await appState.runUrlTest(for: liveGroup.name) }
                    } label: {
                        if appState.isRunningUrlTest {
                            ProgressView()
                                .controlSize(.small)
                        } else {
                            Label(l10n.t("测速", "Probe"), systemImage: "bolt.horizontal.circle")
                        }
                    }
                    .disabled(appState.isRunningUrlTest)
                }
            }
        }
    }
}

// MARK: - Remote Router Gateway Management Sheet

private struct RouterGatewayDetailSheet: View {
    @Environment(AppState.self) private var appState
    @Environment(\.dismiss) private var dismiss
    private let l10n = L10n.shared

    let summary: VpnManageableGatewaySummary

    @State private var status: VpnGatewayStatus?
    @State private var isLoading = true
    @State private var isSaving = false
    @State private var isProbing = false
    @State private var probeResult: VpnGatewayProbeResult?
    @State private var errorMessage: String?

    private var selectableTargets: [String] {
        var targets = ["🚀 节点选择", "♻️ 自动选择"]
        if let topo = appState.smartTopology {
            for r in topo.regions where !targets.contains(r.label) {
                targets.append(r.label)
            }
            for e in topo.exits where !targets.contains(e.displayName) {
                targets.append(e.displayName)
            }
        }
        targets.append(contentsOf: ["DIRECT", "REJECT"])
        return targets
    }

    var body: some View {
        NavigationStack {
            List {
                if let errorMessage {
                    Section {
                        Label(errorMessage, systemImage: "exclamationmark.triangle.fill")
                            .foregroundStyle(.red)
                            .font(.callout)
                    }
                }

                if isLoading && status == nil {
                    Section {
                        HStack {
                            Spacer()
                            ProgressView()
                            Spacer()
                        }
                        .padding(.vertical, 16)
                    }
                } else if let gw = status {
                    Section(l10n.t("状态与模式", "Status & Mode")) {
                        HStack {
                            Text(l10n.t("应用状态", "Apply State"))
                            Spacer()
                            Text("\(applyStateTitle(gw.applyState)) · rev \(gw.appliedRev)/\(gw.desiredRev)")
                                .font(.caption.monospacedDigit().weight(.semibold))
                                .foregroundStyle(applyStateColor(gw.applyState))
                        }

                        if let err = gw.applyError, !err.isEmpty {
                            Text(err)
                                .font(.caption)
                                .foregroundStyle(.red)
                        }

                        Toggle(
                            l10n.t("启用路由器 VPN 网关", "Enable Router VPN Gateway"),
                            isOn: Binding(
                                get: { gw.enabled },
                                set: { enabled in
                                    var next = gw
                                    next.enabled = enabled
                                    if enabled && next.gatewayMode == .off {
                                        next.gatewayMode = .routerMix
                                    }
                                    Task { await saveGateway(next) }
                                }
                            )
                        )
                        .disabled(isSaving)

                        Picker(
                            l10n.t("透明网关模式", "Gateway Mode"),
                            selection: Binding(
                                get: { gw.gatewayMode },
                                set: { mode in
                                    var next = gw
                                    next.gatewayMode = mode
                                    next.enabled = mode != .off
                                    Task { await saveGateway(next) }
                                }
                            )
                        ) {
                            ForEach(availableGatewayModes(for: gw)) { mode in
                                Text(gatewayModeLabel(mode)).tag(mode)
                            }
                        }
                        .disabled(isSaving)

                        Picker(
                            l10n.t("路由模式", "Route Mode"),
                            selection: Binding(
                                get: { gw.routeMode },
                                set: { rm in
                                    var next = gw
                                    next.routeMode = rm
                                    Task { await saveGateway(next) }
                                }
                            )
                        ) {
                            ForEach(RouteMode.allCases) { mode in
                                Text(l10n.routeModeTitle(mode)).tag(mode)
                            }
                        }
                        .disabled(isSaving)

                        Picker(
                            l10n.t("模板预设", "Template Preset"),
                            selection: Binding(
                                get: { gw.templatePreset },
                                set: { preset in
                                    var next = gw
                                    next.templatePreset = preset
                                    Task { await saveGateway(next) }
                                }
                            )
                        ) {
                            Text(l10n.t("完整 40+", "Full 40+")).tag(TemplatePreset.full)
                            Text(l10n.t("精选", "Essential")).tag(TemplatePreset.essential)
                            Text(l10n.t("精简", "Minimal")).tag(TemplatePreset.minimal)
                        }
                        .disabled(isSaving)
                    }

                    Section(l10n.t("路由器模板策略组", "Router Template Groups")) {
                        let groupKeys = Array(
                            NSOrderedSet(array: SmartVpnCatalog.featuredGroupNames + Array(gw.groupSelections.keys))
                        ).compactMap { $0 as? String }
                        ForEach(groupKeys, id: \.self) { gName in
                            let options = gName == "🚀 节点选择"
                                ? selectableTargets.filter { $0 != "🚀 节点选择" && $0 != "REJECT" }
                                : selectableTargets
                            let fallback = gName == "🧭 国内优先"
                                ? "DIRECT"
                                : (gName == "🛡 广告拦截" ? "REJECT" : "🚀 节点选择")
                            let current = gw.groupSelections[gName] ?? fallback
                            let pickerOptions = options.contains(current) ? options : ([current] + options)

                            Picker(
                                gName,
                                selection: Binding(
                                    get: { current },
                                    set: { target in
                                        var next = gw
                                        next.groupSelections[gName] = target
                                        Task { await saveGateway(next) }
                                    }
                                )
                            ) {
                                ForEach(pickerOptions, id: \.self) { opt in
                                    Text(opt).tag(opt)
                                }
                            }
                            .disabled(isSaving)
                        }
                    }

                    Section(l10n.t("延迟探测", "Latency Probe")) {
                        Button {
                            Task { await runProbe() }
                        } label: {
                            HStack {
                                if isProbing {
                                    ProgressView()
                                        .controlSize(.small)
                                    Text(l10n.t("探测中…", "Probing…"))
                                } else {
                                    Label(l10n.t("从路由器运行测速探测", "Run Probe from Router"), systemImage: "bolt.horizontal.circle")
                                }
                            }
                        }
                        .disabled(isProbing || !gw.online)

                        if let pr = probeResult {
                            if let err = pr.error, !err.isEmpty {
                                Text(err)
                                    .font(.caption)
                                    .foregroundStyle(.red)
                            }
                            ForEach(pr.results) { item in
                                let exitName = appState.smartTopology?.exits
                                    .first(where: { $0.nodeID == item.targetID })?.name ?? item.targetID
                                HStack {
                                    VStack(alignment: .leading, spacing: 2) {
                                        Text("📍 \(exitName)")
                                            .font(.subheadline.weight(.medium))
                                        if let detail = item.error ?? item.transport.map(SelectedPathSummary.formatProtocol), !detail.isEmpty {
                                            Text(detail)
                                                .font(.caption)
                                                .foregroundStyle(item.ok ? Color.secondary : Color.red)
                                        }
                                    }
                                    Spacer()
                                    if let rtt = item.rttMs, item.ok {
                                        let tint: Color = rtt < 120 ? .green : (rtt < 300 ? .orange : .red)
                                        Text("\(rtt) ms")
                                            .font(.caption.monospacedDigit().weight(.medium))
                                            .padding(.horizontal, 7)
                                            .padding(.vertical, 2)
                                            .background(tint.opacity(0.14), in: Capsule())
                                            .foregroundStyle(tint)
                                    } else {
                                        Text(l10n.t("失败", "Failed"))
                                            .font(.caption.weight(.medium))
                                            .foregroundStyle(.red)
                                    }
                                }
                            }
                        }
                    }
                }
            }
            .listStyle(.insetGrouped)
            .navigationTitle(status?.agentName ?? summary.name)
            .navigationBarTitleDisplayMode(.inline)
            .toolbar {
                ToolbarItem(placement: .cancellationAction) {
                    Button(l10n.t("关闭", "Close")) { dismiss() }
                }
                ToolbarItem(placement: .primaryAction) {
                    Button {
                        Task { await loadGateway() }
                    } label: {
                        Image(systemName: "arrow.clockwise")
                    }
                    .disabled(isLoading || isSaving)
                }
            }
            .task {
                await loadGateway()
            }
        }
    }

    private func availableGatewayModes(for gw: VpnGatewayStatus) -> [VpnGatewayMode] {
        let capsModes = gw.liveCaps?.gatewayModes ?? summary.gatewayModes
        let parsed = capsModes.map { VpnGatewayMode.fromWire($0) }
        var unique: [VpnGatewayMode] = []
        for m in parsed where !unique.contains(m) {
            unique.append(m)
        }
        return unique.isEmpty ? VpnGatewayMode.allCases : unique
    }

    private func gatewayModeLabel(_ mode: VpnGatewayMode) -> String {
        switch mode {
        case .off: return l10n.t("关闭", "Off")
        case .proxy: return l10n.t("代理端口", "Proxy")
        case .tun: return "TUN"
        case .routerMix: return l10n.t("混合透明", "Router Mix")
        }
    }

    private func applyStateTitle(_ state: VpnGatewayApplyState) -> String {
        switch state {
        case .applied: return l10n.t("已生效", "Applied")
        case .pending: return l10n.t("待同步", "Pending")
        case .failed: return l10n.t("失败", "Failed")
        }
    }

    private func applyStateColor(_ state: VpnGatewayApplyState) -> Color {
        switch state {
        case .applied: return .green
        case .pending: return .orange
        case .failed: return .red
        }
    }

    private func loadGateway() async {
        isLoading = true
        errorMessage = nil
        defer { isLoading = false }
        do {
            status = try await appState.fetchGatewayStatus(agentID: summary.agentID)
        } catch {
            errorMessage = error.localizedDescription
        }
    }

    private func saveGateway(_ next: VpnGatewayStatus) async {
        isSaving = true
        errorMessage = nil
        defer { isSaving = false }
        do {
            status = try await appState.updateGatewayConfig(next)
        } catch {
            errorMessage = error.localizedDescription
        }
    }

    private func runProbe() async {
        isProbing = true
        errorMessage = nil
        defer { isProbing = false }
        do {
            probeResult = try await appState.probeGateway(agentID: summary.agentID)
        } catch {
            errorMessage = error.localizedDescription
        }
    }
}
