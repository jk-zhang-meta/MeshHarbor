import SwiftUI

/// Devices & Services Tab (`DevicesView`):
/// - Live fleet list (tap any PC -> `DeviceDetailSheet`)
/// - `mh expose` Services (one-tap `SFSafariViewController` launch)
/// - GPU Fleet telemetry card
/// - Pending Share Extension upload queue banner (if any)
struct DevicesView: View {
    @Environment(AppState.self) private var appState
    private let l10n = L10n.shared

    @State private var searchText = ""
    @State private var filterState = DeviceFilterState()
    @State private var showMoreFiltersSheet = false
    @State private var selectedDeviceForSheet: FleetDevice?
    @State private var viewerDevice: FleetDevice?
    @State private var fileTransferDevice: FleetDevice?
    @State private var sshNavigationDevice: FleetDevice?
    @State private var safariServiceURL: URL?

    private struct FilterRefreshKey: Equatable {
        let filter: DeviceFilterState
        let query: String
    }

    private struct OsFilterOption: Identifiable {
        let id: String
        let label: String
        let icon: String
    }

    private struct RoleFilterOption: Identifiable {
        let id: String
        let label: String
        let count: Int
        let icon: String
    }

    private var refreshKey: FilterRefreshKey {
        FilterRefreshKey(
            filter: filterState,
            query: searchText.trimmingCharacters(in: .whitespacesAndNewlines)
        )
    }

    var body: some View {
        NavigationStack {
            List {
                if !appState.pendingShares.isEmpty {
                    pendingSharesSection
                }

                if appState.activeAccount != nil {
                    filterStripSection
                }

                devicesSection
                servicesSection
                gpuFleetSection
            }
            .listStyle(.insetGrouped)
            .contentMargins(.bottom, 32, for: .scrollContent)
            .navigationTitle(l10n.t("设备与服务", "Devices & Services"))
            .searchable(
                text: $searchText,
                placement: .navigationBarDrawer(displayMode: .automatic),
                prompt: l10n.t("搜索设备、IP 或服务", "Search devices, IPs, or services")
            )
            .navigationDestination(item: $sshNavigationDevice) { device in
                SshTerminalView(device: device)
            }
            .toolbar {
                ToolbarItem(placement: .primaryAction) {
                    Button {
                        Task {
                            await appState.refreshFleetAndServices()
                            if !filterState.isEmpty || !refreshKey.query.isEmpty {
                                await appState.refreshDevices(filter: filterState, searchQuery: refreshKey.query)
                            }
                        }
                    } label: {
                        if appState.isRefreshingFleet || appState.isRefreshingDevices {
                            ProgressView()
                        } else {
                            Image(systemName: "arrow.clockwise")
                        }
                    }
                    .disabled(appState.isRefreshingFleet || appState.isRefreshingDevices)
                }
            }
            .refreshable {
                await appState.refreshFleetAndServices()
                if !filterState.isEmpty || !refreshKey.query.isEmpty {
                    await appState.refreshDevices(filter: filterState, searchQuery: refreshKey.query)
                }
            }
            .task(id: refreshKey) {
                guard appState.activeAccount != nil else { return }
                if filterState.isEmpty && refreshKey.query.isEmpty {
                    appState.clearDeviceFilters()
                    return
                }
                if !refreshKey.query.isEmpty {
                    try? await Task.sleep(for: .milliseconds(250))
                    guard !Task.isCancelled else { return }
                }
                await appState.refreshDevices(filter: filterState, searchQuery: refreshKey.query)
            }
            .sheet(isPresented: $showMoreFiltersSheet) {
                moreFiltersSheet
            }
            .sheet(item: $selectedDeviceForSheet) { device in
                DeviceDetailSheet(
                    device: device,
                    onOpenScreenViewer: { target in
                        viewerDevice = target
                    },
                    onOpenSSH: { target in
                        sshNavigationDevice = target
                    },
                    onOpenFileTransfer: { target in
                        fileTransferDevice = target
                    }
                )
            }
            .sheet(item: $fileTransferDevice) { device in
                FileTransferSheet(device: device)
            }
            .sheet(
                isPresented: Binding(
                    get: { safariServiceURL != nil },
                    set: { if !$0 { safariServiceURL = nil } }
                )
            ) {
                if let url = safariServiceURL {
                    SafariSheetView(url: url)
                        .ignoresSafeArea()
                }
            }
            .fullScreenCover(item: $viewerDevice) { device in
                ScreenViewerView(device: device)
            }
        }
    }

    // MARK: - Filtered Collections & Facets

    private var effectiveFacets: DeviceListFacets {
        appState.deviceFacets ?? DeviceListFacets.computeLocally(from: appState.devices)
    }

    private var effectiveOwners: [DeviceOwnerFacet] {
        if !appState.deviceOwners.isEmpty { return appState.deviceOwners }
        return DeviceListFacets.computeOwnersLocally(from: appState.devices)
    }

    private var showAccountFilter: Bool {
        effectiveOwners.count > 1
            || filterState.ownerUserID != nil
            || (appState.smartTopology?.isAdmin == true && !effectiveOwners.isEmpty)
    }

    private var filteredDevices: [FleetDevice] {
        let query = refreshKey.query
        if filterState.isEmpty && query.isEmpty {
            return appState.devices
        }
        let source = appState.filteredDevices ?? appState.devices
        return source.filter { filterState.matches($0, searchQuery: query) }
    }

    private var filteredServices: [ExposedService] {
        let query = searchText.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        guard !query.isEmpty else { return appState.services }
        return appState.services.filter {
            $0.name.lowercased().contains(query)
                || $0.url.lowercased().contains(query)
        }
    }

    // MARK: - Two-Tier Filter Strip & More Filters Sheet

    private var filterStripSection: some View {
        Section {
            ScrollView(.horizontal, showsIndicators: false) {
                HStack(spacing: 8) {
                    filterChip(
                        title: l10n.t("全部", "All"),
                        count: effectiveFacets.total,
                        selected: filterState.isEmpty
                    ) {
                        filterState = DeviceFilterState()
                    }

                    filterChip(
                        title: l10n.t("在线", "Online"),
                        count: effectiveFacets.online,
                        selected: filterState.presence == "online"
                    ) {
                        filterState.presence = (filterState.presence == "online") ? nil : "online"
                    }

                    filterChip(
                        title: l10n.t("离线", "Offline"),
                        count: effectiveFacets.offline,
                        selected: filterState.presence == "offline"
                    ) {
                        filterState.presence = (filterState.presence == "offline") ? nil : "offline"
                    }

                    filterChip(
                        title: l10n.t("自有", "Owned"),
                        count: effectiveFacets.owned,
                        selected: filterState.access == "owned"
                    ) {
                        filterState.access = (filterState.access == "owned") ? nil : "owned"
                    }

                    filterChip(
                        title: l10n.t("受邀", "Invited"),
                        count: effectiveFacets.invited,
                        selected: filterState.access == "invited"
                    ) {
                        filterState.access = (filterState.access == "invited") ? nil : "invited"
                    }

                    if effectiveFacets.ephemeral > 0 || filterState.access == "ephemeral" {
                        filterChip(
                            title: l10n.t("临时", "Ephemeral"),
                            count: effectiveFacets.ephemeral,
                            selected: filterState.access == "ephemeral"
                        ) {
                            filterState.access = (filterState.access == "ephemeral") ? nil : "ephemeral"
                        }
                    }

                    let advCount = filterState.activeAdvancedFilterCount
                    Button {
                        showMoreFiltersSheet = true
                    } label: {
                        HStack(spacing: 5) {
                            Image(systemName: "line.3.horizontal.decrease.circle")
                                .font(.caption)
                            Text(l10n.t("更多筛选", "More Filters"))
                                .font(.caption.weight(.medium))
                            if advCount > 0 {
                                Text("\(advCount)")
                                    .font(.caption2.weight(.bold).monospacedDigit())
                                    .padding(.horizontal, 5)
                                    .padding(.vertical, 1)
                                    .background(Color.white.opacity(0.25), in: Capsule())
                            }
                        }
                        .padding(.horizontal, 11)
                        .padding(.vertical, 6)
                        .background(
                            advCount > 0 ? Color.accentColor : Color(.secondarySystemGroupedBackground),
                            in: Capsule()
                        )
                        .foregroundStyle(advCount > 0 ? Color.white : Color.primary)
                        .overlay(
                            Capsule().stroke(
                                advCount > 0 ? Color.clear : Color.secondary.opacity(0.22),
                                lineWidth: 1
                            )
                        )
                    }
                    .buttonStyle(.plain)

                    if !filterState.isEmpty {
                        Button {
                            filterState = DeviceFilterState()
                        } label: {
                            HStack(spacing: 4) {
                                Image(systemName: "xmark.circle.fill")
                                    .font(.caption)
                                Text(l10n.t("重置", "Reset"))
                                    .font(.caption.weight(.medium))
                            }
                            .padding(.horizontal, 10)
                            .padding(.vertical, 6)
                            .background(Color.secondary.opacity(0.14), in: Capsule())
                            .foregroundStyle(.secondary)
                        }
                        .buttonStyle(.plain)
                    }
                }
                .padding(.vertical, 2)
            }
            .listRowInsets(EdgeInsets(top: 2, leading: 0, bottom: 2, trailing: 0))
            .listRowBackground(Color.clear)
        }
    }

    private func filterChip(
        title: String,
        count: Int,
        selected: Bool,
        action: @escaping () -> Void
    ) -> some View {
        Button(action: action) {
            HStack(spacing: 5) {
                Text(title)
                    .font(.caption.weight(.medium))
                Text("\(count)")
                    .font(.caption2.weight(.semibold).monospacedDigit())
                    .padding(.horizontal, 5)
                    .padding(.vertical, 1)
                    .background(
                        selected ? Color.white.opacity(0.24) : Color.secondary.opacity(0.14),
                        in: Capsule()
                    )
            }
            .padding(.horizontal, 11)
            .padding(.vertical, 6)
            .background(
                selected ? Color.accentColor : Color(.secondarySystemGroupedBackground),
                in: Capsule()
            )
            .foregroundStyle(selected ? Color.white : Color.primary)
            .overlay(
                Capsule().stroke(
                    selected ? Color.clear : Color.secondary.opacity(0.22),
                    lineWidth: 1
                )
            )
        }
        .buttonStyle(.plain)
    }

    private var moreFiltersSheet: some View {
        NavigationStack {
            List {
                Section(l10n.t("操作系统", "Operating System")) {
                    let osOptions: [OsFilterOption] = [
                        OsFilterOption(id: "linux", label: "Linux", icon: "server.rack"),
                        OsFilterOption(id: "windows", label: "Windows", icon: "pc"),
                        OsFilterOption(id: "macos", label: "macOS", icon: "desktopcomputer"),
                        OsFilterOption(id: "android", label: "Android", icon: "smartphone"),
                        OsFilterOption(id: "ios", label: "iOS", icon: "iphone"),
                    ]
                    ForEach(osOptions) { item in
                        let selected = filterState.os == item.id
                        Button {
                            filterState.os = selected ? nil : item.id
                        } label: {
                            HStack {
                                Label(item.label, systemImage: item.icon)
                                    .foregroundStyle(.primary)
                                Spacer()
                                Text("\(effectiveFacets.osCount(item.id))")
                                    .font(.caption.monospacedDigit())
                                    .foregroundStyle(.secondary)
                                if selected {
                                    Image(systemName: "checkmark")
                                        .font(.caption.weight(.bold))
                                        .foregroundStyle(Color.accentColor)
                                }
                            }
                        }
                    }
                }

                Section(l10n.t("角色能力", "Role")) {
                    let roleOptions: [RoleFilterOption] = [
                        RoleFilterOption(id: "vpn", label: "VPN", count: effectiveFacets.vpnNodes, icon: "globe.badge.chevron.backward"),
                        RoleFilterOption(id: "gpu", label: "GPU", count: effectiveFacets.gpuServers, icon: "cpu"),
                        RoleFilterOption(id: "relay", label: l10n.t("中继 Relay", "Relay"), count: effectiveFacets.relayNodes, icon: "point.3.connected.trianglepath.dotted"),
                    ]
                    ForEach(roleOptions) { item in
                        let selected = filterState.role == item.id
                        Button {
                            filterState.role = selected ? nil : item.id
                        } label: {
                            HStack {
                                Label(item.label, systemImage: item.icon)
                                    .foregroundStyle(.primary)
                                Spacer()
                                Text("\(item.count)")
                                    .font(.caption.monospacedDigit())
                                    .foregroundStyle(.secondary)
                                if selected {
                                    Image(systemName: "checkmark")
                                        .font(.caption.weight(.bold))
                                        .foregroundStyle(Color.accentColor)
                                }
                            }
                        }
                    }
                }

                if showAccountFilter {
                    Section(l10n.t("所属账号（平台管理员）", "Account (Platform Admin)")) {
                        Button {
                            filterState.ownerUserID = nil
                        } label: {
                            HStack {
                                Text(l10n.t("全部账号", "All Accounts"))
                                    .foregroundStyle(.primary)
                                Spacer()
                                if filterState.ownerUserID == nil {
                                    Image(systemName: "checkmark")
                                        .font(.caption.weight(.bold))
                                        .foregroundStyle(Color.accentColor)
                                }
                            }
                        }

                        ForEach(effectiveOwners) { owner in
                            let selected = filterState.ownerUserID == owner.userID
                            Button {
                                filterState.ownerUserID = selected ? nil : owner.userID
                            } label: {
                                HStack {
                                    VStack(alignment: .leading, spacing: 2) {
                                        Text(owner.label)
                                            .foregroundStyle(.primary)
                                        if let email = owner.email, !email.isEmpty, email != owner.label {
                                            Text(email)
                                                .font(.caption)
                                                .foregroundStyle(.secondary)
                                        }
                                    }
                                    Spacer()
                                    Text("\(owner.count)")
                                        .font(.caption.monospacedDigit())
                                        .foregroundStyle(.secondary)
                                    if selected {
                                        Image(systemName: "checkmark")
                                            .font(.caption.weight(.bold))
                                            .foregroundStyle(Color.accentColor)
                                    }
                                }
                            }
                        }
                    }
                }
            }
            .listStyle(.insetGrouped)
            .navigationTitle(l10n.t("更多筛选", "More Filters"))
            .navigationBarTitleDisplayMode(.inline)
            .toolbar {
                ToolbarItem(placement: .cancellationAction) {
                    if filterState.activeAdvancedFilterCount > 0 {
                        Button(l10n.t("清空", "Clear")) {
                            filterState.os = nil
                            filterState.role = nil
                            filterState.ownerUserID = nil
                        }
                    }
                }
                ToolbarItem(placement: .confirmationAction) {
                    Button(l10n.t("完成", "Done")) {
                        showMoreFiltersSheet = false
                    }
                }
            }
        }
        .presentationDetents([.medium, .large])
    }

    // MARK: - Sections

    private var pendingSharesSection: some View {
        Section(l10n.t("待续传分享队列", "Pending Share Queue")) {
            ForEach(appState.pendingShares) { item in
                HStack {
                    Image(systemName: "doc.badge.arrow.up")
                        .foregroundStyle(Color.accentColor)
                    VStack(alignment: .leading, spacing: 2) {
                        Text(item.fileName)
                            .font(.body)
                            .lineLimit(1)
                        Text("→ \(item.targetDeviceName) · \(ByteFormat.bytes(UInt64(max(item.sizeBytes, 0))))")
                            .font(.caption)
                            .foregroundStyle(.secondary)
                    }
                }
            }
            Button {
                Task { await appState.drainPendingShareQueue() }
            } label: {
                Label(l10n.t("立即重试发送", "Retry Pending Transfers"), systemImage: "arrow.clockwise.circle")
            }
        }
    }

    private var devicesSection: some View {
        Section {
            if filteredDevices.isEmpty {
                VStack(alignment: .leading, spacing: 6) {
                    Text(
                        appState.activeAccount == nil
                            ? l10n.t("未登录 MeshHarbor", "Not Signed In")
                            : l10n.t("暂无匹配设备", "No Devices Found")
                    )
                    .font(.headline)
                    Text(
                        appState.activeAccount == nil
                            ? l10n.t("请前往“设置”登录账号，以查看您的所有电脑、服务器与服务。", "Sign in under Settings to access your machines, services, and GPUs.")
                            : l10n.t("下拉刷新以同步最新在线状态。", "Pull to refresh your live fleet.")
                    )
                    .font(.caption)
                    .foregroundStyle(.secondary)
                }
                .padding(.vertical, 4)
            } else {
                ForEach(filteredDevices) { device in
                    Button {
                        selectedDeviceForSheet = device
                    } label: {
                        HStack(spacing: 12) {
                            Image(systemName: device.sfSymbolName)
                                .font(.title3)
                                .foregroundStyle(device.online ? Color.accentColor : Color.secondary)
                                .frame(width: 28)

                            VStack(alignment: .leading, spacing: 3) {
                                HStack(spacing: 6) {
                                    Text(device.name)
                                        .font(.body.weight(.medium))
                                        .foregroundStyle(.primary)
                                        .lineLimit(1)
                                    if device.isSelf {
                                        Text(l10n.t("本机", "This Device"))
                                            .font(.caption2.weight(.semibold))
                                            .padding(.horizontal, 6)
                                            .padding(.vertical, 1)
                                            .background(Color.accentColor.opacity(0.16), in: Capsule())
                                            .foregroundStyle(Color.accentColor)
                                    }
                                    if device.isExitNode {
                                        Text("EXIT")
                                            .font(.caption2.weight(.semibold))
                                            .padding(.horizontal, 5)
                                            .padding(.vertical, 1)
                                            .background(Color.orange.opacity(0.16), in: Capsule())
                                            .foregroundStyle(.orange)
                                    } else if device.isVpnNode {
                                        Text("VPN")
                                            .font(.caption2.weight(.semibold))
                                            .padding(.horizontal, 5)
                                            .padding(.vertical, 1)
                                            .background(Color.indigo.opacity(0.14), in: Capsule())
                                            .foregroundStyle(.indigo)
                                    }
                                    if device.gpuServer {
                                        Text("GPU")
                                            .font(.caption2.weight(.semibold))
                                            .padding(.horizontal, 5)
                                            .padding(.vertical, 1)
                                            .background(Color.purple.opacity(0.14), in: Capsule())
                                            .foregroundStyle(.purple)
                                    }
                                    if device.isInvited {
                                        Text(l10n.t("受邀", "Invited"))
                                            .font(.caption2.weight(.semibold))
                                            .padding(.horizontal, 5)
                                            .padding(.vertical, 1)
                                            .background(Color.teal.opacity(0.14), in: Capsule())
                                            .foregroundStyle(.teal)
                                    }
                                }

                                HStack(spacing: 6) {
                                    Circle()
                                        .fill(device.online ? Color.green : Color.secondary)
                                        .frame(width: 7, height: 7)
                                    Text(device.overlayIP ?? (device.online ? l10n.t("在线", "Online") : l10n.t("离线", "Offline")))
                                        .font(.caption.monospacedDigit())
                                        .foregroundStyle(.secondary)
                                    if let rtt = device.rttMs, device.online {
                                        Text("· \(rtt) ms")
                                            .font(.caption.monospacedDigit())
                                            .foregroundStyle(.secondary)
                                    }
                                    if showAccountFilter, let owner = device.ownerLabel {
                                        Text("· \(owner)")
                                            .font(.caption2)
                                            .foregroundStyle(.secondary)
                                            .lineLimit(1)
                                    }
                                }
                            }

                            Spacer()

                            Image(systemName: "chevron.right")
                                .font(.caption.weight(.semibold))
                                .foregroundStyle(.tertiary)
                        }
                        .padding(.vertical, 2)
                    }
                    .buttonStyle(.plain)
                }
            }
        } header: {
            if filterState.isEmpty && refreshKey.query.isEmpty {
                Text(l10n.t("我的设备 (\(effectiveFacets.online)/\(effectiveFacets.total) 在线)", "Devices (\(effectiveFacets.online)/\(effectiveFacets.total) Online)"))
            } else {
                Text(l10n.t("筛选结果 (\(filteredDevices.count)/\(effectiveFacets.total))", "Filtered Devices (\(filteredDevices.count)/\(effectiveFacets.total))"))
            }
        }
    }

    private var servicesSection: some View {
        Section(l10n.t("内网穿透服务 (mh expose)", "Exposed Services (mh expose)")) {
            if filteredServices.isEmpty {
                Text(l10n.t("暂无已暴露服务", "No active exposed services"))
                    .font(.subheadline)
                    .foregroundStyle(.secondary)
            } else {
                ForEach(filteredServices) { svc in
                    Button {
                        if let url = URL(string: svc.url) {
                            safariServiceURL = url
                        }
                    } label: {
                        HStack(spacing: 12) {
                            Image(systemName: "safari")
                                .font(.title3)
                                .foregroundStyle(svc.online ? Color.accentColor : Color.secondary)
                                .frame(width: 28)

                            VStack(alignment: .leading, spacing: 2) {
                                Text(svc.name)
                                    .font(.body)
                                    .foregroundStyle(.primary)
                                Text(svc.url)
                                    .font(.caption.monospaced())
                                    .foregroundStyle(.secondary)
                                    .lineLimit(1)
                            }

                            Spacer()

                            Image(systemName: "arrow.up.right.square")
                                .foregroundStyle(.secondary)
                        }
                    }
                    .buttonStyle(.plain)
                }
            }
        }
    }

    private var gpuFleetSection: some View {
        Section(l10n.t("GPU / NPU 算力集群", "GPU Fleet Status")) {
            if appState.gpuMetrics.isEmpty {
                Text(l10n.t("暂无 GPU 遥测节点", "No GPU telemetry reported"))
                    .font(.subheadline)
                    .foregroundStyle(.secondary)
            } else {
                ForEach(appState.gpuMetrics) { gpu in
                    VStack(alignment: .leading, spacing: 6) {
                        HStack {
                            Text(gpu.deviceName)
                                .font(.headline)
                            Spacer()
                            Text("\(Int(gpu.utilizationPercent.rounded()))%")
                                .font(.subheadline.monospacedDigit().weight(.semibold))
                                .foregroundStyle(gpu.utilizationPercent > 85 ? .orange : .green)
                        }

                        Text(gpu.gpuModel)
                            .font(.caption)
                            .foregroundStyle(.secondary)

                        ProgressView(value: gpu.memoryRatio)
                            .tint(gpu.memoryRatio > 0.88 ? .red : Color.accentColor)

                        HStack {
                            Text(
                                l10n.t(
                                    "显存 \(Int(gpu.memoryUsedMB)) / \(Int(gpu.memoryTotalMB)) MB",
                                    "VRAM \(Int(gpu.memoryUsedMB)) / \(Int(gpu.memoryTotalMB)) MB"
                                )
                            )
                            .font(.caption2.monospacedDigit())
                            .foregroundStyle(.secondary)

                            Spacer()

                            if let temp = gpu.temperatureC {
                                Text("\(Int(temp.rounded()))°C")
                                    .font(.caption2.monospacedDigit())
                                    .foregroundStyle(.secondary)
                            }
                            if let power = gpu.powerWatts {
                                Text("· \(Int(power.rounded()))W")
                                    .font(.caption2.monospacedDigit())
                                    .foregroundStyle(.secondary)
                            }
                        }
                    }
                    .padding(.vertical, 4)
                }
            }
        }
    }
}
