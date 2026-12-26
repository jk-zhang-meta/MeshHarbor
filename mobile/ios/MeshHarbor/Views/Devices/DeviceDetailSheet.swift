import SwiftUI

/// Action sheet presented when tapping any peer in `DevicesView` or `DashboardView`:
/// - Remote Desktop View-Only Screen (forwarding `share_grant_id` on shared devices)
/// - Quick Drop (text / file / photo transfer via `quickdrop.send`)
/// - Built-in MeshHarbor SSH Terminal & SFTP File Browser
/// - Wake-on-LAN (`wol.wake`) for offline devices
/// - Safe Power Controls (`Lock / Sleep / Reboot`) with mandatory confirmation alert for online owned devices
/// - Set as Exit Node
struct DeviceDetailSheet: View {
    let device: FleetDevice
    let onOpenScreenViewer: (FleetDevice) -> Void
    let onOpenSSH: (FleetDevice) -> Void
    let onOpenFileTransfer: (FleetDevice) -> Void
    var onOpenQuickDrop: ((FleetDevice) -> Void)? = nil

    @Environment(AppState.self) private var appState
    @Environment(\.dismiss) private var dismiss

    private let l10n = L10n.shared

    @State private var isWaking = false
    @State private var customMacAddress = ""
    @State private var showMacField = false
    @State private var pendingPowerAction: DevicePowerAction?
    @State private var isSendingPower = false

    var body: some View {
        NavigationStack {
            List {
                headerSection

                if !device.online && !device.isSelf && device.supportsWol {
                    wakeOnLanSection
                }

                remoteActionsSection

                if device.online && device.isOwned && !device.isSelf && device.supportsPower {
                    safePowerSection
                }
            }
            .listStyle(.insetGrouped)
            .navigationTitle(device.name)
            .navigationBarTitleDisplayMode(.inline)
            .toolbar {
                ToolbarItem(placement: .cancellationAction) {
                    Button(l10n.t("关闭", "Close")) { dismiss() }
                }
            }
            .alert(
                powerAlertTitle,
                isPresented: Binding(
                    get: { pendingPowerAction != nil },
                    set: { if !$0 { pendingPowerAction = nil } }
                ),
                presenting: pendingPowerAction
            ) { action in
                Button(
                    powerActionButtonTitle(action),
                    role: action == .reboot ? .destructive : nil
                ) {
                    pendingPowerAction = nil
                    Task {
                        isSendingPower = true
                        await appState.sendDevicePowerAction(device, action: action)
                        isSendingPower = false
                    }
                }
                Button(l10n.t("取消", "Cancel"), role: .cancel) {
                    pendingPowerAction = nil
                }
            } message: { action in
                Text(powerAlertMessage(action))
            }
        }
        .presentationDetents([.medium, .large])
    }

    // MARK: - Header & Metadata

    private var headerSection: some View {
        Section {
            HStack(spacing: 14) {
                ZStack {
                    RoundedRectangle(cornerRadius: 12, style: .continuous)
                        .fill((device.online ? Color.accentColor : Color.secondary).opacity(0.14))
                        .frame(width: 48, height: 48)
                    Image(systemName: device.sfSymbolName)
                        .font(.title2)
                        .foregroundStyle(device.online ? Color.accentColor : Color.secondary)
                }

                VStack(alignment: .leading, spacing: 3) {
                    HStack(spacing: 6) {
                        Text(device.name)
                            .font(.headline)
                        if device.isSelf {
                            Text(l10n.t("本机", "This Device"))
                                .font(.caption2.weight(.semibold))
                                .padding(.horizontal, 6)
                                .padding(.vertical, 2)
                                .background(Color.accentColor.opacity(0.16), in: Capsule())
                                .foregroundStyle(Color.accentColor)
                        } else if device.isSharedDevice {
                            Text(l10n.t("共享设备", "Shared"))
                                .font(.caption2.weight(.semibold))
                                .padding(.horizontal, 6)
                                .padding(.vertical, 2)
                                .background(Color.teal.opacity(0.16), in: Capsule())
                                .foregroundStyle(.teal)
                        }
                    }
                    HStack(spacing: 6) {
                        Circle()
                            .fill(device.online ? Color.green : Color.secondary)
                            .frame(width: 8, height: 8)
                        Text(device.online ? l10n.t("在线", "Online") : l10n.t("离线", "Offline"))
                            .font(.subheadline)
                            .foregroundStyle(.secondary)
                        if let ip = device.overlayIP {
                            Text("· \(ip)")
                                .font(.subheadline.monospacedDigit())
                                .foregroundStyle(.secondary)
                        }
                    }
                }
            }
            .padding(.vertical, 4)

            LabeledContent(l10n.t("设备类别", "Device Class"), value: deviceClassLabel(device.effectiveDeviceClass))

            if !device.tags.isEmpty {
                LabeledContent(l10n.t("标签", "Tags"), value: device.tags.map { "#\($0)" }.joined(separator: " "))
            }
            if let owner = device.ownerLabel {
                LabeledContent(l10n.t("所属账号", "Account"), value: owner)
            }
            if let version = device.version {
                LabeledContent(l10n.t("Agent 版本", "Agent Version"), value: version)
            }
            if let rtt = device.rttMs {
                LabeledContent(l10n.t("延迟", "Latency"), value: "\(rtt) ms")
            }
        }
    }

    // MARK: - Wake-on-LAN (`wol.wake`) for Offline Devices

    private var wakeOnLanSection: some View {
        Section {
            Button {
                Task {
                    isWaking = true
                    let overrideMac = customMacAddress.trimmingCharacters(in: .whitespacesAndNewlines)
                    await appState.wakeDevice(device, mac: overrideMac.isEmpty ? nil : overrideMac)
                    isWaking = false
                }
            } label: {
                HStack {
                    if isWaking {
                        ProgressView()
                            .padding(.trailing, 4)
                    } else {
                        Image(systemName: "power.circle.fill")
                            .foregroundStyle(.green)
                    }
                    VStack(alignment: .leading, spacing: 2) {
                        Text(l10n.t("远程唤醒 (Wake-on-LAN)", "Wake Device (Wake-on-LAN)"))
                            .fontWeight(.semibold)
                            .foregroundStyle(.primary)
                        Text(
                            l10n.t(
                                "经由同局域网在线中继节点广播 WoL 魔术包",
                                "Broadcasts a WoL magic packet via an online LAN peer"
                            )
                        )
                        .font(.caption)
                        .foregroundStyle(.secondary)
                    }
                }
            }
            .disabled(isWaking)

            DisclosureGroup(l10n.t("指定 MAC 地址（可选）", "Custom MAC Address (Optional)"), isExpanded: $showMacField) {
                TextField(device.macAddress ?? "AA:BB:CC:DD:EE:FF", text: $customMacAddress)
                    .font(.body.monospaced())
                    .textInputAutocapitalization(.characters)
                    .autocorrectionDisabled()
            }
        } header: {
            Text(l10n.t("离线唤醒", "Wake Offline Device"))
        }
    }

    // MARK: - Remote Actions

    private var remoteActionsSection: some View {
        Section {
            Button {
                dismiss()
                onOpenScreenViewer(device)
            } label: {
                Label {
                    VStack(alignment: .leading, spacing: 2) {
                        Text(l10n.t("远程查看屏幕（只读 + 放大 + 批注）", "Remote Desktop (View-Only + Annotate)"))
                            .foregroundStyle(.primary)
                        Text(
                            device.shareGrantID != nil
                                ? l10n.t("携带共享授权凭证连接硬件 H.264 画面", "Connects with verified share grant over hardware H.264")
                                : l10n.t("硬件解码 H.264、双指缩放、激光笔与画笔批注", "Hardware H.264, pinch zoom, laser & pen annotations")
                        )
                        .font(.caption)
                        .foregroundStyle(.secondary)
                    }
                } icon: {
                    Image(systemName: "play.display")
                        .foregroundStyle(Color.accentColor)
                }
            }
            .disabled(device.isSelf || !device.online || !device.supportsRemoteView)

            if let onOpenQuickDrop {
                Button {
                    dismiss()
                    onOpenQuickDrop(device)
                } label: {
                    Label {
                        VStack(alignment: .leading, spacing: 2) {
                            Text(l10n.t("隔空快传 (Quick Drop)", "Quick Drop"))
                                .foregroundStyle(.primary)
                            Text(l10n.t("一键发送文本、链接、照片或文件到此设备", "Send text, links, photos, or files directly to this device"))
                                .font(.caption)
                                .foregroundStyle(.secondary)
                        }
                    } icon: {
                        Image(systemName: "paperplane.circle.fill")
                            .foregroundStyle(.blue)
                    }
                }
                .disabled(device.isSelf || !device.online)
            }

            Button {
                dismiss()
                onOpenSSH(device)
            } label: {
                Label {
                    VStack(alignment: .leading, spacing: 2) {
                        Text(l10n.t("SSH 终端", "SSH Terminal"))
                            .foregroundStyle(.primary)
                        Text(l10n.t("免密连接 MeshHarbor 内置 SSH，无需开放 22 端口", "Passwordless MeshHarbor SSH over encrypted overlay"))
                            .font(.caption)
                            .foregroundStyle(.secondary)
                    }
                } icon: {
                    Image(systemName: "terminal")
                        .foregroundStyle(.indigo)
                }
            }
            .disabled(device.isSelf || !device.online || !device.supportsSSH)

            Button {
                dismiss()
                onOpenFileTransfer(device)
            } label: {
                Label {
                    VStack(alignment: .leading, spacing: 2) {
                        Text(l10n.t("文件浏览与传输 (SFTP)", "Browse & Transfer Files (SFTP)"))
                            .foregroundStyle(.primary)
                        Text(l10n.t("浏览远端目录、下载文件或上传文档与照片", "Browse remote folders, download, or upload via SFTP"))
                            .font(.caption)
                            .foregroundStyle(.secondary)
                    }
                } icon: {
                    Image(systemName: "folder.badge.gearshape")
                        .foregroundStyle(.teal)
                }
            }
            .disabled(device.isSelf || !device.online || !device.supportsSFTP)

            Button {
                Task {
                    await appState.setDeviceAsExitNode(device)
                    dismiss()
                }
            } label: {
                Label {
                    VStack(alignment: .leading, spacing: 2) {
                        Text(l10n.t("设为出口节点", "Set as Exit Node"))
                            .foregroundStyle(.primary)
                        Text(
                            device.isExitNode
                                ? l10n.t("将外网流量经此节点转发", "Route internet egress via this MeshHarbor node")
                                : l10n.t("此设备尚未在控制台批准为出口节点", "Exit node approval required in admin console")
                        )
                        .font(.caption)
                        .foregroundStyle(.secondary)
                    }
                } icon: {
                    Image(systemName: "globe.badge.chevron.backward")
                        .foregroundStyle(.orange)
                }
            }
            .disabled(device.isSelf || !device.online || !device.isExitNode)
        } header: {
            Text(l10n.t("远程操作", "Actions"))
        } footer: {
            if device.isSelf {
                Text(l10n.t("当前为本机设备，不可对自己发起远程查看、SSH 或文件传输。", "This is your current device; remote viewing, SSH, and file transfer target other peers."))
            }
        }
    }

    // MARK: - Safe Power Controls (`Lock / Sleep / Reboot`) for Online Owned Devices

    private var safePowerSection: some View {
        Section {
            HStack(spacing: 10) {
                powerControlButton(
                    action: .lock,
                    title: l10n.t("锁屏", "Lock"),
                    symbol: "lock.fill",
                    tint: .blue
                )
                powerControlButton(
                    action: .sleep,
                    title: l10n.t("睡眠", "Sleep"),
                    symbol: "moon.fill",
                    tint: .indigo
                )
                powerControlButton(
                    action: .reboot,
                    title: l10n.t("重启", "Reboot"),
                    symbol: "arrow.clockwise.circle.fill",
                    tint: .red
                )
            }
            .padding(.vertical, 4)
        } header: {
            Text(l10n.t("安全电源控制", "Safe Power Control"))
        } footer: {
            Text(
                l10n.t(
                    "仅对在线的自有设备开放，所有电源指令均需二次弹窗确认。",
                    "Available only for your online owned devices; every power command requires explicit confirmation."
                )
            )
        }
    }

    private func powerControlButton(
        action: DevicePowerAction,
        title: String,
        symbol: String,
        tint: Color
    ) -> some View {
        Button {
            pendingPowerAction = action
        } label: {
            VStack(spacing: 5) {
                Image(systemName: symbol)
                    .font(.headline)
                Text(title)
                    .font(.caption.weight(.semibold))
            }
            .frame(maxWidth: .infinity)
            .padding(.vertical, 10)
            .background(tint.opacity(0.12), in: RoundedRectangle(cornerRadius: 10, style: .continuous))
            .foregroundStyle(tint)
        }
        .buttonStyle(.plain)
        .disabled(isSendingPower)
    }

    // MARK: - Helpers

    private var powerAlertTitle: String {
        guard let action = pendingPowerAction else { return "" }
        switch action {
        case .lock: return l10n.t("确认锁定 \(device.name)？", "Lock \(device.name)?")
        case .sleep: return l10n.t("确认让 \(device.name) 进入睡眠？", "Put \(device.name) to Sleep?")
        case .reboot: return l10n.t("确认重启 \(device.name)？", "Reboot \(device.name)?")
        }
    }

    private func powerActionButtonTitle(_ action: DevicePowerAction) -> String {
        switch action {
        case .lock: return l10n.t("确认锁屏", "Lock Now")
        case .sleep: return l10n.t("确认睡眠", "Sleep Now")
        case .reboot: return l10n.t("确认重启", "Reboot Now")
        }
    }

    private func powerAlertMessage(_ action: DevicePowerAction) -> String {
        switch action {
        case .lock:
            return l10n.t("将立即锁定 \(device.name) 的桌面会话。", "This will immediately lock the active desktop session on \(device.name).")
        case .sleep:
            return l10n.t("设备进入睡眠后将暂时离线，可稍后通过 Wake-on-LAN 唤醒。", "\(device.name) will go offline until woken locally or via Wake-on-LAN.")
        case .reboot:
            return l10n.t("将安全重启 \(device.name)，当前未保存的工作可能会中断。", "This will reboot \(device.name) immediately and disconnect active sessions.")
        }
    }

    private func deviceClassLabel(_ cls: DeviceClassFilter) -> String {
        switch cls {
        case .desktop: return l10n.t("桌面电脑 (Desktop)", "Desktop")
        case .server: return l10n.t("服务器 (Server)", "Server")
        case .router: return l10n.t("路由器 (Router)", "Router")
        case .gpu: return l10n.t("GPU 算力节点", "GPU Server")
        case .mobile: return l10n.t("移动设备 (Mobile)", "Mobile")
        }
    }
}
