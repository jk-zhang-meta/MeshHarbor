import SwiftUI
import UIKit

enum InviteSheetMode: String, CaseIterable, Identifiable {
    case join
    case create

    var id: String { rawValue }
}

/// Unified Temporary Invitation Sheet:
/// - Join an external invite session (`invite.redeem` / `invite.leave`)
/// - Create a scoped temporary invite link/code for an owned device (`shares.invites_create`)
struct InviteSheetView: View {
    var initialMode: InviteSheetMode = .join

    @Environment(AppState.self) private var appState
    @Environment(\.dismiss) private var dismiss

    private let l10n = L10n.shared

    @State private var mode: InviteSheetMode = .join
    @State private var serverURL = AppGroupConstants.defaultServerURL
    @State private var inviteInput = ""

    // Create invite draft state
    @State private var selectedAgentID = ""
    @State private var permissions = SharePermissionSet(view: true, control: false, clipboard: false, files: false)
    @State private var expiresInSecs: UInt64 = 3600
    @State private var createdInvite: TemporaryInviteRecord?

    @State private var isSubmitting = false
    @State private var errorMessage: String?

    private var ownedDevices: [FleetDevice] {
        appState.devices.filter { $0.isOwned && !$0.isSelf }
    }

    private var canCreateInvite: Bool {
        appState.activeAccount?.hasUserIdentity == true
            && appState.activeAccount?.isInviteOnly == false
            && !ownedDevices.isEmpty
    }

    var body: some View {
        NavigationStack {
            Form {
                if canCreateInvite {
                    Section {
                        Picker(l10n.t("操作", "Action"), selection: $mode) {
                            Text(l10n.t("加入邀请", "Join Invite")).tag(InviteSheetMode.join)
                            Text(l10n.t("创建临时邀请", "Create Invite")).tag(InviteSheetMode.create)
                        }
                        .pickerStyle(.segmented)
                        .listRowInsets(EdgeInsets(top: 4, leading: 0, bottom: 4, trailing: 0))
                        .listRowBackground(Color.clear)
                    }
                }

                if mode == .join {
                    joinInviteContent
                } else {
                    createInviteContent
                }

                if let errorMessage {
                    Section {
                        Label(errorMessage, systemImage: "exclamationmark.triangle.fill")
                            .foregroundStyle(.red)
                            .font(.callout)
                    }
                }
            }
            .navigationTitle(l10n.t("临时邀请", "Temporary Invitations"))
            .navigationBarTitleDisplayMode(.inline)
            .toolbar {
                ToolbarItem(placement: .cancellationAction) {
                    Button(l10n.t("关闭", "Close")) { dismiss() }
                        .disabled(isSubmitting)
                }
                ToolbarItem(placement: .confirmationAction) {
                    if isSubmitting {
                        ProgressView()
                    } else if mode == .join {
                        Button(l10n.t("加入", "Join")) {
                            Task { await performJoin() }
                        }
                        .fontWeight(.semibold)
                        .disabled(inviteInput.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty)
                    } else if createdInvite == nil {
                        Button(l10n.t("生成邀请", "Generate")) {
                            Task { await performCreateInvite() }
                        }
                        .fontWeight(.semibold)
                        .disabled(selectedAgentID.isEmpty || !permissions.hasAnyInvitePermission)
                    }
                }
            }
            .onAppear {
                serverURL = appState.serverURLInput
                mode = (initialMode == .create && canCreateInvite) ? .create : .join
                if selectedAgentID.isEmpty {
                    selectedAgentID = ownedDevices.first?.id ?? ""
                }
            }
        }
    }

    // MARK: - Join Mode

    @ViewBuilder
    private var joinInviteContent: some View {
        if let account = appState.activeAccount, account.isInviteOnly {
            Section(l10n.t("当前临时邀请", "Active Invite Access")) {
                LabeledContent(l10n.t("服务器", "Server"), value: account.serverURL)
                if let inviteID = account.inviteID {
                    LabeledContent(l10n.t("邀请 ID", "Invite ID"), value: inviteID)
                }
                if let untilMs = account.inviteAccessUntilMs {
                    let date = Date(timeIntervalSince1970: Double(untilMs) / 1000.0)
                    LabeledContent(
                        l10n.t("到期时间", "Expires"),
                        value: date.formatted(date: .abbreviated, time: .shortened)
                    )
                }

                Button(role: .destructive) {
                    Task {
                        isSubmitting = true
                        await appState.leaveCurrentInvite()
                        isSubmitting = false
                        dismiss()
                    }
                } label: {
                    Label(l10n.t("退出该邀请访问", "Leave Invite"), systemImage: "rectangle.portrait.and.arrow.right")
                }
                .disabled(isSubmitting)
            }
        }

        Section {
            TextField(l10n.t("服务器地址", "Server URL"), text: $serverURL)
                .keyboardType(.URL)
                .textInputAutocapitalization(.never)
                .autocorrectionDisabled()

            TextField(l10n.t("粘贴邀请码或完整邀请链接", "Paste invite code or invite URL"), text: $inviteInput)
                .font(.body.monospaced())
                .textInputAutocapitalization(.never)
                .autocorrectionDisabled()
        } header: {
            Text(l10n.t("加入新邀请", "Join via Invite"))
        } footer: {
            Text(
                l10n.t(
                    "临时邀请凭据仅加密保存在 Shared Keychain 中，退出或到期后会自动撤销并清除本地快照。",
                    "Invite credentials are stored strictly in Shared Keychain and cleared cleanly upon leave."
                )
            )
        }
    }

    // MARK: - Create Mode

    @ViewBuilder
    private var createInviteContent: some View {
        if let created = createdInvite {
            Section(l10n.t("单设备临时邀请已生成", "Scoped Device Invite Ready")) {
                if let targetName = created.agentName ?? created.agentID, !targetName.isEmpty {
                    LabeledContent(l10n.t("限定设备", "Scoped Device"), value: targetName)
                }
                LabeledContent(l10n.t("邀请码", "Code"), value: created.code)
                if !created.permissions.summaryBadges.isEmpty {
                    LabeledContent(
                        l10n.t("授权范围", "Permissions"),
                        value: created.permissions.summaryBadges.joined(separator: " · ")
                    )
                }
                if !created.link.isEmpty {
                    Text(created.link)
                        .font(.caption.monospaced())
                        .textSelection(.enabled)
                }
                Button {
                    UIPasteboard.general.string = created.link.isEmpty ? created.code : created.link
                    appState.bannerNotice = l10n.t("已复制邀请链接", "Invite link copied")
                } label: {
                    Label(l10n.t("复制邀请链接", "Copy Invite Link"), systemImage: "doc.on.doc")
                }
            }
        } else {
            Section {
                Picker(l10n.t("限定设备", "Target Device"), selection: $selectedAgentID) {
                    ForEach(ownedDevices) { dev in
                        Text(dev.name).tag(dev.id)
                    }
                }

                Picker(l10n.t("有效时长", "Valid For"), selection: $expiresInSecs) {
                    Text(l10n.t("30 分钟", "30 Minutes")).tag(UInt64(1800))
                    Text(l10n.t("1 小时", "1 Hour")).tag(UInt64(3600))
                    Text(l10n.t("6 小时", "6 Hours")).tag(UInt64(21600))
                    Text(l10n.t("24 小时", "24 Hours")).tag(UInt64(86400))
                }
            } header: {
                Text(l10n.t("单设备临时邀请", "Device-Scoped Temporary Invite"))
            } footer: {
                Text(
                    l10n.t(
                        "仅授予访客对所选单台设备的限时访问权限（携带目标设备 ID 与权限集合），到期自动失效并可随时撤销。",
                        "Grants time-limited access strictly scoped to the selected device and permissions below; expires automatically and can be revoked anytime."
                    )
                )
            }

            Section(l10n.t("访客权限", "Guest Permissions")) {
                Toggle(
                    l10n.t("远程观看屏幕 (View)", "View Screen"),
                    isOn: Binding(
                        get: { permissions.view },
                        set: { enabled in
                            permissions.view = enabled
                            if !enabled { permissions.control = false }
                        }
                    )
                )
                Toggle(
                    l10n.t("远程控制输入 (Control)", "Remote Control"),
                    isOn: Binding(
                        get: { permissions.control },
                        set: { enabled in
                            permissions.control = enabled
                            if enabled { permissions.view = true }
                        }
                    )
                )
                Toggle(l10n.t("剪贴板同步 (Clipboard)", "Clipboard"), isOn: $permissions.clipboard)
                Toggle(l10n.t("文件传输 (Files)", "File Transfer"), isOn: $permissions.files)
            }
        }
    }

    // MARK: - Actions

    private func performJoin() async {
        isSubmitting = true
        errorMessage = nil
        defer { isSubmitting = false }

        await appState.joinInvite(serverURL: serverURL, inviteCode: inviteInput)
        if let err = appState.bannerError {
            errorMessage = err
        } else {
            dismiss()
        }
    }

    private func performCreateInvite() async {
        isSubmitting = true
        errorMessage = nil
        defer { isSubmitting = false }

        do {
            createdInvite = try await appState.createTemporaryInvite(
                agentID: selectedAgentID,
                permissions: permissions,
                expiresInSecs: expiresInSecs
            )
        } catch {
            errorMessage = error.localizedDescription
        }
    }
}
