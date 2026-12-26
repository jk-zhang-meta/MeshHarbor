import SwiftUI
import UIKit

/// Standalone Sharing & Invitations management view (`M3`) cleanly separating:
/// 1. Shared with Me (`shared_with_me`) — launches viewer with authoritative `share_grant_id`
/// 2. Shared by Me (`shared_by_me`) — create & revoke permanent/timed account shares
/// 3. Temporary Invitations (`invites`) — create, copy code/link, revoke, or join external invites
struct SharingInvitationsView: View {
    @Environment(AppState.self) private var appState
    private let l10n = L10n.shared

    private enum Segment: String, CaseIterable, Identifiable {
        case sharedWithMe
        case sharedByMe
        case invites

        var id: String { rawValue }
    }

    @State private var segment: Segment = .sharedWithMe
    @State private var showCreateShareSheet = false
    @State private var showInviteSheet = false
    @State private var inviteSheetInitialTab: InviteSheetMode = .create
    @State private var sharePendingRevoke: DeviceShareRecord?
    @State private var invitePendingRevoke: TemporaryInviteRecord?
    @State private var viewerDevice: FleetDevice?

    var body: some View {
        List {
            Section {
                Picker(l10n.t("分类", "Category"), selection: $segment) {
                    Text(l10n.t("共享给我", "Shared with Me")).tag(Segment.sharedWithMe)
                    Text(l10n.t("我共享的", "Shared by Me")).tag(Segment.sharedByMe)
                    Text(l10n.t("临时邀请", "Invitations")).tag(Segment.invites)
                }
                .pickerStyle(.segmented)
                .listRowInsets(EdgeInsets(top: 4, leading: 0, bottom: 4, trailing: 0))
                .listRowBackground(Color.clear)
            }

            switch segment {
            case .sharedWithMe:
                sharedWithMeSection
            case .sharedByMe:
                sharedByMeSection
            case .invites:
                temporaryInvitesSection
            }
        }
        .listStyle(.insetGrouped)
        .navigationTitle(l10n.t("共享与邀请", "Sharing & Invitations"))
        .refreshable {
            await appState.refreshSharesAndInvites()
        }
        .task {
            await appState.refreshSharesAndInvites()
        }
        .toolbar {
            ToolbarItemGroup(placement: .primaryAction) {
                if appState.isLoadingShares {
                    ProgressView()
                }
                Menu {
                    Button {
                        showCreateShareSheet = true
                    } label: {
                        Label(l10n.t("共享设备给指定邮箱", "Share Device by Email"), systemImage: "person.badge.plus")
                    }
                    Button {
                        inviteSheetInitialTab = .create
                        showInviteSheet = true
                    } label: {
                        Label(l10n.t("创建临时邀请码", "Create Temporary Invite"), systemImage: "link.badge.plus")
                    }
                    Button {
                        inviteSheetInitialTab = .join
                        showInviteSheet = true
                    } label: {
                        Label(l10n.t("通过邀请码加入", "Join via Invite Code"), systemImage: "envelope.open")
                    }
                } label: {
                    Image(systemName: "plus")
                }
            }
        }
        .sheet(isPresented: $showCreateShareSheet) {
            CreateDeviceShareSheet()
        }
        .sheet(isPresented: $showInviteSheet) {
            InviteSheetView(initialMode: inviteSheetInitialTab)
        }
        .fullScreenCover(item: $viewerDevice) { device in
            ScreenViewerView(device: device)
        }
        .alert(
            l10n.t("确认撤销共享？", "Revoke Device Share?"),
            isPresented: Binding(
                get: { sharePendingRevoke != nil },
                set: { if !$0 { sharePendingRevoke = nil } }
            ),
            presenting: sharePendingRevoke
        ) { record in
            Button(l10n.t("撤销共享", "Revoke"), role: .destructive) {
                sharePendingRevoke = nil
                Task { await appState.revokeDeviceShare(shareID: record.id) }
            }
            Button(l10n.t("取消", "Cancel"), role: .cancel) {
                sharePendingRevoke = nil
            }
        } message: { record in
            Text(
                l10n.t(
                    "撤销后，\(record.targetEmail ?? "对方") 将立即失去对 \(record.agentName) 的访问权限。",
                    "\(record.targetEmail ?? "The recipient") will immediately lose access to \(record.agentName)."
                )
            )
        }
        .alert(
            l10n.t("确认撤销临时邀请？", "Revoke Temporary Invite?"),
            isPresented: Binding(
                get: { invitePendingRevoke != nil },
                set: { if !$0 { invitePendingRevoke = nil } }
            ),
            presenting: invitePendingRevoke
        ) { invite in
            Button(l10n.t("撤销邀请", "Revoke"), role: .destructive) {
                invitePendingRevoke = nil
                Task { await appState.revokeTemporaryInvite(inviteID: invite.inviteID) }
            }
            Button(l10n.t("取消", "Cancel"), role: .cancel) {
                invitePendingRevoke = nil
            }
        } message: { invite in
            Text(
                l10n.t(
                    "邀请码 \(invite.code) 将立即失效。",
                    "Invite code \(invite.code) will be invalidated immediately."
                )
            )
        }
    }

    // MARK: - Shared with Me

    private var sharedWithMeSection: some View {
        Section {
            if appState.sharedWithMe.isEmpty {
                VStack(alignment: .leading, spacing: 6) {
                    Text(l10n.t("暂无共享给我的设备", "No Devices Shared with You"))
                        .font(.headline)
                    Text(
                        l10n.t(
                            "当其他 MeshHarbor 用户将设备共享给您时，会集中显示在此处，并自动携带授权凭证。",
                            "Devices shared with your account appear here with their scoped permissions and grant token."
                        )
                    )
                    .font(.caption)
                    .foregroundStyle(.secondary)
                }
                .padding(.vertical, 4)
            } else {
                ForEach(appState.sharedWithMe) { record in
                    VStack(alignment: .leading, spacing: 8) {
                        HStack {
                            VStack(alignment: .leading, spacing: 2) {
                                Text(record.agentName)
                                    .font(.headline)
                                if let owner = record.ownerEmail, !owner.isEmpty {
                                    Text(l10n.t("来自 \(owner)", "From \(owner)"))
                                        .font(.caption)
                                        .foregroundStyle(.secondary)
                                }
                            }
                            Spacer()
                            if record.permissions.view && !record.agentID.isEmpty {
                                Button {
                                    viewerDevice = resolveSharedDevice(for: record)
                                } label: {
                                    Label(l10n.t("查看屏幕", "View"), systemImage: "play.display")
                                        .font(.caption.weight(.semibold))
                                }
                                .buttonStyle(.borderedProminent)
                                .controlSize(.small)
                            }
                        }

                        permissionBadgesRow(record.permissions)

                        if let sshAcct = record.sshAccount, !sshAcct.isEmpty {
                            Text(l10n.t("设备账户：\(sshAcct)", "Device Account: \(sshAcct)"))
                                .font(.caption2.monospaced())
                                .foregroundStyle(.secondary)
                        }

                        if let exp = record.expiresAtMs, exp > 0 {
                            Text(expiryLabel(exp))
                                .font(.caption2)
                                .foregroundStyle(.secondary)
                        }
                    }
                    .padding(.vertical, 4)
                }
            }
        } header: {
            Text(l10n.t("他人共享给我的设备 (\(appState.sharedWithMe.count))", "Shared with Me (\(appState.sharedWithMe.count))"))
        }
    }

    // MARK: - Shared by Me

    private var sharedByMeSection: some View {
        Section {
            Button {
                showCreateShareSheet = true
            } label: {
                Label(l10n.t("新建设备共享", "Share a Device"), systemImage: "person.badge.plus")
            }

            if appState.sharedByMe.isEmpty {
                Text(l10n.t("尚未共享任何自有设备", "You haven't shared any devices yet"))
                    .font(.subheadline)
                    .foregroundStyle(.secondary)
            } else {
                ForEach(appState.sharedByMe) { record in
                    VStack(alignment: .leading, spacing: 6) {
                        HStack {
                            VStack(alignment: .leading, spacing: 2) {
                                Text(record.agentName)
                                    .font(.headline)
                                if let target = record.targetEmail, !target.isEmpty {
                                    Text(l10n.t("共享给 \(target)", "Shared with \(target)"))
                                        .font(.caption)
                                        .foregroundStyle(.secondary)
                                }
                            }
                            Spacer()
                            Button(role: .destructive) {
                                sharePendingRevoke = record
                            } label: {
                                Text(l10n.t("撤销", "Revoke"))
                                    .font(.caption.weight(.semibold))
                            }
                            .buttonStyle(.bordered)
                            .controlSize(.small)
                        }

                        permissionBadgesRow(record.permissions)

                        if let exp = record.expiresAtMs, exp > 0 {
                            Text(expiryLabel(exp))
                                .font(.caption2)
                                .foregroundStyle(.secondary)
                        }
                    }
                    .padding(.vertical, 4)
                }
            }
        } header: {
            Text(l10n.t("我共享出去的设备 (\(appState.sharedByMe.count))", "Shared by Me (\(appState.sharedByMe.count))"))
        }
    }

    // MARK: - Temporary Invitations

    private var temporaryInvitesSection: some View {
        Group {
            Section {
                Button {
                    inviteSheetInitialTab = .create
                    showInviteSheet = true
                } label: {
                    Label(l10n.t("创建临时邀请链接 / 邀请码", "Create Temporary Invite"), systemImage: "link.badge.plus")
                }

                Button {
                    inviteSheetInitialTab = .join
                    showInviteSheet = true
                } label: {
                    Label(l10n.t("使用邀请码加入他人设备", "Join via Invite Code"), systemImage: "envelope.open.badge.clock")
                }
            }

            Section(l10n.t("生效中的临时邀请 (\(appState.temporaryInvites.count))", "Active Temporary Invitations (\(appState.temporaryInvites.count))")) {
                if appState.temporaryInvites.isEmpty {
                    Text(l10n.t("暂无生效中的临时邀请", "No active temporary invitations"))
                        .font(.subheadline)
                        .foregroundStyle(.secondary)
                } else {
                    ForEach(appState.temporaryInvites) { invite in
                        VStack(alignment: .leading, spacing: 8) {
                            HStack {
                                VStack(alignment: .leading, spacing: 2) {
                                    Text(invite.agentName ?? invite.agentID ?? l10n.t("临时邀请", "Temporary Invite"))
                                        .font(.headline)
                                    Text(invite.code)
                                        .font(.caption.monospaced().weight(.semibold))
                                        .foregroundStyle(Color.accentColor)
                                }
                                Spacer()
                                Button {
                                    UIPasteboard.general.string = invite.link.isEmpty ? invite.code : invite.link
                                    appState.bannerNotice = l10n.t("已复制邀请链接", "Invite link copied")
                                } label: {
                                    Image(systemName: "doc.on.doc")
                                }
                                .buttonStyle(.bordered)
                                .controlSize(.small)

                                Button(role: .destructive) {
                                    invitePendingRevoke = invite
                                } label: {
                                    Image(systemName: "trash")
                                }
                                .buttonStyle(.bordered)
                                .controlSize(.small)
                            }

                            permissionBadgesRow(invite.permissions)

                            if let exp = invite.expiresAtMs, exp > 0 {
                                Text(expiryLabel(exp))
                                    .font(.caption2)
                                    .foregroundStyle(.secondary)
                            }
                        }
                        .padding(.vertical, 4)
                    }
                }
            }
        }
    }

    // MARK: - Helpers

    private func resolveSharedDevice(for record: DeviceShareRecord) -> FleetDevice {
        if var existing = appState.devices.first(where: { $0.id == record.agentID }) {
            existing.shareGrantID = record.shareGrantID ?? record.id
            return existing
        }
        return FleetDevice(
            id: record.agentID,
            name: record.agentName,
            online: true,
            isInvited: true,
            ownerEmail: record.ownerEmail,
            shareGrantID: record.shareGrantID ?? record.id,
            supportsRemoteView: record.permissions.view,
            supportsSSH: record.permissions.ssh,
            supportsSFTP: record.permissions.files
        )
    }

    private func permissionBadgesRow(_ perms: SharePermissionSet) -> some View {
        ScrollView(.horizontal, showsIndicators: false) {
            HStack(spacing: 6) {
                ForEach(perms.summaryBadges, id: \.self) { badge in
                    Text(badge)
                        .font(.caption2.weight(.semibold))
                        .padding(.horizontal, 7)
                        .padding(.vertical, 2)
                        .background(Color.accentColor.opacity(0.13), in: Capsule())
                        .foregroundStyle(Color.accentColor)
                }
            }
        }
    }

    private func expiryLabel(_ ms: UInt64) -> String {
        let date = Date(timeIntervalSince1970: Double(ms) / 1000.0)
        return l10n.t(
            "到期：\(date.formatted(date: .abbreviated, time: .shortened))",
            "Expires: \(date.formatted(date: .abbreviated, time: .shortened))"
        )
    }
}

// MARK: - Create Account Share Sheet (`shares.create`)

private struct CreateDeviceShareSheet: View {
    @Environment(AppState.self) private var appState
    @Environment(\.dismiss) private var dismiss

    private let l10n = L10n.shared

    @State private var selectedAgentID = ""
    @State private var targetEmail = ""
    @State private var permissions = SharePermissionSet(view: true, control: false, clipboard: false, files: false, ssh: false, vpn: false)
    @State private var sshAccount = ""
    @State private var expiryHours: Int = 0 // 0 = no expiry
    @State private var isSubmitting = false
    @State private var errorMessage: String?

    private var ownedDevices: [FleetDevice] {
        appState.devices.filter { $0.isOwned && !$0.isSelf }
    }

    private var selectedDevice: FleetDevice? {
        ownedDevices.first(where: { $0.id == selectedAgentID })
    }

    private var isSelectedDeviceUnix: Bool {
        let os = selectedDevice?.os.trimmingCharacters(in: .whitespacesAndNewlines).lowercased() ?? ""
        return os == "linux" || os == "macos" || os == "darwin"
    }

    /// Server `device_share` requires `ssh_account` for ALL SSH shares AND for Linux/macOS file shares
    /// (and rejects `ssh_account` on Windows/mobile or when neither SSH nor files is enabled).
    private var needsSshAccount: Bool {
        permissions.ssh || (permissions.files && isSelectedDeviceUnix)
    }

    private var trimmedSshAccount: String {
        sshAccount.trimmingCharacters(in: .whitespacesAndNewlines)
    }

    private static func isValidPosixAccount(_ raw: String) -> Bool {
        let bytes = Array(raw.utf8)
        guard !bytes.isEmpty, bytes.count <= 32 else { return false }
        let first = bytes[0]
        let firstOK = (first >= 97 && first <= 122) || first == 95 // a-z or _
        guard firstOK else { return false }
        return bytes.dropFirst().allSatisfy { b in
            (b >= 97 && b <= 122) || (b >= 48 && b <= 57) || b == 95 || b == 45 // a-z 0-9 _ -
        }
    }

    private var canSubmit: Bool {
        guard !selectedAgentID.isEmpty,
              !targetEmail.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty,
              permissions.hasAnyDeviceSharePermission else {
            return false
        }
        if needsSshAccount {
            return Self.isValidPosixAccount(trimmedSshAccount)
        }
        return true
    }

    var body: some View {
        NavigationStack {
            Form {
                Section(l10n.t("选择设备与接收人", "Device & Recipient")) {
                    Picker(l10n.t("设备", "Device"), selection: $selectedAgentID) {
                        ForEach(ownedDevices) { dev in
                            Text(dev.name).tag(dev.id)
                        }
                    }

                    TextField(l10n.t("对方账号邮箱", "Recipient Email"), text: $targetEmail)
                        .keyboardType(.emailAddress)
                        .textInputAutocapitalization(.never)
                        .autocorrectionDisabled()
                }

                Section {
                    Toggle(
                        l10n.t("远程观看屏幕 (Desktop View)", "View Screen"),
                        isOn: Binding(
                            get: { permissions.view },
                            set: { enabled in
                                permissions.view = enabled
                                if !enabled {
                                    permissions.control = false
                                }
                            }
                        )
                    )
                    Toggle(
                        l10n.t("远程控制输入 (Desktop Control)", "Remote Control"),
                        isOn: Binding(
                            get: { permissions.control },
                            set: { enabled in
                                permissions.control = enabled
                                if enabled {
                                    permissions.view = true
                                }
                            }
                        )
                    )
                    Toggle(l10n.t("文件传输 (Files Read & Write)", "File Transfer"), isOn: $permissions.files)
                    Toggle("SSH", isOn: $permissions.ssh)
                } header: {
                    Text(l10n.t("授权范围", "Permissions"))
                } footer: {
                    Text(
                        l10n.t(
                            "仅包含服务端强制校验的设备共享权限（远程观看、控制、文件与 SSH）。",
                            "Includes only server-enforced device share capabilities (View, Control, Files, and SSH)."
                        )
                    )
                }

                if needsSshAccount {
                    Section {
                        TextField(l10n.t("设备系统用户名（例如：ubuntu）", "Device Account (e.g. ubuntu)"), text: $sshAccount)
                            .font(.body.monospaced())
                            .textInputAutocapitalization(.never)
                            .autocorrectionDisabled()
                        if !trimmedSshAccount.isEmpty && !Self.isValidPosixAccount(trimmedSshAccount) {
                            Text(
                                l10n.t(
                                    "须为合法的 Linux/macOS 用户名（小写字母或下划线开头，仅含小写字母、数字、_、-，最多 32 字符）。",
                                    "Must be a valid Linux/macOS username (lowercase letters, digits, _ or -, max 32 chars)."
                                )
                            )
                            .font(.caption)
                            .foregroundStyle(.red)
                        }
                    } header: {
                        Text(l10n.t("运行账户 (ssh_account)", "Device Account (ssh_account)"))
                    } footer: {
                        Text(
                            l10n.t(
                                "开启 SSH 或 Linux/macOS 文件共享时，必须显式指定对方操作的本机账户，绝不继承 root。",
                                "Required for SSH shares and Linux/macOS file shares so guest operations never inherit root."
                            )
                        )
                    }
                }

                Section(l10n.t("有效期", "Expiration")) {
                    Picker(l10n.t("到期策略", "Expires In"), selection: $expiryHours) {
                        Text(l10n.t("永久有效（手动撤销）", "Never (Until Revoked)")).tag(0)
                        Text(l10n.t("24 小时", "24 Hours")).tag(24)
                        Text(l10n.t("7 天", "7 Days")).tag(168)
                        Text(l10n.t("30 天", "30 Days")).tag(720)
                    }
                }

                if let errorMessage {
                    Section {
                        Label(errorMessage, systemImage: "exclamationmark.triangle.fill")
                            .foregroundStyle(.red)
                            .font(.callout)
                    }
                }
            }
            .navigationTitle(l10n.t("共享设备", "Share Device"))
            .navigationBarTitleDisplayMode(.inline)
            .toolbar {
                ToolbarItem(placement: .cancellationAction) {
                    Button(l10n.t("取消", "Cancel")) { dismiss() }
                        .disabled(isSubmitting)
                }
                ToolbarItem(placement: .confirmationAction) {
                    if isSubmitting {
                        ProgressView()
                    } else {
                        Button(l10n.t("确认共享", "Share")) {
                            Task { await submit() }
                        }
                        .fontWeight(.semibold)
                        .disabled(!canSubmit)
                    }
                }
            }
            .onAppear {
                if selectedAgentID.isEmpty {
                    selectedAgentID = ownedDevices.first?.id ?? ""
                }
            }
        }
    }

    private func submit() async {
        isSubmitting = true
        errorMessage = nil
        defer { isSubmitting = false }

        let expiresAtMs: UInt64? = expiryHours > 0
            ? UInt64((Date().timeIntervalSince1970 + Double(expiryHours) * 3600.0) * 1000.0)
            : nil

        do {
            try await appState.createDeviceShare(
                agentID: selectedAgentID,
                targetEmail: targetEmail.trimmingCharacters(in: .whitespacesAndNewlines),
                permissions: permissions,
                sshAccount: needsSshAccount ? trimmedSshAccount : nil,
                expiresAtMs: expiresAtMs
            )
            dismiss()
        } catch {
            errorMessage = error.localizedDescription
        }
    }
}
