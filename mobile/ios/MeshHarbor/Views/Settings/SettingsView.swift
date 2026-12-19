import SwiftUI

enum SettingsRoute: Hashable {
    case diagnostics
}

/// Settings Tab (`SettingsView`):
/// - `ASWebAuthenticationSession` PKCE Device Login
/// - Multi-account switcher (Keychain-backed)
/// - Atomic Sign Out (wiping Keychain + App Group snapshot)
/// - Invite Join / Leave
/// - Bilingual 中文 / English selector
/// - Live Diagnostics
struct SettingsView: View {
    @Environment(AppState.self) private var appState
    private let l10n = L10n.shared

    @State private var showInviteSheet = false
    @State private var showSignOutConfirm = false
    @State private var showAddAccountSheet = false
    @State private var customServerURL = AppGroupConstants.defaultServerURL

    var body: some View {
        NavigationStack {
            List {
                accountSection
                if appState.accounts.count > 1 {
                    multiAccountSection
                }
                inviteSection
                appearanceAndLanguageSection
                diagnosticsAndAboutSection
            }
            .listStyle(.insetGrouped)
            .navigationTitle(l10n.t("设置", "Settings"))
            .navigationDestination(for: SettingsRoute.self) { route in
                switch route {
                case .diagnostics:
                    DiagnosticsView()
                }
            }
            .sheet(isPresented: $showInviteSheet) {
                InviteSheetView()
            }
            .sheet(isPresented: $showAddAccountSheet) {
                addAccountSheet
            }
            .confirmationDialog(
                l10n.t("确定退出当前账号？", "Sign out of this account?"),
                isPresented: $showSignOutConfirm,
                titleVisibility: .visible
            ) {
                Button(l10n.t("退出并清除本地凭据", "Sign Out & Wipe Credentials"), role: .destructive) {
                    Task { await appState.signOutActiveAccount() }
                }
                Button(l10n.t("取消", "Cancel"), role: .cancel) {}
            } message: {
                Text(
                    l10n.t(
                        "将停止 VPN 隧道，从 Shared Keychain 移除凭据，并原子清除 App Group 快照。",
                        "Stops the VPN tunnel, removes tokens from Shared Keychain, and invalidates the App Group VPN snapshot."
                    )
                )
            }
        }
    }

    // MARK: - Active Account & PKCE Login

    private var accountSection: some View {
        Section(l10n.t("MeshHarbor 账号", "MeshHarbor Account")) {
            if let account = appState.activeAccount {
                VStack(alignment: .leading, spacing: 4) {
                    HStack {
                        Text(account.email ?? account.label)
                            .font(.headline)
                        Spacer()
                        if account.isInviteOnly {
                            Text(l10n.t("临时邀请", "INVITE"))
                                .font(.caption2.weight(.semibold))
                                .padding(.horizontal, 6)
                                .padding(.vertical, 2)
                                .background(Color.orange.opacity(0.16), in: Capsule())
                                .foregroundStyle(.orange)
                        }
                    }
                    Text(account.serverURL)
                        .font(.caption.monospaced())
                        .foregroundStyle(.secondary)
                    if let agentID = account.agentID {
                        Text(l10n.t("设备节点 ID：\(agentID.prefix(12))…", "Node ID: \(agentID.prefix(12))…"))
                            .font(.caption2.monospaced())
                            .foregroundStyle(.secondary)
                    }
                }
                .padding(.vertical, 4)

                Button {
                    customServerURL = AppGroupConstants.defaultServerURL
                    showAddAccountSheet = true
                } label: {
                    Label(l10n.t("添加其他服务器账号", "Add Another Account"), systemImage: "person.badge.plus")
                }

                Button(role: .destructive) {
                    showSignOutConfirm = true
                } label: {
                    Label(l10n.t("退出登录", "Sign Out"), systemImage: "rectangle.portrait.and.arrow.right")
                }
            } else {
                TextField(
                    l10n.t("服务器地址", "Server URL"),
                    text: Binding(
                        get: { appState.serverURLInput },
                        set: { appState.serverURLInput = $0 }
                    )
                )
                .font(.callout.monospaced())
                .keyboardType(.URL)
                .textInputAutocapitalization(.never)
                .autocorrectionDisabled()

                Button {
                    Task { await appState.signInWithPKCE(serverURL: appState.serverURLInput) }
                } label: {
                    HStack {
                        if appState.isAuthenticating {
                            ProgressView()
                                .padding(.trailing, 4)
                        } else {
                            Image(systemName: "person.crop.circle.badge.checkmark")
                        }
                        Text(l10n.t("浏览器 PKCE 安全登录", "Sign In with Browser (PKCE)"))
                            .fontWeight(.semibold)
                    }
                }
                .disabled(appState.isAuthenticating)
            }
        }
    }

    // MARK: - Multi-Account Switcher

    private var multiAccountSection: some View {
        Section(l10n.t("切换账号", "Switch Account")) {
            ForEach(appState.accounts) { account in
                Button {
                    Task { await appState.switchAccount(to: account) }
                } label: {
                    HStack {
                        VStack(alignment: .leading, spacing: 2) {
                            Text(account.email ?? account.label)
                                .font(.body)
                                .foregroundStyle(.primary)
                            Text(account.serverURL)
                                .font(.caption)
                                .foregroundStyle(.secondary)
                        }
                        Spacer()
                        if account.id == appState.activeAccount?.id {
                            Image(systemName: "checkmark")
                                .foregroundStyle(Color.accentColor)
                                .fontWeight(.semibold)
                        }
                    }
                }
                .buttonStyle(.plain)
            }
        }
    }

    // MARK: - Invite Management

    private var inviteSection: some View {
        Section(l10n.t("临时邀请协作", "Guest Invite")) {
            Button {
                showInviteSheet = true
            } label: {
                Label(
                    appState.activeAccount?.isInviteOnly == true
                        ? l10n.t("管理当前邀请访问", "Manage Active Invite")
                        : l10n.t("通过邀请码加入网络", "Join via Invite Code"),
                    systemImage: "envelope.open.badge.clock"
                )
            }
        }
    }

    // MARK: - Language Selector

    private var appearanceAndLanguageSection: some View {
        Section(l10n.t("语言与显示", "Language & Display")) {
            Picker(
                l10n.t("界面语言", "Language"),
                selection: Binding(
                    get: { l10n.language },
                    set: { l10n.language = $0 }
                )
            ) {
                Text(l10n.t("跟随系统", "System Default")).tag(AppLanguage.system)
                Text("简体中文").tag(AppLanguage.zhHans)
                Text("English").tag(AppLanguage.en)
            }
        }
    }

    // MARK: - Diagnostics & Version

    private var diagnosticsAndAboutSection: some View {
        Section(l10n.t("诊断与关于", "Diagnostics & About")) {
            NavigationLink(value: SettingsRoute.diagnostics) {
                Label(l10n.t("诊断、内存监控与日志", "Diagnostics & Logs"), systemImage: "stethoscope")
            }

            LabeledContent(
                l10n.t("版本", "Version"),
                value: Self.formatDisplayVersion(
                    Bundle.main.infoDictionary?["CFBundleShortVersionString"] as? String ?? "7.13.0"
                )
            )
            LabeledContent(
                l10n.t("隧道架构", "Tunnel Core"),
                value: "NEPacketTunnelProvider (WebRTC-free)"
            )
        }
    }

    private var addAccountSheet: some View {
        NavigationStack {
            Form {
                Section(l10n.t("添加新服务器账号", "Add MeshHarbor Server")) {
                    TextField("https://www.itachi.fans/meshharbor", text: $customServerURL)
                        .font(.callout.monospaced())
                        .keyboardType(.URL)
                        .textInputAutocapitalization(.never)
                        .autocorrectionDisabled()
                }
            }
            .navigationTitle(l10n.t("添加账号", "Add Account"))
            .navigationBarTitleDisplayMode(.inline)
            .toolbar {
                ToolbarItem(placement: .cancellationAction) {
                    Button(l10n.t("取消", "Cancel")) { showAddAccountSheet = false }
                }
                ToolbarItem(placement: .confirmationAction) {
                    Button(l10n.t("登录", "Sign In")) {
                        showAddAccountSheet = false
                        Task { await appState.signInWithPKCE(serverURL: customServerURL) }
                    }
                    .fontWeight(.semibold)
                }
            }
        }
        .presentationDetents([.medium])
    }

    static func formatDisplayVersion(_ raw: String) -> String {
        let s = raw.trimmingCharacters(in: .whitespacesAndNewlines)
            .replacingOccurrences(of: "^[vV]", with: "", options: .regularExpression)
        if s.isEmpty { return "v7" }
        let parts = s.split(separator: ".")
        if parts.count == 3, let major = Int(parts[0]), major >= 1 {
            if parts[1] == "0" && parts[2] == "0" { return "v\(major)" }
            if parts[2] == "0" { return "v\(major).\(parts[1])" }
        }
        return "v\(s)"
    }
}
