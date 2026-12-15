import SwiftUI

/// Sheet to join an external MeshHarbor invite workspace or leave an active invite session.
struct InviteSheetView: View {
    @Environment(AppState.self) private var appState
    @Environment(\.dismiss) private var dismiss

    private let l10n = L10n.shared

    @State private var serverURL = AppGroupConstants.defaultServerURL
    @State private var inviteInput = ""
    @State private var isSubmitting = false
    @State private var errorMessage: String?

    var body: some View {
        NavigationStack {
            Form {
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

                if let errorMessage {
                    Section {
                        Label(errorMessage, systemImage: "exclamationmark.triangle.fill")
                            .foregroundStyle(.red)
                            .font(.callout)
                    }
                }
            }
            .navigationTitle(l10n.t("邀请访问", "Invite Access"))
            .navigationBarTitleDisplayMode(.inline)
            .toolbar {
                ToolbarItem(placement: .cancellationAction) {
                    Button(l10n.t("关闭", "Close")) { dismiss() }
                        .disabled(isSubmitting)
                }
                ToolbarItem(placement: .confirmationAction) {
                    if isSubmitting {
                        ProgressView()
                    } else {
                        Button(l10n.t("加入", "Join")) {
                            Task { await performJoin() }
                        }
                        .fontWeight(.semibold)
                        .disabled(inviteInput.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty)
                    }
                }
            }
            .onAppear {
                serverURL = appState.serverURLInput
            }
        }
    }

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
}
