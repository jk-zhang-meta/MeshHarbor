import SwiftUI

/// Native iOS `NEOnDemandRuleConnect` / `NEOnDemandRuleDisconnect` editor:
/// lets users auto-connect on cellular / untrusted Wi-Fi and exclude trusted Wi-Fi SSIDs.
struct OnDemandRulesView: View {
    @Environment(AppState.self) private var appState
    private let l10n = L10n.shared

    @State private var draft = OnDemandConfig()
    @State private var newSSID = ""
    @State private var isSaving = false

    var body: some View {
        Form {
            Section {
                Toggle(
                    l10n.t("启用按需自动连接 (On-Demand)", "Enable Connect On-Demand"),
                    isOn: $draft.enabled
                )
            } footer: {
                Text(
                    l10n.t(
                        "由 iOS NetworkExtension 系统级触发，可在切换至蜂窝网络或非信任 Wi-Fi 时自动拉起 MeshHarbor 隧道。",
                        "Managed by iOS NetworkExtension to automatically establish MeshHarbor VPN on cellular or untrusted Wi-Fi."
                    )
                )
            }

            if draft.enabled {
                Section(l10n.t("自动触发网络", "Auto-Connect Networks")) {
                    Toggle(
                        l10n.t("使用蜂窝移动网络 (4G/5G) 时连接", "Connect on Cellular (4G/5G)"),
                        isOn: $draft.connectOnCellular
                    )
                    Toggle(
                        l10n.t("使用非信任 Wi-Fi 时连接", "Connect on Untrusted Wi-Fi"),
                        isOn: $draft.connectOnUntrustedWiFi
                    )
                }

                Section {
                    HStack {
                        TextField(l10n.t("输入信任的 Wi-Fi 名称 (SSID)", "Trusted Wi-Fi SSID"), text: $newSSID)
                            .textInputAutocapitalization(.never)
                            .autocorrectionDisabled()
                        Button(l10n.t("添加", "Add")) {
                            let trimmed = newSSID.trimmingCharacters(in: .whitespacesAndNewlines)
                            guard !trimmed.isEmpty, !draft.excludedSSIDs.contains(trimmed) else { return }
                            draft.excludedSSIDs.append(trimmed)
                            newSSID = ""
                        }
                        .disabled(newSSID.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty)
                    }

                    ForEach(draft.excludedSSIDs, id: \.self) { ssid in
                        Label(ssid, systemImage: "wifi")
                    }
                    .onDelete { offsets in
                        draft.excludedSSIDs.remove(atOffsets: offsets)
                    }
                } header: {
                    Text(l10n.t("信任的 Wi-Fi 排除列表（自动断开）", "Trusted Wi-Fi Exclusions (Auto-Disconnect)"))
                } footer: {
                    Text(
                        l10n.t(
                            "连接到列表中的家庭或办公室 Wi-Fi 时，系统将自动暂停 VPN（生成 NEOnDemandRuleDisconnect 规则）。",
                            "Generates NEOnDemandRuleDisconnect rules for home or office SSIDs listed above."
                        )
                    )
                }
            }
        }
        .navigationTitle(l10n.t("按需连接规则", "On-Demand Rules"))
        .toolbar {
            ToolbarItem(placement: .confirmationAction) {
                if isSaving {
                    ProgressView()
                } else {
                    Button(l10n.t("保存", "Save")) {
                        Task {
                            isSaving = true
                            await appState.saveOnDemandConfig(draft)
                            isSaving = false
                        }
                    }
                    .fontWeight(.semibold)
                }
            }
        }
        .onAppear {
            draft = appState.onDemandConfig
        }
    }
}
