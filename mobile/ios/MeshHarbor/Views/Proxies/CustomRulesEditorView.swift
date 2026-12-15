import SwiftUI

/// Editor for user-defined Clash-compatible routing rules (e.g. `DOMAIN-SUFFIX,openai.com,Proxy`).
struct CustomRulesEditorView: View {
    @Environment(AppState.self) private var appState
    private let l10n = L10n.shared

    @State private var ruleKind = "DOMAIN-SUFFIX"
    @State private var ruleMatch = ""
    @State private var ruleTarget = "Proxy"

    private let supportedKinds = [
        "DOMAIN-SUFFIX",
        "DOMAIN-KEYWORD",
        "DOMAIN",
        "IP-CIDR",
        "GEOIP",
        "PROCESS-NAME"
    ]

    private let supportedTargets = ["Proxy", "DIRECT", "REJECT"]

    var body: some View {
        List {
            Section(l10n.t("新增自定义规则", "Add Custom Rule")) {
                Picker(l10n.t("匹配类型", "Rule Type"), selection: $ruleKind) {
                    ForEach(supportedKinds, id: \.self) { kind in
                        Text(kind).tag(kind)
                    }
                }

                TextField(
                    ruleKind == "IP-CIDR" ? "10.20.0.0/16" : "example.com",
                    text: $ruleMatch
                )
                .font(.body.monospaced())
                .textInputAutocapitalization(.never)
                .autocorrectionDisabled()

                Picker(l10n.t("动作 / 策略组", "Target"), selection: $ruleTarget) {
                    ForEach(allTargets, id: \.self) { target in
                        Text(target).tag(target)
                    }
                }

                Button {
                    addRule()
                } label: {
                    Label(l10n.t("添加并应用到隧道", "Add & Sync to Tunnel"), systemImage: "plus.circle.fill")
                }
                .disabled(ruleMatch.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty)
            }

            Section {
                if appState.snapshot.vpnConfig.customRules.isEmpty {
                    Text(l10n.t("暂无自定义规则，将按订阅与内置分流规则执行。", "No custom rules configured yet."))
                        .font(.subheadline)
                        .foregroundStyle(.secondary)
                } else {
                    ForEach(appState.snapshot.vpnConfig.customRules, id: \.self) { rule in
                        Text(rule)
                            .font(.footnote.monospaced())
                    }
                    .onDelete { offsets in
                        Task {
                            await appState.updateVpnConfig { cfg in
                                cfg.customRules.remove(atOffsets: offsets)
                            }
                        }
                    }
                    .onMove { source, destination in
                        Task {
                            await appState.updateVpnConfig { cfg in
                                cfg.customRules.move(fromOffsets: source, toOffset: destination)
                            }
                        }
                    }
                }
            } header: {
                Text(l10n.t("生效顺序（自上而下优先匹配）", "Active Rules (Top-to-Bottom Priority)"))
            }
        }
        .listStyle(.insetGrouped)
        .navigationTitle(l10n.t("自定义分流规则", "Custom Rules"))
        .toolbar {
            EditButton()
        }
    }

    private var allTargets: [String] {
        let groupNames = appState.snapshot.proxyGroups.map(\.name)
        return Array(NSOrderedSet(array: supportedTargets + groupNames)) as? [String] ?? supportedTargets
    }

    private func addRule() {
        let cleaned = ruleMatch.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !cleaned.isEmpty else { return }
        let formatted = "\(ruleKind),\(cleaned),\(ruleTarget)"
        ruleMatch = ""
        Task {
            await appState.updateVpnConfig { cfg in
                cfg.customRules.insert(formatted, at: 0)
            }
        }
    }
}
