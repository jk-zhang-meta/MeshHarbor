import SwiftUI

/// Sheet to import Clash YAML or Shadowrocket URI subscriptions.
/// Compiles strictly inside the Main App via `vpn.import_subscription` and writes an
/// atomic compiled snapshot to App Group so `MeshHarborTunnel` stays under <20 MiB RSS.
struct SubscriptionEditorSheet: View {
    @Environment(AppState.self) private var appState
    @Environment(\.dismiss) private var dismiss

    private let l10n = L10n.shared

    @State private var name = ""
    @State private var format = "clash_yaml"
    @State private var sourceURL = ""
    @State private var rawContent = ""
    @State private var isImporting = false
    @State private var errorMessage: String?

    var body: some View {
        NavigationStack {
            Form {
                Section(l10n.t("订阅信息", "Subscription")) {
                    TextField(l10n.t("配置名称（例如：工作节点）", "Profile Name (e.g., Office)"), text: $name)
                    Picker(l10n.t("格式", "Format"), selection: $format) {
                        Text("Clash YAML").tag("clash_yaml")
                        Text("Shadowrocket URI / Base64").tag("shadowrocket_uri")
                    }
                }

                Section {
                    TextField("https://example.com/subscribe.yaml", text: $sourceURL)
                        .keyboardType(.URL)
                        .textInputAutocapitalization(.never)
                        .autocorrectionDisabled()
                } header: {
                    Text(l10n.t("订阅链接（可选）", "Subscription URL (Optional)"))
                } footer: {
                    Text(
                        l10n.t(
                            "支持 Clash YAML、ss://、trojan://、vless://、hysteria2:// 与 Base64 订阅列表。解析与编译仅在主应用中执行，扩展进程零解析开销。",
                            "Supports Clash YAML, ss://, trojan://, vless://, hysteria2://, and Base64 URI lists. Parsing runs strictly in the main app."
                        )
                    )
                }

                Section(l10n.t("或直接粘贴 YAML / URI 内容", "Or Paste YAML / URIs Directly")) {
                    TextEditor(text: $rawContent)
                        .font(.footnote.monospaced())
                        .frame(minHeight: 140)
                        .textInputAutocapitalization(.never)
                        .autocorrectionDisabled()
                }

                if let errorMessage {
                    Section {
                        Label(errorMessage, systemImage: "exclamationmark.triangle.fill")
                            .foregroundStyle(.red)
                            .font(.callout)
                    }
                }
            }
            .navigationTitle(l10n.t("导入订阅", "Import Subscription"))
            .navigationBarTitleDisplayMode(.inline)
            .toolbar {
                ToolbarItem(placement: .cancellationAction) {
                    Button(l10n.t("取消", "Cancel")) { dismiss() }
                        .disabled(isImporting)
                }
                ToolbarItem(placement: .confirmationAction) {
                    if isImporting {
                        ProgressView()
                    } else {
                        Button(l10n.t("编译并保存", "Import")) {
                            Task { await performImport() }
                        }
                        .fontWeight(.semibold)
                        .disabled(!canSubmit)
                    }
                }
            }
        }
    }

    private var canSubmit: Bool {
        let hasURL = !sourceURL.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty
        let hasBody = !rawContent.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty
        return hasURL || hasBody
    }

    private func performImport() async {
        isImporting = true
        errorMessage = nil
        defer { isImporting = false }

        let resolvedName = name.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty
            ? (URL(string: sourceURL)?.host ?? "Subscription \(appState.snapshot.subscriptions.count + 1)")
            : name.trimmingCharacters(in: .whitespacesAndNewlines)

        do {
            try await appState.importSubscription(
                name: resolvedName,
                sourceURL: sourceURL.isEmpty ? nil : sourceURL,
                rawContent: rawContent.isEmpty ? nil : rawContent,
                format: format
            )
            dismiss()
        } catch {
            errorMessage = error.localizedDescription
        }
    }
}
