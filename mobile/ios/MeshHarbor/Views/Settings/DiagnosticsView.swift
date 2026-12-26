import SwiftUI
import UIKit

/// Live diagnostics view inspecting `MeshHarborTunnel` RSS memory footprint (<20 MiB target),
/// physical uplink interface, App Group & Keychain health, and recent logs.
struct DiagnosticsView: View {
    @Environment(AppState.self) private var appState
    private let l10n = L10n.shared

    @State private var tunnelDiag: TunnelDiagnostics?
    @State private var isLoading = false
    @State private var copiedNotice = false

    var body: some View {
        List {
            Section(l10n.t("安全存储与容器健康", "Storage & Security Health")) {
                LabeledContent("Shared Keychain", value: KeychainStore.shared.healthStatus())
                LabeledContent("App Group", value: SharedSnapshotStore.shared.appGroupHealthStatus())
                LabeledContent(
                    l10n.t("VPN 快照版本", "Snapshot Revision"),
                    value: "schema \(appState.snapshot.schemaVersion) · rev \(appState.snapshot.revision)"
                )
                LabeledContent(
                    l10n.t("通用剪贴板缓存", "Clipboard Cache"),
                    value: appState.latestClipboardItem.map {
                        "\($0.contentType) · \(ByteFormat.bytes(UInt64(max($0.sizeBytes, 0))))"
                    } ?? l10n.t("空", "Empty")
                )
                LabeledContent(
                    l10n.t("隧道安全约束", "Tunnel Safety"),
                    value: "WebRTC-free · host_input=false"
                )
            }

            Section(l10n.t("NEPacketTunnelProvider 隧道状态", "Tunnel Extension Telemetry")) {
                if let diag = tunnelDiag {
                    let rssMB = Double(diag.rssBytes) / (1024.0 * 1024.0)
                    LabeledContent(l10n.t("内存占用 (RSS)", "Memory Footprint (RSS)")) {
                        Text(String(format: "%.1f MiB", rssMB))
                            .font(.body.monospacedDigit())
                            .foregroundStyle(rssMB < 20.0 ? .green : (rssMB < 35.0 ? .orange : .red))
                    }
                    LabeledContent(l10n.t("物理出口网卡", "Physical Uplink"), value: diag.physicalInterface)
                    LabeledContent(l10n.t("运行时长", "Uptime"), value: "\(diag.uptimeSeconds) s")
                    LabeledContent(
                        l10n.t("内网地址", "Overlay IP"),
                        value: diag.status.selfOverlayIP ?? "—"
                    )
                    LabeledContent(
                        l10n.t("活跃流", "Active Flows"),
                        value: "TCP \(diag.status.activeTcpFlows) / UDP \(diag.status.activeUdpFlows)"
                    )
                } else {
                    Text(
                        appState.tunnelManager.isConnected
                            ? l10n.t("点击刷新获取隧道扩展遥测数据。", "Tap refresh to query tunnel extension telemetry.")
                            : l10n.t("VPN 未连接，隧道扩展未运行。", "VPN disconnected — tunnel extension inactive.")
                    )
                    .font(.subheadline)
                    .foregroundStyle(.secondary)
                }

                Button {
                    Task {
                        _ = await appState.tunnelManager.sendIPC(TunnelIPCRequest(action: .rebindNetwork))
                        await refresh()
                    }
                } label: {
                    Label(l10n.t("强制重新绑定物理网卡", "Force Network Rebind"), systemImage: "arrow.triangle.2.circlepath")
                }
                .disabled(!appState.tunnelManager.isConnected)
            }

            if let diag = tunnelDiag, !diag.recentLogs.isEmpty {
                Section(l10n.t("隧道扩展日志", "Tunnel Extension Logs")) {
                    ForEach(Array(diag.recentLogs.suffix(30).enumerated()), id: \.offset) { _, line in
                        Text(line)
                            .font(.caption2.monospaced())
                            .textSelection(.enabled)
                    }
                }
            }

            Section(l10n.t("主应用事件日志", "Main App Logs")) {
                if appState.appLogs.isEmpty {
                    Text(l10n.t("暂无日志", "No logs recorded yet"))
                        .foregroundStyle(.secondary)
                } else {
                    ForEach(Array(appState.appLogs.suffix(40).reversed().enumerated()), id: \.offset) { _, line in
                        Text(line)
                            .font(.caption2.monospaced())
                            .textSelection(.enabled)
                    }
                }
            }
        }
        .listStyle(.insetGrouped)
        .navigationTitle(l10n.t("诊断与日志", "Diagnostics"))
        .toolbar {
            ToolbarItemGroup(placement: .topBarTrailing) {
                Button {
                    copyDiagnosticBundle()
                } label: {
                    Image(systemName: copiedNotice ? "checkmark" : "doc.on.doc")
                }

                Button {
                    Task { await refresh() }
                } label: {
                    if isLoading {
                        ProgressView()
                    } else {
                        Image(systemName: "arrow.clockwise")
                    }
                }
            }
        }
        .task {
            await refresh()
        }
    }

    private func refresh() async {
        isLoading = true
        tunnelDiag = await appState.tunnelManager.fetchDiagnostics()
        isLoading = false
    }

    private func copyDiagnosticBundle() {
        var lines: [String] = [
            "MeshHarbor iOS Diagnostics",
            "Keychain: \(KeychainStore.shared.healthStatus())",
            "AppGroup: \(SharedSnapshotStore.shared.appGroupHealthStatus())",
            "Snapshot: schema=\(appState.snapshot.schemaVersion) rev=\(appState.snapshot.revision)"
        ]
        if let diag = tunnelDiag {
            lines.append("Tunnel RSS: \(String(format: "%.2f", Double(diag.rssBytes) / 1_048_576.0)) MiB")
            lines.append("Tunnel Interface: \(diag.physicalInterface)")
            lines.append("Tunnel Logs:")
            lines.append(contentsOf: diag.recentLogs)
        }
        lines.append("Main App Logs:")
        lines.append(contentsOf: appState.appLogs)
        UIPasteboard.general.string = lines.joined(separator: "\n")
        copiedNotice = true
        Task {
            try? await Task.sleep(for: .seconds(1.5))
            copiedNotice = false
        }
    }
}
