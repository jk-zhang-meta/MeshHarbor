import SwiftUI

/// Action sheet presented when tapping any peer in `DevicesView`:
/// - Meeting-style View-Only Screen (zoom + pan + laser/circle/pen annotation)
/// - Built-in MeshHarbor SSH Terminal
/// - Send File (SFTP)
/// - Set as Exit Node
struct DeviceDetailSheet: View {
    let device: FleetDevice
    let onOpenScreenViewer: (FleetDevice) -> Void
    let onOpenSSH: (FleetDevice) -> Void
    let onOpenFileTransfer: (FleetDevice) -> Void

    @Environment(AppState.self) private var appState
    @Environment(\.dismiss) private var dismiss

    private let l10n = L10n.shared

    var body: some View {
        NavigationStack {
            List {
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

                Section {
                    Button {
                        dismiss()
                        onOpenScreenViewer(device)
                    } label: {
                        Label {
                            VStack(alignment: .leading, spacing: 2) {
                                Text(l10n.t("会议查看屏幕（只读 + 放大 + 批注）", "View Screen (Meeting Read-Only + Annotate)"))
                                    .foregroundStyle(.primary)
                                Text(l10n.t("硬件解码 H.264、双指缩放、激光笔与画笔批注", "Hardware H.264, pinch zoom, laser & pen annotations"))
                                    .font(.caption)
                                    .foregroundStyle(.secondary)
                            }
                        } icon: {
                            Image(systemName: "play.display")
                                .foregroundStyle(Color.accentColor)
                        }
                    }
                    .disabled(device.isSelf || !device.online || !device.supportsRemoteView)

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
                                Text(l10n.t("文件浏览与传输", "Browse & Transfer Files"))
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
            .listStyle(.insetGrouped)
            .navigationTitle(device.name)
            .navigationBarTitleDisplayMode(.inline)
            .toolbar {
                ToolbarItem(placement: .cancellationAction) {
                    Button(l10n.t("关闭", "Close")) { dismiss() }
                }
            }
        }
        .presentationDetents([.medium, .large])
    }
}
