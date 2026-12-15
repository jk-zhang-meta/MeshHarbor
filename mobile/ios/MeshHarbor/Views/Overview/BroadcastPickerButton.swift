import ReplayKit
import SwiftUI

/// Native Apple `RPSystemBroadcastPickerView` wrapper targeting strictly
/// `fans.itachi.meshharbor.broadcast` (read-only screen broadcast to PC).
struct SystemBroadcastPickerView: UIViewRepresentable {
    var preferredExtension: String = AppGroupConstants.broadcastBundleID

    func makeUIView(context: Context) -> RPSystemBroadcastPickerView {
        let picker = RPSystemBroadcastPickerView(frame: CGRect(x: 0, y: 0, width: 44, height: 44))
        picker.preferredExtension = preferredExtension
        picker.showsMicrophoneButton = false
        for subview in picker.subviews {
            if let button = subview as? UIButton {
                button.imageView?.tintColor = UIColor.tintColor
            }
        }
        return picker
    }

    func updateUIView(_ uiView: RPSystemBroadcastPickerView, context: Context) {
        uiView.preferredExtension = preferredExtension
        uiView.showsMicrophoneButton = false
    }
}

/// Interactive row combining Apple's system broadcast picker with a clear
/// read-only disclosure (iOS cannot accept remote touch/keyboard input).
struct BroadcastLauncherCard: View {
    let status: BroadcastSharedStatus
    let isSignedIn: Bool

    private let l10n = L10n.shared

    var body: some View {
        VStack(alignment: .leading, spacing: 10) {
            HStack(spacing: 12) {
                ZStack {
                    RoundedRectangle(cornerRadius: 10, style: .continuous)
                        .fill(status.isBroadcasting ? Color.red.opacity(0.15) : Color.accentColor.opacity(0.12))
                        .frame(width: 44, height: 44)
                    SystemBroadcastPickerView()
                        .frame(width: 44, height: 44)
                        .opacity(isSignedIn ? 1.0 : 0.45)
                        .allowsHitTesting(isSignedIn)
                }

                VStack(alignment: .leading, spacing: 2) {
                    HStack(spacing: 6) {
                        Text(l10n.t("向电脑只读投屏", "Broadcast Screen (Read-Only)"))
                            .font(.headline)
                        if status.isBroadcasting {
                            Text(l10n.t("投屏中", "LIVE"))
                                .font(.caption2.weight(.semibold))
                                .padding(.horizontal, 6)
                                .padding(.vertical, 2)
                                .background(Color.red.opacity(0.18), in: Capsule())
                                .foregroundStyle(.red)
                        }
                    }

                    if status.isBroadcasting {
                        Text(
                            l10n.t(
                                "已编码 \(status.framesEncoded) 帧 · \(status.widthPx)×\(status.heightPx)" + (status.viewerConnected ? " · 电脑端已连接" : " · 等待电脑观看"),
                                "\(status.framesEncoded) frames · \(status.widthPx)×\(status.heightPx)" + (status.viewerConnected ? " · Viewer connected" : " · Waiting for viewer")
                            )
                        )
                        .font(.caption)
                        .foregroundStyle(.secondary)
                    } else {
                        Text(
                            l10n.t(
                                "通过 ReplayKit 硬件 H.264 投屏到桌面端。受 iOS 安全机制限制，仅支持只读观看，不支持远程触控。",
                                "Streams hardware H.264 via ReplayKit to your PC. View-only per iOS security policy (no remote touch control)."
                            )
                        )
                        .font(.caption)
                        .foregroundStyle(.secondary)
                    }
                }
            }

            if let err = status.lastError, !err.isEmpty {
                Label(err, systemImage: "exclamationmark.triangle.fill")
                    .font(.caption)
                    .foregroundStyle(.orange)
            }
        }
        .padding(.vertical, 4)
    }
}
