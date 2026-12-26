import PhotosUI
import SwiftUI
import UniformTypeIdentifiers

@MainActor
private final class QuickDropSheetLifecycle {
    var isDismissed = false
    var inFlightStagingDirs: Set<URL> = []
}

/// Cross-platform Quick Drop sheet (`quickdrop.send` / `quickdrop.status` / `quickdrop.cancel`)
/// for sending text snippets, files, or photos straight to a peer over encrypted MeshHarbor overlay.
struct QuickDropSheet: View {
    let device: FleetDevice

    @Environment(AppState.self) private var appState
    @Environment(\.dismiss) private var dismiss

    private let l10n = L10n.shared

    @State private var lifecycle = QuickDropSheetLifecycle()
    @State private var textMessage = ""
    @State private var showFileImporter = false
    @State private var selectedPhotoItem: PhotosPickerItem?
    @State private var activeTransfersByID: [String: QuickDropTransferResult] = [:]
    @State private var transferOrder: [String] = []
    @State private var transferLabelsByID: [String: String] = [:]
    @State private var stagedDirsByTransferID: [String: URL] = [:]
    @State private var isSending = false
    @State private var cancellingTransferIDs: Set<String> = []
    @State private var errorMessage: String?

    private static func isTerminalStatus(_ status: String) -> Bool {
        let lower = status.lowercased()
        return lower == "completed" || lower == "rejected" || lower == "cancelled" || lower == "failed"
    }

    private var nonTerminalTransferIDs: [String] {
        transferOrder.filter { tid in
            guard let t = activeTransfersByID[tid] else { return false }
            return !Self.isTerminalStatus(t.status)
        }
    }

    private var nonTerminalPollKey: String {
        nonTerminalTransferIDs.sorted().joined(separator: ",")
    }

    var body: some View {
        NavigationStack {
            List {
                Section {
                    HStack(spacing: 12) {
                        Image(systemName: device.sfSymbolName)
                            .font(.title2)
                            .foregroundStyle(Color.accentColor)
                            .frame(width: 30)
                        VStack(alignment: .leading, spacing: 2) {
                            Text(device.name)
                                .font(.headline)
                            Text(device.overlayIP ?? (device.online ? l10n.t("在线", "Online") : l10n.t("离线", "Offline")))
                                .font(.caption.monospacedDigit())
                                .foregroundStyle(.secondary)
                        }
                    }
                } header: {
                    Text(l10n.t("接收设备", "Recipient Device"))
                }

                Section {
                    TextEditor(text: $textMessage)
                        .frame(minHeight: 90)
                    HStack {
                        PasteButton(payloadType: String.self) { items in
                            if let pasted = items.first, !pasted.isEmpty {
                                textMessage = pasted
                            }
                        }
                        .buttonBorderShape(.capsule)
                        Spacer()
                        Button {
                            Task { await sendText() }
                        } label: {
                            Label(l10n.t("发送文本", "Send Text"), systemImage: "paperplane.fill")
                        }
                        .buttonStyle(.borderedProminent)
                        .controlSize(.small)
                        .disabled(isSending || textMessage.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty)
                    }
                } header: {
                    Text(l10n.t("快速发送文本 / 链接", "Quick Drop Text or Link"))
                }

                Section {
                    Button {
                        showFileImporter = true
                    } label: {
                        Label(l10n.t("选择文件发送", "Send File from Files"), systemImage: "doc.badge.arrow.up")
                    }
                    .disabled(isSending)

                    PhotosPicker(
                        selection: $selectedPhotoItem,
                        matching: .any(of: [.images, .videos])
                    ) {
                        Label(l10n.t("选择照片或视频发送", "Send Photo or Video"), systemImage: "photo.on.rectangle")
                    }
                    .disabled(isSending)
                } header: {
                    Text(l10n.t("发送文件或媒体", "Quick Drop File or Media"))
                }

                if !transferOrder.isEmpty {
                    Section(l10n.t("传输状态", "Transfer Status")) {
                        ForEach(transferOrder, id: \.self) { tid in
                            if let transfer = activeTransfersByID[tid] {
                                VStack(alignment: .leading, spacing: 6) {
                                    HStack {
                                        VStack(alignment: .leading, spacing: 3) {
                                            if let label = transferLabelsByID[tid], !label.isEmpty {
                                                Text(label)
                                                    .font(.caption.weight(.medium))
                                                    .foregroundStyle(.secondary)
                                                    .lineLimit(1)
                                            }
                                            Text(statusTitle(transfer.status))
                                                .font(.subheadline.weight(.semibold))
                                            if transfer.bytesTotal > 0 {
                                                Text("\(ByteFormat.bytes(transfer.bytesSent)) / \(ByteFormat.bytes(transfer.bytesTotal))")
                                                    .font(.caption.monospacedDigit())
                                                    .foregroundStyle(.secondary)
                                            }
                                            if let transferErr = transfer.error, !transferErr.isEmpty {
                                                Text(transferErr)
                                                    .font(.caption)
                                                    .foregroundStyle(.red)
                                            }
                                        }
                                        Spacer()
                                        if !Self.isTerminalStatus(transfer.status) {
                                            let isCancelling = cancellingTransferIDs.contains(tid)
                                            Button(role: .destructive) {
                                                Task { await performCancel(transfer: transfer) }
                                            } label: {
                                                if isCancelling {
                                                    ProgressView()
                                                        .controlSize(.mini)
                                                } else {
                                                    Text(l10n.t("取消", "Cancel"))
                                                        .font(.caption.weight(.semibold))
                                                }
                                            }
                                            .buttonStyle(.bordered)
                                            .disabled(isCancelling)
                                        }
                                    }
                                    if transfer.bytesTotal > 0 {
                                        ProgressView(
                                            value: Double(min(transfer.bytesSent, transfer.bytesTotal)),
                                            total: Double(transfer.bytesTotal)
                                        )
                                    }
                                }
                                .padding(.vertical, 2)
                            }
                        }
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
            .listStyle(.insetGrouped)
            .navigationTitle(l10n.t("隔空快传 (Quick Drop)", "Quick Drop"))
            .navigationBarTitleDisplayMode(.inline)
            .toolbar {
                ToolbarItem(placement: .cancellationAction) {
                    Button(l10n.t("完成", "Done")) { dismiss() }
                }
            }
            .fileImporter(
                isPresented: $showFileImporter,
                allowedContentTypes: [.item],
                allowsMultipleSelection: false
            ) { result in
                switch result {
                case .success(let urls):
                    if let url = urls.first {
                        Task { await sendFileURL(url) }
                    }
                case .failure(let error):
                    errorMessage = error.localizedDescription
                }
            }
            .onChange(of: selectedPhotoItem) { _, newItem in
                guard let newItem else { return }
                Task { await sendPhoto(newItem) }
            }
            .task(id: nonTerminalPollKey) {
                guard !nonTerminalPollKey.isEmpty else { return }
                await pollAllNonTerminalTransfers()
            }
            .onDisappear {
                lifecycle.isDismissed = true
                // Clean up ONLY already-terminal staging dirs; retain ALL nonterminal staging dirs
                // and hand them off to AppState background polling until terminal state (P1-15c).
                // In-flight sends tracked in `lifecycle.inFlightStagingDirs` handle their own
                // immediate handoff or deletion inside `recordTransfer` once `send` resolves.
                cleanupTerminalAndHandOffNonTerminalStagingDirs()
            }
        }
    }

    private func recordTransfer(_ res: QuickDropTransferResult, label: String, stagingDir: URL?) {
        if let stagingDir {
            lifecycle.inFlightStagingDirs.remove(stagingDir)
        }
        let tid = res.transferID.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !tid.isEmpty else {
            if let stagingDir {
                try? FileManager.default.removeItem(at: stagingDir)
            }
            return
        }
        // P1-15c: If `onDisappear` already fired while `quickdrop.send` was awaiting its result,
        // immediately delete terminal staging dirs or hand off nonterminal staging dirs straight
        // to `appState.trackBackgroundQuickDropStaging` so background cleanup is never lost!
        if lifecycle.isDismissed {
            if Self.isTerminalStatus(res.status) {
                if let stagingDir {
                    try? FileManager.default.removeItem(at: stagingDir)
                }
                cleanupStagingDir(for: tid)
            } else if let stagingDir {
                appState.trackBackgroundQuickDropStaging(transferID: tid, stagingDir: stagingDir)
            }
            return
        }
        activeTransfersByID[tid] = res
        transferLabelsByID[tid] = label
        if !transferOrder.contains(tid) {
            transferOrder.insert(tid, at: 0)
        }
        if Self.isTerminalStatus(res.status) {
            if let stagingDir {
                try? FileManager.default.removeItem(at: stagingDir)
            }
            cleanupStagingDir(for: tid)
        } else if let stagingDir {
            stagedDirsByTransferID[tid] = stagingDir
        }
    }

    private func sendText() async {
        let trimmed = textMessage.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty else { return }
        isSending = true
        errorMessage = nil
        defer {
            if !lifecycle.isDismissed {
                isSending = false
            }
        }
        do {
            let res = try await appState.sendQuickDropText(to: device, text: trimmed)
            recordTransfer(res, label: String(trimmed.prefix(40)), stagingDir: nil)
            if !lifecycle.isDismissed && res.status.lowercased() == "completed" {
                textMessage = ""
            }
        } catch {
            if !lifecycle.isDismissed {
                errorMessage = error.localizedDescription
            }
        }
    }

    private func sendFileURL(_ securityScopedURL: URL) async {
        isSending = true
        errorMessage = nil
        defer {
            if !lifecycle.isDismissed {
                isSending = false
            }
        }

        let granted = securityScopedURL.startAccessingSecurityScopedResource()
        defer {
            if granted { securityScopedURL.stopAccessingSecurityScopedResource() }
        }

        let name = AppState.sanitizeTransferFileName(securityScopedURL.lastPathComponent)
        let stagingDir = FileManager.default.temporaryDirectory
            .appendingPathComponent("mh-qd-\(UUID().uuidString)", isDirectory: true)

        do {
            try FileManager.default.createDirectory(at: stagingDir, withIntermediateDirectories: true)
            let localCopy = stagingDir.appendingPathComponent(name)
            try FileManager.default.copyItem(at: securityScopedURL, to: localCopy)
            guard !lifecycle.isDismissed else {
                try? FileManager.default.removeItem(at: stagingDir)
                return
            }
            // Register BEFORE awaiting `quickdrop.send` so dismissal mid-send never loses tracking.
            lifecycle.inFlightStagingDirs.insert(stagingDir)
            let res = try await appState.sendQuickDropFile(to: device, localURL: localCopy, filename: name)
            recordTransfer(res, label: name, stagingDir: stagingDir)
        } catch {
            lifecycle.inFlightStagingDirs.remove(stagingDir)
            try? FileManager.default.removeItem(at: stagingDir)
            if !lifecycle.isDismissed {
                errorMessage = error.localizedDescription
            }
        }
    }

    private func sendPhoto(_ item: PhotosPickerItem) async {
        isSending = true
        errorMessage = nil
        defer {
            if !lifecycle.isDismissed {
                isSending = false
                selectedPhotoItem = nil
            }
        }

        let stagingDir = FileManager.default.temporaryDirectory
            .appendingPathComponent("mh-qd-\(UUID().uuidString)", isDirectory: true)

        do {
            guard let data = try await item.loadTransferable(type: Data.self) else {
                if !lifecycle.isDismissed {
                    errorMessage = l10n.t("无法读取所选照片", "Unable to load selected photo")
                }
                return
            }
            guard !lifecycle.isDismissed else { return }
            try FileManager.default.createDirectory(at: stagingDir, withIntermediateDirectories: true)
            let ext = item.supportedContentTypes.first?.preferredFilenameExtension ?? "jpg"
            let filename = "QuickDrop_\(Int(Date().timeIntervalSince1970)).\(ext)"
            let localCopy = stagingDir.appendingPathComponent(filename)
            try data.write(to: localCopy, options: [.atomic])
            // Register BEFORE awaiting `quickdrop.send` so dismissal mid-send never loses tracking.
            lifecycle.inFlightStagingDirs.insert(stagingDir)
            let res = try await appState.sendQuickDropFile(to: device, localURL: localCopy, filename: filename)
            recordTransfer(res, label: filename, stagingDir: stagingDir)
        } catch {
            lifecycle.inFlightStagingDirs.remove(stagingDir)
            try? FileManager.default.removeItem(at: stagingDir)
            if !lifecycle.isDismissed {
                errorMessage = error.localizedDescription
            }
        }
    }

    private func performCancel(transfer: QuickDropTransferResult) async {
        let tid = transfer.transferID
        cancellingTransferIDs.insert(tid)
        errorMessage = nil
        defer {
            if !lifecycle.isDismissed {
                cancellingTransferIDs.remove(tid)
            }
        }
        do {
            let reconciled = try await appState.cancelQuickDrop(
                transferID: tid,
                targetDeviceID: device.id
            )
            if Self.isTerminalStatus(reconciled.status) {
                cleanupStagingDir(for: tid)
            }
            guard !lifecycle.isDismissed else { return }
            activeTransfersByID[tid] = reconciled
        } catch {
            if !lifecycle.isDismissed {
                errorMessage = error.localizedDescription
            }
            // Reconcile actual status from server/core instead of assuming cancelled.
            if let current = try? await appState.fetchQuickDropStatus(transferID: tid) {
                if Self.isTerminalStatus(current.status) {
                    cleanupStagingDir(for: tid)
                }
                guard !lifecycle.isDismissed else { return }
                activeTransfersByID[tid] = current
            }
        }
    }

    private func pollAllNonTerminalTransfers() async {
        while !Task.isCancelled && !lifecycle.isDismissed {
            let pendingIDs = nonTerminalTransferIDs
            guard !pendingIDs.isEmpty else { return }
            try? await Task.sleep(for: .milliseconds(1500))
            guard !Task.isCancelled && !lifecycle.isDismissed else { return }
            for tid in pendingIDs {
                guard !Task.isCancelled && !lifecycle.isDismissed else { return }
                if let refreshed = try? await appState.fetchQuickDropStatus(transferID: tid) {
                    guard !lifecycle.isDismissed else { return }
                    activeTransfersByID[tid] = refreshed
                    if Self.isTerminalStatus(refreshed.status) {
                        cleanupStagingDir(for: tid)
                    }
                }
            }
        }
    }

    private func cleanupStagingDir(for transferID: String) {
        if let dir = stagedDirsByTransferID.removeValue(forKey: transferID) {
            try? FileManager.default.removeItem(at: dir)
        }
    }

    private func cleanupTerminalAndHandOffNonTerminalStagingDirs() {
        let snapshotDirs = stagedDirsByTransferID
        for (tid, dir) in snapshotDirs {
            if let transfer = activeTransfersByID[tid], Self.isTerminalStatus(transfer.status) {
                try? FileManager.default.removeItem(at: dir)
                stagedDirsByTransferID.removeValue(forKey: tid)
            } else {
                // Retain nonterminal staging dir until AppState confirms terminal state.
                stagedDirsByTransferID.removeValue(forKey: tid)
                appState.trackBackgroundQuickDropStaging(transferID: tid, stagingDir: dir)
            }
        }
    }

    private func statusTitle(_ status: String) -> String {
        switch status.lowercased() {
        case "completed": return l10n.t("传输完成", "Completed")
        case "sending": return l10n.t("正在传输…", "Sending…")
        case "awaiting_accept": return l10n.t("等待对方确认接收…", "Waiting for receiver acceptance…")
        case "rejected": return l10n.t("对方已拒绝", "Declined")
        case "cancelled": return l10n.t("已取消", "Cancelled")
        case "failed": return l10n.t("传输失败", "Failed")
        default: return l10n.t("已排队发送", "Queued")
        }
    }
}
