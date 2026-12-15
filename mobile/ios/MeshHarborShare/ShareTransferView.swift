import SwiftUI
import UIKit
import UniformTypeIdentifiers

struct SharedAttachment: Identifiable, Sendable {
    let id = UUID()
    let fileName: String
    let localURL: URL
    let sizeBytes: Int64
    let contentTypeDescription: String
}

/// Native SwiftUI Share Sheet UI allowing users to drop photos, PDFs, URLs, and files
/// directly to any online MeshHarbor peer via `sftp.upload` or queue into App Group.
struct ShareTransferView: View {
    let extensionContext: NSExtensionContext?
    let onDismiss: (Error?) -> Void
    let registerTempURL: (URL) -> Void

    private let l10n = L10n.shared

    @State private var attachments: [SharedAttachment] = []
    @State private var isLoadingAttachments = true
    @State private var devices: [FleetDevice] = []
    @State private var selectedDeviceID: String?
    @State private var remoteDirectory = "~/Downloads"
    @State private var isSending = false
    @State private var sendProgress: Double = 0
    @State private var statusMessage: String?
    @State private var errorMessage: String?
    @State private var activeAccount: AccountProfile?

    var body: some View {
        NavigationStack {
            List {
                attachmentsSection
                destinationSection
                if isSending || statusMessage != nil || errorMessage != nil {
                    progressSection
                }
            }
            .listStyle(.insetGrouped)
            .navigationTitle(l10n.t("发送到 MeshHarbor", "Send via MeshHarbor"))
            .navigationBarTitleDisplayMode(.inline)
            .toolbar {
                ToolbarItem(placement: .cancellationAction) {
                    Button(l10n.t("取消", "Cancel")) {
                        onDismiss(nil)
                    }
                    .disabled(isSending)
                }
                ToolbarItem(placement: .confirmationAction) {
                    Button(l10n.t("发送", "Send")) {
                        Task { await sendSelectedFiles(queueOnly: false) }
                    }
                    .disabled(!canSend)
                    .fontWeight(.semibold)
                }
            }
            .task {
                await bootstrap()
            }
        }
    }

    private var canSend: Bool {
        !isLoadingAttachments
            && !isSending
            && !attachments.isEmpty
            && selectedDeviceID != nil
            && activeAccount != nil
    }

    private var attachmentsSection: some View {
        Section(l10n.t("待传输文件", "Items to Send")) {
            if isLoadingAttachments {
                HStack(spacing: 12) {
                    ProgressView()
                    Text(l10n.t("正在准备共享内容…", "Preparing shared items…"))
                        .foregroundStyle(.secondary)
                }
            } else if attachments.isEmpty {
                Label(
                    l10n.t("未检测到可发送的文件或链接", "No supported files or links found"),
                    systemImage: "exclamationmark.triangle"
                )
                .foregroundStyle(.secondary)
            } else {
                ForEach(attachments) { item in
                    HStack {
                        Image(systemName: iconForFilename(item.fileName))
                            .foregroundStyle(Color.accentColor)
                            .frame(width: 24)
                        VStack(alignment: .leading, spacing: 2) {
                            Text(item.fileName)
                                .font(.body)
                                .lineLimit(1)
                            Text("\(item.contentTypeDescription) · \(ByteFormat.bytes(UInt64(max(item.sizeBytes, 0))))")
                                .font(.caption)
                                .foregroundStyle(.secondary)
                        }
                    }
                }
            }
        }
    }

    private var destinationSection: some View {
        Section(l10n.t("目标设备", "Destination Peer")) {
            if activeAccount == nil {
                Label(
                    l10n.t("请先在 MeshHarbor 应用中登录账号", "Sign in inside the MeshHarbor app first"),
                    systemImage: "person.crop.circle.badge.exclamationmark"
                )
                .foregroundStyle(.orange)
            } else if devices.isEmpty {
                Label(
                    l10n.t("暂无可用设备，请打开主应用同步设备列表", "No peers cached yet. Open MeshHarbor to sync devices."),
                    systemImage: "desktopcomputer.trianglebadge.exclamationmark"
                )
                .foregroundStyle(.secondary)
            } else {
                ForEach(devices) { device in
                    Button {
                        selectedDeviceID = device.id
                    } label: {
                        HStack {
                            Image(systemName: device.sfSymbolName)
                                .foregroundStyle(device.online ? Color.accentColor : Color.secondary)
                                .frame(width: 26)
                            VStack(alignment: .leading, spacing: 2) {
                                Text(device.name)
                                    .font(.body)
                                    .foregroundStyle(.primary)
                                HStack(spacing: 6) {
                                    Circle()
                                        .fill(device.online ? Color.green : Color.secondary)
                                        .frame(width: 7, height: 7)
                                    Text(device.overlayIP ?? (device.online ? l10n.t("在线", "Online") : l10n.t("离线", "Offline")))
                                        .font(.caption)
                                        .foregroundStyle(.secondary)
                                }
                            }
                            Spacer()
                            if selectedDeviceID == device.id {
                                Image(systemName: "checkmark")
                                    .foregroundStyle(Color.accentColor)
                                    .fontWeight(.semibold)
                            }
                        }
                    }
                    .buttonStyle(.plain)
                }

                TextField(l10n.t("远端目录", "Remote Directory"), text: $remoteDirectory)
                    .font(.body.monospaced())
                    .textInputAutocapitalization(.never)
                    .autocorrectionDisabled()

                Button {
                    Task { await sendSelectedFiles(queueOnly: true) }
                } label: {
                    Label(
                        l10n.t("加入主应用后台传输队列", "Queue for Main App Transfer"),
                        systemImage: "tray.and.arrow.down"
                    )
                }
                .disabled(!canSend)
            }
        }
    }

    private var progressSection: some View {
        Section {
            if isSending {
                VStack(alignment: .leading, spacing: 8) {
                    ProgressView(value: sendProgress)
                    if let statusMessage {
                        Text(statusMessage)
                            .font(.caption)
                            .foregroundStyle(.secondary)
                    }
                }
            } else if let errorMessage {
                Label(errorMessage, systemImage: "xmark.octagon.fill")
                    .foregroundStyle(.red)
                    .font(.callout)
            } else if let statusMessage {
                Label(statusMessage, systemImage: "checkmark.circle.fill")
                    .foregroundStyle(.green)
                    .font(.callout)
            }
        }
    }

    // MARK: - Loading & Transfer

    private func bootstrap() async {
        activeAccount = KeychainStore.shared.loadActiveAccount()

        // Immediately populate from App Group fleet cache so Share Sheet opens with zero delay.
        let selfAgentID = activeAccount?.agentID
        let cached = SharedSnapshotStore.shared.readCachedFleet()
            .filter { !$0.isSelf && (selfAgentID == nil || $0.id != selfAgentID) }
        devices = cached.sorted { lhs, rhs in
            if lhs.online != rhs.online { return lhs.online && !rhs.online }
            return lhs.name.localizedCaseInsensitiveCompare(rhs.name) == .orderedAscending
        }
        selectedDeviceID = devices.first(where: { $0.online })?.id ?? devices.first?.id

        await loadSharedItems()

        // Refresh live peer list from server via lightweight core if signed in.
        if let account = activeAccount, account.hasUserIdentity {
            await refreshLiveFleet(account: account)
        }
    }

    private func refreshLiveFleet(account: AccountProfile) async {
        let storageDir = AppGroupConstants.coreStorageDirectory(scope: "share")
        KeychainStore.shared.hydrateCoreRuntimeConfig(in: storageDir, vpnConfig: VpnStartConfig())
        defer { KeychainStore.shared.scrubCoreRuntimeConfig(in: storageDir) }
        do {
            let bridge = try MobileCoreBridge(
                storageDir: storageDir,
                memoryProfile: .iosExtension
            )
            defer { bridge.shutdown() }
            let fetched = try await bridge.invokeDecodedList(
                method: "fleet.devices",
                collectionKeys: ["devices", "agents", "items"],
                as: FleetDevice.self
            )
            if !fetched.isEmpty {
                SharedSnapshotStore.shared.writeCachedFleet(fetched)
                let selfAgentID = account.agentID
                devices = fetched
                    .filter { !$0.isSelf && (selfAgentID == nil || $0.id != selfAgentID) }
                    .sorted { lhs, rhs in
                        if lhs.online != rhs.online { return lhs.online && !rhs.online }
                        return lhs.name.localizedCaseInsensitiveCompare(rhs.name) == .orderedAscending
                    }
                if selectedDeviceID == nil {
                    selectedDeviceID = devices.first(where: { $0.online })?.id ?? devices.first?.id
                }
            }
        } catch {
            // Keep cached fleet silently when offline or restricted inside Share Extension.
        }
    }

    private func loadSharedItems() async {
        defer { isLoadingAttachments = false }
        guard let inputItems = extensionContext?.inputItems as? [NSExtensionItem] else { return }

        var loaded: [SharedAttachment] = []
        let tempRoot = FileManager.default.temporaryDirectory
            .appendingPathComponent("mh-share-\(UUID().uuidString)", isDirectory: true)
        try? FileManager.default.createDirectory(at: tempRoot, withIntermediateDirectories: true)

        for item in inputItems {
            for provider in (item.attachments ?? []) {
                if let attachment = await extractAttachment(from: provider, tempRoot: tempRoot) {
                    loaded.append(attachment)
                }
            }
        }
        attachments = loaded
    }

    private func extractAttachment(from provider: NSItemProvider, tempRoot: URL) async -> SharedAttachment? {
        let preferredTypes: [UTType] = [.fileURL, .pdf, .image, .movie, .url, .data, .plainText]
        guard let matchedType = preferredTypes.first(where: { provider.hasItemConformingToTypeIdentifier($0.identifier) }) else {
            return nil
        }

        return await withCheckedContinuation { continuation in
            provider.loadItem(forTypeIdentifier: matchedType.identifier, options: nil) { rawItem, _ in
                let suggested = provider.suggestedName ?? "shared-\(Int(Date().timeIntervalSince1970))"

                if let fileURL = rawItem as? URL, fileURL.isFileURL {
                    let ext = fileURL.pathExtension
                    let name = fileURL.lastPathComponent.isEmpty ? "\(suggested).\(ext)" : fileURL.lastPathComponent
                    let dst = tempRoot.appendingPathComponent("\(UUID().uuidString)-\(name)")
                    do {
                        let attrs = try FileManager.default.attributesOfItem(atPath: fileURL.path)
                        let size = (attrs[.size] as? Int64) ?? 0
                        guard size <= AppGroupConstants.maxShareAttachmentBytes else {
                            continuation.resume(returning: nil)
                            return
                        }
                        try FileManager.default.copyItem(at: fileURL, to: dst)
                        self.registerTempURL(dst)
                        continuation.resume(returning: SharedAttachment(
                            fileName: name,
                            localURL: dst,
                            sizeBytes: size,
                            contentTypeDescription: matchedType.localizedDescription ?? "File"
                        ))
                    } catch {
                        continuation.resume(returning: nil)
                    }
                    return
                }

                if let webURL = rawItem as? URL {
                    let text = webURL.absoluteString
                    let name = "\(suggested).url.txt"
                    let dst = tempRoot.appendingPathComponent(name)
                    if let data = text.data(using: .utf8), (try? data.write(to: dst)) != nil {
                        self.registerTempURL(dst)
                        continuation.resume(returning: SharedAttachment(
                            fileName: name,
                            localURL: dst,
                            sizeBytes: Int64(data.count),
                            contentTypeDescription: "URL"
                        ))
                        return
                    }
                }

                if let image = rawItem as? UIImage, let jpeg = image.jpegData(compressionQuality: 0.92) {
                    let name = suggested.hasSuffix(".jpg") ? suggested : "\(suggested).jpg"
                    let dst = tempRoot.appendingPathComponent(name)
                    if (try? jpeg.write(to: dst)) != nil {
                        self.registerTempURL(dst)
                        continuation.resume(returning: SharedAttachment(
                            fileName: name,
                            localURL: dst,
                            sizeBytes: Int64(jpeg.count),
                            contentTypeDescription: "Image"
                        ))
                        return
                    }
                }

                if let data = rawItem as? Data, Int64(data.count) <= AppGroupConstants.maxShareAttachmentBytes {
                    let ext = matchedType.preferredFilenameExtension ?? "bin"
                    let name = "\(suggested).\(ext)"
                    let dst = tempRoot.appendingPathComponent(name)
                    if (try? data.write(to: dst)) != nil {
                        self.registerTempURL(dst)
                        continuation.resume(returning: SharedAttachment(
                            fileName: name,
                            localURL: dst,
                            sizeBytes: Int64(data.count),
                            contentTypeDescription: matchedType.localizedDescription ?? "Data"
                        ))
                        return
                    }
                }

                if let text = rawItem as? String, let data = text.data(using: .utf8) {
                    let name = "\(suggested).txt"
                    let dst = tempRoot.appendingPathComponent(name)
                    if (try? data.write(to: dst)) != nil {
                        self.registerTempURL(dst)
                        continuation.resume(returning: SharedAttachment(
                            fileName: name,
                            localURL: dst,
                            sizeBytes: Int64(data.count),
                            contentTypeDescription: "Text"
                        ))
                        return
                    }
                }

                continuation.resume(returning: nil)
            }
        }
    }

    private func sendSelectedFiles(queueOnly: Bool) async {
        guard let device = devices.first(where: { $0.id == selectedDeviceID }),
              let account = activeAccount else { return }

        isSending = true
        errorMessage = nil
        sendProgress = 0

        if queueOnly {
            do {
                try enqueueAllToAppGroup(target: device)
                statusMessage = l10n.t("已加入传输队列，将在 MeshHarbor 中自动完成", "Queued for MeshHarbor background transfer")
                isSending = false
                try? await Task.sleep(for: .milliseconds(700))
                onDismiss(nil)
            } catch {
                errorMessage = error.localizedDescription
                isSending = false
            }
            return
        }

        // Direct SFTP upload from Share Extension; falls back cleanly to App Group queue on failure.
        let storageDir = AppGroupConstants.coreStorageDirectory(scope: "share")
        KeychainStore.shared.hydrateCoreRuntimeConfig(in: storageDir, vpnConfig: VpnStartConfig())
        defer { KeychainStore.shared.scrubCoreRuntimeConfig(in: storageDir) }
        do {
            let bridge = try MobileCoreBridge(
                storageDir: storageDir,
                memoryProfile: .iosExtension
            )
            defer { bridge.shutdown() }

            let total = Double(max(attachments.count, 1))
            for (index, item) in attachments.enumerated() {
                statusMessage = l10n.t(
                    "正在发送 \(item.fileName) (\(index + 1)/\(attachments.count))…",
                    "Sending \(item.fileName) (\(index + 1)/\(attachments.count))…"
                )
                let remotePath = remoteDirectory.hasSuffix("/")
                    ? "\(remoteDirectory)\(item.fileName)"
                    : "\(remoteDirectory)/\(item.fileName)"
                _ = try await bridge.invokeJSONObject(
                    method: "sftp.upload",
                    params: [
                        "agent_id": device.id,
                        "local_path": item.localURL.path,
                        "remote_path": remotePath
                    ]
                )
                sendProgress = Double(index + 1) / total
            }

            statusMessage = l10n.t("发送完成", "Transfer Complete")
            isSending = false
            try? await Task.sleep(for: .milliseconds(600))
            onDismiss(nil)
        } catch {
            // Fallback to App Group queue so user never loses shared items when tunnel/network needs Main App.
            do {
                try enqueueAllToAppGroup(target: device)
                statusMessage = l10n.t(
                    "直连暂不可用，已安全存入 MeshHarbor 传输队列",
                    "Direct transfer unavailable; saved to MeshHarbor transfer queue"
                )
                isSending = false
                try? await Task.sleep(for: .milliseconds(900))
                onDismiss(nil)
            } catch {
                errorMessage = error.localizedDescription
                isSending = false
            }
        }
    }

    private func enqueueAllToAppGroup(target: FleetDevice) throws {
        let stagingDir = SharedSnapshotStore.shared.shareStagingDirectory()
        for item in attachments {
            let relName = "\(UUID().uuidString)-\(item.fileName)"
            let dest = stagingDir.appendingPathComponent(relName)
            try FileManager.default.copyItem(at: item.localURL, to: dest)
            let queued = PendingShareItem(
                targetDeviceID: target.id,
                targetDeviceName: target.name,
                fileName: item.fileName,
                stagedRelativePath: relName,
                sizeBytes: item.sizeBytes
            )
            try SharedSnapshotStore.shared.enqueueShareItem(queued)
        }
    }

    private func iconForFilename(_ name: String) -> String {
        let ext = (name as NSString).pathExtension.lowercased()
        switch ext {
        case "jpg", "jpeg", "png", "heic", "webp", "gif": return "photo"
        case "pdf": return "doc.richtext"
        case "mp4", "mov", "m4v": return "film"
        case "txt", "md", "json", "yaml", "yml": return "doc.text"
        case "zip", "tar", "gz": return "doc.zipper"
        default: return "doc"
        }
    }
}
