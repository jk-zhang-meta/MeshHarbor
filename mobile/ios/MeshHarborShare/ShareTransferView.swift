import CoreFoundation
import ImageIO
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

/// Native SwiftUI Share Sheet UI (`MeshHarborShare` extension):
/// - **Quick Drop to Device**: sends text/URLs/photos/files via `quickdrop.send` (with graceful
///   fallback to `sftp.upload` and App Group staging queue).
/// - **Send to MeshHarbor Clipboard**: pushes text/URLs or PNG images (`<= 5 MiB`) directly via
///   `clipboard.push` and updates the shared App Group `UniversalClipboardCache`.
struct ShareTransferView: View {
    let extensionContext: NSExtensionContext?
    let onDismiss: (Error?) -> Void
    let registerTempURL: (URL) -> Void
    let isExtensionDismissed: @MainActor () -> Bool

    private let l10n = L10n.shared

    private enum ShareDestinationMode: String, CaseIterable, Identifiable {
        case quickDrop
        case universalClipboard

        var id: String { rawValue }
    }

    @State private var destinationMode: ShareDestinationMode = .quickDrop
    @State private var attachments: [SharedAttachment] = []
    @State private var sharedTextPayload: String?
    @State private var sharedImagePNGData: Data?
    @State private var isLoadingAttachments = true
    @State private var devices: [FleetDevice] = []
    @State private var selectedDeviceID: String?
    @State private var remoteDirectory = "~/Downloads"
    @State private var isSending = false
    @State private var sendProgress: Double = 0
    @State private var statusMessage: String?
    @State private var errorMessage: String?
    @State private var activeAccount: AccountProfile?
    @State private var sessionAccountID: String?
    @State private var sessionAuthNonce: String?
    @State private var completedAttachmentIDs: Set<UUID> = []
    @State private var isDismissed = false

    private var remainingAttachments: [SharedAttachment] {
        attachments.filter { !completedAttachmentIDs.contains($0.id) }
    }

    @MainActor
    private var shouldAbortUIWork: Bool {
        Task.isCancelled || isDismissed || isExtensionDismissed()
    }

    /// Strictly validates BOTH active account ID AND captured login-session nonce (P1-16).
    /// Fails closed whenever either value is nil/empty — NEVER falls back to account-ID-only check.
    private func isSessionStillCurrent(accountID: String?, authNonce: String?) -> Bool {
        guard let expectedAccountID = accountID?.trimmingCharacters(in: .whitespacesAndNewlines),
              !expectedAccountID.isEmpty,
              let expectedNonce = authNonce?.trimmingCharacters(in: .whitespacesAndNewlines),
              !expectedNonce.isEmpty else {
            return false
        }
        guard KeychainStore.shared.activeAccountID() == expectedAccountID,
              KeychainStore.shared.authSessionNonce() == expectedNonce else {
            return false
        }
        return true
    }

    private func dismissExtensionView(_ error: Error? = nil) {
        isDismissed = true
        onDismiss(error)
    }

    private func postQuickDropUpdatedNotification() {
        guard let center = CFNotificationCenterGetDarwinNotifyCenter() else { return }
        CFNotificationCenterPostNotification(
            center,
            CFNotificationName(rawValue: AppGroupConstants.darwinNotifyQuickDropUpdated as CFString),
            nil,
            nil,
            true
        )
    }

    private var canSendToClipboard: Bool {
        if let text = sharedTextPayload, !text.isEmpty,
           Data(text.utf8).count <= AppGroupConstants.universalClipboardMaxBytes {
            return true
        }
        if let png = sharedImagePNGData, !png.isEmpty,
           png.count <= AppGroupConstants.universalClipboardMaxBytes {
            return true
        }
        return false
    }

    var body: some View {
        NavigationStack {
            List {
                destinationModeSection
                attachmentsSection

                if destinationMode == .quickDrop {
                    destinationSection
                } else {
                    clipboardDestinationSection
                }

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
                        dismissExtensionView(nil)
                    }
                    .disabled(isSending)
                }
                ToolbarItem(placement: .confirmationAction) {
                    Button(
                        destinationMode == .universalClipboard
                            ? l10n.t("同步剪贴板", "Sync")
                            : l10n.t("发送", "Send")
                    ) {
                        Task {
                            if destinationMode == .universalClipboard {
                                await sendToUniversalClipboard()
                            } else {
                                await sendSelectedFiles(queueOnly: false)
                            }
                        }
                    }
                    .disabled(!canSubmit)
                    .fontWeight(.semibold)
                }
            }
            .task {
                await bootstrap()
            }
            .onDisappear {
                isDismissed = true
            }
        }
    }

    private var canSubmit: Bool {
        guard !isLoadingAttachments,
              !isSending,
              activeAccount != nil,
              isSessionStillCurrent(accountID: sessionAccountID, authNonce: sessionAuthNonce) else {
            return false
        }
        switch destinationMode {
        case .universalClipboard:
            return canSendToClipboard
        case .quickDrop:
            let hasPendingContent = !remainingAttachments.isEmpty
                || (attachments.isEmpty && (sharedTextPayload?.isEmpty == false))
            return hasPendingContent && selectedDeviceID != nil
        }
    }

    private var destinationModeSection: some View {
        Section {
            Picker(l10n.t("发送方式", "Action"), selection: $destinationMode) {
                Text(l10n.t("隔空快传到设备", "Quick Drop to Device"))
                    .tag(ShareDestinationMode.quickDrop)
                Text(l10n.t("发送到剪贴板", "MeshHarbor Clipboard"))
                    .tag(ShareDestinationMode.universalClipboard)
            }
            .pickerStyle(.segmented)
            .listRowInsets(EdgeInsets(top: 4, leading: 0, bottom: 4, trailing: 0))
            .listRowBackground(Color.clear)
        }
    }

    private var attachmentsSection: some View {
        Section(l10n.t("共享内容", "Shared Content")) {
            if isLoadingAttachments {
                HStack(spacing: 12) {
                    ProgressView()
                    Text(l10n.t("正在准备共享内容…", "Preparing shared items…"))
                        .foregroundStyle(.secondary)
                }
            } else if attachments.isEmpty && (sharedTextPayload?.isEmpty ?? true) {
                Label(
                    l10n.t("未检测到可发送的内容", "No supported content found"),
                    systemImage: "exclamationmark.triangle"
                )
                .foregroundStyle(.secondary)
            } else {
                if let text = sharedTextPayload, !text.isEmpty {
                    HStack(alignment: .top, spacing: 10) {
                        Image(systemName: "text.quote")
                            .foregroundStyle(Color.accentColor)
                            .frame(width: 24)
                        VStack(alignment: .leading, spacing: 2) {
                            Text(text)
                                .font(.footnote)
                                .lineLimit(3)
                            Text("text/plain · \(ByteFormat.bytes(UInt64(Data(text.utf8).count)))")
                                .font(.caption2)
                                .foregroundStyle(.secondary)
                        }
                    }
                }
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

    private var clipboardDestinationSection: some View {
        Section {
            if activeAccount == nil {
                Label(
                    l10n.t("请先在 MeshHarbor 应用中登录账号", "Sign in inside the MeshHarbor app first"),
                    systemImage: "person.crop.circle.badge.exclamationmark"
                )
                .foregroundStyle(.orange)
            } else if !canSendToClipboard {
                Label(
                    l10n.t("通用剪贴板支持文本、链接及 5 MiB 以内的图片", "Universal Clipboard supports text, URLs, and images up to 5 MiB"),
                    systemImage: "info.circle"
                )
                .foregroundStyle(.secondary)
            } else {
                Label {
                    VStack(alignment: .leading, spacing: 2) {
                        Text(l10n.t("推送到所有在线 MeshHarbor 设备剪贴板", "Push to MeshHarbor Universal Clipboard"))
                            .font(.subheadline.weight(.medium))
                        Text(l10n.t("端到端加密同步，PC 端可立即粘贴", "End-to-end encrypted sync ready to paste on your PCs"))
                            .font(.caption)
                            .foregroundStyle(.secondary)
                    }
                } icon: {
                    Image(systemName: "doc.on.clipboard.fill")
                        .foregroundStyle(Color.accentColor)
                }
            }
        } header: {
            Text(l10n.t("通用剪贴板", "Universal Clipboard"))
        }
    }

    private var destinationSection: some View {
        Section(l10n.t("Quick Drop 目标设备", "Quick Drop Destination")) {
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

                TextField(l10n.t("回退远端目录", "Fallback Remote Directory"), text: $remoteDirectory)
                    .font(.body.monospaced())
                    .textInputAutocapitalization(.never)
                    .autocorrectionDisabled()

                if !attachments.isEmpty {
                    Button {
                        Task { await sendSelectedFiles(queueOnly: true) }
                    } label: {
                        Label(
                            l10n.t("加入主应用后台传输队列", "Queue for Main App Transfer"),
                            systemImage: "tray.and.arrow.down"
                        )
                    }
                    .disabled(!canSubmit)
                }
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

    @MainActor
    private func bootstrap() async {
        guard !shouldAbortUIWork else { return }
        let initialAccount = KeychainStore.shared.loadActiveAccount()
        let initialNonce = (initialAccount != nil) ? KeychainStore.shared.ensureAuthSessionNonce() : nil
        guard !shouldAbortUIWork else { return }

        activeAccount = initialAccount
        sessionAccountID = initialAccount?.id
        sessionAuthNonce = initialNonce

        if let account = initialAccount {
            let selfAgentID = account.agentID
            let cached = SharedSnapshotStore.shared.readCachedFleet()
                .filter { !$0.isSelf && (selfAgentID == nil || $0.id != selfAgentID) }
            devices = cached.sorted { lhs, rhs in
                if lhs.online != rhs.online { return lhs.online && !rhs.online }
                return lhs.name.localizedCaseInsensitiveCompare(rhs.name) == .orderedAscending
            }
            selectedDeviceID = devices.first(where: { $0.online })?.id ?? devices.first?.id
        } else {
            devices = []
            selectedDeviceID = nil
        }

        await loadSharedItems()

        // Strictly check cancellation, dismissal, and account continuity BEFORE refreshing fleet
        // or writing shared App Group caches (P1-04 & P1-16).
        guard !shouldAbortUIWork else { return }
        if let account = initialAccount,
           account.hasUserIdentity,
           isSessionStillCurrent(accountID: account.id, authNonce: initialNonce) {
            await refreshLiveFleet(account: account, expectedNonce: initialNonce)
        }
    }

    @MainActor
    private func refreshLiveFleet(account: AccountProfile, expectedNonce: String?) async {
        guard !shouldAbortUIWork,
              isSessionStillCurrent(accountID: account.id, authNonce: expectedNonce) else {
            return
        }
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
            guard !shouldAbortUIWork,
                  isSessionStillCurrent(accountID: account.id, authNonce: expectedNonce) else {
                return
            }
            if !fetched.isEmpty {
                SharedSnapshotStore.shared.writeCachedFleet(fetched)
                let selfAgentID = account.agentID
                devices = fetched
                    .filter { !$0.isSelf && (selfAgentID == nil || $0.id != selfAgentID) }
                    .sorted { lhs, rhs in
                        if lhs.online != rhs.online { return lhs.online && !rhs.online }
                        return lhs.name.localizedCaseInsensitiveCompare(rhs.name) == .orderedAscending
                    }
                if selectedDeviceID == nil || !devices.contains(where: { $0.id == selectedDeviceID }) {
                    selectedDeviceID = devices.first(where: { $0.online })?.id ?? devices.first?.id
                }
            }
        } catch {
            // Keep cached fleet silently when offline or restricted inside Share Extension.
        }
    }

    private struct ExtractedItem: Sendable {
        let attachment: SharedAttachment?
        let text: String?
        let pngData: Data?
        let tempURL: URL?
        let rejectedReason: String?
    }

    @MainActor
    private func loadSharedItems() async {
        defer {
            if !shouldAbortUIWork {
                isLoadingAttachments = false
            }
        }
        guard !shouldAbortUIWork,
              let inputItems = extensionContext?.inputItems as? [NSExtensionItem] else {
            return
        }

        var loaded: [SharedAttachment] = []
        var capturedText: String? = nil
        var capturedImagePNG: Data? = nil
        var firstRejectMessage: String? = nil
        let tempRoot = FileManager.default.temporaryDirectory
            .appendingPathComponent("mh-share-\(UUID().uuidString)", isDirectory: true)
        try? FileManager.default.createDirectory(at: tempRoot, withIntermediateDirectories: true)
        registerTempURL(tempRoot)

        for item in inputItems {
            if shouldAbortUIWork { return }
            if capturedText == nil,
               let attributed = item.attributedContentText?.string.trimmingCharacters(in: .whitespacesAndNewlines),
               !attributed.isEmpty {
                capturedText = attributed
            }
            for provider in (item.attachments ?? []) {
                if shouldAbortUIWork { return }
                let extracted = await extractAttachment(from: provider, tempRoot: tempRoot)
                if shouldAbortUIWork {
                    if let url = extracted.tempURL {
                        try? FileManager.default.removeItem(at: url)
                    }
                    return
                }
                if let url = extracted.tempURL {
                    registerTempURL(url)
                }
                if let att = extracted.attachment {
                    loaded.append(att)
                }
                if capturedText == nil, let txt = extracted.text, !txt.isEmpty {
                    capturedText = txt
                }
                if capturedImagePNG == nil, let png = extracted.pngData, !png.isEmpty {
                    capturedImagePNG = png
                }
                if firstRejectMessage == nil, let reason = extracted.rejectedReason {
                    firstRejectMessage = reason
                }
            }
        }
        guard !shouldAbortUIWork else { return }
        attachments = loaded
        sharedTextPayload = capturedText
        sharedImagePNGData = capturedImagePNG
        if loaded.isEmpty && (capturedText?.isEmpty ?? true), let firstRejectMessage {
            errorMessage = firstRejectMessage
        }
    }

    /// Reads file size strictly from filesystem metadata BEFORE copying or allocating buffers.
    private static func fileByteSize(at url: URL) -> Int64? {
        if let vals = try? url.resourceValues(forKeys: [.fileSizeKey]),
           let size = vals.fileSize {
            return Int64(size)
        }
        if let attrs = try? FileManager.default.attributesOfItem(atPath: url.path),
           let size = attrs[.size] as? NSNumber {
            return size.int64Value
        }
        return nil
    }

    /// Produces a bounded `<= 5 MiB` PNG payload for Universal Clipboard without decoding
    /// full-resolution 12-48 MP photos into uncompressed RGBA bitmaps inside the Share Extension.
    private static func boundedClipboardPNGData(fromFileAt url: URL, fileExtension ext: String, fileSize: Int64) -> Data? {
        let lowerExt = ext.lowercased()
        let supportedExts = ["png", "jpg", "jpeg", "heic", "heif", "webp"]
        guard supportedExts.contains(lowerExt) else { return nil }

        // Fast zero-decode path for PNG files already within the 5 MiB ceiling.
        if lowerExt == "png", fileSize > 0, fileSize <= Int64(AppGroupConstants.universalClipboardMaxBytes) {
            if let raw = try? Data(contentsOf: url),
               raw.count >= 8,
               raw.count <= AppGroupConstants.universalClipboardMaxBytes,
               raw.prefix(8).elementsEqual([0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A]) {
                return raw
            }
            return nil
        }

        // Reject excessively large source files before invoking ImageIO.
        guard fileSize > 0, fileSize <= 25 * 1024 * 1024 else { return nil }

        return autoreleasepool {
            guard let source = CGImageSourceCreateWithURL(url as CFURL, nil) else { return nil }
            let props = CGImageSourceCopyPropertiesAtIndex(source, 0, nil) as? [CFString: Any]
            let pixelW = (props?[kCGImagePropertyPixelWidth] as? NSNumber)?.int64Value ?? 0
            let pixelH = (props?[kCGImagePropertyPixelHeight] as? NSNumber)?.int64Value ?? 0
            // Guard against decompression bombs (e.g., > 100 MP) and Int64 overflow.
            guard pixelW > 0, pixelH > 0 else {
                return nil
            }
            let (pixelCount, overflow) = pixelW.multipliedReportingOverflow(by: pixelH)
            guard !overflow, pixelCount <= 100_000_000 else {
                return nil
            }

            // Decode directly to a bounded thumbnail (<= 1600px max side) so peak RGBA stays < 10 MiB.
            let maxDim = min(max(Int(pixelW), Int(pixelH)), 1600)
            let thumbOpts: [CFString: Any] = [
                kCGImageSourceCreateThumbnailFromImageAlways: true,
                kCGImageSourceShouldCacheImmediately: true,
                kCGImageSourceCreateThumbnailWithTransform: true,
                kCGImageSourceThumbnailMaxPixelSize: maxDim
            ]
            guard let cgImage = CGImageSourceCreateThumbnailAtIndex(source, 0, thumbOpts as CFDictionary) else {
                return nil
            }

            let outData = NSMutableData()
            guard let dest = CGImageDestinationCreateWithData(outData as CFMutableData, UTType.png.identifier as CFString, 1, nil) else {
                return nil
            }
            CGImageDestinationAddImage(dest, cgImage, nil)
            guard CGImageDestinationFinalize(dest) else { return nil }
            let pngBytes = outData as Data
            guard !pngBytes.isEmpty, pngBytes.count <= AppGroupConstants.universalClipboardMaxBytes else {
                return nil
            }
            return pngBytes
        }
    }

    private func extractAttachment(
        from provider: NSItemProvider,
        tempRoot: URL
    ) async -> ExtractedItem {
        // Strictly use disk-backed `loadFileRepresentation` for ALL binary/file/image/video/PDF types
        // and fail closed on error or size/pixel violation — NEVER fall back to in-memory `loadItem`
        // for `Data`/`UIImage` or full-image JPEG encoding inside the Share Extension (P1-03).
        let strictBinaryTypes: [UTType] = [.fileURL, .pdf, .image, .movie]
        if let matchedBinary = strictBinaryTypes.first(where: { provider.hasItemConformingToTypeIdentifier($0.identifier) }) {
            return await loadDiskBackedAttachment(
                from: provider,
                type: matchedBinary,
                tempRoot: tempRoot
            )
        }

        // Pure web URL or plain text items (never binary blobs) may safely use `loadItem`.
        let textOrWebTypes: [UTType] = [.url, .plainText]
        if let matchedTextOrURL = textOrWebTypes.first(where: { provider.hasItemConformingToTypeIdentifier($0.identifier) }) {
            return await loadTextOrWebURLItem(from: provider, type: matchedTextOrURL, tempRoot: tempRoot)
        }

        // Generic binary `.data` uses disk-backed `loadFileRepresentation` strictly (fail closed).
        if provider.hasItemConformingToTypeIdentifier(UTType.data.identifier) {
            return await loadDiskBackedAttachment(
                from: provider,
                type: .data,
                tempRoot: tempRoot
            )
        }

        return ExtractedItem(
            attachment: nil,
            text: nil,
            pngData: nil,
            tempURL: nil,
            rejectedReason: "Unsupported shared item type"
        )
    }

    private func loadTextOrWebURLItem(
        from provider: NSItemProvider,
        type matchedType: UTType,
        tempRoot: URL
    ) async -> ExtractedItem {
        await withCheckedContinuation { continuation in
            provider.loadItem(forTypeIdentifier: matchedType.identifier, options: nil) { rawItem, loadErr in
                let suggested = provider.suggestedName ?? "shared-\(Int(Date().timeIntervalSince1970))"

                if let fileURL = rawItem as? URL, fileURL.isFileURL {
                    let result = Self.stageFileURL(fileURL, suggestedName: suggested, matchedType: matchedType, tempRoot: tempRoot)
                    continuation.resume(returning: result)
                    return
                }

                if let webURL = rawItem as? URL {
                    let text = webURL.absoluteString
                    let name = "\(suggested).url.txt"
                    let dst = tempRoot.appendingPathComponent("\(UUID().uuidString)-\(name)")
                    if let data = text.data(using: .utf8),
                       Int64(data.count) <= AppGroupConstants.maxShareAttachmentBytes,
                       (try? data.write(to: dst)) != nil {
                        continuation.resume(returning: ExtractedItem(
                            attachment: SharedAttachment(
                                fileName: name,
                                localURL: dst,
                                sizeBytes: Int64(data.count),
                                contentTypeDescription: "URL"
                            ),
                            text: text,
                            pngData: nil,
                            tempURL: dst,
                            rejectedReason: nil
                        ))
                        return
                    }
                    continuation.resume(returning: ExtractedItem(
                        attachment: nil,
                        text: nil,
                        pngData: nil,
                        tempURL: nil,
                        rejectedReason: "Unable to stage shared URL"
                    ))
                    return
                }

                if let text = rawItem as? String {
                    guard Int64(text.utf8.count) <= AppGroupConstants.maxShareAttachmentBytes,
                          let data = text.data(using: .utf8) else {
                        continuation.resume(returning: ExtractedItem(
                            attachment: nil,
                            text: nil,
                            pngData: nil,
                            tempURL: nil,
                            rejectedReason: "Shared text exceeds size limit"
                        ))
                        return
                    }
                    let name = "\(suggested).txt"
                    let dst = tempRoot.appendingPathComponent("\(UUID().uuidString)-\(name)")
                    if (try? data.write(to: dst)) != nil {
                        continuation.resume(returning: ExtractedItem(
                            attachment: SharedAttachment(
                                fileName: name,
                                localURL: dst,
                                sizeBytes: Int64(data.count),
                                contentTypeDescription: "Text"
                            ),
                            text: text,
                            pngData: nil,
                            tempURL: dst,
                            rejectedReason: nil
                        ))
                        return
                    }
                }

                // Do NOT fall back to raw `UIImage` or `Data` in-memory materialization.
                continuation.resume(returning: ExtractedItem(
                    attachment: nil,
                    text: nil,
                    pngData: nil,
                    tempURL: nil,
                    rejectedReason: loadErr?.localizedDescription ?? "Unsupported text or URL payload"
                ))
            }
        }
    }

    private func loadDiskBackedAttachment(
        from provider: NSItemProvider,
        type matchedType: UTType,
        tempRoot: URL
    ) async -> ExtractedItem {
        await withCheckedContinuation { continuation in
            let suggested = provider.suggestedName ?? "shared-\(Int(Date().timeIntervalSince1970))"
            provider.loadFileRepresentation(forTypeIdentifier: matchedType.identifier) { fileURL, loadErr in
                guard let fileURL else {
                    continuation.resume(returning: ExtractedItem(
                        attachment: nil,
                        text: nil,
                        pngData: nil,
                        tempURL: nil,
                        rejectedReason: loadErr?.localizedDescription ?? "Unable to access disk-backed file representation"
                    ))
                    return
                }
                let result = Self.stageFileURL(fileURL, suggestedName: suggested, matchedType: matchedType, tempRoot: tempRoot)
                continuation.resume(returning: result)
            }
        }
    }

    private static func stageFileURL(
        _ fileURL: URL,
        suggestedName: String,
        matchedType: UTType,
        tempRoot: URL
    ) -> ExtractedItem {
        // P1-03: Require a regular file (reject directories, packages, and special files)
        // BEFORE checking file size or copying so directory metadata never hides recursive size.
        let resourceValues = try? fileURL.resourceValues(forKeys: [.isRegularFileKey, .isDirectoryKey, .isPackageKey, .fileSizeKey])
        guard resourceValues?.isRegularFile == true,
              resourceValues?.isDirectory != true,
              resourceValues?.isPackage != true else {
            return ExtractedItem(
                attachment: nil,
                text: nil,
                pngData: nil,
                tempURL: nil,
                rejectedReason: "Only regular files can be shared (directories and packages are unsupported)"
            )
        }
        guard let size = resourceValues?.fileSize.map({ Int64($0) }) ?? fileByteSize(at: fileURL), size > 0 else {
            return ExtractedItem(
                attachment: nil,
                text: nil,
                pngData: nil,
                tempURL: nil,
                rejectedReason: "Unable to determine attachment file size safely"
            )
        }
        guard size <= AppGroupConstants.maxShareAttachmentBytes else {
            return ExtractedItem(
                attachment: nil,
                text: nil,
                pngData: nil,
                tempURL: nil,
                rejectedReason: "Attachment exceeds 200 MiB Share Extension limit"
            )
        }
        let ext = fileURL.pathExtension.isEmpty
            ? (matchedType.preferredFilenameExtension ?? "bin")
            : fileURL.pathExtension
        // P1-03: Validate image pixel bounds strictly from ImageIO header metadata BEFORE
        // copying/staging, failing closed whenever metadata is missing or dimensions are <= 0.
        let imageExts = ["png", "jpg", "jpeg", "heic", "heif", "webp", "gif", "tiff", "bmp"]
        if matchedType.conforms(to: .image) || imageExts.contains(ext.lowercased()) {
            guard let source = CGImageSourceCreateWithURL(fileURL as CFURL, nil),
                  let props = CGImageSourceCopyPropertiesAtIndex(source, 0, nil) as? [CFString: Any],
                  let pixelW = (props[kCGImagePropertyPixelWidth] as? NSNumber)?.int64Value,
                  let pixelH = (props[kCGImagePropertyPixelHeight] as? NSNumber)?.int64Value,
                  pixelW > 0,
                  pixelH > 0 else {
                return ExtractedItem(
                    attachment: nil,
                    text: nil,
                    pngData: nil,
                    tempURL: nil,
                    rejectedReason: "Unable to verify image dimensions safely"
                )
            }
            let (pixelCount, overflow) = pixelW.multipliedReportingOverflow(by: pixelH)
            if overflow || pixelCount > 100_000_000 {
                return ExtractedItem(
                    attachment: nil,
                    text: nil,
                    pngData: nil,
                    tempURL: nil,
                    rejectedReason: "Image dimensions exceed Share Extension safety limits"
                )
            }
        }
        let name = fileURL.lastPathComponent.isEmpty ? "\(suggestedName).\(ext)" : fileURL.lastPathComponent
        let dst = tempRoot.appendingPathComponent("\(UUID().uuidString)-\(name)")
        do {
            try FileManager.default.copyItem(at: fileURL, to: dst)
            let pngBytes = boundedClipboardPNGData(fromFileAt: dst, fileExtension: ext, fileSize: size)
            return ExtractedItem(
                attachment: SharedAttachment(
                    fileName: name,
                    localURL: dst,
                    sizeBytes: size,
                    contentTypeDescription: matchedType.localizedDescription ?? "File"
                ),
                text: nil,
                pngData: pngBytes,
                tempURL: dst,
                rejectedReason: nil
            )
        } catch {
            try? FileManager.default.removeItem(at: dst)
            return ExtractedItem(
                attachment: nil,
                text: nil,
                pngData: nil,
                tempURL: nil,
                rejectedReason: "Failed to stage attachment: \(error.localizedDescription)"
            )
        }
    }

    // MARK: - Send to MeshHarbor Universal Clipboard

    @MainActor
    private func sendToUniversalClipboard() async {
        guard !shouldAbortUIWork,
              let account = activeAccount,
              let capturedAccountID = sessionAccountID,
              capturedAccountID == account.id,
              let capturedNonce = sessionAuthNonce,
              isSessionStillCurrent(accountID: capturedAccountID, authNonce: capturedNonce) else {
            if !shouldAbortUIWork {
                errorMessage = l10n.t("当前账号会话已变更或无效，请重新打开分享界面", "Active account session changed or unavailable; reopen the share sheet")
            }
            return
        }
        isSending = true
        errorMessage = nil
        sendProgress = 0.25
        statusMessage = l10n.t("正在同步到 MeshHarbor 通用剪贴板…", "Syncing to MeshHarbor Universal Clipboard…")

        let storageDir = AppGroupConstants.coreStorageDirectory(scope: "share")
        guard isSessionStillCurrent(accountID: capturedAccountID, authNonce: capturedNonce) else {
            guard !shouldAbortUIWork else { return }
            errorMessage = l10n.t("当前账号会话已变更，请重新打开分享界面", "Active account session changed; reopen the share sheet")
            isSending = false
            return
        }
        KeychainStore.shared.hydrateCoreRuntimeConfig(in: storageDir, vpnConfig: VpnStartConfig())
        defer { KeychainStore.shared.scrubCoreRuntimeConfig(in: storageDir) }

        do {
            let bridge = try MobileCoreBridge(
                storageDir: storageDir,
                memoryProfile: .iosExtension
            )
            defer { bridge.shutdown() }

            if let text = sharedTextPayload, !text.isEmpty {
                let raw = Data(text.utf8)
                guard raw.count <= AppGroupConstants.universalClipboardMaxBytes else {
                    throw MobileCoreError.rpcFailed(method: "clipboard.push", message: "Item exceeds 5 MiB limit")
                }
                guard isSessionStillCurrent(accountID: capturedAccountID, authNonce: capturedNonce) else {
                    throw MobileCoreError.rpcFailed(method: "clipboard.push", message: "Active account session changed before clipboard sync")
                }
                let sha = UniversalClipboardCache.sha256Hex(of: raw)
                let resp = try await bridge.clipboardPushText(text, concealed: false)
                guard isSessionStillCurrent(accountID: capturedAccountID, authNonce: capturedNonce) else {
                    throw MobileCoreError.rpcFailed(method: "clipboard.push", message: "Active account session changed during clipboard sync")
                }
                let finalSha = (resp.sha256?.isEmpty == false ? resp.sha256! : sha).lowercased()
                UniversalClipboardCache.shared.lastPushedDigest = finalSha
                _ = try UniversalClipboardCache.shared.writeLatest(
                    UniversalClipboardCacheItem(
                        id: resp.itemID ?? UUID().uuidString,
                        accountID: capturedAccountID,
                        contentType: "text/plain",
                        text: text,
                        sha256: finalSha,
                        sourceDeviceID: account.agentID ?? "iphone",
                        sourceDeviceName: UIDevice.current.name,
                        sizeBytes: raw.count
                    )
                )
            } else if let png = sharedImagePNGData, !png.isEmpty {
                guard png.count <= AppGroupConstants.universalClipboardMaxBytes else {
                    throw MobileCoreError.rpcFailed(method: "clipboard.push", message: "Image exceeds 5 MiB limit")
                }
                guard isSessionStillCurrent(accountID: capturedAccountID, authNonce: capturedNonce) else {
                    throw MobileCoreError.rpcFailed(method: "clipboard.push", message: "Active account session changed before clipboard sync")
                }
                let sha = UniversalClipboardCache.sha256Hex(of: png)
                let resp = try await bridge.clipboardPushImagePNG(png, concealed: false)
                guard isSessionStillCurrent(accountID: capturedAccountID, authNonce: capturedNonce) else {
                    throw MobileCoreError.rpcFailed(method: "clipboard.push", message: "Active account session changed during clipboard sync")
                }
                let finalSha = (resp.sha256?.isEmpty == false ? resp.sha256! : sha).lowercased()
                UniversalClipboardCache.shared.lastPushedDigest = finalSha
                _ = try UniversalClipboardCache.shared.writeLatest(
                    UniversalClipboardCacheItem(
                        id: resp.itemID ?? UUID().uuidString,
                        accountID: capturedAccountID,
                        contentType: "image/png",
                        inlineB64: png.base64EncodedString(),
                        sha256: finalSha,
                        sourceDeviceID: account.agentID ?? "iphone",
                        sourceDeviceName: UIDevice.current.name,
                        sizeBytes: png.count
                    )
                )
            }

            guard !shouldAbortUIWork else { return }
            sendProgress = 1.0
            statusMessage = l10n.t("已发送到 MeshHarbor 剪贴板", "Sent to MeshHarbor Clipboard")
            isSending = false
            try? await Task.sleep(for: .milliseconds(600))
            if !shouldAbortUIWork {
                dismissExtensionView(nil)
            }
        } catch {
            guard !shouldAbortUIWork else { return }
            errorMessage = error.localizedDescription
            isSending = false
        }
    }

    // MARK: - Quick Drop to Device (with Durable App Group Staging & Explicit SFTP Queue)

    @MainActor
    private func sendSelectedFiles(queueOnly: Bool) async {
        guard !shouldAbortUIWork,
              let device = devices.first(where: { $0.id == selectedDeviceID }),
              let account = activeAccount else {
            return
        }
        guard let capturedAccountID = sessionAccountID,
              capturedAccountID == account.id,
              let capturedNonce = sessionAuthNonce,
              isSessionStillCurrent(accountID: capturedAccountID, authNonce: capturedNonce) else {
            errorMessage = l10n.t("当前账号会话已变更或无效，请重新打开分享界面", "Active account session changed or unavailable; reopen the share sheet")
            return
        }

        let pendingAttachments = remainingAttachments
        isSending = true
        errorMessage = nil
        sendProgress = 0

        if queueOnly {
            guard !pendingAttachments.isEmpty else {
                isSending = false
                return
            }
            do {
                let total = Double(max(pendingAttachments.count, 1))
                for (index, item) in pendingAttachments.enumerated() {
                    guard !shouldAbortUIWork else { return }
                    try enqueueSingleSftpItemToAppGroup(
                        item,
                        target: device,
                        accountID: capturedAccountID,
                        authNonce: capturedNonce
                    )
                    guard !shouldAbortUIWork else { return }
                    completedAttachmentIDs.insert(item.id)
                    sendProgress = Double(index + 1) / total
                }
                guard !shouldAbortUIWork else { return }
                statusMessage = l10n.t("已加入传输队列，将在 MeshHarbor 中自动完成", "Queued for MeshHarbor background transfer")
                isSending = false
                try? await Task.sleep(for: .milliseconds(700))
                if !shouldAbortUIWork {
                    dismissExtensionView(nil)
                }
            } catch {
                guard !shouldAbortUIWork else { return }
                errorMessage = error.localizedDescription
                isSending = false
            }
            return
        }

        guard isSessionStillCurrent(accountID: capturedAccountID, authNonce: capturedNonce) else {
            guard !shouldAbortUIWork else { return }
            errorMessage = l10n.t("当前账号会话已变更，请重新打开分享界面", "Active account session changed; reopen the share sheet")
            isSending = false
            return
        }

        let storageDir = AppGroupConstants.coreStorageDirectory(scope: "share")
        KeychainStore.shared.hydrateCoreRuntimeConfig(in: storageDir, vpnConfig: VpnStartConfig())
        defer { KeychainStore.shared.scrubCoreRuntimeConfig(in: storageDir) }

        do {
            let bridge = try MobileCoreBridge(
                storageDir: storageDir,
                memoryProfile: .iosExtension
            )
            defer { bridge.shutdown() }

            var awaitingAcceptCount = 0
            var inProgressCount = 0
            var completedCount = 0

            if attachments.isEmpty, let text = sharedTextPayload, !text.isEmpty {
                guard isSessionStillCurrent(accountID: capturedAccountID, authNonce: capturedNonce) else {
                    throw MobileCoreError.rpcFailed(method: "quickdrop.send", message: "Active account session changed before sending")
                }
                guard !shouldAbortUIWork else { return }
                statusMessage = l10n.t("正在通过 Quick Drop 发送文本…", "Sending text via Quick Drop…")
                let res = try await bridge.quickDropSendText(targetDeviceID: device.id, text: text)
                let st = res.status.lowercased()
                if !res.ok || st == "failed" || st == "rejected" || st == "cancelled" {
                    let msg = res.error ?? (st == "rejected"
                        ? l10n.t("对方拒绝了此次快传", "Recipient declined the transfer")
                        : l10n.t("快传发送失败（状态：\(res.status)）", "Quick Drop failed (status: \(res.status))"))
                    throw MobileCoreError.rpcFailed(method: "quickdrop.send", message: msg)
                }
                guard !shouldAbortUIWork else { return }
                sendProgress = (st == "completed") ? 1.0 : 0.75
                if st == "completed" {
                    completedCount += 1
                } else if st == "awaiting_accept" {
                    awaitingAcceptCount += 1
                } else {
                    inProgressCount += 1
                }
            } else {
                guard !pendingAttachments.isEmpty else {
                    guard !shouldAbortUIWork else { return }
                    isSending = false
                    return
                }
                let total = Double(max(pendingAttachments.count, 1))
                let qdStagingRoot = try SharedSnapshotStore.shared.quickDropStagingDirectory()

                for (index, item) in pendingAttachments.enumerated() {
                    guard !shouldAbortUIWork else { return }
                    guard isSessionStillCurrent(accountID: capturedAccountID, authNonce: capturedNonce) else {
                        throw MobileCoreError.rpcFailed(method: "quickdrop.send", message: "Active account session changed during transfer")
                    }
                    statusMessage = l10n.t(
                        "正在通过 Quick Drop 发送 \(item.fileName) (\(index + 1)/\(pendingAttachments.count))…",
                        "Sending \(item.fileName) via Quick Drop (\(index + 1)/\(pendingAttachments.count))…"
                    )

                    // Stage into a durable App Group transfer-scoped directory BEFORE calling
                    // `quickdrop.send` so the path passed to `mobile-core` survives Share Extension
                    // dismissal (NEVER an extension-temp file deleted by `cleanupTempFiles`).
                    let transferScopeID = UUID().uuidString
                    let safeName = Self.sanitizeFileName(item.fileName)
                    let durableDir = qdStagingRoot.appendingPathComponent(transferScopeID, isDirectory: true)
                    let durableFileURL = durableDir.appendingPathComponent(safeName)
                    do {
                        try FileManager.default.createDirectory(at: durableDir, withIntermediateDirectories: true)
                        try FileManager.default.copyItem(at: item.localURL, to: durableFileURL)
                    } catch {
                        try? FileManager.default.removeItem(at: durableDir)
                        throw error
                    }

                    let actualSize = Self.fileByteSize(at: durableFileURL) ?? item.sizeBytes
                    var inlineB64: String? = nil
                    var shaHex: String? = nil
                    if actualSize > 0 && actualSize <= AppGroupConstants.quickDropInlineMaxBytes {
                        autoreleasepool {
                            if let data = try? Data(contentsOf: durableFileURL),
                               Int64(data.count) <= AppGroupConstants.quickDropInlineMaxBytes {
                                shaHex = UniversalClipboardCache.sha256Hex(of: data)
                                inlineB64 = data.base64EncodedString()
                            }
                        }
                    }

                    // P1-16: Re-validate (accountID, authSessionNonce) immediately after lengthy
                    // staging/hashing work and BEFORE invoking the `quickdrop.send` RPC.
                    guard isSessionStillCurrent(accountID: capturedAccountID, authNonce: capturedNonce) else {
                        try? FileManager.default.removeItem(at: durableDir)
                        throw MobileCoreError.rpcFailed(method: "quickdrop.send", message: "Active account session changed after staging attachment")
                    }

                    // P1-15a: NEVER blindly fall back to direct SFTP upload on `quickdrop.send`
                    // errors (decoding/timeout/ambiguous RPC errors would duplicate delivery and
                    // bypass Quick Drop consent semantics). On error, probe `quickdrop.status`
                    // for ambiguous transfers; otherwise fail closed with the Quick Drop error.
                    let res: QuickDropTransferResult
                    do {
                        res = try await bridge.quickDropSendFile(
                            targetDeviceID: device.id,
                            filePath: durableFileURL.path,
                            filename: item.fileName,
                            inlineContentB64: inlineB64,
                            sha256: shaHex,
                            sizeBytes: UInt64(max(actualSize, 0)),
                            transferID: transferScopeID
                        )
                    } catch let sendError {
                        if let probed = try? await bridge.quickDropStatus(transferID: transferScopeID),
                           probed.ok {
                            res = probed
                        } else {
                            // If the RPC failed ambiguously (e.g. JSON/decode failure), attempt to
                            // cancel the scoped transfer before cleaning up its staged payload.
                            if sendError is DecodingError {
                                _ = try? await bridge.quickDropCancel(transferID: transferScopeID, targetDeviceID: device.id)
                            } else if let coreErr = sendError as? MobileCoreError,
                                      case .invalidJSON = coreErr {
                                _ = try? await bridge.quickDropCancel(transferID: transferScopeID, targetDeviceID: device.id)
                            }
                            try? FileManager.default.removeItem(at: durableDir)
                            throw sendError
                        }
                    }

                    let st = res.status.lowercased()
                    if !res.ok || st == "failed" || st == "rejected" || st == "cancelled" {
                        try? FileManager.default.removeItem(at: durableDir)
                        let msg = res.error ?? (st == "rejected"
                            ? l10n.t("\(item.fileName) 被对方拒绝接收", "\(item.fileName) was declined by recipient")
                            : l10n.t("\(item.fileName) 发送失败（\(res.status)）", "\(item.fileName) failed (\(res.status))"))
                        throw MobileCoreError.rpcFailed(method: "quickdrop.send", message: msg)
                    }

                    if st == "completed" {
                        try? FileManager.default.removeItem(at: durableDir)
                        completedCount += 1
                    } else {
                        let persistedTransferID = res.transferID.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty
                            ? transferScopeID
                            : res.transferID.trimmingCharacters(in: .whitespacesAndNewlines)
                        // P1-16: Re-validate (accountID, authSessionNonce) BEFORE persisting the
                        // pending outgoing transfer to App Group storage.
                        guard isSessionStillCurrent(accountID: capturedAccountID, authNonce: capturedNonce) else {
                            _ = try? await bridge.quickDropCancel(transferID: persistedTransferID, targetDeviceID: device.id)
                            try? FileManager.default.removeItem(at: durableDir)
                            throw MobileCoreError.rpcFailed(method: "quickdrop.send", message: "Active account session changed before persisting pending transfer")
                        }
                        let pendingRecord = PendingQuickDropTransfer(
                            transferID: persistedTransferID,
                            accountID: capturedAccountID,
                            targetDeviceID: device.id,
                            targetDeviceName: device.name,
                            fileName: item.fileName,
                            stagedRelativeDir: transferScopeID,
                            stagedFilePath: durableFileURL.path,
                            sizeBytes: actualSize,
                            status: st
                        )
                        do {
                            try SharedSnapshotStore.shared.upsertPendingQuickDropTransfer(pendingRecord)
                        } catch {
                            _ = try? await bridge.quickDropCancel(transferID: persistedTransferID, targetDeviceID: device.id)
                            try? FileManager.default.removeItem(at: durableDir)
                            throw error
                        }
                        postQuickDropUpdatedNotification()
                        if st == "awaiting_accept" {
                            awaitingAcceptCount += 1
                        } else {
                            inProgressCount += 1
                        }
                    }

                    // P1-04 & P1-15b: Check dismissal BEFORE mutating ANY `@State` after async send.
                    guard !shouldAbortUIWork else { return }
                    completedAttachmentIDs.insert(item.id)
                    sendProgress = Double(index + 1) / total
                }
            }

            guard !shouldAbortUIWork else { return }
            isSending = false
            if awaitingAcceptCount > 0 {
                statusMessage = l10n.t(
                    "已发送请求，等待 \(device.name) 确认接收（源文件已保留在快传缓存中）",
                    "Offer sent — waiting for \(device.name) to accept (durable Quick Drop copy preserved)"
                )
            } else if inProgressCount > 0 {
                statusMessage = l10n.t(
                    "传输已排队发送至 \(device.name)（请在主应用中查看进度）",
                    "Transfer queued/sending to \(device.name) (durable Quick Drop copy preserved)"
                )
            } else if completedCount > 0 {
                statusMessage = l10n.t("发送完成", "Transfer Complete")
                try? await Task.sleep(for: .milliseconds(600))
                if !shouldAbortUIWork {
                    dismissExtensionView(nil)
                }
            }
        } catch {
            // P1-04 & P1-15a: Fail closed on Quick Drop errors without silently queuing SFTP
            // fallback; `completedAttachmentIDs` retains prior successes across manual retries.
            guard !shouldAbortUIWork else { return }
            errorMessage = error.localizedDescription
            isSending = false
        }
    }

    private func enqueueSingleSftpItemToAppGroup(
        _ item: SharedAttachment,
        target: FleetDevice,
        accountID: String,
        authNonce: String
    ) throws {
        let stagingDir = try SharedSnapshotStore.shared.requireShareStagingDirectory()
        guard isSessionStillCurrent(accountID: accountID, authNonce: authNonce) else {
            throw MobileCoreError.rpcFailed(method: "share.queue", message: "Active account session changed before staging queued file")
        }
        let relName = "\(UUID().uuidString)-\(Self.sanitizeFileName(item.fileName))"
        let dest = stagingDir.appendingPathComponent(relName)
        try FileManager.default.copyItem(at: item.localURL, to: dest)
        guard isSessionStillCurrent(accountID: accountID, authNonce: authNonce) else {
            try? FileManager.default.removeItem(at: dest)
            throw MobileCoreError.rpcFailed(method: "share.queue", message: "Active account session changed after staging queued file")
        }
        let queued = PendingShareItem(
            accountID: accountID,
            targetDeviceID: target.id,
            targetDeviceName: target.name,
            fileName: item.fileName,
            stagedRelativePath: relName,
            sizeBytes: item.sizeBytes,
            transportKind: "sftp"
        )
        do {
            try SharedSnapshotStore.shared.enqueueShareItem(queued)
        } catch {
            try? FileManager.default.removeItem(at: dest)
            throw error
        }
    }

    private static func sanitizeFileName(_ raw: String) -> String {
        let trimmed = raw.trimmingCharacters(in: .whitespacesAndNewlines)
        let base = trimmed.split(whereSeparator: { $0 == "/" || $0 == "\\" }).last.map(String.init) ?? ""
        var cleaned = base.unicodeScalars
            .filter { !CharacterSet.controlCharacters.contains($0) && $0 != "\u{0}" }
            .map(String.init)
            .joined()
            .trimmingCharacters(in: .whitespacesAndNewlines)
        while cleaned.hasPrefix(".") {
            cleaned.removeFirst()
        }
        return (cleaned.isEmpty || cleaned == "." || cleaned == "..") ? "shared.bin" : cleaned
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
