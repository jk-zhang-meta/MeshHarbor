import PhotosUI
import SwiftUI
import UIKit
import UniformTypeIdentifiers

/// Full Apple-native bidirectional SFTP file browser, downloader, and uploader sheet
/// backed by `mobile-core` `sftp.list_dir`, `sftp.download`, and `sftp.upload`.
struct FileTransferSheet: View {
    let device: FleetDevice

    @Environment(AppState.self) private var appState
    @Environment(\.dismiss) private var dismiss

    private let l10n = L10n.shared

    private struct BreadcrumbSegment: Identifiable, Hashable {
        let id: String
        let title: String
        let path: String
    }

    private struct ExportedDownload: Identifiable {
        let id = UUID()
        let fileURL: URL
        let stagingDir: URL
        let fileName: String
        let bytesRead: UInt64
    }

    private struct PendingOverwriteUpload: Identifiable {
        let id = UUID()
        let localFileURL: URL
        let stagingDir: URL
        let remoteDirectory: String
        let fileName: String
    }

    // Remote browser state
    @State private var currentPath = "."
    @State private var entries: [SftpDirEntry] = []
    @State private var subsystemName: String?
    @State private var isLoadingDir = false
    @State private var browseError: String?
    @State private var browseGeneration = 0
    @State private var searchText = ""

    // Upload & download transfer state
    @State private var showFileImporter = false
    @State private var selectedPhotoItem: PhotosPickerItem?
    @State private var isTransferring = false
    @State private var downloadingEntryPath: String?
    @State private var statusMessage: String?
    @State private var transferError: String?
    @State private var exportedDownload: ExportedDownload?
    @State private var pendingCleanupDirs: [URL] = []
    @State private var pendingSymlinkEntry: SftpDirEntry?
    @State private var pendingOverwriteUpload: PendingOverwriteUpload?
    @State private var showOverwriteAlert = false

    private static let dateFormatter: DateFormatter = {
        let fmt = DateFormatter()
        fmt.dateStyle = .short
        fmt.timeStyle = .short
        return fmt
    }()

    private var visibleEntries: [SftpDirEntry] {
        let q = searchText.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        guard !q.isEmpty else { return entries }
        return entries.filter { $0.name.lowercased().contains(q) }
    }

    private var breadcrumbs: [BreadcrumbSegment] {
        Self.buildBreadcrumbs(for: currentPath)
    }

    private var parentDirectoryPath: String? {
        Self.parentPath(of: currentPath)
    }

    var body: some View {
        NavigationStack {
            List {
                hostAndBreadcrumbSection

                if isTransferring || statusMessage != nil || transferError != nil {
                    transferStatusSection
                }

                uploadActionsSection
                remoteEntriesSection
            }
            .listStyle(.insetGrouped)
            .navigationTitle(l10n.t("文件传输", "File Transfer"))
            .navigationBarTitleDisplayMode(.inline)
            .searchable(
                text: $searchText,
                placement: .navigationBarDrawer(displayMode: .automatic),
                prompt: l10n.t("过滤当前目录文件", "Filter files in folder")
            )
            .refreshable {
                await loadDirectory(currentPath)
            }
            .toolbar {
                ToolbarItem(placement: .cancellationAction) {
                    Button(l10n.t("完成", "Done")) {
                        cleanupAllStagedDownloads()
                        dismiss()
                    }
                    .disabled(isTransferring)
                }

                ToolbarItemGroup(placement: .primaryAction) {
                    Button {
                        Task { await loadDirectory(currentPath) }
                    } label: {
                        if isLoadingDir {
                            ProgressView()
                                .controlSize(.small)
                        } else {
                            Image(systemName: "arrow.clockwise")
                        }
                    }
                    .disabled(isLoadingDir || isTransferring)
                }
            }
            .task {
                await loadDirectory(".")
            }
            .onDisappear {
                cleanupAllStagedDownloads()
            }
            .fileImporter(
                isPresented: $showFileImporter,
                allowedContentTypes: [.item],
                allowsMultipleSelection: false
            ) { result in
                switch result {
                case .success(let urls):
                    if let url = urls.first {
                        Task { await uploadImportedFile(url) }
                    }
                case .failure(let error):
                    transferError = error.localizedDescription
                }
            }
            .onChange(of: selectedPhotoItem) { _, newItem in
                guard let newItem else { return }
                Task { await uploadPhotoItem(newItem) }
            }
            .sheet(
                item: $exportedDownload,
                onDismiss: {
                    cleanupAllStagedDownloads()
                }
            ) { exported in
                ActivityShareSheet(activityItems: [exported.fileURL])
                    .ignoresSafeArea()
            }
            .confirmationDialog(
                pendingSymlinkEntry?.name ?? l10n.t("符号链接", "Symlink"),
                isPresented: Binding(
                    get: { pendingSymlinkEntry != nil },
                    set: { if !$0 { pendingSymlinkEntry = nil } }
                ),
                titleVisibility: .visible
            ) {
                if let entry = pendingSymlinkEntry {
                    Button(l10n.t("作为目录打开", "Open as Folder")) {
                        pendingSymlinkEntry = nil
                        Task { await loadDirectory(entry.path) }
                    }
                    Button(l10n.t("作为文件下载", "Download as File")) {
                        pendingSymlinkEntry = nil
                        Task { await downloadEntry(entry) }
                    }
                    Button(l10n.t("取消", "Cancel"), role: .cancel) {
                        pendingSymlinkEntry = nil
                    }
                }
            }
            .alert(
                l10n.t("文件已存在", "File already exists — Replace?"),
                isPresented: $showOverwriteAlert,
                presenting: pendingOverwriteUpload
            ) { pending in
                Button(l10n.t("替换", "Replace"), role: .destructive) {
                    pendingOverwriteUpload = nil
                    Task { await confirmPendingOverwrite(pending) }
                }
                Button(l10n.t("取消", "Cancel"), role: .cancel) {
                    try? FileManager.default.removeItem(at: pending.stagingDir)
                    pendingOverwriteUpload = nil
                    statusMessage = nil
                }
            } message: { pending in
                Text(
                    l10n.t(
                        "远端目录中已存在“\(pending.fileName)”。是否安全替换现有文件？",
                        "“\(pending.fileName)” already exists in this remote folder. Replace the existing file?"
                    )
                )
            }
        }
    }

    // MARK: - Sections

    private var hostAndBreadcrumbSection: some View {
        Section {
            HStack(spacing: 10) {
                Image(systemName: device.sfSymbolName)
                    .foregroundStyle(Color.accentColor)
                    .frame(width: 24)
                VStack(alignment: .leading, spacing: 2) {
                    Text(device.name)
                        .font(.subheadline.weight(.semibold))
                    HStack(spacing: 6) {
                        if let ip = device.overlayIP {
                            Text(ip)
                                .font(.caption.monospacedDigit())
                                .foregroundStyle(.secondary)
                        }
                        if let subsystem = subsystemName, !subsystem.isEmpty {
                            Text("· \(subsystem)")
                                .font(.caption2.monospaced())
                                .foregroundStyle(.secondary)
                        }
                    }
                }
                Spacer()
                if currentPath != "." {
                    Button {
                        Task { await loadDirectory(".") }
                    } label: {
                        Image(systemName: "house")
                            .font(.subheadline)
                    }
                    .buttonStyle(.bordered)
                    .controlSize(.small)
                    .disabled(isLoadingDir || isTransferring)
                }
            }

            if !breadcrumbs.isEmpty {
                ScrollViewReader { proxy in
                    ScrollView(.horizontal, showsIndicators: false) {
                        HStack(spacing: 4) {
                            ForEach(Array(breadcrumbs.enumerated()), id: \.element.id) { index, crumb in
                                if index > 0 {
                                    Image(systemName: "chevron.right")
                                        .font(.caption2.weight(.semibold))
                                        .foregroundStyle(.tertiary)
                                }
                                let isLast = index == breadcrumbs.count - 1
                                Button {
                                    guard !isLast else { return }
                                    Task { await loadDirectory(crumb.path) }
                                } label: {
                                    Text(crumb.title)
                                        .font(.caption.monospaced().weight(isLast ? .semibold : .regular))
                                        .foregroundStyle(isLast ? Color.primary : Color.accentColor)
                                        .padding(.horizontal, 7)
                                        .padding(.vertical, 4)
                                        .background(
                                            isLast ? Color.accentColor.opacity(0.12) : Color.secondary.opacity(0.10),
                                            in: Capsule()
                                        )
                                }
                                .buttonStyle(.plain)
                                .disabled(isLast || isLoadingDir || isTransferring)
                                .id(crumb.id)
                            }
                        }
                        .padding(.vertical, 2)
                    }
                    .onChange(of: currentPath) { _, _ in
                        if let lastID = breadcrumbs.last?.id {
                            withAnimation(.easeOut(duration: 0.2)) {
                                proxy.scrollTo(lastID, anchor: .trailing)
                            }
                        }
                    }
                }
            }

            Text(currentPath)
                .font(.caption2.monospaced())
                .foregroundStyle(.secondary)
                .lineLimit(2)
                .textSelection(.enabled)
        } header: {
            Text(l10n.t("远端目录", "Remote Directory"))
        }
    }

    private var transferStatusSection: some View {
        Section(l10n.t("传输状态", "Transfer Status")) {
            if isTransferring {
                HStack(spacing: 12) {
                    ProgressView()
                    Text(statusMessage ?? l10n.t("正在通过 MeshHarbor SFTP 传输…", "Transferring via MeshHarbor SFTP…"))
                        .font(.callout)
                        .foregroundStyle(.secondary)
                }
            } else if let transferError {
                HStack(alignment: .top, spacing: 10) {
                    Image(systemName: "xmark.octagon.fill")
                        .foregroundStyle(.red)
                    Text(transferError)
                        .foregroundStyle(.red)
                        .font(.callout)
                    Spacer()
                    Button {
                        self.transferError = nil
                    } label: {
                        Image(systemName: "xmark.circle.fill")
                            .foregroundStyle(.secondary)
                    }
                    .buttonStyle(.plain)
                }
            } else if let statusMessage {
                HStack(alignment: .top, spacing: 10) {
                    Image(systemName: "checkmark.circle.fill")
                        .foregroundStyle(.green)
                    Text(statusMessage)
                        .foregroundStyle(.primary)
                        .font(.callout)
                }
            }
        }
    }

    private var uploadActionsSection: some View {
        Section {
            Button {
                showFileImporter = true
            } label: {
                Label(
                    l10n.t("从“文件”上传到当前目录", "Upload from Files App"),
                    systemImage: "arrow.up.doc"
                )
            }
            .disabled(isTransferring)

            let photoUploadTitle = l10n.t("从相册上传照片或视频", "Upload from Photo Library")
            PhotosPicker(
                selection: $selectedPhotoItem,
                matching: .any(of: [.images, .videos])
            ) {
                Label(
                    photoUploadTitle,
                    systemImage: "photo.on.rectangle"
                )
            }
            .disabled(isTransferring)
        } header: {
            Text(l10n.t("上传到当前目录", "Upload to Current Folder"))
        }
    }

    private var remoteEntriesSection: some View {
        Section {
            if let parent = parentDirectoryPath {
                Button {
                    Task { await loadDirectory(parent) }
                } label: {
                    HStack(spacing: 12) {
                        Image(systemName: "arrow.turn.left.up")
                            .font(.body.weight(.medium))
                            .foregroundStyle(Color.accentColor)
                            .frame(width: 26)
                        VStack(alignment: .leading, spacing: 1) {
                            Text("..")
                                .font(.body.monospaced().weight(.medium))
                                .foregroundStyle(.primary)
                            Text(l10n.t("返回上一级目录", "Parent Directory"))
                                .font(.caption)
                                .foregroundStyle(.secondary)
                        }
                        Spacer()
                    }
                }
                .buttonStyle(.plain)
                .disabled(isLoadingDir || isTransferring)
            }

            if isLoadingDir && entries.isEmpty {
                HStack(spacing: 10) {
                    ProgressView()
                    Text(l10n.t("正在读取远端目录…", "Loading remote directory…"))
                        .font(.subheadline)
                        .foregroundStyle(.secondary)
                }
                .padding(.vertical, 6)
            } else if let browseError, entries.isEmpty {
                VStack(alignment: .leading, spacing: 8) {
                    Label(browseError, systemImage: "exclamationmark.triangle.fill")
                        .font(.callout)
                        .foregroundStyle(.orange)
                    Button {
                        Task { await loadDirectory(currentPath) }
                    } label: {
                        Label(l10n.t("重试", "Retry"), systemImage: "arrow.clockwise")
                    }
                    .buttonStyle(.bordered)
                    .controlSize(.small)
                }
                .padding(.vertical, 4)
            } else if visibleEntries.isEmpty {
                Text(
                    searchText.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty
                        ? l10n.t("当前目录为空", "Folder is empty")
                        : l10n.t("没有匹配的文件或目录", "No matching files or folders")
                )
                .font(.subheadline)
                .foregroundStyle(.secondary)
                .padding(.vertical, 4)
            } else {
                if let browseError {
                    Label(browseError, systemImage: "exclamationmark.triangle.fill")
                        .font(.caption)
                        .foregroundStyle(.orange)
                }

                ForEach(visibleEntries) { entry in
                    entryRow(entry)
                }
            }
        } header: {
            HStack {
                Text(l10n.t("远端文件（点击目录进入 / 点击文件下载）", "Remote Files (Tap Folder to Open / File to Download)"))
                Spacer()
                if !entries.isEmpty {
                    Text("\(visibleEntries.count)")
                        .font(.caption.monospacedDigit())
                        .foregroundStyle(.secondary)
                }
            }
        }
    }

    @ViewBuilder
    private func entryRow(_ entry: SftpDirEntry) -> some View {
        let isThisDownloading = downloadingEntryPath == entry.path
        Button {
            if entry.isDirectory {
                Task { await loadDirectory(entry.path) }
            } else if entry.isSymlink {
                pendingSymlinkEntry = entry
            } else {
                Task { await downloadEntry(entry) }
            }
        } label: {
            HStack(spacing: 12) {
                Image(systemName: entry.sfSymbolName)
                    .font(.title3)
                    .foregroundStyle(iconColor(for: entry))
                    .frame(width: 26)

                VStack(alignment: .leading, spacing: 2) {
                    Text(entry.name)
                        .font(.body)
                        .foregroundStyle(.primary)
                        .lineLimit(1)
                        .truncationMode(.middle)
                    Text(entrySubtitle(entry))
                        .font(.caption)
                        .foregroundStyle(.secondary)
                        .lineLimit(1)
                }

                Spacer()

                if isThisDownloading {
                    ProgressView()
                        .controlSize(.small)
                } else if entry.isDirectory {
                    Image(systemName: "chevron.right")
                        .font(.caption.weight(.semibold))
                        .foregroundStyle(.tertiary)
                } else if entry.isSymlink {
                    Image(systemName: "ellipsis.circle")
                        .font(.subheadline)
                        .foregroundStyle(.secondary)
                } else {
                    Image(systemName: "arrow.down.circle")
                        .font(.subheadline)
                        .foregroundStyle(Color.accentColor)
                }
            }
            .padding(.vertical, 2)
        }
        .buttonStyle(.plain)
        .disabled(isTransferring || (isLoadingDir && entry.isDirectory))
    }

    private func iconColor(for entry: SftpDirEntry) -> Color {
        if entry.isDirectory { return .blue }
        if entry.isSymlink { return .purple }
        return .secondary
    }

    private func entrySubtitle(_ entry: SftpDirEntry) -> String {
        var parts: [String] = []
        if entry.isDirectory {
            parts.append(l10n.t("文件夹", "Folder"))
        } else if entry.isSymlink {
            parts.append(l10n.t("符号链接", "Symlink"))
            if entry.size > 0 {
                parts.append(ByteFormat.bytes(entry.size))
            }
        } else {
            parts.append(ByteFormat.bytes(entry.size))
        }
        if let mtime = entry.mtime, mtime > 0 {
            let date = Date(timeIntervalSince1970: TimeInterval(mtime))
            parts.append(Self.dateFormatter.string(from: date))
        }
        return parts.joined(separator: " · ")
    }

    // MARK: - SFTP Operations

    private func loadDirectory(_ requestedPath: String) async {
        browseGeneration += 1
        let gen = browseGeneration
        isLoadingDir = true
        browseError = nil

        defer {
            if gen == browseGeneration {
                isLoadingDir = false
            }
        }

        do {
            let listing = try await appState.listRemoteDirectory(device: device, path: requestedPath)
            guard gen == browseGeneration else { return }
            currentPath = listing.path.isEmpty ? requestedPath : listing.path
            entries = listing.entries
            subsystemName = listing.subsystem
            searchText = ""
        } catch {
            guard gen == browseGeneration else { return }
            browseError = error.localizedDescription
        }
    }

    private func downloadEntry(_ entry: SftpDirEntry) async {
        guard !isTransferring else { return }
        isTransferring = true
        downloadingEntryPath = entry.path
        transferError = nil
        statusMessage = l10n.t("正在下载 \(entry.name)…", "Downloading \(entry.name)…")

        defer {
            isTransferring = false
            downloadingEntryPath = nil
        }

        do {
            let downloaded = try await appState.downloadRemoteFile(
                device: device,
                remotePath: entry.path,
                fileName: entry.name
            )
            pendingCleanupDirs.append(downloaded.stagingDir)
            let bytesLabel = ByteFormat.bytes(downloaded.result.bytesRead)
            statusMessage = l10n.t(
                "已下载 \(entry.name)（\(bytesLabel)），请选择保存或分享位置",
                "Downloaded \(entry.name) (\(bytesLabel)). Choose Save to Files or Share."
            )
            exportedDownload = ExportedDownload(
                fileURL: downloaded.fileURL,
                stagingDir: downloaded.stagingDir,
                fileName: entry.name,
                bytesRead: downloaded.result.bytesRead
            )
        } catch {
            transferError = error.localizedDescription
            statusMessage = nil
        }
    }

    private func uploadImportedFile(_ securityScopedURL: URL) async {
        guard !isTransferring else { return }
        discardPendingOverwrite()
        isTransferring = true
        transferError = nil
        let originalName = AppState.sanitizeTransferFileName(securityScopedURL.lastPathComponent)
        statusMessage = l10n.t("正在准备 \(originalName)…", "Preparing \(originalName)…")
        defer { isTransferring = false }

        let granted = securityScopedURL.startAccessingSecurityScopedResource()
        defer {
            if granted { securityScopedURL.stopAccessingSecurityScopedResource() }
        }

        let uploadStagingDir = FileManager.default.temporaryDirectory
            .appendingPathComponent("mh-sftp-up-\(UUID().uuidString)", isDirectory: true)

        do {
            try FileManager.default.createDirectory(at: uploadStagingDir, withIntermediateDirectories: true)
            let tempCopy = uploadStagingDir.appendingPathComponent(originalName)
            try FileManager.default.copyItem(at: securityScopedURL, to: tempCopy)
            await performStagedUpload(
                localURL: tempCopy,
                stagingDir: uploadStagingDir,
                remoteDirectory: currentPath,
                fileName: originalName,
                overwrite: false
            )
        } catch {
            try? FileManager.default.removeItem(at: uploadStagingDir)
            transferError = error.localizedDescription
            statusMessage = nil
        }
    }

    private func uploadPhotoItem(_ item: PhotosPickerItem) async {
        guard !isTransferring else { return }
        discardPendingOverwrite()
        isTransferring = true
        transferError = nil
        statusMessage = l10n.t("正在导出相册媒体…", "Exporting media…")
        defer {
            isTransferring = false
            selectedPhotoItem = nil
        }

        let uploadStagingDir = FileManager.default.temporaryDirectory
            .appendingPathComponent("mh-sftp-up-\(UUID().uuidString)", isDirectory: true)

        do {
            guard let data = try await item.loadTransferable(type: Data.self) else {
                transferError = l10n.t("无法读取所选媒体", "Unable to read selected media.")
                statusMessage = nil
                return
            }
            try FileManager.default.createDirectory(at: uploadStagingDir, withIntermediateDirectories: true)
            let ext = item.supportedContentTypes.first?.preferredFilenameExtension ?? "jpg"
            let fileName = "IMG_\(Int(Date().timeIntervalSince1970)).\(ext)"
            let tempURL = uploadStagingDir.appendingPathComponent(fileName)

            try data.write(to: tempURL, options: [.atomic])
            await performStagedUpload(
                localURL: tempURL,
                stagingDir: uploadStagingDir,
                remoteDirectory: currentPath,
                fileName: fileName,
                overwrite: false
            )
        } catch {
            try? FileManager.default.removeItem(at: uploadStagingDir)
            transferError = error.localizedDescription
            statusMessage = nil
        }
    }

    private func confirmPendingOverwrite(_ pending: PendingOverwriteUpload) async {
        guard !isTransferring else {
            try? FileManager.default.removeItem(at: pending.stagingDir)
            return
        }
        isTransferring = true
        transferError = nil
        defer { isTransferring = false }

        await performStagedUpload(
            localURL: pending.localFileURL,
            stagingDir: pending.stagingDir,
            remoteDirectory: pending.remoteDirectory,
            fileName: pending.fileName,
            overwrite: true
        )
    }

    private func performStagedUpload(
        localURL: URL,
        stagingDir: URL,
        remoteDirectory: String,
        fileName: String,
        overwrite: Bool
    ) async {
        if !overwrite, let existing = entries.first(where: { $0.name == fileName }) {
            if existing.isDirectory {
                try? FileManager.default.removeItem(at: stagingDir)
                transferError = l10n.t(
                    "远端同名路径是目录，无法覆盖：\(fileName)",
                    "Cannot replace remote folder '\(fileName)' with a file."
                )
                statusMessage = nil
                return
            }
            pendingOverwriteUpload = PendingOverwriteUpload(
                localFileURL: localURL,
                stagingDir: stagingDir,
                remoteDirectory: remoteDirectory,
                fileName: fileName
            )
            showOverwriteAlert = true
            statusMessage = nil
            return
        }

        statusMessage = l10n.t("正在上传 \(fileName)…", "Uploading \(fileName)…")
        do {
            try await appState.uploadFile(
                localURL: localURL,
                to: device,
                remoteDirectory: remoteDirectory,
                remoteFileName: fileName,
                overwrite: overwrite
            )
            try? FileManager.default.removeItem(at: stagingDir)
            statusMessage = l10n.t(
                "已上传 \(fileName) 到 \(remoteDirectory)",
                "Uploaded \(fileName) to \(remoteDirectory)"
            )
            await loadDirectory(remoteDirectory)
        } catch {
            if !overwrite && AppState.isRemoteFileExistsError(error) {
                pendingOverwriteUpload = PendingOverwriteUpload(
                    localFileURL: localURL,
                    stagingDir: stagingDir,
                    remoteDirectory: remoteDirectory,
                    fileName: fileName
                )
                showOverwriteAlert = true
                statusMessage = nil
                return
            }
            try? FileManager.default.removeItem(at: stagingDir)
            transferError = error.localizedDescription
            statusMessage = nil
        }
    }

    private func discardPendingOverwrite() {
        showOverwriteAlert = false
        if let existing = pendingOverwriteUpload {
            try? FileManager.default.removeItem(at: existing.stagingDir)
            pendingOverwriteUpload = nil
        }
    }

    private func cleanupAllStagedDownloads() {
        discardPendingOverwrite()
        for dir in pendingCleanupDirs {
            try? FileManager.default.removeItem(at: dir)
        }
        pendingCleanupDirs.removeAll()
    }

    // MARK: - Cross-Platform Remote Path Helpers (POSIX & Windows SFTP)

    private static func parentPath(of rawPath: String) -> String? {
        let trimmed = rawPath.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty, trimmed != ".", trimmed != "/" else { return nil }

        let usesBackslash = trimmed.contains("\\") && !trimmed.contains("/")
        let sep: Character = usesBackslash ? "\\" : "/"
        var normalized = trimmed
        while normalized.count > 1 && normalized.last == sep {
            // Keep Windows drive root like `C:\` or `C:/` intact.
            if normalized.count == 3, normalized.dropFirst().first == ":" {
                break
            }
            normalized.removeLast()
        }

        // Check Windows drive root (`C:/`, `C:\`, `/C:`, `/C:/`)
        if normalized.count <= 3, normalized.contains(":") {
            return nil
        }
        if normalized.hasPrefix("/"), normalized.count == 3, normalized.last == ":" {
            return nil
        }

        guard let lastIdx = normalized.lastIndex(of: sep) else {
            return nil
        }
        if lastIdx == normalized.startIndex {
            return normalized == "/" ? nil : "/"
        }
        let prefix = String(normalized[..<lastIdx])
        if prefix.count == 2, prefix.last == ":" {
            return prefix + String(sep)
        }
        return prefix.isEmpty ? "/" : prefix
    }

    private static func buildBreadcrumbs(for rawPath: String) -> [BreadcrumbSegment] {
        let trimmed = rawPath.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty, trimmed != "." else { return [] }

        let usesBackslash = trimmed.contains("\\") && !trimmed.contains("/")
        let sep = usesBackslash ? "\\" : "/"
        let sepChar: Character = usesBackslash ? "\\" : "/"

        var result: [BreadcrumbSegment] = []
        if trimmed.hasPrefix("/") {
            result.append(BreadcrumbSegment(id: "root:/", title: "/", path: "/"))
            let parts = trimmed.split(separator: "/").map(String.init)
            var running = ""
            for (idx, part) in parts.enumerated() {
                running += "/\(part)"
                result.append(BreadcrumbSegment(id: "\(idx):\(running)", title: part, path: running))
            }
            return result
        }

        let parts = trimmed.split(separator: sepChar).map(String.init)
        var running = ""
        for (idx, part) in parts.enumerated() {
            if idx == 0 {
                running = part.hasSuffix(":") ? "\(part)\(sep)" : part
            } else if running.hasSuffix(sep) {
                running += part
            } else {
                running += "\(sep)\(part)"
            }
            result.append(BreadcrumbSegment(id: "\(idx):\(running)", title: part, path: running))
        }
        return result
    }
}

/// Native iOS Share Sheet wrapper (`UIActivityViewController`) for Save to Files, AirDrop, and sharing.
private struct ActivityShareSheet: UIViewControllerRepresentable {
    let activityItems: [Any]

    func makeUIViewController(context: Context) -> UIActivityViewController {
        UIActivityViewController(activityItems: activityItems, applicationActivities: nil)
    }

    func updateUIViewController(_ uiViewController: UIActivityViewController, context: Context) {}
}
