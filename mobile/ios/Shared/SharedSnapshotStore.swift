import Darwin
import Foundation

/// Explicit fail-closed lock error thrown whenever `AppGroupFileLock` cannot prepare,
/// open, or exclusively lock (`flock(LOCK_EX)`) its App Group lock file.
public enum AppGroupFileLockError: LocalizedError, Equatable, Sendable {
    case containerUnavailable(reason: String)
    case directoryCreationFailed(reason: String)
    case lockOpenFailed(errno: Int32)
    case lockAcquireFailed(errno: Int32)

    public var errorDescription: String? {
        switch self {
        case .containerUnavailable(let reason):
            return "Shared App Group container unavailable: \(reason)"
        case .directoryCreationFailed(let reason):
            return "App Group lock directory unavailable: \(reason)"
        case .lockOpenFailed(let code):
            return "Failed to open App Group lock file (errno \(code))"
        case .lockAcquireFailed(let code):
            return "Failed to acquire App Group POSIX flock (errno \(code))"
        }
    }
}

/// Cross-process App Group file serializer combining a process-local `NSLock` with a
/// POSIX `flock(LOCK_EX)` lock file inside the App Group container so the Main App,
/// `MeshHarborTunnel`, `MeshHarborBroadcast`, and `MeshHarborShare` NEVER clobber each
/// other during read-modify-write sequences or first-file creation.
///
/// Strictly FAIL-CLOSED: if opening the lock file fails or `flock(LOCK_EX)` cannot be
/// acquired, throws `AppGroupFileLockError` and NEVER executes `body` unlocked.
public final class AppGroupFileLock: @unchecked Sendable {
    private let localLock = NSLock()
    private let lockFilename: String

    public init(lockFilename: String) {
        self.lockFilename = lockFilename
    }

    public func withLock<T>(_ body: () throws -> T) throws -> T {
        localLock.lock()
        defer { localLock.unlock() }

        let dir: URL
        do {
            dir = try AppGroupConstants.requireSharedContainerURL()
        } catch {
            throw AppGroupFileLockError.containerUnavailable(reason: error.localizedDescription)
        }
        do {
            try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
        } catch {
            throw AppGroupFileLockError.directoryCreationFailed(reason: error.localizedDescription)
        }
        let lockURL = dir.appendingPathComponent(lockFilename)

        let fd = lockURL.path.withCString { pathCStr in
            Darwin.open(pathCStr, O_CREAT | O_RDWR, mode_t(S_IRUSR | S_IWUSR))
        }
        guard fd >= 0 else {
            throw AppGroupFileLockError.lockOpenFailed(errno: Darwin.errno)
        }
        defer { Darwin.close(fd) }

        var lockResult: Int32 = -1
        for _ in 0..<8 {
            lockResult = mh_posix_flock(fd, LOCK_EX)
            if lockResult == 0 || Darwin.errno != EINTR {
                break
            }
        }
        guard lockResult == 0 else {
            throw AppGroupFileLockError.lockAcquireFailed(errno: Darwin.errno)
        }
        defer {
            _ = mh_posix_flock(fd, LOCK_UN)
        }
        return try body()
    }
}

/// Atomic, cross-process-locked App Group storage for NON-SECRET configuration and state.
///
/// Security invariants:
/// - NEVER writes JWTs, refresh tokens, agent tokens, or WireGuard private keys here.
/// - Every read-modify-write is serialized across processes via POSIX `flock` (`AppGroupFileLock`).
/// - Every write goes through temp-file + atomic POSIX `rename(2)` so readers never observe
///   partial JSON or race during first-file creation.
/// - `wipeOnLogout()` invalidates the VPN snapshot, cached fleet list, Quick Drop queue,
///   pending share files, and Universal Clipboard cache.
public final class SharedSnapshotStore: @unchecked Sendable {
    public static let shared = SharedSnapshotStore()

    private let fileLock = AppGroupFileLock(lockFilename: AppGroupConstants.sharedSnapshotLockFilename)
    private let encoder: JSONEncoder = {
        let enc = JSONEncoder()
        enc.outputFormatting = [.sortedKeys]
        return enc
    }()
    private let decoder = JSONDecoder()

    private init() {}

    // MARK: - Compiled VPN Snapshot (`vpn-snapshot.json`)

    public func readVpnSnapshot() -> VpnCompiledSnapshot? {
        (try? fileLock.withLock {
            readJSON(VpnCompiledSnapshot.self, filename: AppGroupConstants.vpnSnapshotFilename)
        }) ?? nil
    }

    @discardableResult
    public func writeVpnSnapshot(_ snapshot: VpnCompiledSnapshot) throws -> VpnCompiledSnapshot {
        try fileLock.withLock {
            var next = snapshot
            let prev = readJSON(VpnCompiledSnapshot.self, filename: AppGroupConstants.vpnSnapshotFilename)
            let prevRev = (prev?.activeAccountID == snapshot.activeAccountID) ? (prev?.revision ?? 0) : 0
            next.schemaVersion = VpnCompiledSnapshot.currentSchemaVersion
            next.revision = max(prevRev + 1, snapshot.revision)
            next.updatedAtMs = Int64(Date().timeIntervalSince1970 * 1000)
            try writeJSONAtomically(next, filename: AppGroupConstants.vpnSnapshotFilename)
            return next
        }
    }

    public func invalidateVpnSnapshotThrowing() throws {
        try fileLock.withLock {
            try deleteFile(filename: AppGroupConstants.vpnSnapshotFilename)
        }
    }

    public func invalidateVpnSnapshot() {
        _ = try? invalidateVpnSnapshotThrowing()
    }

    // MARK: - On-Demand VPN Rules (`ondemand-rules.json`)

    public func readOnDemandConfig() -> OnDemandConfig {
        (try? fileLock.withLock {
            readJSON(OnDemandConfig.self, filename: AppGroupConstants.onDemandRulesFilename) ?? OnDemandConfig()
        }) ?? OnDemandConfig()
    }

    public func writeOnDemandConfig(_ config: OnDemandConfig) throws {
        try fileLock.withLock {
            try writeJSONAtomically(config, filename: AppGroupConstants.onDemandRulesFilename)
        }
    }

    // MARK: - Broadcast Status (`broadcast-status.json`)

    public func readBroadcastStatus() -> BroadcastSharedStatus {
        (try? fileLock.withLock {
            readJSON(BroadcastSharedStatus.self, filename: AppGroupConstants.broadcastStatusFilename)
                ?? BroadcastSharedStatus()
        }) ?? BroadcastSharedStatus()
    }

    public func writeBroadcastStatus(_ status: BroadcastSharedStatus) {
        _ = try? fileLock.withLock {
            try writeJSONAtomically(status, filename: AppGroupConstants.broadcastStatusFilename)
        }
    }

    // MARK: - Tunnel Runtime Ownership State (`tunnel-runtime.json`)

    /// Reads `tunnel-runtime.json` under the shared App Group lock.
    /// Returns `nil` ONLY when the file does not exist (`ENOENT`); propagates lock, I/O,
    /// and JSON decoding errors fail-closed so callers never mistake errors for an inactive tunnel (P1-07a).
    public func readTunnelRuntimeStateThrowing() throws -> TunnelRuntimeState? {
        try fileLock.withLock {
            try readJSONThrowing(TunnelRuntimeState.self, filename: AppGroupConstants.tunnelRuntimeStateFilename)
        }
    }

    public func readTunnelRuntimeState() -> TunnelRuntimeState {
        (try? readTunnelRuntimeStateThrowing()) ?? TunnelRuntimeState()
    }

    @discardableResult
    public func mutateTunnelRuntimeStateThrowing(_ mutate: (inout TunnelRuntimeState) -> Void) throws -> TunnelRuntimeState {
        try fileLock.withLock {
            var state = (try readJSONThrowing(TunnelRuntimeState.self, filename: AppGroupConstants.tunnelRuntimeStateFilename))
                ?? TunnelRuntimeState()
            mutate(&state)
            state.updatedAtMs = Int64(Date().timeIntervalSince1970 * 1000)
            try writeJSONAtomically(state, filename: AppGroupConstants.tunnelRuntimeStateFilename)
            return state
        }
    }

    @discardableResult
    public func mutateTunnelRuntimeState(_ mutate: (inout TunnelRuntimeState) -> Void) -> TunnelRuntimeState {
        (try? mutateTunnelRuntimeStateThrowing(mutate)) ?? TunnelRuntimeState()
    }

    // MARK: - Fleet Cache for Share Extension (`fleet-cache.json`)

    public func readCachedFleet() -> [FleetDevice] {
        (try? fileLock.withLock {
            readJSON([FleetDevice].self, filename: AppGroupConstants.fleetCacheFilename) ?? []
        }) ?? []
    }

    public func writeCachedFleetThrowing(_ devices: [FleetDevice]) throws {
        try fileLock.withLock {
            try writeJSONAtomically(devices, filename: AppGroupConstants.fleetCacheFilename)
        }
    }

    public func writeCachedFleet(_ devices: [FleetDevice]) {
        _ = try? writeCachedFleetThrowing(devices)
    }

    // MARK: - Share Transfer Queue (`share-queue.json` + `ShareStaging/`)

    public func requireShareStagingDirectory() throws -> URL {
        let url = try AppGroupConstants.requireSharedContainerURL()
            .appendingPathComponent(AppGroupConstants.shareStagingDirectory, isDirectory: true)
        try FileManager.default.createDirectory(at: url, withIntermediateDirectories: true)
        return url
    }

    public func shareStagingDirectory() -> URL {
        if let strict = try? requireShareStagingDirectory() {
            return strict
        }
        let url = AppGroupConstants.containerURL()
            .appendingPathComponent(AppGroupConstants.shareStagingDirectory, isDirectory: true)
        try? FileManager.default.createDirectory(at: url, withIntermediateDirectories: true)
        return url
    }

    public func quickDropStagingDirectory() throws -> URL {
        let url = try AppGroupConstants.requireSharedContainerURL()
            .appendingPathComponent(AppGroupConstants.quickDropStagingDirectory, isDirectory: true)
        try FileManager.default.createDirectory(at: url, withIntermediateDirectories: true)
        return url
    }

    public func quickDropDownloadsDirectory() throws -> URL {
        let url = try AppGroupConstants.requireSharedContainerURL()
            .appendingPathComponent(AppGroupConstants.quickDropDownloadsDirectory, isDirectory: true)
        try FileManager.default.createDirectory(at: url, withIntermediateDirectories: true)
        return url
    }

    public func readPendingShares() -> [PendingShareItem] {
        (try? fileLock.withLock {
            (try readJSONThrowing([PendingShareItem].self, filename: AppGroupConstants.shareQueueFilename)) ?? []
        }) ?? []
    }

    /// Reads pending share queue items strictly belonging to `accountID` (prevents cross-account leakage).
    public func readPendingShares(forAccountID accountID: String?) -> [PendingShareItem] {
        guard let accountID = accountID?.trimmingCharacters(in: .whitespacesAndNewlines),
              !accountID.isEmpty else {
            return []
        }
        return (try? fileLock.withLock {
            let all = (try readJSONThrowing([PendingShareItem].self, filename: AppGroupConstants.shareQueueFilename)) ?? []
            return all.filter { $0.accountID == accountID }
        }) ?? []
    }

    public func enqueueShareItem(_ item: PendingShareItem) throws {
        try fileLock.withLock {
            var items = (try readJSONThrowing([PendingShareItem].self, filename: AppGroupConstants.shareQueueFilename)) ?? []
            items.append(item)
            try writeJSONAtomically(items, filename: AppGroupConstants.shareQueueFilename)
        }
    }

    public func removeShareItem(id: String) {
        _ = try? fileLock.withLock {
            var items = (try readJSONThrowing([PendingShareItem].self, filename: AppGroupConstants.shareQueueFilename)) ?? []
            if let removed = items.first(where: { $0.id == id }) {
                let stagedURL = try requireShareStagingDirectory().appendingPathComponent(removed.stagedRelativePath)
                try? FileManager.default.removeItem(at: stagedURL)
            }
            items.removeAll { $0.id == id }
            if items.isEmpty {
                try deleteFile(filename: AppGroupConstants.shareQueueFilename)
            } else {
                try writeJSONAtomically(items, filename: AppGroupConstants.shareQueueFilename)
            }
        }
    }

    /// Removes all staged share files & queue items belonging to `accountID` (and any legacy untagged items).
    public func removePendingSharesThrowing(forAccountID accountID: String?) throws {
        try fileLock.withLock {
            var items = (try readJSONThrowing([PendingShareItem].self, filename: AppGroupConstants.shareQueueFilename)) ?? []
            let staging = try requireShareStagingDirectory()
            let toRemove = items.filter { item in
                item.accountID == nil || (accountID != nil && item.accountID == accountID)
            }
            var firstRemovalError: Error?
            for item in toRemove {
                let stagedURL = staging.appendingPathComponent(item.stagedRelativePath)
                do {
                    try removeItemIfPresent(at: stagedURL)
                } catch {
                    if firstRemovalError == nil { firstRemovalError = error }
                }
            }
            items.removeAll { item in
                item.accountID == nil || (accountID != nil && item.accountID == accountID)
            }
            if items.isEmpty {
                try deleteFile(filename: AppGroupConstants.shareQueueFilename)
            } else {
                try writeJSONAtomically(items, filename: AppGroupConstants.shareQueueFilename)
            }
            if let firstRemovalError {
                throw firstRemovalError
            }
        }
    }

    /// Removes all staged share files & queue items belonging to `accountID` (and any legacy untagged items).
    public func removePendingShares(forAccountID accountID: String?) {
        _ = try? removePendingSharesThrowing(forAccountID: accountID)
    }

    // MARK: - Pending Outgoing Quick Drop Transfers (`quickdrop-outgoing.json` + `QuickDropStaging/`)

    public func readPendingQuickDropTransfersThrowing(forAccountID accountID: String?) throws -> [PendingQuickDropTransfer] {
        guard let accountID = accountID?.trimmingCharacters(in: .whitespacesAndNewlines),
              !accountID.isEmpty else {
            return []
        }
        return try fileLock.withLock {
            let all = (try readJSONThrowing([PendingQuickDropTransfer].self, filename: AppGroupConstants.quickDropOutgoingFilename)) ?? []
            return all
                .filter { $0.accountID == accountID }
                .sorted { $0.createdAtMs > $1.createdAtMs }
        }
    }

    public func readPendingQuickDropTransfers(forAccountID accountID: String?) -> [PendingQuickDropTransfer] {
        (try? readPendingQuickDropTransfersThrowing(forAccountID: accountID)) ?? []
    }

    public func upsertPendingQuickDropTransfer(_ transfer: PendingQuickDropTransfer) throws {
        guard !transfer.accountID.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty,
              !transfer.transferID.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty else {
            throw NSError(
                domain: AppGroupConstants.appGroupID,
                code: 400,
                userInfo: [NSLocalizedDescriptionKey: "PendingQuickDropTransfer requires non-empty accountID and transferID"]
            )
        }
        try fileLock.withLock {
            var all = (try readJSONThrowing([PendingQuickDropTransfer].self, filename: AppGroupConstants.quickDropOutgoingFilename)) ?? []
            all.removeAll { $0.transferID == transfer.transferID }
            all.insert(transfer, at: 0)
            try writeJSONAtomically(all, filename: AppGroupConstants.quickDropOutgoingFilename)
        }
    }

    public func removePendingQuickDropTransfer(transferID: String, deleteStagingDir: Bool = true) throws {
        let tid = transferID.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !tid.isEmpty else { return }
        var removedDir: URL?
        try fileLock.withLock {
            var all = (try readJSONThrowing([PendingQuickDropTransfer].self, filename: AppGroupConstants.quickDropOutgoingFilename)) ?? []
            if let existing = all.first(where: { $0.transferID == tid }),
               deleteStagingDir,
               !existing.stagedRelativeDir.isEmpty {
                let base = try AppGroupConstants.requireSharedContainerURL()
                    .appendingPathComponent(AppGroupConstants.quickDropStagingDirectory, isDirectory: true)
                removedDir = base.appendingPathComponent(existing.stagedRelativeDir, isDirectory: true)
            }
            all.removeAll { $0.transferID == tid }
            if all.isEmpty {
                try deleteFile(filename: AppGroupConstants.quickDropOutgoingFilename)
            } else {
                try writeJSONAtomically(all, filename: AppGroupConstants.quickDropOutgoingFilename)
            }
        }
        if let removedDir {
            try removeItemIfPresent(at: removedDir)
        }
    }

    public func clearPendingQuickDropTransfers(forAccountID accountID: String? = nil) throws {
        var dirsToDelete: [URL] = []
        try fileLock.withLock {
            let base = try AppGroupConstants.requireSharedContainerURL()
                .appendingPathComponent(AppGroupConstants.quickDropStagingDirectory, isDirectory: true)
            guard let accountID = accountID?.trimmingCharacters(in: .whitespacesAndNewlines),
                  !accountID.isEmpty else {
                try deleteFile(filename: AppGroupConstants.quickDropOutgoingFilename)
                dirsToDelete.append(base)
                return
            }
            var all = (try readJSONThrowing([PendingQuickDropTransfer].self, filename: AppGroupConstants.quickDropOutgoingFilename)) ?? []
            let matching = all.filter { $0.accountID == accountID }
            for item in matching where !item.stagedRelativeDir.isEmpty {
                dirsToDelete.append(base.appendingPathComponent(item.stagedRelativeDir, isDirectory: true))
            }
            all.removeAll { $0.accountID == accountID }
            if all.isEmpty {
                try deleteFile(filename: AppGroupConstants.quickDropOutgoingFilename)
            } else {
                try writeJSONAtomically(all, filename: AppGroupConstants.quickDropOutgoingFilename)
            }
        }
        for dir in dirsToDelete {
            try removeItemIfPresent(at: dir)
        }
    }

    // MARK: - Pending Quick Drop Requests (`quickdrop-pending.json`)

    public func readPendingQuickDropRequestsThrowing(forAccountID accountID: String?) throws -> [QuickDropPendingRequest] {
        guard let accountID = accountID?.trimmingCharacters(in: .whitespacesAndNewlines),
              !accountID.isEmpty else {
            return []
        }
        return try fileLock.withLock {
            let all = (try readJSONThrowing([QuickDropPendingRequest].self, filename: AppGroupConstants.quickDropPendingFilename)) ?? []
            return all
                .filter { $0.accountID == accountID }
                .sorted { $0.createdAtMs > $1.createdAtMs }
        }
    }

    public func readPendingQuickDropRequests(forAccountID accountID: String?) -> [QuickDropPendingRequest] {
        (try? readPendingQuickDropRequestsThrowing(forAccountID: accountID)) ?? []
    }

    public func upsertPendingQuickDropRequest(_ request: QuickDropPendingRequest) throws {
        guard let accID = request.accountID?.trimmingCharacters(in: .whitespacesAndNewlines),
              !accID.isEmpty,
              !request.transferID.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty else {
            throw NSError(
                domain: AppGroupConstants.appGroupID,
                code: 400,
                userInfo: [NSLocalizedDescriptionKey: "QuickDropPendingRequest requires non-empty accountID and transferID"]
            )
        }
        try fileLock.withLock {
            var all = (try readJSONThrowing([QuickDropPendingRequest].self, filename: AppGroupConstants.quickDropPendingFilename)) ?? []
            all.removeAll { $0.transferID == request.transferID }
            all.insert(request, at: 0)
            if all.count > 32 {
                all = Array(all.prefix(32))
            }
            try writeJSONAtomically(all, filename: AppGroupConstants.quickDropPendingFilename)
        }
    }

    public func removePendingQuickDropRequest(transferID: String) throws {
        guard !transferID.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty else { return }
        try fileLock.withLock {
            var all = (try readJSONThrowing([QuickDropPendingRequest].self, filename: AppGroupConstants.quickDropPendingFilename)) ?? []
            let before = all.count
            all.removeAll { $0.transferID == transferID }
            if all.count != before {
                if all.isEmpty {
                    try deleteFile(filename: AppGroupConstants.quickDropPendingFilename)
                } else {
                    try writeJSONAtomically(all, filename: AppGroupConstants.quickDropPendingFilename)
                }
            }
        }
    }

    public func clearPendingQuickDropRequests(forAccountID accountID: String? = nil) throws {
        try fileLock.withLock {
            guard let accountID = accountID?.trimmingCharacters(in: .whitespacesAndNewlines),
                  !accountID.isEmpty else {
                try deleteFile(filename: AppGroupConstants.quickDropPendingFilename)
                return
            }
            var all = (try readJSONThrowing([QuickDropPendingRequest].self, filename: AppGroupConstants.quickDropPendingFilename)) ?? []
            all.removeAll { $0.accountID == nil || $0.accountID == accountID }
            if all.isEmpty {
                try deleteFile(filename: AppGroupConstants.quickDropPendingFilename)
            } else {
                try writeJSONAtomically(all, filename: AppGroupConstants.quickDropPendingFilename)
            }
        }
    }

    // MARK: - Logout Wipe (Atomic Cleanup)

    public func wipeOnLogout() throws {
        var firstError: Error?
        do {
            try fileLock.withLock {
                let files = [
                    AppGroupConstants.vpnSnapshotFilename,
                    AppGroupConstants.fleetCacheFilename,
                    AppGroupConstants.broadcastStatusFilename,
                    AppGroupConstants.tunnelRuntimeStateFilename,
                    AppGroupConstants.shareQueueFilename,
                    AppGroupConstants.quickDropPendingFilename,
                    AppGroupConstants.quickDropOutgoingFilename
                ]
                for filename in files {
                    do {
                        try deleteFile(filename: filename)
                    } catch {
                        if firstError == nil { firstError = error }
                    }
                }
                for dirName in [
                    AppGroupConstants.shareStagingDirectory,
                    AppGroupConstants.quickDropStagingDirectory
                ] {
                    let dir = try AppGroupConstants.requireSharedContainerURL()
                        .appendingPathComponent(dirName, isDirectory: true)
                    do {
                        try removeItemIfPresent(at: dir)
                    } catch {
                        if firstError == nil { firstError = error }
                    }
                }
            }
        } catch {
            if firstError == nil { firstError = error }
        }
        // Release `fileLock` BEFORE clearing `UniversalClipboardCache` so the two locks never nest.
        do {
            try UniversalClipboardCache.shared.clear()
        } catch {
            if firstError == nil { firstError = error }
        }
        if let firstError {
            throw firstError
        }
    }

    public func appGroupHealthStatus() -> String {
        let dir = AppGroupConstants.containerURL()
        let isRealGroup = FileManager.default.containerURL(
            forSecurityApplicationGroupIdentifier: AppGroupConstants.appGroupID
        ) != nil
        return isRealGroup ? "group_ready (\(dir.lastPathComponent))" : "simulator_fallback"
    }

    // MARK: - Atomic File I/O

    private func fileURLThrowing(filename: String) throws -> URL {
        try AppGroupConstants.requireSharedContainerURL().appendingPathComponent(filename)
    }

    private func isFileNotFoundError(_ error: Error) -> Bool {
        let nsErr = error as NSError
        if nsErr.domain == NSCocoaErrorDomain
            && (nsErr.code == NSFileReadNoSuchFileError || nsErr.code == NSFileNoSuchFileError) {
            return true
        }
        if nsErr.domain == NSPOSIXErrorDomain && nsErr.code == Int(ENOENT) {
            return true
        }
        if let underlying = nsErr.userInfo[NSUnderlyingErrorKey] as? Error {
            return isFileNotFoundError(underlying)
        }
        return false
    }

    private func readJSONThrowing<T: Decodable>(_ type: T.Type, filename: String) throws -> T? {
        let url = try fileURLThrowing(filename: filename)
        let data: Data
        do {
            data = try Data(contentsOf: url)
        } catch {
            if isFileNotFoundError(error) {
                return nil
            }
            throw error
        }
        return try decoder.decode(type, from: data)
    }

    private func readJSON<T: Decodable>(_ type: T.Type, filename: String) -> T? {
        try? readJSONThrowing(type, filename: filename)
    }

    private func writeJSONAtomically<T: Encodable>(_ value: T, filename: String) throws {
        let destination = try fileURLThrowing(filename: filename)
        let dir = destination.deletingLastPathComponent()
        try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)

        let data = try encoder.encode(value)
        let tempURL = dir.appendingPathComponent(".\(filename).tmp.\(UUID().uuidString)")
        try data.write(to: tempURL, options: [.completeFileProtectionUntilFirstUserAuthentication])

        // Single-syscall atomic POSIX rename replaces or creates destination without TOCTOU race.
        let rc = tempURL.path.withCString { srcPtr in
            destination.path.withCString { dstPtr in
                Darwin.rename(srcPtr, dstPtr)
            }
        }
        if rc != 0 {
            let errCode = Darwin.errno
            try? FileManager.default.removeItem(at: tempURL)
            throw NSError(domain: NSPOSIXErrorDomain, code: Int(errCode))
        }
    }

    private func deleteFile(filename: String) throws {
        let url = try fileURLThrowing(filename: filename)
        try removeItemIfPresent(at: url)
    }

    private func removeItemIfPresent(at url: URL) throws {
        do {
            try FileManager.default.removeItem(at: url)
        } catch {
            if isFileNotFoundError(error) {
                // File already absent — idempotent.
                return
            }
            throw error
        }
    }
}
