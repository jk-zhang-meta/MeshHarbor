import Foundation

/// Atomic, versioned App Group storage for NON-SECRET configuration and cross-process state.
///
/// Security invariant (Codex P0-1 / P1):
/// - NEVER writes JWTs, refresh tokens, agent tokens, or WireGuard private keys here.
/// - Every write goes through temp-file + POSIX atomic rename so `MeshHarborTunnel`,
///   `MeshHarborBroadcast`, and `MeshHarborShare` never observe partial JSON.
/// - `wipeOnLogout()` invalidates the VPN snapshot, cached fleet list, and pending share files.
public final class SharedSnapshotStore: @unchecked Sendable {
    public static let shared = SharedSnapshotStore()

    private let lock = NSLock()
    private let encoder: JSONEncoder = {
        let enc = JSONEncoder()
        enc.outputFormatting = [.sortedKeys]
        return enc
    }()
    private let decoder = JSONDecoder()

    private init() {}

    // MARK: - Compiled VPN Snapshot (`vpn-snapshot.json`)

    public func readVpnSnapshot() -> VpnCompiledSnapshot? {
        lock.lock()
        defer { lock.unlock() }
        return readJSON(VpnCompiledSnapshot.self, filename: AppGroupConstants.vpnSnapshotFilename)
    }

    @discardableResult
    public func writeVpnSnapshot(_ snapshot: VpnCompiledSnapshot) throws -> VpnCompiledSnapshot {
        lock.lock()
        defer { lock.unlock() }
        var next = snapshot
        let prevRev = readJSON(VpnCompiledSnapshot.self, filename: AppGroupConstants.vpnSnapshotFilename)?.revision ?? 0
        next.schemaVersion = VpnCompiledSnapshot.currentSchemaVersion
        next.revision = max(prevRev + 1, snapshot.revision)
        next.updatedAtMs = Int64(Date().timeIntervalSince1970 * 1000)
        try writeJSONAtomically(next, filename: AppGroupConstants.vpnSnapshotFilename)
        return next
    }

    public func invalidateVpnSnapshot() {
        lock.lock()
        defer { lock.unlock() }
        deleteFile(filename: AppGroupConstants.vpnSnapshotFilename)
    }

    // MARK: - On-Demand VPN Rules (`ondemand-rules.json`)

    public func readOnDemandConfig() -> OnDemandConfig {
        lock.lock()
        defer { lock.unlock() }
        return readJSON(OnDemandConfig.self, filename: AppGroupConstants.onDemandRulesFilename) ?? OnDemandConfig()
    }

    public func writeOnDemandConfig(_ config: OnDemandConfig) throws {
        lock.lock()
        defer { lock.unlock() }
        try writeJSONAtomically(config, filename: AppGroupConstants.onDemandRulesFilename)
    }

    // MARK: - Broadcast Status (`broadcast-status.json`)

    public func readBroadcastStatus() -> BroadcastSharedStatus {
        lock.lock()
        defer { lock.unlock() }
        return readJSON(BroadcastSharedStatus.self, filename: AppGroupConstants.broadcastStatusFilename)
            ?? BroadcastSharedStatus()
    }

    public func writeBroadcastStatus(_ status: BroadcastSharedStatus) {
        lock.lock()
        defer { lock.unlock() }
        try? writeJSONAtomically(status, filename: AppGroupConstants.broadcastStatusFilename)
    }

    // MARK: - Fleet Cache for Share Extension (`fleet-cache.json`)

    public func readCachedFleet() -> [FleetDevice] {
        lock.lock()
        defer { lock.unlock() }
        return readJSON([FleetDevice].self, filename: AppGroupConstants.fleetCacheFilename) ?? []
    }

    public func writeCachedFleet(_ devices: [FleetDevice]) {
        lock.lock()
        defer { lock.unlock() }
        try? writeJSONAtomically(devices, filename: AppGroupConstants.fleetCacheFilename)
    }

    // MARK: - Share Transfer Queue (`share-queue.json` + `ShareStaging/`)

    public func shareStagingDirectory() -> URL {
        let url = AppGroupConstants.containerURL()
            .appendingPathComponent(AppGroupConstants.shareStagingDirectory, isDirectory: true)
        try? FileManager.default.createDirectory(at: url, withIntermediateDirectories: true)
        return url
    }

    public func readPendingShares() -> [PendingShareItem] {
        lock.lock()
        defer { lock.unlock() }
        return readJSON([PendingShareItem].self, filename: AppGroupConstants.shareQueueFilename) ?? []
    }

    public func enqueueShareItem(_ item: PendingShareItem) throws {
        lock.lock()
        defer { lock.unlock() }
        var items = readJSON([PendingShareItem].self, filename: AppGroupConstants.shareQueueFilename) ?? []
        items.append(item)
        try writeJSONAtomically(items, filename: AppGroupConstants.shareQueueFilename)
    }

    public func removeShareItem(id: String) {
        lock.lock()
        defer { lock.unlock() }
        var items = readJSON([PendingShareItem].self, filename: AppGroupConstants.shareQueueFilename) ?? []
        if let removed = items.first(where: { $0.id == id }) {
            let stagedURL = shareStagingDirectory().appendingPathComponent(removed.stagedRelativePath)
            try? FileManager.default.removeItem(at: stagedURL)
        }
        items.removeAll { $0.id == id }
        try? writeJSONAtomically(items, filename: AppGroupConstants.shareQueueFilename)
    }

    // MARK: - Logout Wipe (Atomic Cleanup)

    public func wipeOnLogout() {
        lock.lock()
        defer { lock.unlock() }
        deleteFile(filename: AppGroupConstants.vpnSnapshotFilename)
        deleteFile(filename: AppGroupConstants.fleetCacheFilename)
        deleteFile(filename: AppGroupConstants.broadcastStatusFilename)
        deleteFile(filename: AppGroupConstants.shareQueueFilename)
        let staging = AppGroupConstants.containerURL()
            .appendingPathComponent(AppGroupConstants.shareStagingDirectory, isDirectory: true)
        try? FileManager.default.removeItem(at: staging)
    }

    public func appGroupHealthStatus() -> String {
        let dir = AppGroupConstants.containerURL()
        let isRealGroup = FileManager.default.containerURL(
            forSecurityApplicationGroupIdentifier: AppGroupConstants.appGroupID
        ) != nil
        return isRealGroup ? "group_ready (\(dir.lastPathComponent))" : "simulator_fallback"
    }

    // MARK: - Atomic File I/O

    private func fileURL(filename: String) -> URL {
        AppGroupConstants.containerURL().appendingPathComponent(filename)
    }

    private func readJSON<T: Decodable>(_ type: T.Type, filename: String) -> T? {
        let url = fileURL(filename: filename)
        guard let data = try? Data(contentsOf: url) else { return nil }
        return try? decoder.decode(type, from: data)
    }

    private func writeJSONAtomically<T: Encodable>(_ value: T, filename: String) throws {
        let destination = fileURL(filename: filename)
        let dir = destination.deletingLastPathComponent()
        try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)

        let data = try encoder.encode(value)
        let tempURL = dir.appendingPathComponent(".\(filename).tmp.\(UUID().uuidString)")
        try data.write(to: tempURL, options: [.completeFileProtectionUntilFirstUserAuthentication])

        // Atomic replace on APFS/POSIX
        if FileManager.default.fileExists(atPath: destination.path) {
            _ = try FileManager.default.replaceItemAt(destination, withItemAt: tempURL)
        } else {
            try FileManager.default.moveItem(at: tempURL, to: destination)
        }
    }

    private func deleteFile(filename: String) {
        let url = fileURL(filename: filename)
        if FileManager.default.fileExists(atPath: url.path) {
            try? FileManager.default.removeItem(at: url)
        }
    }
}
