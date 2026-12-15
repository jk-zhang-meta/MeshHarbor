import Foundation

/// Canonical bundle IDs, App Group identifiers, Keychain groups, and IPC opcodes
/// shared across all four iOS targets (Main App, Tunnel, Broadcast, Share).
public enum AppGroupConstants {
    public static let mainBundleID = "fans.itachi.meshharbor"
    public static let tunnelBundleID = "fans.itachi.meshharbor.tunnel"
    public static let broadcastBundleID = "fans.itachi.meshharbor.broadcast"
    public static let shareBundleID = "fans.itachi.meshharbor.share"

    public static let appGroupID = "group.fans.itachi.meshharbor"
    public static let keychainAccessGroupSuffix = "fans.itachi.meshharbor.shared"
    public static let keychainService = "fans.itachi.meshharbor.credentials"

    public static let defaultServerURL = "https://www.itachi.fans/meshharbor"
    public static let authCallbackScheme = "meshharbor"
    public static let authCallbackURL = "meshharbor://auth/callback"

    public static let virtualDNSAddress = "198.18.0.2"
    public static let defaultOverlayFallbackIP = "198.18.0.1"
    public static let defaultOverlayIPv6Address = "fd7a:115c:a1e0::2"
    public static let defaultMTU: UInt16 = 1400

    /// File names inside App Group container (NON-SECRET data ONLY!).
    public static let vpnSnapshotFilename = "vpn-snapshot.json"
    public static let onDemandRulesFilename = "ondemand-rules.json"
    public static let broadcastStatusFilename = "broadcast-status.json"
    public static let fleetCacheFilename = "fleet-cache.json"
    public static let shareQueueFilename = "share-queue.json"
    public static let shareStagingDirectory = "ShareStaging"
    public static let coreStorageSubdirectory = "mobile-core"

    /// Maximum single shared attachment copied into App Group staging (200 MiB).
    public static let maxShareAttachmentBytes: Int64 = 200 * 1024 * 1024

    /// Returns the shared App Group container URL, or a local fallback on unsigned simulators.
    public static func containerURL() -> URL {
        if let groupURL = FileManager.default.containerURL(forSecurityApplicationGroupIdentifier: appGroupID) {
            return groupURL
        }
        let appSupport = FileManager.default.urls(for: .applicationSupportDirectory, in: .userDomainMask).first
            ?? FileManager.default.temporaryDirectory
        let fallback = appSupport.appendingPathComponent("MeshHarborGroupFallback", isDirectory: true)
        try? FileManager.default.createDirectory(at: fallback, withIntermediateDirectories: true)
        return fallback
    }

    /// Returns a process-private sandbox directory for `mh_mobile_create`.
    /// Intentionally lives OUTSIDE the shared App Group container so `mobile_accounts.json`
    /// never resides in App Group; Shared Keychain is the sole cross-process credential store.
    public static func coreStorageDirectory(scope: String) -> URL {
        let base = FileManager.default.urls(for: .applicationSupportDirectory, in: .userDomainMask).first
            ?? FileManager.default.temporaryDirectory
        let dir = base
            .appendingPathComponent(coreStorageSubdirectory, isDirectory: true)
            .appendingPathComponent(scope, isDirectory: true)
        try? FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
        return dir
    }
}
