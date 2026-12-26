import Foundation

/// Explicit fail-closed error thrown whenever the real shared App Group container
/// cannot be resolved (forbids silent fallback to process-private storage).
public enum AppGroupContainerError: LocalizedError, Equatable, Sendable {
    case unavailable(groupID: String)

    public var errorDescription: String? {
        switch self {
        case .unavailable(let groupID):
            return "Shared App Group container '\(groupID)' is unavailable"
        }
    }
}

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
    public static let tunnelRuntimeStateFilename = "tunnel-runtime.json"
    public static let fleetCacheFilename = "fleet-cache.json"
    public static let shareQueueFilename = "share-queue.json"
    public static let quickDropPendingFilename = "quickdrop-pending.json"
    public static let quickDropOutgoingFilename = "quickdrop-outgoing.json"
    public static let universalClipboardFilename = "universal_clipboard_latest.json"
    public static let universalClipboardMetaFilename = "universal_clipboard_meta.json"
    public static let sharedSnapshotLockFilename = ".shared-snapshot.lock"
    public static let universalClipboardLockFilename = ".universal-clipboard.lock"
    public static let shareStagingDirectory = "ShareStaging"
    public static let quickDropStagingDirectory = "QuickDropStaging"
    public static let quickDropDownloadsDirectory = "QuickDropDownloads"
    public static let coreStorageSubdirectory = "mobile-core"

    /// Cross-process Darwin notification names for lightweight App Group coordination.
    public static let darwinNotifyBroadcastAcquireAgentWs = "fans.itachi.meshharbor.broadcast.acquireAgentWs"
    public static let darwinNotifyBroadcastReleaseAgentWs = "fans.itachi.meshharbor.broadcast.releaseAgentWs"
    public static let darwinNotifyTunnelAgentWsYielded = "fans.itachi.meshharbor.tunnel.agentWsYielded"
    public static let darwinNotifyQuickDropUpdated = "fans.itachi.meshharbor.quickdrop.updated"

    /// Shared App Group UserDefaults keys for Universal Clipboard coordination.
    public static let universalClipboardEnabledKey = "meshharbor.universal_clipboard.enabled"
    public static let universalClipboardLastAppliedDigestKey = "meshharbor.universal_clipboard.last_applied_sha256"
    public static let universalClipboardLastPushedDigestKey = "meshharbor.universal_clipboard.last_pushed_sha256"

    /// Maximum Universal Clipboard item payload size (5 MiB, matching mobile-core & desktop).
    public static let universalClipboardMaxBytes = 5 * 1024 * 1024

    /// Low-memory ceiling for `MeshHarborTunnel` clipboard hot-cache writes (1 MiB) so the
    /// NetworkExtension stays well below the iOS 50 MiB Jetsam limit alongside mobile-core's
    /// 6 MiB total ring cap.
    public static let tunnelClipboardCacheMaxBytes = 1 * 1024 * 1024

    /// Raw UTF-8 wire-JSON ceiling checked BEFORE `String(cString:)` or JSON decoding of
    /// `clipboard_synced` events inside `ios_extension` processes (1.5 MiB).
    /// Prevents multi-MiB duplicated clipboard event payloads from spiking tunnel Jetsam RSS.
    public static let tunnelClipboardEventWireLimit = (3 * 1024 * 1024) / 2

    /// Lease TTL (ms) for ReplayKit Broadcast ownership of the single `role=agent` WebSocket.
    public static let broadcastLeaseTtlMs: Int64 = 30_000

    /// Maximum inline Quick Drop file payload (4 MiB, matching `QUICK_DROP_INLINE_MAX_BYTES`).
    public static let quickDropInlineMaxBytes: Int64 = 4 * 1024 * 1024

    /// Local pasteboard expiry for PC -> iPhone synced items (30 minutes).
    public static let universalClipboardPasteboardExpirySeconds: TimeInterval = 30 * 60

    /// Maximum single shared attachment copied into App Group staging (200 MiB).
    public static let maxShareAttachmentBytes: Int64 = 200 * 1024 * 1024

    /// Returns shared App Group UserDefaults, falling back safely on unsigned simulators.
    public static func sharedDefaults() -> UserDefaults {
        UserDefaults(suiteName: appGroupID) ?? .standard
    }

    /// Strictly returns the real shared App Group container URL, throwing
    /// `AppGroupContainerError.unavailable` if unavailable (NEVER falls back to
    /// process-private storage, so cross-process locks and shared state fail closed).
    public static func requireSharedContainerURL() throws -> URL {
        guard let groupURL = FileManager.default.containerURL(
            forSecurityApplicationGroupIdentifier: appGroupID
        ) else {
            throw AppGroupContainerError.unavailable(groupID: appGroupID)
        }
        return groupURL
    }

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
