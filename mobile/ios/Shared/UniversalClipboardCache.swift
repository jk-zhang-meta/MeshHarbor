import CryptoKit
import Darwin
import Foundation

/// Bounded Universal Clipboard payload cached atomically in the shared App Group container
/// (`universal_clipboard_latest.json`) for cross-process coordination between:
/// - `MeshHarborTunnel` (writes bounded PC -> iPhone `clipboard_synced` events without UIKit/WebRTC)
/// - `MeshHarbor` Main App (applies zero-prompt to `UIPasteboard.general` on foreground)
/// - `MeshHarborShare` & `AppIntents` Shortcuts (reads/updates sync digests)
public struct UniversalClipboardCacheItem: Codable, Equatable, Sendable {
    public var id: String
    public var accountID: String?
    public var contentType: String // "text/plain" | "image/png"
    public var text: String?
    public var inlineB64: String?
    public var sha256: String
    public var sourceDeviceID: String
    public var sourceDeviceName: String
    public var sizeBytes: Int
    public var createdAtMs: Int64
    public var receivedAtMs: Int64

    enum CodingKeys: String, CodingKey {
        case id
        case accountID = "account_id"
        case contentType = "content_type"
        case text
        case inlineB64 = "inline_b64"
        case sha256
        case sourceDeviceID = "source_device_id"
        case sourceDeviceName = "source_device_name"
        case sizeBytes = "size_bytes"
        case createdAtMs = "created_at_ms"
        case receivedAtMs = "received_at_ms"
    }

    public init(
        id: String = UUID().uuidString,
        accountID: String? = nil,
        contentType: String = "text/plain",
        text: String? = nil,
        inlineB64: String? = nil,
        sha256: String = "",
        sourceDeviceID: String = "",
        sourceDeviceName: String = "",
        sizeBytes: Int = 0,
        createdAtMs: Int64 = Int64(Date().timeIntervalSince1970 * 1000),
        receivedAtMs: Int64 = Int64(Date().timeIntervalSince1970 * 1000)
    ) {
        self.id = id
        self.accountID = accountID
        self.contentType = contentType
        self.text = text
        self.inlineB64 = inlineB64
        self.sha256 = sha256
        self.sourceDeviceID = sourceDeviceID
        self.sourceDeviceName = sourceDeviceName
        self.sizeBytes = sizeBytes
        self.createdAtMs = createdAtMs
        self.receivedAtMs = receivedAtMs
    }

    public var textPreview: String {
        if let text, !text.isEmpty {
            return String(text.prefix(160))
        }
        if contentType == "image/png" {
            return "[PNG Image]"
        }
        return ""
    }
}

/// Pure Foundation + CryptoKit cross-process-locked App Group hot-cache for MeshHarbor 8.0.0
/// Universal Clipboard. Intentionally imports ZERO UIKit, SwiftUI, or WebRTC so `MeshHarborTunnel`
/// stays well below the iOS `< 50 MiB` NetworkExtension Jetsam ceiling.
public final class UniversalClipboardCache: @unchecked Sendable {
    public static let shared = UniversalClipboardCache()

    private let fileLock = AppGroupFileLock(lockFilename: AppGroupConstants.universalClipboardLockFilename)
    private let encoder: JSONEncoder = {
        let enc = JSONEncoder()
        enc.outputFormatting = [.sortedKeys]
        return enc
    }()
    private let decoder = JSONDecoder()

    private init() {}

    // MARK: - Single Toggle & Loop-Guard Digests (`UserDefaults(suiteName:)`)

    public var isEnabled: Bool {
        get {
            let defaults = AppGroupConstants.sharedDefaults()
            if defaults.object(forKey: AppGroupConstants.universalClipboardEnabledKey) == nil {
                return true
            }
            return defaults.bool(forKey: AppGroupConstants.universalClipboardEnabledKey)
        }
        set {
            let defaults = AppGroupConstants.sharedDefaults()
            defaults.set(newValue, forKey: AppGroupConstants.universalClipboardEnabledKey)
        }
    }

    public var lastAppliedDigest: String? {
        get {
            AppGroupConstants.sharedDefaults().string(forKey: AppGroupConstants.universalClipboardLastAppliedDigestKey)
        }
        set {
            let defaults = AppGroupConstants.sharedDefaults()
            if let value = newValue?.trimmingCharacters(in: .whitespacesAndNewlines), !value.isEmpty {
                defaults.set(value.lowercased(), forKey: AppGroupConstants.universalClipboardLastAppliedDigestKey)
            } else {
                defaults.removeObject(forKey: AppGroupConstants.universalClipboardLastAppliedDigestKey)
            }
        }
    }

    public var lastPushedDigest: String? {
        get {
            AppGroupConstants.sharedDefaults().string(forKey: AppGroupConstants.universalClipboardLastPushedDigestKey)
        }
        set {
            let defaults = AppGroupConstants.sharedDefaults()
            if let value = newValue?.trimmingCharacters(in: .whitespacesAndNewlines), !value.isEmpty {
                defaults.set(value.lowercased(), forKey: AppGroupConstants.universalClipboardLastPushedDigestKey)
            } else {
                defaults.removeObject(forKey: AppGroupConstants.universalClipboardLastPushedDigestKey)
            }
        }
    }

    // MARK: - SHA-256 Digest Helpers

    public static func sha256Hex(of data: Data) -> String {
        let digest = SHA256.hash(data: data)
        return digest.map { String(format: "%02x", $0) }.joined()
    }

    public static func sha256Hex(of text: String) -> String {
        sha256Hex(of: Data(text.utf8))
    }

    private struct CacheMeta: Codable {
        var accountID: String?
        var sha256: String
        var sizeBytes: Int
        var createdAtMs: Int64
        var receivedAtMs: Int64
    }

    public static let maxMainAppCacheFileBytes = 8 * 1024 * 1024
    private static let maxMetaSidecarBytes = 4096
    private static let maxSha256HexLength = 128

    private static func isValidSha256Hex(_ value: String) -> Bool {
        let count = value.utf8.count
        guard count > 0, count <= maxSha256HexLength else {
            return false
        }
        return value.utf8.allSatisfy { byte in
            (byte >= 0x30 && byte <= 0x39) || (byte >= 0x61 && byte <= 0x66)
        }
    }

    // MARK: - Cross-Process Atomic App Group Hot Cache (`universal_clipboard_latest.json`)

    /// Reads the latest cached item ONLY when its `accountID` matches the requested authenticated
    /// `accountID`. Rejects untagged, oversized, or foreign-account items fail-closed.
    public func readLatest(
        forAccountID accountID: String?,
        maxFileBytes: Int = UniversalClipboardCache.maxMainAppCacheFileBytes
    ) -> UniversalClipboardCacheItem? {
        guard let normalizedAccount = accountID?.trimmingCharacters(in: .whitespacesAndNewlines),
              !normalizedAccount.isEmpty else {
            return nil
        }
        return (try? fileLock.withLock {
            guard let item = readUnlocked(maxFileBytes: maxFileBytes) else { return nil }
            guard let itemAccount = item.accountID?.trimmingCharacters(in: .whitespacesAndNewlines),
                  itemAccount == normalizedAccount else {
                return nil
            }
            return item
        }) ?? nil
    }

    @discardableResult
    public func writeLatest(
        _ item: UniversalClipboardCacheItem,
        maxBytes: Int = AppGroupConstants.universalClipboardMaxBytes
    ) throws -> UniversalClipboardCacheItem? {
        let effectiveCap = min(max(maxBytes, 1), AppGroupConstants.universalClipboardMaxBytes)
        guard let valid = normalizeAndBound(item, maxBytes: effectiveCap) else { return nil }

        // Enforce strict file-read ceiling before touching existing cache bytes so `MeshHarborTunnel`
        // NEVER reads an unrestricted 5+ MiB main-app cache file into extension RAM during dedup.
        let isTunnelBounded = effectiveCap <= AppGroupConstants.tunnelClipboardCacheMaxBytes
        let maxExistingReadBytes = isTunnelBounded
            ? AppGroupConstants.tunnelClipboardEventWireLimit
            : Self.maxMainAppCacheFileBytes

        return try fileLock.withLock {
            if let existingMeta = readMetadataUnlocked(maxFallbackFileBytes: maxExistingReadBytes),
               existingMeta.accountID == valid.accountID {
                if existingMeta.sha256 == valid.sha256 {
                    return valid
                }
                // Preserve strictly newer items during concurrent cross-process delivery without
                // reading an oversized main-app cache file in tunnel mode.
                if existingMeta.createdAtMs > valid.createdAtMs && existingMeta.receivedAtMs > valid.receivedAtMs {
                    if let existing = readUnlocked(maxFileBytes: maxExistingReadBytes) {
                        return existing
                    }
                    return nil
                }
            }
            try writeAtomicallyUnlocked(valid)
            return valid
        }
    }

    /// Parses a `clipboard_synced` event delivered by `mobile-core` inside `MeshHarborTunnel`
    /// or the Main App and atomically updates `universal_clipboard_latest.json` under cross-process lock.
    @discardableResult
    public func ingestSyncedEventObject(
        _ obj: [String: Any],
        accountID: String?,
        maxBytes: Int = AppGroupConstants.universalClipboardMaxBytes
    ) -> UniversalClipboardCacheItem? {
        guard isEnabled else { return nil }
        guard let normalizedAccount = accountID?.trimmingCharacters(in: .whitespacesAndNewlines),
              !normalizedAccount.isEmpty else {
            return nil
        }

        let effectiveCap = min(max(maxBytes, 1), AppGroupConstants.universalClipboardMaxBytes)
        let maxBase64Chars = ((effectiveCap + 2) / 3) * 4 + 4

        let payload = (obj["item"] as? [String: Any])
            ?? (obj["payload"] as? [String: Any])
            ?? obj

        if let concealed = (payload["concealed"] as? Bool) ?? (payload["is_concealed"] as? Bool),
           concealed {
            return nil
        }

        let declaredSize = (payload["size_bytes"] as? NSNumber)?.intValue ?? 0
        if declaredSize > effectiveCap {
            return nil
        }

        let rawKind = ((payload["content_type"] as? String) ?? (payload["kind"] as? String) ?? "text/plain")
            .trimmingCharacters(in: .whitespacesAndNewlines)
            .lowercased()
        let contentType: String = (rawKind == "image/png" || rawKind == "image_png")
            ? "image/png"
            : "text/plain"

        var text = payload["text"] as? String
        let inlineB64 = (payload["inline_b64"] as? String) ?? (payload["content_b64"] as? String)

        // Reject oversized Base64 BEFORE allocating decoded `Data` (protects extension Jetsam budget).
        if let b64 = inlineB64, b64.utf8.count > maxBase64Chars {
            return nil
        }

        if contentType == "text/plain",
           (text == nil || text?.isEmpty == true),
           let b64 = inlineB64,
           let raw = Data(base64Encoded: b64),
           raw.count <= effectiveCap,
           let decoded = String(data: raw, encoding: .utf8) {
            text = decoded
        }

        if contentType == "text/plain", let txt = text, txt.utf8.count > effectiveCap {
            return nil
        }

        let providedSha = (payload["sha256"] as? String)?
            .trimmingCharacters(in: .whitespacesAndNewlines)
            .lowercased() ?? ""
        if !providedSha.isEmpty && !Self.isValidSha256Hex(providedSha) {
            return nil
        }
        let id = (payload["id"] as? String) ?? (payload["item_id"] as? String) ?? UUID().uuidString
        let sourceID = (payload["source_device_id"] as? String) ?? ""
        let sourceName = (payload["source_device_name"] as? String) ?? ""
        let createdAtMs = (payload["created_at_ms"] as? NSNumber)?.int64Value
            ?? Int64(Date().timeIntervalSince1970 * 1000)

        let candidate = UniversalClipboardCacheItem(
            id: id,
            accountID: normalizedAccount,
            contentType: contentType,
            text: text,
            inlineB64: contentType == "image/png" ? inlineB64 : nil,
            sha256: providedSha,
            sourceDeviceID: sourceID,
            sourceDeviceName: sourceName,
            sizeBytes: declaredSize,
            createdAtMs: createdAtMs,
            receivedAtMs: Int64(Date().timeIntervalSince1970 * 1000)
        )
        return try? writeLatest(candidate, maxBytes: effectiveCap)
    }

    public func clear() throws {
        try fileLock.withLock {
            var firstError: Error?
            let urls = [try cacheFileURL(), try metaFileURL()]
            for url in urls {
                do {
                    try FileManager.default.removeItem(at: url)
                } catch let err as NSError where err.domain == NSCocoaErrorDomain && err.code == NSFileNoSuchFileError {
                    // Already absent.
                } catch let err as NSError where err.domain == NSPOSIXErrorDomain && err.code == Int(ENOENT) {
                    // Already absent.
                } catch {
                    if firstError == nil { firstError = error }
                }
            }
            let defaults = AppGroupConstants.sharedDefaults()
            defaults.removeObject(forKey: AppGroupConstants.universalClipboardLastAppliedDigestKey)
            defaults.removeObject(forKey: AppGroupConstants.universalClipboardLastPushedDigestKey)
            if let firstError {
                throw firstError
            }
        }
    }

    // MARK: - Internal Helpers

    private func normalizeAndBound(_ item: UniversalClipboardCacheItem, maxBytes: Int) -> UniversalClipboardCacheItem? {
        var copy = item
        guard let acc = copy.accountID?.trimmingCharacters(in: .whitespacesAndNewlines),
              !acc.isEmpty else {
            return nil
        }
        copy.accountID = acc

        if copy.contentType == "image/png" {
            let maxBase64Chars = ((maxBytes + 2) / 3) * 4 + 4
            guard let b64 = copy.inlineB64, !b64.isEmpty,
                  b64.utf8.count <= maxBase64Chars,
                  let raw = Data(base64Encoded: b64),
                  !raw.isEmpty,
                  raw.count <= maxBytes else {
                return nil
            }
            copy.sizeBytes = raw.count
            let trimmedSha = copy.sha256.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
            if trimmedSha.isEmpty {
                copy.sha256 = Self.sha256Hex(of: raw)
            } else {
                guard Self.isValidSha256Hex(trimmedSha) else {
                    return nil
                }
                copy.sha256 = trimmedSha
            }
            copy.text = nil
            return copy
        }

        // Default text/plain path
        copy.contentType = "text/plain"
        guard let text = copy.text, !text.isEmpty, text.utf8.count <= maxBytes else { return nil }
        let raw = Data(text.utf8)
        guard raw.count <= maxBytes else { return nil }
        copy.sizeBytes = raw.count
        let trimmedSha = copy.sha256.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        if trimmedSha.isEmpty {
            copy.sha256 = Self.sha256Hex(of: raw)
        } else {
            guard Self.isValidSha256Hex(trimmedSha) else {
                return nil
            }
            copy.sha256 = trimmedSha
        }
        copy.inlineB64 = nil
        return copy
    }

    private func cacheFileURL() throws -> URL {
        try AppGroupConstants.requireSharedContainerURL()
            .appendingPathComponent(AppGroupConstants.universalClipboardFilename)
    }

    private func metaFileURL() throws -> URL {
        try AppGroupConstants.requireSharedContainerURL()
            .appendingPathComponent(AppGroupConstants.universalClipboardMetaFilename)
    }

    private func fileSizeBytes(at url: URL) -> Int? {
        guard let attrs = try? FileManager.default.attributesOfItem(atPath: url.path),
              let num = attrs[.size] as? NSNumber else {
            return nil
        }
        return num.intValue
    }

    private func readMetadataUnlocked(maxFallbackFileBytes: Int) -> CacheMeta? {
        if let mURL = try? metaFileURL(),
           let metaSize = fileSizeBytes(at: mURL),
           metaSize > 0,
           metaSize < Self.maxMetaSidecarBytes,
           let metaData = try? Data(contentsOf: mURL),
           metaData.count < Self.maxMetaSidecarBytes,
           let decoded = try? decoder.decode(CacheMeta.self, from: metaData),
           Self.isValidSha256Hex(decoded.sha256.lowercased()) {
            return decoded
        }
        // Fallback ONLY when existing cache file size fits strictly within `maxFallbackFileBytes`.
        guard let existing = readUnlocked(maxFileBytes: maxFallbackFileBytes) else {
            return nil
        }
        return CacheMeta(
            accountID: existing.accountID,
            sha256: existing.sha256,
            sizeBytes: existing.sizeBytes,
            createdAtMs: existing.createdAtMs,
            receivedAtMs: existing.receivedAtMs
        )
    }

    private func readUnlocked(maxFileBytes: Int = UniversalClipboardCache.maxMainAppCacheFileBytes) -> UniversalClipboardCacheItem? {
        guard let url = try? cacheFileURL() else { return nil }
        guard let fileSize = fileSizeBytes(at: url),
              fileSize > 0,
              fileSize <= maxFileBytes else {
            return nil
        }
        guard let data = try? Data(contentsOf: url) else { return nil }
        return try? decoder.decode(UniversalClipboardCacheItem.self, from: data)
    }

    private func writeAtomicallyUnlocked(_ value: UniversalClipboardCacheItem) throws {
        guard Self.isValidSha256Hex(value.sha256.lowercased()) else {
            throw NSError(
                domain: AppGroupConstants.appGroupID,
                code: 400,
                userInfo: [NSLocalizedDescriptionKey: "Invalid Universal Clipboard sha256 digest"]
            )
        }
        let meta = CacheMeta(
            accountID: value.accountID,
            sha256: value.sha256,
            sizeBytes: value.sizeBytes,
            createdAtMs: value.createdAtMs,
            receivedAtMs: value.receivedAtMs
        )
        let metaData = try encoder.encode(meta)
        guard metaData.count < Self.maxMetaSidecarBytes else {
            throw NSError(
                domain: AppGroupConstants.appGroupID,
                code: 413,
                userInfo: [
                    NSLocalizedDescriptionKey: "Universal Clipboard metadata sidecar size (\(metaData.count) B) must be strictly < \(Self.maxMetaSidecarBytes) B"
                ]
            )
        }
        let cacheData = try encoder.encode(value)
        guard cacheData.count <= Self.maxMainAppCacheFileBytes else {
            throw NSError(
                domain: AppGroupConstants.appGroupID,
                code: 413,
                userInfo: [
                    NSLocalizedDescriptionKey: "Universal Clipboard cache payload size (\(cacheData.count) B) exceeds \(Self.maxMainAppCacheFileBytes) B"
                ]
            )
        }
        let cacheURL = try cacheFileURL()
        let metaURL = try metaFileURL()
        try writeDataAtomicallyUnlocked(
            cacheData,
            to: cacheURL,
            filenamePrefix: AppGroupConstants.universalClipboardFilename
        )
        try writeDataAtomicallyUnlocked(
            metaData,
            to: metaURL,
            filenamePrefix: AppGroupConstants.universalClipboardMetaFilename
        )
    }

    private func writeDataAtomicallyUnlocked(_ data: Data, to destination: URL, filenamePrefix: String) throws {
        let dir = destination.deletingLastPathComponent()
        try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)

        let tempURL = dir.appendingPathComponent(".\(filenamePrefix).tmp.\(UUID().uuidString)")
        try data.write(to: tempURL, options: [.completeFileProtectionUntilFirstUserAuthentication])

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
}
