import AppIntents
import Foundation
import UIKit
import UniformTypeIdentifiers

/// iOS 16+/17+ AppIntent allowing users to bind the iPhone Action Button, Back Tap,
/// or Siri Shortcut to push clipboard content to MeshHarbor PCs.
///
/// Privacy & Apple pasteboard compliance:
/// - Accepts an optional `text` parameter so Shortcuts workflows can pass text directly
///   from Apple's native "Get Clipboard" action.
/// - Sets `openAppWhenRun = true` so direct invocations foreground the app cleanly before
///   reading `UIPasteboard.general`, avoiding silent iOS background pasteboard denial.
@available(iOS 16.0, *)
struct SyncMeshHarborClipboardIntent: AppIntent {
    static var title: LocalizedStringResource = "Sync Clipboard to MeshHarbor"
    static var description = IntentDescription(
        "Encrypts and sends your current iPhone clipboard item (or Shortcut text input) to your MeshHarbor devices."
    )
    static var openAppWhenRun: Bool = true

    @Parameter(
        title: "Text",
        description: "Optional text from Apple Shortcuts 'Get Clipboard' action. Leave empty to read the current clipboard."
    )
    var text: String?

    func perform() async throws -> some IntentResult & ProvidesDialog {
        guard UniversalClipboardCache.shared.isEnabled else {
            return .result(dialog: "Universal Clipboard is turned off in MeshHarbor.")
        }
        guard let account = KeychainStore.shared.loadActiveAccount(), account.hasUserIdentity else {
            return .result(dialog: "Sign in to MeshHarbor first to sync your clipboard.")
        }
        let expectedAccountID = account.id
        guard !expectedAccountID.isEmpty,
              let expectedSessionNonce = KeychainStore.shared.ensureAuthSessionNonce(),
              !expectedSessionNonce.isEmpty else {
            return .result(dialog: "Sign in to MeshHarbor first to sync your clipboard.")
        }

        let explicitText = text?.trimmingCharacters(in: .newlines)
        let capturedUI: (isImage: Bool, text: String?, pngData: Data?, deviceName: String)
        if let explicitText, !explicitText.isEmpty {
            let name = await MainActor.run { UIDevice.current.name }
            capturedUI = (false, explicitText, nil, name)
        } else {
            capturedUI = await MainActor.run {
                let name = UIDevice.current.name
                guard UIApplication.shared.applicationState == .active else {
                    return (false, nil, nil, name)
                }
                if let pbText = UIPasteboard.general.string, !pbText.isEmpty {
                    return (false, pbText, nil, name)
                }
                if let image = UIPasteboard.general.image {
                    let pixels = Int64(image.size.width * image.scale) * Int64(image.size.height * image.scale)
                    if pixels > 0 && pixels <= 36_000_000,
                       let png = image.pngData(),
                       !png.isEmpty {
                        return (true, nil, png, name)
                    }
                }
                return (false, nil, nil, name)
            }
        }

        guard capturedUI.text != nil || capturedUI.pngData != nil else {
            return .result(dialog: "Your iPhone clipboard is empty or unavailable.")
        }

        // Strictly validate BOTH accountID AND authSessionNonce IMMEDIATELY BEFORE hydrating
        // credentials and calling `clipboard.push` so an intervening account switch or relogin
        // can NEVER disclose clipboard data to another account (P1-17b).
        guard KeychainStore.shared.activeAccountID() == expectedAccountID,
              KeychainStore.shared.authSessionNonce() == expectedSessionNonce else {
            return .result(dialog: "Account session changed before syncing clipboard.")
        }

        let storageDir = AppGroupConstants.coreStorageDirectory(scope: "intent")
        KeychainStore.shared.hydrateCoreRuntimeConfig(in: storageDir, vpnConfig: VpnStartConfig())
        defer { KeychainStore.shared.scrubCoreRuntimeConfig(in: storageDir) }

        let bridge = try MobileCoreBridge(storageDir: storageDir, memoryProfile: .iosExtension)
        defer { bridge.shutdown() }

        let deviceName = capturedUI.deviceName

        if let textToPush = capturedUI.text {
            guard textToPush.utf8.count <= AppGroupConstants.universalClipboardMaxBytes else {
                return .result(dialog: "Clipboard text exceeds the 5 MiB Universal Clipboard limit.")
            }
            guard KeychainStore.shared.activeAccountID() == expectedAccountID,
                  KeychainStore.shared.authSessionNonce() == expectedSessionNonce else {
                return .result(dialog: "Account session changed before pushing clipboard.")
            }
            let raw = Data(textToPush.utf8)
            let sha = UniversalClipboardCache.sha256Hex(of: raw)
            let resp = try await bridge.clipboardPushText(textToPush, concealed: false)
            guard KeychainStore.shared.activeAccountID() == expectedAccountID,
                  KeychainStore.shared.authSessionNonce() == expectedSessionNonce else {
                return .result(dialog: "Account session changed while syncing clipboard.")
            }
            let finalSha = (resp.sha256?.isEmpty == false ? resp.sha256! : sha).lowercased()
            UniversalClipboardCache.shared.lastPushedDigest = finalSha
            _ = try? UniversalClipboardCache.shared.writeLatest(
                UniversalClipboardCacheItem(
                    id: resp.itemID ?? UUID().uuidString,
                    accountID: expectedAccountID,
                    contentType: "text/plain",
                    text: textToPush,
                    sha256: finalSha,
                    sourceDeviceID: account.agentID ?? "iphone",
                    sourceDeviceName: deviceName,
                    sizeBytes: raw.count
                )
            )
            return .result(dialog: "Synced text clipboard to MeshHarbor.")
        }

        if let png = capturedUI.pngData {
            guard png.count <= AppGroupConstants.universalClipboardMaxBytes else {
                return .result(dialog: "Clipboard image exceeds the 5 MiB Universal Clipboard limit.")
            }
            guard KeychainStore.shared.activeAccountID() == expectedAccountID,
                  KeychainStore.shared.authSessionNonce() == expectedSessionNonce else {
                return .result(dialog: "Account session changed before pushing clipboard.")
            }
            let sha = UniversalClipboardCache.sha256Hex(of: png)
            let resp = try await bridge.clipboardPushImagePNG(png, concealed: false)
            guard KeychainStore.shared.activeAccountID() == expectedAccountID,
                  KeychainStore.shared.authSessionNonce() == expectedSessionNonce else {
                return .result(dialog: "Account session changed while syncing clipboard.")
            }
            let finalSha = (resp.sha256?.isEmpty == false ? resp.sha256! : sha).lowercased()
            UniversalClipboardCache.shared.lastPushedDigest = finalSha
            _ = try? UniversalClipboardCache.shared.writeLatest(
                UniversalClipboardCacheItem(
                    id: resp.itemID ?? UUID().uuidString,
                    accountID: expectedAccountID,
                    contentType: "image/png",
                    inlineB64: png.base64EncodedString(),
                    sha256: finalSha,
                    sourceDeviceID: account.agentID ?? "iphone",
                    sourceDeviceName: deviceName,
                    sizeBytes: png.count
                )
            )
            return .result(dialog: "Synced image clipboard to MeshHarbor.")
        }

        return .result(dialog: "Nothing to sync.")
    }
}

/// iOS 16+/17+ AppIntent pulling the latest PC clipboard item from MeshHarbor into
/// `UIPasteboard.general` strictly in the foreground (`openAppWhenRun = true` +
/// `UIApplication.shared.applicationState == .active`) for the currently authenticated
/// account AND login-session nonce within the 5 MiB cap (P1-17).
@available(iOS 16.0, *)
struct PullMeshHarborClipboardIntent: AppIntent {
    static var title: LocalizedStringResource = "Pull Clipboard from MeshHarbor"
    static var description = IntentDescription(
        "Applies the latest Universal Clipboard item from your MeshHarbor devices directly to your iPhone clipboard."
    )
    static var openAppWhenRun: Bool = true

    func perform() async throws -> some IntentResult & ProvidesDialog {
        guard UniversalClipboardCache.shared.isEnabled else {
            return .result(dialog: "Universal Clipboard is turned off in MeshHarbor.")
        }
        // Strictly require an active authenticated account + persisted login-session nonce
        // (rotated on every login, re-authentication, account switch, and logout so same-ID
        // logout + relogin cannot evade the session-epoch guard).
        guard let account = KeychainStore.shared.loadActiveAccount(), account.hasUserIdentity else {
            return .result(dialog: "Sign in to MeshHarbor first to pull your clipboard.")
        }
        guard let expectedSessionNonce = KeychainStore.shared.ensureAuthSessionNonce(),
              !expectedSessionNonce.isEmpty else {
            return .result(dialog: "Sign in to MeshHarbor first to pull your clipboard.")
        }

        let isForegroundAtStart = await MainActor.run {
            UIApplication.shared.applicationState == .active
        }
        guard isForegroundAtStart else {
            return .result(dialog: "Open MeshHarbor in the foreground to apply your clipboard.")
        }
        guard KeychainStore.shared.activeAccountID() == account.id,
              KeychainStore.shared.authSessionNonce() == expectedSessionNonce else {
            return .result(dialog: "Account session changed before pulling clipboard.")
        }

        var item = UniversalClipboardCache.shared.readLatest(forAccountID: account.id)
        var rejectedOversized = false

        let storageDir = AppGroupConstants.coreStorageDirectory(scope: "intent")
        KeychainStore.shared.hydrateCoreRuntimeConfig(in: storageDir, vpnConfig: VpnStartConfig())
        defer { KeychainStore.shared.scrubCoreRuntimeConfig(in: storageDir) }

        if let bridge = try? MobileCoreBridge(storageDir: storageDir, memoryProfile: .iosExtension) {
            defer { bridge.shutdown() }
            if let pulled = try? await bridge.clipboardPullLatest(),
               let remoteItem = pulled.item {
                guard KeychainStore.shared.activeAccountID() == account.id,
                      KeychainStore.shared.authSessionNonce() == expectedSessionNonce else {
                    return .result(dialog: "Account session changed while pulling clipboard.")
                }
                let candidate = remoteItem.toCacheItem(accountID: account.id)
                if let cached = try? UniversalClipboardCache.shared.writeLatest(candidate) {
                    item = cached
                } else if remoteItem.sizeBytes > UInt64(AppGroupConstants.universalClipboardMaxBytes)
                            || (candidate.text?.utf8.count ?? 0) > AppGroupConstants.universalClipboardMaxBytes {
                    // Reject oversized items fail-closed — NEVER fall back to an unbounded payload.
                    rejectedOversized = true
                    item = nil
                }
            }
        }

        if rejectedOversized {
            return .result(dialog: "Latest MeshHarbor clipboard item exceeds the 5 MiB limit.")
        }

        guard let latest = item, latest.accountID == account.id else {
            return .result(dialog: "No Universal Clipboard item is available yet.")
        }
        guard KeychainStore.shared.activeAccountID() == account.id,
              KeychainStore.shared.authSessionNonce() == expectedSessionNonce else {
            return .result(dialog: "Account session changed before applying clipboard.")
        }

        let applied: Bool = await MainActor.run {
            guard UIApplication.shared.applicationState == .active,
                  UniversalClipboardCache.shared.isEnabled,
                  KeychainStore.shared.activeAccountID() == account.id,
                  KeychainStore.shared.authSessionNonce() == expectedSessionNonce else {
                return false
            }
            let options: [UIPasteboard.OptionsKey: Any] = [
                .localOnly: true,
                .expirationDate: Date().addingTimeInterval(AppGroupConstants.universalClipboardPasteboardExpirySeconds)
            ]
            if latest.contentType == "image/png",
               let b64 = latest.inlineB64,
               let pngData = Data(base64Encoded: b64),
               !pngData.isEmpty,
               pngData.count <= AppGroupConstants.universalClipboardMaxBytes {
                UIPasteboard.general.setItems([[UTType.png.identifier: pngData]], options: options)
                return true
            }
            if let text = latest.text,
               !text.isEmpty,
               text.utf8.count <= AppGroupConstants.universalClipboardMaxBytes {
                UIPasteboard.general.setItems([[UTType.utf8PlainText.identifier: text]], options: options)
                return true
            }
            return false
        }

        guard applied else {
            return .result(dialog: "Latest MeshHarbor clipboard item could not be applied in foreground.")
        }

        UniversalClipboardCache.shared.lastAppliedDigest = latest.sha256
        let source = latest.sourceDeviceName.isEmpty ? "MeshHarbor" : latest.sourceDeviceName
        return .result(dialog: "Applied clipboard from \(source).")
    }
}

/// Exposes both Universal Clipboard actions directly in Apple Shortcuts, Siri,
/// Action Button, and Back Tap.
@available(iOS 16.0, *)
struct MeshHarborAppShortcuts: AppShortcutsProvider {
    static var appShortcuts: [AppShortcut] {
        AppShortcut(
            intent: SyncMeshHarborClipboardIntent(),
            phrases: [
                "Sync clipboard with \(.applicationName)",
                "Send clipboard to \(.applicationName)"
            ],
            shortTitle: "Sync Clipboard",
            systemImageName: "doc.on.clipboard"
        )
        AppShortcut(
            intent: PullMeshHarborClipboardIntent(),
            phrases: [
                "Pull clipboard from \(.applicationName)",
                "Get clipboard from \(.applicationName)"
            ],
            shortTitle: "Pull Clipboard",
            systemImageName: "arrow.down.doc"
        )
    }
}
