import AuthenticationServices
import Foundation
import UIKit

/// Coordinates RFC 8628 + PKCE S256 Device Login (`ASWebAuthenticationSession` + polling),
/// Invite Preview/Redeem/Leave, and Shared Keychain credential persistence.
@MainActor
public final class AuthCoordinator: NSObject, ASWebAuthenticationPresentationContextProviding {
    private var activeAuthSession: ASWebAuthenticationSession?

    public func presentationAnchor(for session: ASWebAuthenticationSession) -> ASPresentationAnchor {
        let scenes = UIApplication.shared.connectedScenes.compactMap { $0 as? UIWindowScene }
        if let keyWindow = scenes.flatMap(\.windows).first(where: \.isKeyWindow) {
            return keyWindow
        }
        if let firstWindow = scenes.flatMap(\.windows).first {
            return firstWindow
        }
        return ASPresentationAnchor()
    }

    /// Runs dual-identity RFC 8628 + PKCE S256 Device Login (`purpose=enrollment_and_user_session`):
    /// 1. Calls `auth.start_device_login` in `mobile-core` (which generates the S256 verifier/challenge).
    /// 2. Opens `verification_uri_complete` in Apple's native `ASWebAuthenticationSession`.
    /// 3. Concurrently polls `auth.poll_device_login` until approved, cancelled, denied, or expired.
    /// 4. Persists the active dual-identity `AccountProfile` strictly in Shared Keychain.
    public func signInWithPKCE(
        serverURL: String,
        deviceName: String,
        bridge: MobileCoreBridge,
        confirmTunnelDisconnected: (@MainActor () async -> Bool)? = nil
    ) async throws -> AccountProfile {
        let normalizedServer = serverURL.trimmingCharacters(in: .whitespacesAndNewlines)
            .trimmingCharacters(in: CharacterSet(charactersIn: "/"))
        guard !normalizedServer.isEmpty else {
            throw AuthCoordinatorError.invalidServerURL
        }

        // 1. Start RFC 8628 + PKCE S256 device login via mobile-core.
        let challenge = try await bridge.invokeDecoded(
            method: "auth.start_device_login",
            params: [
                "server_url": normalizedServer,
                "device_name": deviceName
            ],
            as: DeviceLoginChallenge.self
        )

        let verifyStr = challenge.verificationURIComplete.isEmpty
            ? challenge.verificationURI
            : challenge.verificationURIComplete
        guard let verifyURL = URL(string: verifyStr) else {
            throw AuthCoordinatorError.invalidServerURL
        }

        // 2. Launch ASWebAuthenticationSession for user approval while polling in parallel.
        var browserCancelled = false
        let session = ASWebAuthenticationSession(
            url: verifyURL,
            callbackURLScheme: AppGroupConstants.authCallbackScheme
        ) { [weak self] _, error in
            self?.activeAuthSession = nil
            if let asErr = error as? ASWebAuthenticationSessionError,
               asErr.code == .canceledLogin {
                browserCancelled = true
            }
        }
        session.presentationContextProvider = self
        session.prefersEphemeralWebBrowserSession = false
        self.activeAuthSession = session
        guard session.start() else {
            self.activeAuthSession = nil
            throw AuthCoordinatorError.sessionStartFailed
        }

        defer {
            session.cancel()
            self.activeAuthSession = nil
        }

        // 3. Poll `auth.poll_device_login` until approved or terminal state.
        let deadline = Date().addingTimeInterval(TimeInterval(max(challenge.expiresIn, 60)))
        var pollIntervalSec = max(challenge.interval, 2)

        while Date() < deadline {
            try await Task.sleep(for: .seconds(Int(pollIntervalSec)))
            if Task.isCancelled {
                throw AuthCoordinatorError.cancelled
            }

            var pollParams: [String: Any] = [
                "device_code": challenge.deviceCode,
                "server_url": normalizedServer,
                "device_name": deviceName
            ]
            if let loginID = challenge.loginID {
                pollParams["login_id"] = loginID
            }

            let resp = try await bridge.invokeJSONObject(method: "auth.poll_device_login", params: pollParams)
            let status = (resp["status"] as? String) ?? "pending"

            switch status {
            case "completed", "authorized":
                let profile = try await fetchAndSaveActiveAccount(
                    bridge: bridge,
                    fallbackResponse: resp,
                    serverURL: normalizedServer,
                    deviceName: deviceName,
                    confirmTunnelDisconnected: confirmTunnelDisconnected
                )
                return profile

            case "slow_down":
                if let next = resp["interval"] as? NSNumber {
                    pollIntervalSec = max(next.uint64Value, pollIntervalSec + 2)
                } else {
                    pollIntervalSec += 2
                }

            case "denied", "access_denied":
                throw AuthCoordinatorError.denied

            case "cancelled":
                throw AuthCoordinatorError.cancelled

            case "expired", "expired_token":
                throw AuthCoordinatorError.expired

            default:
                if browserCancelled {
                    // Give one final poll grace check in case user tapped Done right after approving.
                    let finalResp = try? await bridge.invokeJSONObject(method: "auth.poll_device_login", params: pollParams)
                    if let finalStatus = finalResp?["status"] as? String,
                       finalStatus == "completed" || finalStatus == "authorized" {
                        return try await fetchAndSaveActiveAccount(
                            bridge: bridge,
                            fallbackResponse: finalResp ?? [:],
                            serverURL: normalizedServer,
                            deviceName: deviceName,
                            confirmTunnelDisconnected: confirmTunnelDisconnected
                        )
                    }
                    throw AuthCoordinatorError.cancelled
                }
            }
        }

        throw AuthCoordinatorError.expired
    }

    public func previewInvite(
        serverURL: String,
        code: String,
        bridge: MobileCoreBridge
    ) async throws -> InvitePreviewInfo {
        let cleaned = code.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !cleaned.isEmpty else { throw AuthCoordinatorError.emptyInviteCode }
        return try await bridge.invokeDecoded(
            method: "invite.preview",
            params: [
                "server_url": serverURL.trimmingCharacters(in: .whitespacesAndNewlines),
                "code": cleaned
            ],
            as: InvitePreviewInfo.self
        )
    }

    public func joinInvite(
        serverURL: String,
        inviteCodeOrURL: String,
        deviceName: String,
        bridge: MobileCoreBridge,
        confirmTunnelDisconnected: (@MainActor () async -> Bool)? = nil
    ) async throws -> AccountProfile {
        let trimmed = inviteCodeOrURL.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty else {
            throw AuthCoordinatorError.emptyInviteCode
        }

        let normalizedServer = serverURL.trimmingCharacters(in: .whitespacesAndNewlines)
            .trimmingCharacters(in: CharacterSet(charactersIn: "/"))

        let params: [String: Any] = [
            "server_url": normalizedServer,
            "code": trimmed,
            "device_name": deviceName
        ]

        let resp = try await bridge.invokeJSONObject(method: "invite.redeem", params: params)
        return try await fetchAndSaveActiveAccount(
            bridge: bridge,
            fallbackResponse: resp,
            serverURL: normalizedServer,
            deviceName: deviceName,
            confirmTunnelDisconnected: confirmTunnelDisconnected
        )
    }

    public func leaveInvite(account: AccountProfile, bridge: MobileCoreBridge) async throws {
        var params: [String: Any] = [:]
        if let inviteID = account.inviteID {
            params["invite_id"] = inviteID
        }
        _ = try? await bridge.invokeJSONObject(method: "invite.leave", params: params)
    }

    // MARK: - Keychain Synchronization

    private func fetchAndSaveActiveAccount(
        bridge: MobileCoreBridge,
        fallbackResponse: [String: Any],
        serverURL: String,
        deviceName: String,
        confirmTunnelDisconnected: (@MainActor () async -> Bool)? = nil
    ) async throws -> AccountProfile {
        // Confirm VPN tunnel is disconnected BEFORE activating new credentials in Keychain (P1-06b).
        if let confirmTunnelDisconnected {
            guard await confirmTunnelDisconnected() else {
                throw AuthCoordinatorError.tunnelDisconnectFailed
            }
        }
        // Harvest full dual-identity tokens (user_access_token, agent_token, wg_private_key_b64)
        // from Main App's private sandbox ConfigStore into Shared Keychain, propagating Keychain errors.
        let storageDir = AppGroupConstants.coreStorageDirectory(scope: "main-app")
        if let harvested = try KeychainStore.shared.harvestCoreRuntimeAccountsThrowing(from: storageDir) {
            return harvested
        }
        if let active = try? await bridge.invokeDecoded(method: "auth.get_active_account", as: AccountProfile.self) {
            try KeychainStore.shared.upsertAccount(active, makeActive: true)
            return active
        }
        if let accountObj = fallbackResponse["account"] as? [String: Any],
           let data = try? JSONSerialization.data(withJSONObject: accountObj),
           let decoded = try? JSONDecoder().decode(AccountProfile.self, from: data) {
            try KeychainStore.shared.upsertAccount(decoded, makeActive: true)
            return decoded
        }
        let fallback = AccountProfile(
            label: URL(string: serverURL)?.host ?? "MeshHarbor",
            serverURL: serverURL,
            deviceName: deviceName
        )
        try KeychainStore.shared.upsertAccount(fallback, makeActive: true)
        return fallback
    }
}

public enum AuthCoordinatorError: LocalizedError {
    case invalidServerURL
    case denied
    case expired
    case emptyInviteCode
    case cancelled
    case sessionStartFailed
    case tunnelDisconnectFailed

    public var errorDescription: String? {
        switch self {
        case .invalidServerURL:
            return "Invalid MeshHarbor server URL."
        case .denied:
            return "Device login request was denied."
        case .expired:
            return "Device login code expired. Please try again."
        case .emptyInviteCode:
            return "Please enter a valid invite code or link."
        case .cancelled:
            return "Sign in was cancelled."
        case .sessionStartFailed:
            return "Unable to start Apple authentication session."
        case .tunnelDisconnectFailed:
            return "VPN tunnel did not disconnect in time; credential activation aborted. Disconnect VPN and retry."
        }
    }
}
