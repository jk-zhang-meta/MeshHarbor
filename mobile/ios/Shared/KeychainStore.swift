import CryptoKit
import Darwin
import Foundation
import Security

/// Validation classification for a persisted WireGuard Curve25519 private key.
public enum WireGuardKeyValidation: Equatable, Sendable {
    case valid
    case missingOrBlank
    case malformed(reason: String)
}

/// Non-secret diagnostic describing a malformed non-empty WireGuard private key in Keychain.
/// Malformed keys are NEVER silently clobbered so corrupted state stays observable.
public struct WireGuardKeyIssue: Equatable, Sendable {
    public let accountID: String
    public let accountLabel: String
    public let reason: String

    public init(accountID: String, accountLabel: String, reason: String) {
        self.accountID = accountID
        self.accountLabel = accountLabel
        self.reason = reason
    }
}

/// Explicit fail-closed error surfaced when cross-process WireGuard identity repair
/// cannot acquire its App Group lock or durably commit repaired keys to Shared Keychain.
public enum KeychainRepairError: LocalizedError, Equatable, Sendable {
    case lockContainerUnavailable(reason: String)
    case lockOpenFailed(errno: Int32)
    case lockAcquireFailed(errno: Int32)
    case encodingFailed(reason: String)
    case keychainWriteFailed(status: OSStatus)

    public var nonSecretSummary: String {
        switch self {
        case .lockContainerUnavailable:
            return "wg_repair_lock_container_unavailable"
        case .lockOpenFailed(let code):
            return "wg_repair_lock_open_failed(errno=\(code))"
        case .lockAcquireFailed(let code):
            return "wg_repair_flock_failed(errno=\(code))"
        case .encodingFailed:
            return "wg_repair_encoding_failed"
        case .keychainWriteFailed(let status):
            return "wg_repair_keychain_write_failed(status=\(status))"
        }
    }

    public var errorDescription: String? {
        switch self {
        case .lockContainerUnavailable(let reason):
            return "Shared Keychain WG identity repair lock container unavailable: \(reason)"
        case .lockOpenFailed(let code):
            return "Shared Keychain WG identity repair failed to open cross-process lock (errno \(code))"
        case .lockAcquireFailed(let code):
            return "Shared Keychain WG identity repair failed to acquire POSIX flock (errno \(code))"
        case .encodingFailed(let reason):
            return "Shared Keychain WG identity repair failed to encode repaired accounts: \(reason)"
        case .keychainWriteFailed(let status):
            if let message = SecCopyErrorMessageString(status, nil) as String? {
                return "Shared Keychain WG identity repair failed to commit to Keychain (\(status)): \(message)"
            }
            return "Shared Keychain WG identity repair failed to commit to Keychain (\(status))"
        }
    }
}

/// Shared Keychain store enforcing Codex P0-1 & P1:
/// All sensitive credentials (`user_access_token`, `user_refresh_token`,
/// `agent_token`, `wg_private_key_b64`) live strictly in iOS Keychain under
/// the shared Keychain Access Group — NEVER in App Group files or UserDefaults.
public final class KeychainStore: @unchecked Sendable {
    public static let shared = KeychainStore()

    private let lock = NSLock()
    private let service = AppGroupConstants.keychainService
    private let accountsKey = "accounts.v1"
    private let activeAccountIDKey = "active_account_id.v1"
    private let authSessionNonceKey = "auth_session_nonce.v1"
    private let wgRepairLockFilename = ".keychain-wg-repair.lock"
    private var recordedKeyIssues: [WireGuardKeyIssue] = []
    private var recordedRepairError: KeychainRepairError?

    /// Resolved Keychain access group from embedded entitlements/Info or AppIdentifierPrefix.
    private lazy var resolvedAccessGroup: String? = {
        if let prefix = Bundle.main.infoDictionary?["AppIdentifierPrefix"] as? String,
           !prefix.isEmpty,
           !prefix.contains("$(") {
            return prefix + AppGroupConstants.keychainAccessGroupSuffix
        }
        return nil
    }()

    private init() {}

    // MARK: - WireGuard Key Validation & Generation

    public static func validateWireGuardPrivateKey(_ keyB64: String?) -> WireGuardKeyValidation {
        guard let trimmed = keyB64?.trimmingCharacters(in: .whitespacesAndNewlines),
              !trimmed.isEmpty else {
            return .missingOrBlank
        }
        guard let decoded = Data(base64Encoded: trimmed) else {
            return .malformed(reason: "invalid base64 encoding")
        }
        guard decoded.count == 32 else {
            return .malformed(reason: "expected 32-byte Curve25519 key, got \(decoded.count) bytes")
        }
        if decoded.allSatisfy({ $0 == 0 }) {
            return .malformed(reason: "all-zero Curve25519 key")
        }
        do {
            _ = try Curve25519.KeyAgreement.PrivateKey(rawRepresentation: decoded)
            return .valid
        } catch {
            return .malformed(reason: "invalid Curve25519 private key")
        }
    }

    public static func generateWireGuardPrivateKeyB64() -> String {
        Curve25519.KeyAgreement.PrivateKey().rawRepresentation.base64EncodedString()
    }

    public func wireGuardKeyIssues() -> [WireGuardKeyIssue] {
        lock.lock()
        defer { lock.unlock() }
        return recordedKeyIssues
    }

    public func lastRepairError() -> KeychainRepairError? {
        lock.lock()
        defer { lock.unlock() }
        return recordedRepairError
    }

    // MARK: - Public Multi-Account API

    /// Loads all accounts from Shared Keychain, repairing any missing/blank `wgPrivateKeyB64`
    /// ONCE atomically across app and extension processes.
    /// Fails closed by throwing `KeychainRepairError` if cross-process locking or Keychain commit fails
    /// so an uncommitted newly generated WG identity is NEVER returned or hydrated.
    public func loadAccountsThrowing() throws -> [AccountProfile] {
        lock.lock()
        guard let data = readRawData(account: accountsKey),
              let accounts = try? JSONDecoder().decode([AccountProfile].self, from: data) else {
            recordedKeyIssues = []
            recordedRepairError = nil
            lock.unlock()
            return []
        }

        var needsRepair = false
        var issues: [WireGuardKeyIssue] = []
        for account in accounts {
            switch Self.validateWireGuardPrivateKey(account.wgPrivateKeyB64) {
            case .valid:
                break
            case .missingOrBlank:
                needsRepair = true
            case .malformed(let reason):
                issues.append(WireGuardKeyIssue(
                    accountID: account.id,
                    accountLabel: account.label,
                    reason: reason
                ))
            }
        }
        if !needsRepair {
            recordedKeyIssues = issues
            recordedRepairError = nil
            lock.unlock()
            return accounts
        }
        lock.unlock()

        return try repairMissingWireGuardKeysAcrossProcesses()
    }

    /// Loads committed accounts from Shared Keychain, repairing missing/blank WG keys atomically
    /// across processes. If repair fails closed (lock or Keychain write failure), records
    /// `lastRepairError()` and returns ONLY already-committed records whose WG identity does not
    /// require uncommitted generation (NEVER returning a newly generated uncommitted WG key).
    public func loadAccounts() -> [AccountProfile] {
        do {
            return try loadAccountsThrowing()
        } catch {
            return loadCommittedAccountsOnly()
        }
    }

    private func loadCommittedAccountsOnly() -> [AccountProfile] {
        lock.lock()
        defer { lock.unlock() }
        guard let data = readRawData(account: accountsKey),
              let committed = try? JSONDecoder().decode([AccountProfile].self, from: data) else {
            return []
        }
        return committed.filter {
            Self.validateWireGuardPrivateKey($0.wgPrivateKeyB64) != .missingOrBlank
        }
    }

    public func saveAccounts(_ accounts: [AccountProfile]) throws {
        let (repaired, _, issues) = repairAccountList(accounts, existingAccounts: nil)
        lock.lock()
        defer { lock.unlock() }
        recordedKeyIssues = issues
        let data = try JSONEncoder().encode(repaired)
        try writeRawData(data, account: accountsKey)
        recordedRepairError = nil
    }

    public func activeAccountID() -> String? {
        lock.lock()
        defer { lock.unlock() }
        guard let data = readRawData(account: activeAccountIDKey) else { return nil }
        return String(data: data, encoding: .utf8)
    }

    public func setActiveAccountID(_ id: String?) throws {
        lock.lock()
        defer { lock.unlock() }
        if let id, let data = id.data(using: .utf8) {
            try writeRawData(data, account: activeAccountIDKey)
            let nonce = UUID().uuidString
            guard let nonceData = nonce.data(using: .utf8) else {
                throw KeychainError.osStatus(errSecParam)
            }
            try writeRawData(nonceData, account: authSessionNonceKey)
        } else {
            var firstError: Error?
            do {
                try deleteRawData(account: activeAccountIDKey)
            } catch {
                firstError = error
            }
            do {
                try deleteRawData(account: authSessionNonceKey)
            } catch {
                if firstError == nil { firstError = error }
            }
            if let firstError {
                throw firstError
            }
        }
    }

    /// Persisted cross-process login-session nonce stored in Shared Keychain and rotated on
    /// every login, re-authentication, account switch, and sign-out so same-ID logout + relogin
    /// cannot bypass AppIntents / Share Extension session-epoch guards.
    public func authSessionNonce() -> String? {
        lock.lock()
        defer { lock.unlock() }
        guard let data = readRawData(account: authSessionNonceKey),
              let str = String(data: data, encoding: .utf8)?.trimmingCharacters(in: .whitespacesAndNewlines),
              !str.isEmpty else {
            return nil
        }
        return str
    }

    @discardableResult
    public func rotateAuthSessionNonce() throws -> String {
        lock.lock()
        defer { lock.unlock() }
        let nonce = UUID().uuidString
        guard let data = nonce.data(using: .utf8) else {
            throw KeychainError.osStatus(errSecParam)
        }
        try writeRawData(data, account: authSessionNonceKey)
        return nonce
    }

    /// Returns the active login-session nonce, or initializes one if an active account exists
    /// from an earlier version without a stored nonce.
    public func ensureAuthSessionNonce() -> String? {
        lock.lock()
        defer { lock.unlock() }
        guard readRawData(account: activeAccountIDKey) != nil else {
            return nil
        }
        if let data = readRawData(account: authSessionNonceKey),
           let existing = String(data: data, encoding: .utf8)?.trimmingCharacters(in: .whitespacesAndNewlines),
           !existing.isEmpty {
            return existing
        }
        let nonce = UUID().uuidString
        if let data = nonce.data(using: .utf8),
           (try? writeRawData(data, account: authSessionNonceKey)) != nil {
            return nonce
        }
        return nil
    }

    public func clearAuthSessionNonce() throws {
        lock.lock()
        defer { lock.unlock() }
        try deleteRawData(account: authSessionNonceKey)
    }

    public func loadActiveAccountThrowing() throws -> AccountProfile? {
        let accounts = try loadAccountsThrowing()
        if let activeID = activeAccountID(),
           let matched = accounts.first(where: { $0.id == activeID }) {
            return matched
        }
        return accounts.first
    }

    public func loadActiveAccount() -> AccountProfile? {
        let accounts = loadAccounts()
        if let activeID = activeAccountID(),
           let matched = accounts.first(where: { $0.id == activeID }) {
            return matched
        }
        return accounts.first
    }

    public func upsertAccount(_ profile: AccountProfile, makeActive: Bool = true) throws {
        var accounts = try loadAccountsThrowing()
        var candidate = profile
        if let idx = accounts.firstIndex(where: { $0.id == profile.id }) {
            // Preserve an existing valid WG identity if the incoming update left it blank.
            if Self.validateWireGuardPrivateKey(candidate.wgPrivateKeyB64) == .missingOrBlank,
               Self.validateWireGuardPrivateKey(accounts[idx].wgPrivateKeyB64) == .valid {
                candidate.wgPrivateKeyB64 = accounts[idx].wgPrivateKeyB64
            }
            accounts[idx] = candidate
        } else {
            accounts.append(candidate)
        }
        try saveAccounts(accounts)
        if makeActive {
            try setActiveAccountID(profile.id)
        }
    }

    /// Removes a specific account from Keychain. If it was active, switches to the
    /// next remaining account or clears the active pointer.
    public func removeAccount(id: String) throws -> AccountProfile? {
        var accounts = try loadAccountsThrowing()
        accounts.removeAll { $0.id == id }
        try saveAccounts(accounts)
        let currentActive = activeAccountID()
        if currentActive == id {
            let next = accounts.first
            try setActiveAccountID(next?.id)
            return next
        }
        return accounts.first { $0.id == currentActive }
    }

    /// Atomically wipes ALL MeshHarbor credentials from Keychain on full logout.
    /// Propagates any non-`errSecItemNotFound` Keychain deletion failure fail-closed (P1-17a/P1-19b).
    public func wipeAllCredentials() throws {
        lock.lock()
        defer { lock.unlock() }
        recordedKeyIssues = []
        recordedRepairError = nil
        var firstError: Error?
        for key in [accountsKey, activeAccountIDKey, authSessionNonceKey] {
            do {
                try deleteRawData(account: key)
            } catch {
                if firstError == nil { firstError = error }
            }
        }
        if let firstError {
            throw firstError
        }
    }

    // MARK: - Ephemeral Sandbox Bridge to Rust `ConfigStore`

    private struct CorePersistedConfig: Codable {
        var version: UInt32
        var activeAccountID: String?
        var accounts: [AccountProfile]
        var vpn: VpnStartConfig

        enum CodingKeys: String, CodingKey {
            case version
            case activeAccountID = "active_account_id"
            case accounts
            case vpn
        }
    }

    /// Hydrates `storageDir/mobile_accounts.json` strictly inside the calling process's
    /// private sandbox (0600, encrypted at rest) ONLY from committed Shared Keychain records.
    /// Propagates `KeychainRepairError` (and scrubs stale sandbox config) if WG key repair
    /// cannot acquire its cross-process lock or persist to Keychain.
    public func hydrateCommittedCoreRuntimeConfig(in storageDir: URL, vpnConfig: VpnStartConfig) throws {
        let accounts = try loadAccountsThrowing()
        let activeID = activeAccountID().flatMap { id in
            accounts.contains(where: { $0.id == id }) ? id : nil
        } ?? accounts.first?.id
        try writeSandboxRuntimeConfig(accounts: accounts, activeID: activeID, vpnConfig: vpnConfig, in: storageDir)
    }

    /// Backward-compatible non-throwing wrapper for secondary extensions.
    /// Fails closed on WG repair failure: NEVER hydrates uncommitted generated WG keys or
    /// accounts with missing/blank keys; hydrates ONLY already-committed Keychain records.
    public func hydrateCoreRuntimeConfig(in storageDir: URL, vpnConfig: VpnStartConfig) {
        do {
            try hydrateCommittedCoreRuntimeConfig(in: storageDir, vpnConfig: vpnConfig)
        } catch is KeychainRepairError {
            let committed = loadCommittedAccountsOnly()
            let activeID = activeAccountID().flatMap { id in
                committed.contains(where: { $0.id == id }) ? id : nil
            } ?? committed.first?.id
            if committed.isEmpty {
                scrubCoreRuntimeConfig(in: storageDir)
            } else {
                try? writeSandboxRuntimeConfig(
                    accounts: committed,
                    activeID: activeID,
                    vpnConfig: vpnConfig,
                    in: storageDir
                )
            }
        } catch {
            // Non-fatal filesystem failure; scrub partial config so core does not read stale state.
            scrubCoreRuntimeConfig(in: storageDir)
        }
    }

    private func writeSandboxRuntimeConfig(
        accounts: [AccountProfile],
        activeID: String?,
        vpnConfig: VpnStartConfig,
        in storageDir: URL
    ) throws {
        let cfg = CorePersistedConfig(
            version: 1,
            activeAccountID: activeID,
            accounts: accounts,
            vpn: vpnConfig
        )
        try FileManager.default.createDirectory(at: storageDir, withIntermediateDirectories: true)
        let data = try JSONEncoder().encode(cfg)
        let path = storageDir.appendingPathComponent("mobile_accounts.json")
        try data.write(to: path, options: [.atomic, .completeFileProtectionUntilFirstUserAuthentication])
        try? FileManager.default.setAttributes([.posixPermissions: 0o600], ofItemAtPath: path.path)
    }

    /// Harvests newly enrolled/redeemed dual-identity profiles from Main App's private
    /// `mobile_accounts.json` into Shared Keychain, propagating Keychain write & nonce errors.
    @discardableResult
    public func harvestCoreRuntimeAccountsThrowing(from storageDir: URL) throws -> AccountProfile? {
        let path = storageDir.appendingPathComponent("mobile_accounts.json")
        guard let data = try? Data(contentsOf: path),
              let cfg = try? JSONDecoder().decode(CorePersistedConfig.self, from: data) else {
            return nil
        }
        guard !cfg.accounts.isEmpty else {
            return nil
        }
        let existing = loadCommittedAccountsOnly()
        let (repaired, _, issues) = repairAccountList(cfg.accounts, existingAccounts: existing)
        lock.lock()
        recordedKeyIssues = issues
        do {
            let encoded = try JSONEncoder().encode(repaired)
            try writeRawData(encoded, account: accountsKey)
            recordedRepairError = nil
            lock.unlock()
        } catch let kcErr as KeychainError {
            if case .osStatus(let code) = kcErr {
                recordedRepairError = .keychainWriteFailed(status: code)
            }
            lock.unlock()
            throw kcErr
        } catch {
            recordedRepairError = .encodingFailed(reason: error.localizedDescription)
            lock.unlock()
            throw error
        }
        try setActiveAccountID(cfg.activeAccountID ?? repaired.first?.id)
        return try loadActiveAccountThrowing()
    }

    /// Harvests newly enrolled/redeemed dual-identity profiles from Main App's private
    /// `mobile_accounts.json` into Shared Keychain so all extensions immediately share them.
    @discardableResult
    public func harvestCoreRuntimeAccounts(from storageDir: URL) -> AccountProfile? {
        if let harvested = try? harvestCoreRuntimeAccountsThrowing(from: storageDir) {
            return harvested
        }
        return loadActiveAccount()
    }

    /// Reads the non-secret `VpnStartConfig` (including `compiled_profile_json`) persisted by
    /// `mobile-core` inside `storageDir/mobile_accounts.json` after subscription compilation.
    /// Propagates filesystem read or JSON decode errors fail-closed (NEVER silently returning `nil`).
    public func readCoreRuntimeVpnConfigThrowing(from storageDir: URL) throws -> VpnStartConfig {
        let path = storageDir.appendingPathComponent("mobile_accounts.json")
        let data = try Data(contentsOf: path)
        let cfg = try JSONDecoder().decode(CorePersistedConfig.self, from: data)
        return cfg.vpn
    }

    /// Reads the non-secret `VpnStartConfig` (including `compiled_profile_json`) persisted by
    /// `mobile-core` inside `storageDir/mobile_accounts.json` after subscription compilation.
    public func readCoreRuntimeVpnConfig(from storageDir: URL) -> VpnStartConfig? {
        try? readCoreRuntimeVpnConfigThrowing(from: storageDir)
    }

    /// Deletes transient sandbox `mobile_accounts.json` after load or upon logout.
    public func scrubCoreRuntimeConfig(in storageDir: URL) {
        let path = storageDir.appendingPathComponent("mobile_accounts.json")
        if FileManager.default.fileExists(atPath: path.path) {
            try? FileManager.default.removeItem(at: path)
        }
    }

    /// Health diagnostic for Settings -> Diagnostics.
    public func healthStatus() -> String {
        lock.lock()
        defer { lock.unlock() }
        let probeKey = "health_probe.v1"
        let payload = Data([0x4D, 0x48])
        do {
            try writeRawData(payload, account: probeKey)
            let ok = readRawData(account: probeKey) == payload
            try deleteRawData(account: probeKey)
            if !ok {
                return "read_mismatch"
            }
            if let repairError = recordedRepairError {
                return "degraded (\(repairError.nonSecretSummary))"
            }
            if !recordedKeyIssues.isEmpty {
                return "ok (malformed_wg_key: \(recordedKeyIssues.count))"
            }
            return "ok"
        } catch {
            return "error: \(error.localizedDescription)"
        }
    }

    // MARK: - Cross-Process WireGuard Identity Repair

    private func repairAccountList(
        _ accounts: [AccountProfile],
        existingAccounts: [AccountProfile]?
    ) -> (accounts: [AccountProfile], didRepair: Bool, issues: [WireGuardKeyIssue]) {
        let existingByID = Dictionary(
            uniqueKeysWithValues: (existingAccounts ?? []).map { ($0.id, $0) }
        )
        var updated = accounts
        var didRepair = false
        var issues: [WireGuardKeyIssue] = []

        for idx in updated.indices {
            switch Self.validateWireGuardPrivateKey(updated[idx].wgPrivateKeyB64) {
            case .valid:
                break
            case .missingOrBlank:
                if let prior = existingByID[updated[idx].id],
                   Self.validateWireGuardPrivateKey(prior.wgPrivateKeyB64) == .valid {
                    updated[idx].wgPrivateKeyB64 = prior.wgPrivateKeyB64
                } else {
                    updated[idx].wgPrivateKeyB64 = Self.generateWireGuardPrivateKeyB64()
                }
                didRepair = true
            case .malformed(let reason):
                // Preserve malformed non-empty key untouched so callers can inspect/recover explicitly.
                issues.append(WireGuardKeyIssue(
                    accountID: updated[idx].id,
                    accountLabel: updated[idx].label,
                    reason: reason
                ))
            }
        }
        return (updated, didRepair, issues)
    }

    /// Coordinates one-time missing WG private key repair across Main App and Extensions using
    /// a non-secret POSIX `flock` lock file inside the App Group container plus double-checked Keychain read.
    /// Fails closed on ANY lock or Keychain persistence error so uncommitted WG keys are NEVER returned.
    private func repairMissingWireGuardKeysAcrossProcesses() throws -> [AccountProfile] {
        do {
            return try withCrossProcessRepairLock {
                lock.lock()
                defer { lock.unlock() }
                guard let data = readRawData(account: accountsKey),
                      let current = try? JSONDecoder().decode([AccountProfile].self, from: data) else {
                    recordedKeyIssues = []
                    recordedRepairError = nil
                    return []
                }
                let (repaired, didRepair, issues) = repairAccountList(current, existingAccounts: nil)
                recordedKeyIssues = issues
                if didRepair {
                    let encoded: Data
                    do {
                        encoded = try JSONEncoder().encode(repaired)
                    } catch {
                        throw KeychainRepairError.encodingFailed(reason: error.localizedDescription)
                    }
                    do {
                        try writeRawData(encoded, account: accountsKey)
                    } catch let kcErr as KeychainError {
                        if case .osStatus(let code) = kcErr {
                            throw KeychainRepairError.keychainWriteFailed(status: code)
                        }
                        throw KeychainRepairError.encodingFailed(reason: kcErr.localizedDescription)
                    }
                }
                recordedRepairError = nil
                return repaired
            }
        } catch let repairErr as KeychainRepairError {
            lock.lock()
            recordedRepairError = repairErr
            lock.unlock()
            throw repairErr
        } catch {
            let wrapped = KeychainRepairError.encodingFailed(reason: error.localizedDescription)
            lock.lock()
            recordedRepairError = wrapped
            lock.unlock()
            throw wrapped
        }
    }

    private func withCrossProcessRepairLock<T>(_ body: () throws -> T) throws -> T {
        // Resolve the real shared App Group container directly (NEVER fall back to a
        // process-private temporary/Application Support directory, which would let the
        // Main App and Extension acquire independent locks and diverge on WG identity).
        guard let container = FileManager.default.containerURL(
            forSecurityApplicationGroupIdentifier: AppGroupConstants.appGroupID
        ) else {
            throw KeychainRepairError.lockContainerUnavailable(
                reason: "Shared App Group container '\(AppGroupConstants.appGroupID)' is unavailable"
            )
        }
        do {
            try FileManager.default.createDirectory(at: container, withIntermediateDirectories: true)
        } catch {
            throw KeychainRepairError.lockContainerUnavailable(reason: error.localizedDescription)
        }
        let lockURL = container.appendingPathComponent(wgRepairLockFilename)
        let fd = lockURL.path.withCString { pathCStr in
            Darwin.open(pathCStr, O_CREAT | O_RDWR, mode_t(S_IRUSR | S_IWUSR))
        }
        guard fd >= 0 else {
            throw KeychainRepairError.lockOpenFailed(errno: Darwin.errno)
        }
        defer {
            Darwin.close(fd)
        }

        var lockResult: Int32 = -1
        for _ in 0..<8 {
            lockResult = mh_posix_flock(fd, LOCK_EX)
            if lockResult == 0 || Darwin.errno != EINTR {
                break
            }
        }
        guard lockResult == 0 else {
            throw KeychainRepairError.lockAcquireFailed(errno: Darwin.errno)
        }
        defer {
            _ = mh_posix_flock(fd, LOCK_UN)
        }
        return try body()
    }

    // MARK: - Low-Level Security.framework Queries

    private func baseQuery(account: String, includeAccessGroup: Bool) -> [String: Any] {
        var query: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: service,
            kSecAttrAccount as String: account,
            kSecAttrAccessible as String: kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly
        ]
        if includeAccessGroup, let group = resolvedAccessGroup {
            query[kSecAttrAccessGroup as String] = group
        }
        return query
    }

    private func readRawData(account: String) -> Data? {
        if let data = readQuery(account: account, includeAccessGroup: true) {
            return data
        }
        #if targetEnvironment(simulator)
        return readQuery(account: account, includeAccessGroup: false)
        #else
        if resolvedAccessGroup == nil {
            return readQuery(account: account, includeAccessGroup: false)
        }
        return nil
        #endif
    }

    private func readQuery(account: String, includeAccessGroup: Bool) -> Data? {
        var query = baseQuery(account: account, includeAccessGroup: includeAccessGroup)
        query[kSecReturnData as String] = true
        query[kSecMatchLimit as String] = kSecMatchLimitOne
        var result: AnyObject?
        let status = SecItemCopyMatching(query as CFDictionary, &result)
        guard status == errSecSuccess else { return nil }
        return result as? Data
    }

    private func writeRawData(_ data: Data, account: String) throws {
        let status = upsertQuery(data, account: account, includeAccessGroup: true)
        if status == errSecSuccess { return }

        #if targetEnvironment(simulator)
        if status == errSecMissingEntitlement {
            let fallback = upsertQuery(data, account: account, includeAccessGroup: false)
            if fallback == errSecSuccess { return }
            throw KeychainError.osStatus(fallback)
        }
        #endif
        throw KeychainError.osStatus(status)
    }

    private func upsertQuery(_ data: Data, account: String, includeAccessGroup: Bool) -> OSStatus {
        let query = baseQuery(account: account, includeAccessGroup: includeAccessGroup)
        let update: [String: Any] = [
            kSecValueData as String: data,
            kSecAttrAccessible as String: kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly
        ]
        let updateStatus = SecItemUpdate(query as CFDictionary, update as CFDictionary)
        if updateStatus == errSecSuccess {
            return errSecSuccess
        }
        if updateStatus == errSecItemNotFound {
            var addQuery = query
            addQuery[kSecValueData as String] = data
            return SecItemAdd(addQuery as CFDictionary, nil)
        }
        return updateStatus
    }

    private func deleteRawData(account: String) throws {
        var firstFailure: OSStatus?
        let q1 = baseQuery(account: account, includeAccessGroup: true)
        let status1 = SecItemDelete(q1 as CFDictionary)
        if status1 != errSecSuccess && status1 != errSecItemNotFound {
            #if targetEnvironment(simulator)
            if status1 != errSecMissingEntitlement {
                firstFailure = status1
            }
            #else
            firstFailure = status1
            #endif
        }
        if resolvedAccessGroup != nil {
            let q2 = baseQuery(account: account, includeAccessGroup: false)
            let status2 = SecItemDelete(q2 as CFDictionary)
            if status2 != errSecSuccess && status2 != errSecItemNotFound {
                if firstFailure == nil {
                    firstFailure = status2
                }
            }
        }
        if let firstFailure {
            throw KeychainError.osStatus(firstFailure)
        }
    }
}

public enum KeychainError: LocalizedError {
    case osStatus(OSStatus)

    public var errorDescription: String? {
        switch self {
        case .osStatus(let code):
            if let message = SecCopyErrorMessageString(code, nil) as String? {
                return "Keychain error (\(code)): \(message)"
            }
            return "Keychain error (\(code))"
        }
    }
}
