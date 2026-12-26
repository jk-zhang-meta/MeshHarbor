import Darwin
import Foundation

/// Safe, thread-safe Swift bridge over the frozen C-ABI in
/// `crates/mobile-core/include/meshharbor_mobile.h`.
///
/// Memory safety contract:
/// - A retained `CallbackBox` is passed as `user_data` to `mh_mobile_create` and all
///   callback setters.
/// - `shutdown()` / `deinit` calls `mh_mobile_destroy(handle)` BEFORE releasing the
///   retained `CallbackBox`, eliminating any possible callback use-after-free during teardown.
/// - All `mh_mobile_invoke_json` returned `char *` pointers are immediately copied to Swift
///   `String` and released via `mh_mobile_free_string`.
public final class MobileCoreBridge: @unchecked Sendable {
    public typealias ProtectFdHandler = @Sendable (Int32) -> Bool
    public typealias EventHandler = @Sendable (String) -> Void
    public typealias TunWriteHandler = @Sendable (Data, UInt8) -> Void
    public typealias SshDataHandler = @Sendable (String, Data) -> Void
    public typealias VideoFrameHandler = @Sendable (Data, UInt64, Bool) -> Void
    public typealias RemoteInputHandler = @Sendable (String) -> Void

    private final class CallbackBox: @unchecked Sendable {
        let lock = NSLock()
        var protectFd: ProtectFdHandler?
        var onEvent: EventHandler?
        var onTunWrite: TunWriteHandler?
        var onSshData: SshDataHandler?
        var onVideoFrame: VideoFrameHandler?
        var onRemoteInput: RemoteInputHandler?
        /// Optional raw UTF-8 byte ceiling for `clipboard_synced` events checked BEFORE
        /// copying `cStr` into a Swift `String` (protects `MeshHarborTunnel` Jetsam budget).
        var maxClipboardEventWireBytes: Int?
        /// Hard raw UTF-8 byte cap for any event copied in `ios_extension` mode.
        var maxExtensionEventWireBytes: Int?
    }

    private let lifecycleCondition = NSCondition()
    private var handle: OpaquePointer?
    private var retainedBoxPtr: UnsafeMutableRawPointer?
    private var shuttingDown = false
    private var inFlightCalls = 0
    private let box = CallbackBox()
    private let invokeQueue = DispatchQueue(
        label: "fans.itachi.meshharbor.mobilecore.rpc",
        qos: .userInitiated,
        attributes: .concurrent
    )
    /// Dedicated serial queue strictly ordering `rc.start_viewer` and `rc.stop_viewer`
    /// so start and stop RPCs can NEVER overlap or reorder on the concurrent RPC queue.
    private let viewerControlQueue = DispatchQueue(
        label: "fans.itachi.meshharbor.mobilecore.viewer-control",
        qos: .userInitiated
    )

    /// Acquires an in-flight native-handle lifetime guard so `shutdown()` cannot destroy the
    /// native handle while any FFI invocation is executing.
    private func withNativeHandle<T>(_ body: (OpaquePointer, UnsafeMutableRawPointer) throws -> T) throws -> T {
        lifecycleCondition.lock()
        guard !shuttingDown, let h = handle, let boxPtr = retainedBoxPtr else {
            lifecycleCondition.unlock()
            throw MobileCoreError.handleClosed
        }
        inFlightCalls += 1
        lifecycleCondition.unlock()

        defer {
            lifecycleCondition.lock()
            inFlightCalls -= 1
            if inFlightCalls == 0 {
                lifecycleCondition.broadcast()
            }
            lifecycleCondition.unlock()
        }
        return try body(h, boxPtr)
    }

    private func withNativeHandleOrDefault<T>(_ fallback: T, _ body: (OpaquePointer, UnsafeMutableRawPointer) -> T) -> T {
        lifecycleCondition.lock()
        guard !shuttingDown, let h = handle, let boxPtr = retainedBoxPtr else {
            lifecycleCondition.unlock()
            return fallback
        }
        inFlightCalls += 1
        lifecycleCondition.unlock()

        defer {
            lifecycleCondition.lock()
            inFlightCalls -= 1
            if inFlightCalls == 0 {
                lifecycleCondition.broadcast()
            }
            lifecycleCondition.unlock()
        }
        return body(h, boxPtr)
    }

    public init(
        storageDir: URL,
        memoryProfile: MemoryProfile,
        maxClipboardEventWireBytes: Int? = nil,
        protectFd: ProtectFdHandler? = nil,
        onEvent: EventHandler? = nil
    ) throws {
        try FileManager.default.createDirectory(at: storageDir, withIntermediateDirectories: true)
        box.protectFd = protectFd
        box.onEvent = onEvent
        if let explicitCap = maxClipboardEventWireBytes {
            box.maxClipboardEventWireBytes = explicitCap
        } else if memoryProfile == .iosExtension {
            box.maxClipboardEventWireBytes = AppGroupConstants.tunnelClipboardEventWireLimit
        }
        if memoryProfile == .iosExtension {
            box.maxExtensionEventWireBytes = 8 * 1024 * 1024
        }

        let boxPtr = Unmanaged.passRetained(box).toOpaque()
        let createdHandle = storageDir.path.withCString { dirCStr in
            "ios".withCString { osCStr in
                memoryProfile.rawValue.withCString { profileCStr in
                    mh_mobile_create(
                        dirCStr,
                        osCStr,
                        profileCStr,
                        protectFd != nil ? Self.cProtectFdCallback : nil,
                        Self.cEventCallback,
                        boxPtr
                    )
                }
            }
        }

        guard let createdHandle else {
            Unmanaged<CallbackBox>.fromOpaque(boxPtr).release()
            throw MobileCoreError.initializationFailed
        }

        self.handle = createdHandle
        self.retainedBoxPtr = boxPtr
    }

    deinit {
        shutdown()
    }

    public func shutdown() {
        lifecycleCondition.lock()
        if shuttingDown {
            lifecycleCondition.unlock()
            return
        }
        shuttingDown = true
        while inFlightCalls > 0 {
            lifecycleCondition.wait()
        }
        let currentHandle = handle
        let currentBoxPtr = retainedBoxPtr
        handle = nil
        retainedBoxPtr = nil
        lifecycleCondition.unlock()

        box.lock.lock()
        box.protectFd = nil
        box.onEvent = nil
        box.onTunWrite = nil
        box.onSshData = nil
        box.onVideoFrame = nil
        box.onRemoteInput = nil
        box.lock.unlock()

        if let currentHandle {
            mh_mobile_destroy(currentHandle)
        }
        if let currentBoxPtr {
            Unmanaged<CallbackBox>.fromOpaque(currentBoxPtr).release()
        }
    }

    public func setEventHandler(_ handler: EventHandler?) {
        box.lock.lock()
        box.onEvent = handler
        box.lock.unlock()
    }

    public func setProtectFdHandler(_ handler: ProtectFdHandler?) {
        box.lock.lock()
        box.protectFd = handler
        box.lock.unlock()
    }

    // MARK: - Generic JSON-RPC Bridge

    public func invokeSync(method: String, paramsJSON: String = "{}") throws -> String {
        try withNativeHandle { h, _ in
            let rawPtr: UnsafeMutablePointer<CChar>? = method.withCString { methodCStr in
                paramsJSON.withCString { paramsCStr in
                    mh_mobile_invoke_json(h, methodCStr, paramsCStr)
                }
            }
            guard let rawPtr else {
                throw MobileCoreError.nullResponse(method: method)
            }
            defer { mh_mobile_free_string(rawPtr) }
            return String(cString: rawPtr)
        }
    }

    public func invokeSync<P: Encodable>(method: String, params: P) throws -> String {
        let data = try JSONEncoder().encode(params)
        let json = String(data: data, encoding: .utf8) ?? "{}"
        return try invokeSync(method: method, paramsJSON: json)
    }

    public func invoke(method: String, paramsJSON: String = "{}") async throws -> String {
        let targetQueue = (method == "rc.start_viewer" || method == "rc.stop_viewer")
            ? viewerControlQueue
            : invokeQueue
        return try await withCheckedThrowingContinuation { continuation in
            targetQueue.async { [weak self] in
                guard let self else {
                    continuation.resume(throwing: MobileCoreError.handleClosed)
                    return
                }
                do {
                    let result = try self.invokeSync(method: method, paramsJSON: paramsJSON)
                    continuation.resume(returning: result)
                } catch {
                    continuation.resume(throwing: error)
                }
            }
        }
    }

    /// Executes a synchronous viewer lifecycle operation strictly on the dedicated serial
    /// `viewerControlQueue` so `rc.start_viewer`, `rc.stop_viewer`, and video-callback wiring
    /// can NEVER overlap or reorder across viewer sessions.
    public func runOnViewerControlQueue<T: Sendable>(
        _ operation: @escaping @Sendable (MobileCoreBridge) throws -> T
    ) async throws -> T {
        try await withCheckedThrowingContinuation { continuation in
            viewerControlQueue.async { [weak self] in
                guard let self else {
                    continuation.resume(throwing: MobileCoreError.handleClosed)
                    return
                }
                do {
                    let value = try operation(self)
                    continuation.resume(returning: value)
                } catch {
                    continuation.resume(throwing: error)
                }
            }
        }
    }

    /// Enqueues a fire-and-forget viewer teardown operation onto the serial `viewerControlQueue`.
    public func enqueueOnViewerControlQueue(
        _ operation: @escaping @Sendable (MobileCoreBridge) -> Void
    ) {
        viewerControlQueue.async { [weak self] in
            guard let self else { return }
            operation(self)
        }
    }

    public func invoke<P: Encodable>(method: String, params: P) async throws -> String {
        let data = try JSONEncoder().encode(params)
        let json = String(data: data, encoding: .utf8) ?? "{}"
        return try await invoke(method: method, paramsJSON: json)
    }

    public func invokeJSONObject(method: String, params: [String: Any] = [:]) async throws -> [String: Any] {
        let paramsData = try JSONSerialization.data(withJSONObject: params, options: [])
        let paramsJSON = String(data: paramsData, encoding: .utf8) ?? "{}"
        let raw = try await invoke(method: method, paramsJSON: paramsJSON)
        guard let data = raw.data(using: .utf8),
              let parsed = try JSONSerialization.jsonObject(with: data) as? [String: Any] else {
            throw MobileCoreError.invalidJSON(raw)
        }
        if let ok = parsed["ok"] as? Bool, !ok {
            let errMsg = Self.extractErrorMessage(from: parsed["error"]) ?? "RPC \(method) failed"
            throw MobileCoreError.rpcFailed(method: method, message: errMsg)
        }
        if let errMsg = Self.extractErrorMessage(from: parsed["error"]), !errMsg.isEmpty {
            throw MobileCoreError.rpcFailed(method: method, message: errMsg)
        }
        if let inner = parsed["result"] as? [String: Any] {
            return inner
        }
        if let inner = parsed["data"] as? [String: Any] {
            return inner
        }
        return parsed
    }

    public func invokeDecoded<T: Decodable>(
        method: String,
        params: [String: Any] = [:],
        as type: T.Type
    ) async throws -> T {
        let paramsData = try JSONSerialization.data(withJSONObject: params, options: [])
        let paramsJSON = String(data: paramsData, encoding: .utf8) ?? "{}"
        let raw = try await invoke(method: method, paramsJSON: paramsJSON)
        return try Self.decodeEnvelopeOrDirect(raw, method: method, as: type)
    }

    /// Decodes a JSON-RPC response that may be either a bare JSON array or wrapped inside
    /// `{"ok": true, "result"|"data": [...]}` or `{"<collectionKey>": [...]}`.
    public func invokeDecodedList<T: Decodable>(
        method: String,
        params: [String: Any] = [:],
        collectionKeys: [String] = ["items", "devices", "agents", "services", "exit_nodes", "nodes", "gpus", "groups", "policy_groups", "accounts"],
        as elementType: T.Type
    ) async throws -> [T] {
        let paramsData = try JSONSerialization.data(withJSONObject: params, options: [])
        let paramsJSON = String(data: paramsData, encoding: .utf8) ?? "{}"
        let raw = try await invoke(method: method, paramsJSON: paramsJSON)
        guard let data = raw.data(using: .utf8) else {
            throw MobileCoreError.invalidJSON(raw)
        }

        let decoder = JSONDecoder()
        if let direct = try? decoder.decode([T].self, from: data) {
            return direct
        }

        guard let root = try JSONSerialization.jsonObject(with: data) as? [String: Any] else {
            throw MobileCoreError.invalidJSON(raw)
        }
        if let ok = root["ok"] as? Bool, !ok {
            let errMsg = Self.extractErrorMessage(from: root["error"]) ?? "RPC error"
            throw MobileCoreError.rpcFailed(method: method, message: errMsg)
        }
        if let errMsg = Self.extractErrorMessage(from: root["error"]), !errMsg.isEmpty {
            throw MobileCoreError.rpcFailed(method: method, message: errMsg)
        }

        let unwrapped: Any = root["result"] ?? root["data"] ?? root
        if let arr = unwrapped as? [Any] {
            let arrData = try JSONSerialization.data(withJSONObject: arr)
            return try decoder.decode([T].self, from: arrData)
        }
        if let obj = unwrapped as? [String: Any] {
            for key in collectionKeys {
                if let arr = obj[key] as? [Any] {
                    let arrData = try JSONSerialization.data(withJSONObject: arr)
                    return try decoder.decode([T].self, from: arrData)
                }
            }
        }
        return []
    }

    public static func decodeEnvelopeOrDirect<T: Decodable>(
        _ raw: String,
        method: String,
        as type: T.Type
    ) throws -> T {
        guard let data = raw.data(using: .utf8) else {
            throw MobileCoreError.invalidJSON(raw)
        }
        let decoder = JSONDecoder()
        if let envelope = try? decoder.decode(RpcEnvelope<T>.self, from: data) {
            if let ok = envelope.ok, !ok {
                throw MobileCoreError.rpcFailed(method: method, message: envelope.error?.displayMessage ?? "RPC error")
            }
            if let err = envelope.error?.displayMessage, !err.isEmpty {
                throw MobileCoreError.rpcFailed(method: method, message: err)
            }
            if let payload = envelope.result ?? envelope.data {
                return payload
            }
        }
        if let errOnly = try? decoder.decode(RpcErrorEnvelope.self, from: data),
           errOnly.ok == false || !(errOnly.error?.displayMessage ?? "").isEmpty {
            throw MobileCoreError.rpcFailed(method: method, message: errOnly.error?.displayMessage ?? "RPC error")
        }
        return try decoder.decode(T.self, from: data)
    }

    private static func extractErrorMessage(from rawError: Any?) -> String? {
        if let s = rawError as? String {
            return s
        }
        if let obj = rawError as? [String: Any] {
            if let msg = obj["message"] as? String, !msg.isEmpty {
                return msg
            }
            if let code = obj["code"] as? String, !code.isEmpty {
                return code
            }
        }
        return nil
    }

    // MARK: - VPN & NEPacketTunnelFlow Bridge

    public func setTunWriteHandler(_ handler: TunWriteHandler?) {
        withNativeHandleOrDefault(()) { h, boxPtr in
            box.lock.lock()
            box.onTunWrite = handler
            box.lock.unlock()
            mh_mobile_vpn_set_write_callback(h, handler != nil ? Self.cTunWriteCallback : nil, boxPtr)
        }
    }

    @discardableResult
    public func startVpn(tunFd: Int32 = -1, mtu: UInt16 = AppGroupConstants.defaultMTU, config: VpnStartConfig) throws -> Int32 {
        let data = try JSONEncoder().encode(config)
        let json = String(data: data, encoding: .utf8) ?? "{}"
        return try withNativeHandle { h, _ in
            let rc = json.withCString { cStr in
                mh_mobile_vpn_start_fd(h, tunFd, mtu, cStr)
            }
            if rc != 0 {
                throw MobileCoreError.nativeError(operation: "mh_mobile_vpn_start_fd", code: rc)
            }
            return rc
        }
    }

    @discardableResult
    public func stopVpn() -> Int32 {
        withNativeHandleOrDefault(-1) { h, _ in
            mh_mobile_vpn_stop(h)
        }
    }

    @discardableResult
    public func rebindNetwork(lowPower: Bool) -> Int32 {
        withNativeHandleOrDefault(-1) { h, _ in
            mh_mobile_vpn_rebind_network(h, lowPower)
        }
    }

    @discardableResult
    public func pushTunnelPacket(_ packet: Data) -> Int32 {
        withNativeHandleOrDefault(-1) { h, _ in
            packet.withUnsafeBytes { rawBuf in
                guard let base = rawBuf.baseAddress?.assumingMemoryBound(to: UInt8.self),
                      rawBuf.count > 0 else {
                    return 0
                }
                return mh_mobile_vpn_push_packet(h, base, rawBuf.count)
            }
        }
    }

    // MARK: - Built-In SSH Bridge

    public func setSshDataHandler(_ handler: SshDataHandler?) {
        withNativeHandleOrDefault(()) { h, boxPtr in
            box.lock.lock()
            box.onSshData = handler
            box.lock.unlock()
            mh_mobile_ssh_set_callback(h, handler != nil ? Self.cSshDataCallback : nil, boxPtr)
        }
    }

    @discardableResult
    public func sshWrite(sessionID: String, data: Data) -> Int32 {
        withNativeHandleOrDefault(-1) { h, _ in
            sessionID.withCString { idCStr in
                data.withUnsafeBytes { rawBuf in
                    guard let base = rawBuf.baseAddress?.assumingMemoryBound(to: UInt8.self),
                          rawBuf.count > 0 else {
                        return 0
                    }
                    return mh_mobile_ssh_write(h, idCStr, base, rawBuf.count)
                }
            }
        }
    }

    @discardableResult
    public func sshResize(sessionID: String, cols: UInt16, rows: UInt16) -> Int32 {
        withNativeHandleOrDefault(-1) { h, _ in
            sessionID.withCString { idCStr in
                mh_mobile_ssh_resize(h, idCStr, cols, rows)
            }
        }
    }

    @discardableResult
    public func sshClose(sessionID: String) -> Int32 {
        withNativeHandleOrDefault(-1) { h, _ in
            sessionID.withCString { idCStr in
                mh_mobile_ssh_close(h, idCStr)
            }
        }
    }

    // MARK: - Remote Control Viewer & Read-Only Broadcast Host Bridge (`rc-webrtc`)

    public func setViewerVideoHandler(_ handler: VideoFrameHandler?) {
        withNativeHandleOrDefault(()) { h, boxPtr in
            box.lock.lock()
            box.onVideoFrame = handler
            box.lock.unlock()
            mh_mobile_rc_set_viewer_callback(h, handler != nil ? Self.cVideoFrameCallback : nil, boxPtr)
        }
    }

    public func setHostInputHandler(_ handler: RemoteInputHandler?) {
        withNativeHandleOrDefault(()) { h, boxPtr in
            // Hard iOS safety invariant (K-08): remote input injection (`host_input`) MUST ALWAYS
            // remain disabled (`false` / `nil`) on iOS.
            #if os(iOS)
            _ = handler
            box.lock.lock()
            box.onRemoteInput = nil
            box.lock.unlock()
            mh_mobile_rc_set_host_input_callback(h, nil, boxPtr)
            #else
            box.lock.lock()
            box.onRemoteInput = handler
            box.lock.unlock()
            mh_mobile_rc_set_host_input_callback(h, handler != nil ? Self.cRemoteInputCallback : nil, boxPtr)
            #endif
        }
    }

    @discardableResult
    public func pushHostH264Frame(annexB: Data, ptsUs: UInt64, isKeyframe: Bool) -> Int32 {
        withNativeHandleOrDefault(-1) { h, _ in
            annexB.withUnsafeBytes { rawBuf in
                guard let base = rawBuf.baseAddress?.assumingMemoryBound(to: UInt8.self),
                      rawBuf.count > 0 else {
                    return 0
                }
                return mh_mobile_rc_host_push_h264(h, base, rawBuf.count, ptsUs, isKeyframe)
            }
        }
    }

    @discardableResult
    public func sendViewerAnnotation(_ command: AnnotateCommand) throws -> Int32 {
        let data = try JSONEncoder().encode(command)
        let json = String(data: data, encoding: .utf8) ?? "{}"
        return try withNativeHandle { h, _ in
            json.withCString { cStr in
                mh_mobile_rc_viewer_annotate(h, cStr)
            }
        }
    }

    @discardableResult
    public func requestViewerKeyframe() -> Int32 {
        withNativeHandleOrDefault(-1) { h, _ in
            mh_mobile_rc_viewer_request_keyframe(h)
        }
    }

    // MARK: - C Callback Trampolines

    private static let cProtectFdCallback: @convention(c) (Int32, UnsafeMutableRawPointer?) -> Bool = { fd, userData in
        guard let userData else { return false }
        let box = Unmanaged<CallbackBox>.fromOpaque(userData).takeUnretainedValue()
        box.lock.lock()
        let cb = box.protectFd
        box.lock.unlock()
        return cb?(fd) ?? false
    }

    private static let cEventCallback: @convention(c) (UnsafePointer<CChar>?, UnsafeMutableRawPointer?) -> Void = { cStr, userData in
        guard let cStr, let userData else { return }
        let box = Unmanaged<CallbackBox>.fromOpaque(userData).takeUnretainedValue()
        box.lock.lock()
        let cb = box.onEvent
        let maxClipBytes = box.maxClipboardEventWireBytes
        let maxExtBytes = box.maxExtensionEventWireBytes
        box.lock.unlock()
        guard let cb else { return }

        // Check raw UTF-8 CString byte length BEFORE converting to Swift `String` or parsing JSON
        // so oversized `clipboard_synced` events NEVER allocate multi-MiB copies inside extensions!
        if maxClipBytes != nil || maxExtBytes != nil {
            let rawBytes = Int(Darwin.strlen(cStr))
            if let maxClipBytes, rawBytes > maxClipBytes {
                let isClipboardEvent = Darwin.strstr(cStr, "\"clipboard_synced\"") != nil
                    || Darwin.strstr(cStr, "\"clipboard.synced\"") != nil
                if isClipboardEvent {
                    cb("{\"type\":\"clipboard_synced_oversized\",\"raw_bytes\":\(rawBytes)}")
                    return
                }
            }
            if let maxExtBytes, rawBytes > maxExtBytes {
                cb("{\"type\":\"extension_event_oversized\",\"raw_bytes\":\(rawBytes)}")
                return
            }
        }

        let json = String(cString: cStr)
        cb(json)
    }

    private static let cTunWriteCallback: @convention(c) (UnsafePointer<UInt8>?, Int, UInt8, UnsafeMutableRawPointer?) -> Void = { ptr, len, ipVer, userData in
        guard let ptr, len > 0, let userData else { return }
        let data = Data(bytes: ptr, count: len)
        let box = Unmanaged<CallbackBox>.fromOpaque(userData).takeUnretainedValue()
        box.lock.lock()
        let cb = box.onTunWrite
        box.lock.unlock()
        cb?(data, ipVer)
    }

    private static let cSshDataCallback: @convention(c) (UnsafePointer<CChar>?, UnsafePointer<UInt8>?, Int, UnsafeMutableRawPointer?) -> Void = { sessionPtr, ptr, len, userData in
        guard let sessionPtr, let ptr, len > 0, let userData else { return }
        let sessionID = String(cString: sessionPtr)
        let data = Data(bytes: ptr, count: len)
        let box = Unmanaged<CallbackBox>.fromOpaque(userData).takeUnretainedValue()
        box.lock.lock()
        let cb = box.onSshData
        box.lock.unlock()
        cb?(sessionID, data)
    }

    private static let cVideoFrameCallback: @convention(c) (UnsafePointer<UInt8>?, Int, UInt64, Bool, UnsafeMutableRawPointer?) -> Void = { ptr, len, ptsUs, isKeyframe, userData in
        guard let ptr, len > 0, let userData else { return }
        let data = Data(bytes: ptr, count: len)
        let box = Unmanaged<CallbackBox>.fromOpaque(userData).takeUnretainedValue()
        box.lock.lock()
        let cb = box.onVideoFrame
        box.lock.unlock()
        cb?(data, ptsUs, isKeyframe)
    }

    private static let cRemoteInputCallback: @convention(c) (UnsafePointer<CChar>?, UnsafeMutableRawPointer?) -> Void = { cStr, userData in
        guard let cStr, let userData else { return }
        let json = String(cString: cStr)
        let box = Unmanaged<CallbackBox>.fromOpaque(userData).takeUnretainedValue()
        box.lock.lock()
        let cb = box.onRemoteInput
        box.lock.unlock()
        cb?(json)
    }
}

// MARK: - Typed MeshHarbor 8.0.0 JSON-RPC Wrappers (`phase3_mobile_rpc_contract.md`)

extension MobileCoreBridge {
    // 1. VPN 1-Account-1-Subscription & Independent Game Boost

    public func vpnSubscriptionsList() async throws -> VpnSubscriptionsView {
        try await invokeDecoded(method: "vpn.subscriptions_list", params: [:], as: VpnSubscriptionsView.self)
    }

    public func vpnSubscriptionsSync(profileID: String? = nil) async throws -> VpnSubscriptionsView {
        var params: [String: Any] = [:]
        if let profileID, !profileID.isEmpty { params["profile_id"] = profileID }
        return try await invokeDecoded(method: "vpn.subscriptions_sync", params: params, as: VpnSubscriptionsView.self)
    }

    public func vpnSubscriptionsSelect(profileID: String) async throws -> VpnSubscriptionsView {
        try await invokeDecoded(
            method: "vpn.subscriptions_select",
            params: ["profile_id": profileID],
            as: VpnSubscriptionsView.self
        )
    }

    public func vpnSubscriptionsUpsert(
        id: String? = nil,
        name: String,
        url: String,
        enabled: Bool = true,
        updateIntervalHours: UInt32 = 24
    ) async throws -> VpnSubscriptionsView {
        var params: [String: Any] = [
            "name": name,
            "url": url,
            "enabled": enabled,
            "update_interval_hours": Int(updateIntervalHours)
        ]
        if let id, !id.isEmpty { params["id"] = id }
        return try await invokeDecoded(method: "vpn.subscriptions_upsert", params: params, as: VpnSubscriptionsView.self)
    }

    public func vpnSubscriptionsRemove(profileID: String) async throws -> VpnSubscriptionsView {
        try await invokeDecoded(
            method: "vpn.subscriptions_remove",
            params: ["profile_id": profileID],
            as: VpnSubscriptionsView.self
        )
    }

    public func vpnGameBoostGet() async throws -> VpnGameBoostConfig {
        try await invokeDecoded(method: "vpn.game_boost_get", params: [:], as: VpnGameBoostConfig.self)
    }

    public func vpnGameBoostSet(_ config: VpnGameBoostConfig) async throws -> VpnGameBoostConfig {
        try await invokeDecoded(method: "vpn.game_boost_set", params: config.toSetParams(), as: VpnGameBoostConfig.self)
    }

    // 2. Standalone Sharing & Invitations

    public func sharesList(tenantID: String? = nil) async throws -> SharesListResponse {
        var params: [String: Any] = [:]
        if let tenantID, !tenantID.isEmpty { params["tenant_id"] = tenantID }
        return try await invokeDecoded(method: "shares.list", params: params, as: SharesListResponse.self)
    }

    public func sharesCreate(
        tenantID: String? = nil,
        agentID: String,
        targetEmail: String,
        permissions: SharePermissionSet,
        sshAccount: String? = nil,
        expiresAtMs: UInt64? = nil
    ) async throws -> DeviceShareRecord {
        var params: [String: Any] = [
            "agent_id": agentID,
            "target_email": targetEmail,
            "permissions": permissions.toDictionary(includeSsh: true, includeClipboard: false)
        ]
        if let tenantID, !tenantID.isEmpty { params["tenant_id"] = tenantID }
        if let sshAccount = sshAccount?.trimmingCharacters(in: .whitespacesAndNewlines),
           !sshAccount.isEmpty {
            params["ssh_account"] = sshAccount
        }
        if let expiresAtMs { params["expires_at_ms"] = expiresAtMs }
        return try await invokeDecoded(method: "shares.create", params: params, as: DeviceShareRecord.self)
    }

    public func sharesRevoke(tenantID: String? = nil, shareID: String) async throws {
        var params: [String: Any] = ["share_id": shareID]
        if let tenantID, !tenantID.isEmpty { params["tenant_id"] = tenantID }
        _ = try await invokeJSONObject(method: "shares.revoke", params: params)
    }

    public func sharesInvitesList(tenantID: String? = nil) async throws -> SharesInvitesListResponse {
        var params: [String: Any] = [:]
        if let tenantID, !tenantID.isEmpty { params["tenant_id"] = tenantID }
        return try await invokeDecoded(method: "shares.invites_list", params: params, as: SharesInvitesListResponse.self)
    }

    public func sharesInvitesCreate(
        tenantID: String? = nil,
        agentID: String,
        label: String? = nil,
        permissions: SharePermissionSet,
        expiresInSecs: UInt64
    ) async throws -> TemporaryInviteRecord {
        var params: [String: Any] = [
            "agent_id": agentID,
            "permissions": permissions.toDictionary(includeSsh: false, includeClipboard: true),
            "expires_in_secs": expiresInSecs
        ]
        if let label = label?.trimmingCharacters(in: .whitespacesAndNewlines), !label.isEmpty {
            params["label"] = label
        }
        if let tenantID, !tenantID.isEmpty { params["tenant_id"] = tenantID }
        return try await invokeDecoded(method: "shares.invites_create", params: params, as: TemporaryInviteRecord.self)
    }

    public func sharesInvitesRevoke(tenantID: String? = nil, inviteID: String) async throws {
        var params: [String: Any] = ["invite_id": inviteID]
        if let tenantID, !tenantID.isEmpty { params["tenant_id"] = tenantID }
        _ = try await invokeJSONObject(method: "shares.invites_revoke", params: params)
    }

    // 3. Quick Drop

    public func quickDropConfigGet() async throws -> QuickDropConfig {
        try await invokeDecoded(method: "quickdrop.config_get", params: [:], as: QuickDropConfig.self)
    }

    public func quickDropConfigSet(
        downloadDir: String? = nil,
        autoAcceptOwnDevices: Bool? = nil,
        maxFileBytes: UInt64? = nil
    ) async throws -> QuickDropConfig {
        var params: [String: Any] = [:]
        if let downloadDir { params["download_dir"] = downloadDir }
        if let autoAcceptOwnDevices { params["auto_accept_own_devices"] = autoAcceptOwnDevices }
        if let maxFileBytes { params["max_file_bytes"] = maxFileBytes }
        return try await invokeDecoded(method: "quickdrop.config_set", params: params, as: QuickDropConfig.self)
    }

    public func quickDropSendText(
        targetDeviceID: String,
        text: String
    ) async throws -> QuickDropTransferResult {
        let data = Data(text.utf8)
        let sha = UniversalClipboardCache.sha256Hex(of: data)
        return try await invokeDecoded(
            method: "quickdrop.send",
            params: [
                "target_device_id": targetDeviceID,
                "kind": "text",
                "text": text,
                "sha256": sha,
                "size_bytes": data.count
            ],
            as: QuickDropTransferResult.self
        )
    }

    public func quickDropSendFile(
        targetDeviceID: String,
        filePath: String,
        filename: String,
        inlineContentB64: String? = nil,
        sha256: String? = nil,
        sizeBytes: UInt64? = nil,
        transferID: String? = nil
    ) async throws -> QuickDropTransferResult {
        var params: [String: Any] = [
            "target_device_id": targetDeviceID,
            "kind": "file",
            "file_path": filePath,
            "filename": filename
        ]
        if let transferID, !transferID.isEmpty { params["transfer_id"] = transferID }
        if let inlineContentB64 { params["inline_content_b64"] = inlineContentB64 }
        if let sha256 { params["sha256"] = sha256 }
        if let sizeBytes { params["size_bytes"] = sizeBytes }
        return try await invokeDecoded(method: "quickdrop.send", params: params, as: QuickDropTransferResult.self)
    }

    public func quickDropStatus(transferID: String) async throws -> QuickDropTransferResult {
        try await invokeDecoded(
            method: "quickdrop.status",
            params: ["transfer_id": transferID],
            as: QuickDropTransferResult.self
        )
    }

    public func quickDropRespond(
        transferID: String,
        accept: Bool,
        targetDeviceID: String? = nil,
        kind: String? = nil
    ) async throws -> QuickDropTransferResult {
        var params: [String: Any] = [
            "transfer_id": transferID,
            "accept": accept
        ]
        if let targetDeviceID { params["target_device_id"] = targetDeviceID }
        if let kind { params["kind"] = kind }
        return try await invokeDecoded(method: "quickdrop.respond", params: params, as: QuickDropTransferResult.self)
    }

    public func quickDropCancel(
        transferID: String,
        targetDeviceID: String? = nil,
        kind: String? = nil
    ) async throws -> QuickDropTransferResult {
        var params: [String: Any] = ["transfer_id": transferID]
        if let targetDeviceID { params["target_device_id"] = targetDeviceID }
        if let kind { params["kind"] = kind }
        return try await invokeDecoded(method: "quickdrop.cancel", params: params, as: QuickDropTransferResult.self)
    }

    // 4. Universal Encrypted Clipboard

    public func clipboardConfigGet() async throws -> UniversalClipboardConfig {
        try await invokeDecoded(method: "clipboard.config_get", params: [:], as: UniversalClipboardConfig.self)
    }

    public func clipboardConfigSet(
        enabled: Bool,
        skipConcealed: Bool = true
    ) async throws -> UniversalClipboardConfig {
        try await invokeDecoded(
            method: "clipboard.config_set",
            params: [
                "enabled": enabled,
                "skip_concealed": skipConcealed
            ],
            as: UniversalClipboardConfig.self
        )
    }

    public func clipboardPushText(
        _ text: String,
        concealed: Bool = false
    ) async throws -> UniversalClipboardPushResponse {
        let sha = UniversalClipboardCache.sha256Hex(of: text)
        return try await invokeDecoded(
            method: "clipboard.push",
            params: [
                "content_type": "text/plain",
                "text": text,
                "sha256": sha,
                "concealed": concealed
            ],
            as: UniversalClipboardPushResponse.self
        )
    }

    public func clipboardPushImagePNG(
        _ pngData: Data,
        concealed: Bool = false
    ) async throws -> UniversalClipboardPushResponse {
        let sha = UniversalClipboardCache.sha256Hex(of: pngData)
        return try await invokeDecoded(
            method: "clipboard.push",
            params: [
                "content_type": "image/png",
                "inline_b64": pngData.base64EncodedString(),
                "sha256": sha,
                "concealed": concealed
            ],
            as: UniversalClipboardPushResponse.self
        )
    }

    public func clipboardHistory(limit: UInt32 = 20) async throws -> UniversalClipboardHistoryResponse {
        try await invokeDecoded(
            method: "clipboard.history",
            params: ["limit": Int(limit)],
            as: UniversalClipboardHistoryResponse.self
        )
    }

    public func clipboardPullLatest() async throws -> UniversalClipboardPullResponse {
        try await invokeDecoded(method: "clipboard.pull_latest", params: [:], as: UniversalClipboardPullResponse.self)
    }

    public func clipboardClear() async throws {
        let result = try await invokeJSONObject(method: "clipboard.clear", params: [:])
        if let innerOk = result["ok"] as? Bool, !innerOk {
            let errMsg = Self.extractErrorMessage(from: result["error"])
                ?? (result["message"] as? String)
                ?? "clipboard.clear returned ok=false"
            throw MobileCoreError.rpcFailed(method: "clipboard.clear", message: errMsg)
        }
        if let innerErr = Self.extractErrorMessage(from: result["error"]), !innerErr.isEmpty {
            throw MobileCoreError.rpcFailed(method: "clipboard.clear", message: innerErr)
        }
    }

    // 5. Wake-on-LAN & Safe Power Control

    public func wolWake(
        tenantID: String? = nil,
        agentID: String,
        mac: String? = nil,
        broadcastIP: String? = nil,
        port: UInt16? = nil
    ) async throws -> WolWakeResponse {
        var params: [String: Any] = ["agent_id": agentID]
        if let tenantID, !tenantID.isEmpty { params["tenant_id"] = tenantID }
        if let mac, !mac.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty {
            params["mac"] = mac.trimmingCharacters(in: .whitespacesAndNewlines)
        }
        if let broadcastIP, !broadcastIP.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty {
            params["broadcast_ip"] = broadcastIP.trimmingCharacters(in: .whitespacesAndNewlines)
        }
        if let port { params["port"] = Int(port) }
        return try await invokeDecoded(method: "wol.wake", params: params, as: WolWakeResponse.self)
    }

    public func devicesPower(
        tenantID: String? = nil,
        agentID: String,
        action: DevicePowerAction,
        confirm: Bool
    ) async throws -> DevicePowerResponse {
        var params: [String: Any] = [
            "agent_id": agentID,
            "action": action.rawValue,
            "confirm": confirm
        ]
        if let tenantID, !tenantID.isEmpty { params["tenant_id"] = tenantID }
        return try await invokeDecoded(method: "devices.power", params: params, as: DevicePowerResponse.self)
    }
}

private enum RpcErrorValue: Decodable {
    case string(String)
    case object(code: String?, message: String?)

    enum CodingKeys: String, CodingKey {
        case code
        case message
    }

    init(from decoder: Decoder) throws {
        if let single = try? decoder.singleValueContainer(),
           let str = try? single.decode(String.self) {
            self = .string(str)
            return
        }
        let container = try decoder.container(keyedBy: CodingKeys.self)
        let code = try container.decodeIfPresent(String.self, forKey: .code)
        let message = try container.decodeIfPresent(String.self, forKey: .message)
        self = .object(code: code, message: message)
    }

    var displayMessage: String {
        switch self {
        case .string(let s):
            return s
        case .object(let code, let message):
            if let message, !message.isEmpty { return message }
            return code ?? "RPC error"
        }
    }
}

private struct RpcEnvelope<T: Decodable>: Decodable {
    let ok: Bool?
    let result: T?
    let data: T?
    let error: RpcErrorValue?
}

private struct RpcErrorEnvelope: Decodable {
    let ok: Bool?
    let error: RpcErrorValue?
}

public enum MobileCoreError: LocalizedError {
    case initializationFailed
    case handleClosed
    case nullResponse(method: String)
    case invalidJSON(String)
    case rpcFailed(method: String, message: String)
    case nativeError(operation: String, code: Int32)

    public var errorDescription: String? {
        switch self {
        case .initializationFailed:
            return "Failed to initialize MeshHarbor mobile core engine."
        case .handleClosed:
            return "MeshHarbor mobile core handle is closed."
        case .nullResponse(let method):
            return "Null response from mobile core RPC '\(method)'."
        case .invalidJSON(let raw):
            return "Invalid JSON from mobile core: \(raw.prefix(120))"
        case .rpcFailed(let method, let message):
            return "\(method): \(message)"
        case .nativeError(let op, let code):
            return "\(op) failed with code \(code)."
        }
    }
}
