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
    }

    private let lock = NSLock()
    private var handle: OpaquePointer?
    private var retainedBoxPtr: UnsafeMutableRawPointer?
    private let box = CallbackBox()
    private let invokeQueue = DispatchQueue(
        label: "fans.itachi.meshharbor.mobilecore.rpc",
        qos: .userInitiated,
        attributes: .concurrent
    )

    public init(
        storageDir: URL,
        memoryProfile: MemoryProfile,
        protectFd: ProtectFdHandler? = nil,
        onEvent: EventHandler? = nil
    ) throws {
        try FileManager.default.createDirectory(at: storageDir, withIntermediateDirectories: true)
        box.protectFd = protectFd
        box.onEvent = onEvent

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
        lock.lock()
        let currentHandle = handle
        let currentBoxPtr = retainedBoxPtr
        handle = nil
        retainedBoxPtr = nil
        lock.unlock()

        box.lock.lock()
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
        lock.lock()
        guard let h = handle else {
            lock.unlock()
            throw MobileCoreError.handleClosed
        }
        lock.unlock()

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

    public func invokeSync<P: Encodable>(method: String, params: P) throws -> String {
        let data = try JSONEncoder().encode(params)
        let json = String(data: data, encoding: .utf8) ?? "{}"
        return try invokeSync(method: method, paramsJSON: json)
    }

    public func invoke(method: String, paramsJSON: String = "{}") async throws -> String {
        try await withCheckedThrowingContinuation { continuation in
            invokeQueue.async { [weak self] in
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
        lock.lock()
        guard let h = handle, let boxPtr = retainedBoxPtr else {
            lock.unlock()
            return
        }
        lock.unlock()

        box.lock.lock()
        box.onTunWrite = handler
        box.lock.unlock()

        mh_mobile_vpn_set_write_callback(h, handler != nil ? Self.cTunWriteCallback : nil, boxPtr)
    }

    @discardableResult
    public func startVpn(tunFd: Int32 = -1, mtu: UInt16 = AppGroupConstants.defaultMTU, config: VpnStartConfig) throws -> Int32 {
        lock.lock()
        guard let h = handle else {
            lock.unlock()
            throw MobileCoreError.handleClosed
        }
        lock.unlock()

        let data = try JSONEncoder().encode(config)
        let json = String(data: data, encoding: .utf8) ?? "{}"
        let rc = json.withCString { cStr in
            mh_mobile_vpn_start_fd(h, tunFd, mtu, cStr)
        }
        if rc != 0 {
            throw MobileCoreError.nativeError(operation: "mh_mobile_vpn_start_fd", code: rc)
        }
        return rc
    }

    @discardableResult
    public func stopVpn() -> Int32 {
        lock.lock()
        guard let h = handle else {
            lock.unlock()
            return -1
        }
        lock.unlock()
        return mh_mobile_vpn_stop(h)
    }

    @discardableResult
    public func rebindNetwork(lowPower: Bool) -> Int32 {
        lock.lock()
        guard let h = handle else {
            lock.unlock()
            return -1
        }
        lock.unlock()
        return mh_mobile_vpn_rebind_network(h, lowPower)
    }

    @discardableResult
    public func pushTunnelPacket(_ packet: Data) -> Int32 {
        lock.lock()
        guard let h = handle else {
            lock.unlock()
            return -1
        }
        lock.unlock()
        return packet.withUnsafeBytes { rawBuf in
            guard let base = rawBuf.baseAddress?.assumingMemoryBound(to: UInt8.self),
                  rawBuf.count > 0 else {
                return 0
            }
            return mh_mobile_vpn_push_packet(h, base, rawBuf.count)
        }
    }

    // MARK: - Built-In SSH Bridge

    public func setSshDataHandler(_ handler: SshDataHandler?) {
        lock.lock()
        guard let h = handle, let boxPtr = retainedBoxPtr else {
            lock.unlock()
            return
        }
        lock.unlock()

        box.lock.lock()
        box.onSshData = handler
        box.lock.unlock()

        mh_mobile_ssh_set_callback(h, handler != nil ? Self.cSshDataCallback : nil, boxPtr)
    }

    @discardableResult
    public func sshWrite(sessionID: String, data: Data) -> Int32 {
        lock.lock()
        guard let h = handle else {
            lock.unlock()
            return -1
        }
        lock.unlock()

        return sessionID.withCString { idCStr in
            data.withUnsafeBytes { rawBuf in
                guard let base = rawBuf.baseAddress?.assumingMemoryBound(to: UInt8.self),
                      rawBuf.count > 0 else {
                    return 0
                }
                return mh_mobile_ssh_write(h, idCStr, base, rawBuf.count)
            }
        }
    }

    @discardableResult
    public func sshResize(sessionID: String, cols: UInt16, rows: UInt16) -> Int32 {
        lock.lock()
        guard let h = handle else {
            lock.unlock()
            return -1
        }
        lock.unlock()

        return sessionID.withCString { idCStr in
            mh_mobile_ssh_resize(h, idCStr, cols, rows)
        }
    }

    @discardableResult
    public func sshClose(sessionID: String) -> Int32 {
        lock.lock()
        guard let h = handle else {
            lock.unlock()
            return -1
        }
        lock.unlock()

        return sessionID.withCString { idCStr in
            mh_mobile_ssh_close(h, idCStr)
        }
    }

    // MARK: - Remote Control Viewer & Read-Only Broadcast Host Bridge (`rc-webrtc`)

    public func setViewerVideoHandler(_ handler: VideoFrameHandler?) {
        lock.lock()
        guard let h = handle, let boxPtr = retainedBoxPtr else {
            lock.unlock()
            return
        }
        lock.unlock()

        box.lock.lock()
        box.onVideoFrame = handler
        box.lock.unlock()

        mh_mobile_rc_set_viewer_callback(h, handler != nil ? Self.cVideoFrameCallback : nil, boxPtr)
    }

    public func setHostInputHandler(_ handler: RemoteInputHandler?) {
        lock.lock()
        guard let h = handle, let boxPtr = retainedBoxPtr else {
            lock.unlock()
            return
        }
        lock.unlock()

        box.lock.lock()
        box.onRemoteInput = handler
        box.lock.unlock()

        mh_mobile_rc_set_host_input_callback(h, handler != nil ? Self.cRemoteInputCallback : nil, boxPtr)
    }

    @discardableResult
    public func pushHostH264Frame(annexB: Data, ptsUs: UInt64, isKeyframe: Bool) -> Int32 {
        lock.lock()
        guard let h = handle else {
            lock.unlock()
            return -1
        }
        lock.unlock()

        return annexB.withUnsafeBytes { rawBuf in
            guard let base = rawBuf.baseAddress?.assumingMemoryBound(to: UInt8.self),
                  rawBuf.count > 0 else {
                return 0
            }
            return mh_mobile_rc_host_push_h264(h, base, rawBuf.count, ptsUs, isKeyframe)
        }
    }

    @discardableResult
    public func sendViewerAnnotation(_ command: AnnotateCommand) throws -> Int32 {
        lock.lock()
        guard let h = handle else {
            lock.unlock()
            throw MobileCoreError.handleClosed
        }
        lock.unlock()

        let data = try JSONEncoder().encode(command)
        let json = String(data: data, encoding: .utf8) ?? "{}"
        return json.withCString { cStr in
            mh_mobile_rc_viewer_annotate(h, cStr)
        }
    }

    @discardableResult
    public func requestViewerKeyframe() -> Int32 {
        lock.lock()
        guard let h = handle else {
            lock.unlock()
            return -1
        }
        lock.unlock()
        return mh_mobile_rc_viewer_request_keyframe(h)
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
        let json = String(cString: cStr)
        let box = Unmanaged<CallbackBox>.fromOpaque(userData).takeUnretainedValue()
        box.lock.lock()
        let cb = box.onEvent
        box.lock.unlock()
        cb?(json)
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
