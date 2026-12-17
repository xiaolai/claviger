import CryptoKit
import Darwin
import Foundation

public struct BiometricCLITOTPResult: Codable, Equatable, Sendable {
    public let code: String
    public let period: Int

    public init(code: String, period: Int = 30) {
        self.code = code
        self.period = period
    }
}

public struct BiometricCLIItemSummary: Codable, Equatable, Sendable {
    public let id: String
    public let name: String
    public let type: String
    public let username: String?
    public let favorite: Bool
    public let folderId: String?
    public let tags: [String]

    public init(
        id: String,
        name: String,
        type: String,
        username: String? = nil,
        favorite: Bool = false,
        folderId: String? = nil,
        tags: [String] = []
    ) {
        self.id = id
        self.name = name
        self.type = type
        self.username = username
        self.favorite = favorite
        self.folderId = folderId
        self.tags = tags
    }
}

public struct BiometricCLIItemProjection: Codable, Equatable, Sendable {
    public let id: String
    public let name: String
    public let kind: String
    public let fields: [String: String]

    public init(id: String, name: String, kind: String, fields: [String: String]) {
        self.id = id
        self.name = name
        self.kind = kind
        self.fields = fields
    }
}

public enum BiometricCLIValue: Sendable, Equatable {
    case string(String)
    case item(BiometricCLIItemProjection)
}

public enum BiometricCLIError: Error, LocalizedError, Sendable {
    case locked
    case unauthorized(String)
    case notFound
    case repromptRequired
    case invalidRequest(String)
    case bindFailed(String)

    public var errorDescription: String? {
        switch self {
        case .locked: "Vault is locked"
        case .unauthorized(let msg): msg
        case .notFound: "Item or field not found"
        case .repromptRequired: "Item requires master password re-prompt"
        case .invalidRequest(let msg): msg
        case .bindFailed(let msg): msg
        }
    }
}

public protocol BiometricCLIAgentDelegate: AnyObject, Sendable {
    func authorizeBiometricGrant(reason: String) async -> Bool
    func isVaultUnlocked() async -> Bool
    func listCLIItems() async -> Result<[BiometricCLIItemSummary], BiometricCLIError>
    func getCLIItem(query: String, field: String?) async -> Result<BiometricCLIValue, BiometricCLIError>
    func totpForCLIItem(itemID: UUID) async -> Result<BiometricCLITOTPResult, BiometricCLIError>
}

/// Strict `0600` UID-verified UNIX domain socket server for `claviger-cli --biometric`.
/// Implements the exact 4-byte little-endian framed JSON protocol defined in `core/native-messaging`:
/// `cli_session_grant`, `cli_list`, `cli_get`, `cli_read`, `cli_totp`.
public final class BiometricCLIAgentServer: @unchecked Sendable {
    public static let protocolVersion = 1
    public static let maxFrameBytes = 1_048_576
    public static let defaultGrantTTLSeconds: TimeInterval = 300

    private let lock = NSLock()
    private var listenFD: Int32 = -1
    private var running = false
    private var acceptThread: Thread?
    private weak var delegate: BiometricCLIAgentDelegate?
    private var grants = [String: Date]()
    private var revocationGeneration: UInt64 = 0

    public let socketPath: String
    public let grantTTL: TimeInterval

    public init(socketPath: String? = nil, grantTTL: TimeInterval = defaultGrantTTLSeconds) {
        self.socketPath = socketPath ?? Self.defaultSocketPath()
        self.grantTTL = grantTTL
    }

    deinit {
        stop()
    }

    public static func defaultSocketPath() -> String {
        if let env = ProcessInfo.processInfo.environment["CLAVIGER_CLI_SOCKET"]?.trimmingCharacters(in: .whitespacesAndNewlines),
           !env.isEmpty {
            return env
        }
        #if os(macOS)
        #if CLAVIGER_APP_STORE
        if let container = ClavigerAppGroup.macOSContainerURL() {
            return container.appendingPathComponent("claviger-cli.sock", isDirectory: false).path
        }
        return FileManager.default.temporaryDirectory
            .appendingPathComponent("claviger-cli.sock", isDirectory: false).path
        #else
        return FileManager.default.homeDirectoryForCurrentUser
            .appendingPathComponent(".claviger/cli-agent.sock").path
        #endif
        #else
        return FileManager.default.temporaryDirectory
            .appendingPathComponent("claviger-cli.sock", isDirectory: false).path
        #endif
    }

    public var isRunning: Bool {
        lock.withLock { running }
    }

    public func revokeAllGrants() {
        lock.withLock {
            revocationGeneration &+= 1
            grants.removeAll()
        }
    }

    public func start(delegate: BiometricCLIAgentDelegate) throws {
        lock.lock()
        if running {
            self.delegate = delegate
            lock.unlock()
            return
        }
        self.delegate = delegate
        lock.unlock()

        let dirPath = (socketPath as NSString).deletingLastPathComponent
        try FileManager.default.createDirectory(atPath: dirPath, withIntermediateDirectories: true)
        _ = chmod(dirPath, 0o700)

        var st = stat()
        if lstat(socketPath, &st) == 0 {
            _ = unlink(socketPath)
        }

        let fd = socket(AF_UNIX, SOCK_STREAM, 0)
        guard fd >= 0 else {
            throw BiometricCLIError.bindFailed("socket() failed: \(errno)")
        }

        var addr = sockaddr_un()
        addr.sun_family = sa_family_t(AF_UNIX)
        let maxLen = MemoryLayout.size(ofValue: addr.sun_path)
        let pathUTF8 = Array(socketPath.utf8)
        guard pathUTF8.count < maxLen else {
            close(fd)
            throw BiometricCLIError.bindFailed("Socket path exceeds sun_path limit")
        }
        withUnsafeMutableBytes(of: &addr.sun_path) { dst in
            for i in 0..<pathUTF8.count {
                dst[i] = pathUTF8[i]
            }
            dst[pathUTF8.count] = 0
        }

        let bindResult = withUnsafePointer(to: &addr) { ptr in
            ptr.withMemoryRebound(to: sockaddr.self, capacity: 1) { sockPtr in
                bind(fd, sockPtr, socklen_t(MemoryLayout<sockaddr_un>.size))
            }
        }
        guard bindResult == 0 else {
            let err = errno
            close(fd)
            throw BiometricCLIError.bindFailed("bind(\(socketPath)) failed: \(err)")
        }

        guard chmod(socketPath, 0o600) == 0 else {
            let err = errno
            close(fd)
            _ = unlink(socketPath)
            throw BiometricCLIError.bindFailed("chmod 0600 failed: \(err)")
        }

        guard listen(fd, 16) == 0 else {
            let err = errno
            close(fd)
            _ = unlink(socketPath)
            throw BiometricCLIError.bindFailed("listen() failed: \(err)")
        }

        lock.lock()
        listenFD = fd
        running = true
        lock.unlock()

        let thread = Thread { [weak self] in
            self?.acceptLoop(listenFD: fd)
        }
        thread.name = "Claviger.BiometricCLIAgent"
        thread.qualityOfService = .userInitiated
        lock.withLock { acceptThread = thread }
        thread.start()
    }

    public func stop() {
        lock.lock()
        let fd = listenFD
        listenFD = -1
        running = false
        revocationGeneration &+= 1
        grants.removeAll()
        lock.unlock()

        if fd >= 0 {
            _ = shutdown(fd, SHUT_RDWR)
            close(fd)
        }
        _ = unlink(socketPath)
    }

    /// Parses `claviger://<item>/<field>` with percent decoding, matching `core/portable-cli`.
    public static func parseSecretReference(_ raw: String) -> (item: String, field: String)? {
        guard raw.hasPrefix("claviger://") else { return nil }
        let rest = String(raw.dropFirst("claviger://".count))
        let parts = rest.split(separator: "/", omittingEmptySubsequences: false)
        guard parts.count == 2 else { return nil }
        guard let item = String(parts[0]).removingPercentEncoding,
              let field = String(parts[1]).removingPercentEncoding,
              !item.isEmpty, !field.isEmpty else {
            return nil
        }
        return (item, field)
    }

    private func acceptLoop(listenFD: Int32) {
        while lock.withLock({ running }) {
            let clientFD = accept(listenFD, nil, nil)
            if clientFD < 0 {
                if errno == EINTR { continue }
                break
            }
            var nosig: Int32 = 1
            setsockopt(clientFD, SOL_SOCKET, SO_NOSIGPIPE, &nosig, socklen_t(MemoryLayout<Int32>.size))

            // Verify peer UID matches current process effective UID.
            var peerUID: uid_t = 0
            var peerGID: gid_t = 0
            guard getpeereid(clientFD, &peerUID, &peerGID) == 0, peerUID == geteuid() else {
                close(clientFD)
                continue
            }

            Task.detached(priority: .userInitiated) { [weak self] in
                defer { close(clientFD) }
                guard let self else { return }
                await self.handleConnection(fd: clientFD)
            }
        }
    }

    private func handleConnection(fd: Int32) async {
        guard let reqData = Self.readFrame(fd: fd) else { return }
        let replyObj = await processRequestData(reqData)
        if let replyBytes = try? JSONSerialization.data(withJSONObject: replyObj) {
            _ = Self.writeFrame(fd: fd, payload: replyBytes)
        }
    }

    private func processRequestData(_ data: Data) async -> [String: Any] {
        guard let obj = try? JSONSerialization.jsonObject(with: data) as? [String: Any],
              let method = obj["method"] as? String else {
            return errorResponse(id: nil, message: "Malformed JSON-RPC request")
        }
        let reqID = obj["id"]
        let params = obj["params"] as? [String: Any] ?? [:]

        guard let delegate = lock.withLock({ self.delegate }) else {
            return errorResponse(id: reqID, message: "Vault agent unavailable")
        }

        if method == "cli_session_grant" {
            let initialGeneration = lock.withLock { revocationGeneration }
            let unlocked = await delegate.isVaultUnlocked()
            guard unlocked else {
                return errorResponse(id: reqID, message: "Vault is locked")
            }
            let approved = await delegate.authorizeBiometricGrant(reason: "Authorize Claviger CLI access to your unlocked vault")
            guard approved else {
                return errorResponse(id: reqID, message: "Biometric authorization declined")
            }
            guard await delegate.isVaultUnlocked() else {
                return errorResponse(id: reqID, message: "Vault is locked")
            }
            guard let token = issueGrantToken(expectedGeneration: initialGeneration) else {
                return errorResponse(id: reqID, message: "Vault session changed during authorization")
            }
            return okResponse(id: reqID, result: [
                "grantToken": token,
                "expiresIn": Int(grantTTL),
            ])
        }

        guard let token = params["grantToken"] as? String, validateGrantToken(token) else {
            return errorResponse(id: reqID, message: "Invalid or expired biometric grant token")
        }

        switch method {
        case "cli_list":
            switch await delegate.listCLIItems() {
            case .success(let items):
                let encoded = items.map { item -> [String: Any] in
                    var d: [String: Any] = [
                        "id": item.id,
                        "name": item.name,
                        "type": item.type,
                        "favorite": item.favorite,
                        "tags": item.tags,
                    ]
                    if let u = item.username { d["username"] = u }
                    if let f = item.folderId { d["folderId"] = f }
                    return d
                }
                return okResponse(id: reqID, result: encoded)
            case .failure(let err):
                return errorResponse(id: reqID, message: err.localizedDescription)
            }

        case "cli_get":
            guard let query = params["query"] as? String, !query.isEmpty else {
                return errorResponse(id: reqID, message: "Missing query")
            }
            let field = params["field"] as? String
            switch await delegate.getCLIItem(query: query, field: field) {
            case .success(.string(let value)):
                return okResponse(id: reqID, result: value)
            case .success(.item(let proj)):
                return okResponse(id: reqID, result: [
                    "id": proj.id,
                    "name": proj.name,
                    "kind": proj.kind,
                    "fields": proj.fields,
                ])
            case .failure(let err):
                return errorResponse(id: reqID, message: err.localizedDescription)
            }

        case "cli_read":
            guard let ref = params["reference"] as? String,
                  let parsed = Self.parseSecretReference(ref) else {
                return errorResponse(id: reqID, message: "Invalid claviger:// secret reference")
            }
            switch await delegate.getCLIItem(query: parsed.item, field: parsed.field) {
            case .success(.string(let value)):
                return okResponse(id: reqID, result: value)
            case .success(.item):
                return errorResponse(id: reqID, message: "Field not found")
            case .failure(let err):
                return errorResponse(id: reqID, message: err.localizedDescription)
            }

        case "cli_totp":
            guard let rawID = params["itemId"] as? String, let uuid = UUID(uuidString: rawID) else {
                return errorResponse(id: reqID, message: "Invalid itemId UUID")
            }
            switch await delegate.totpForCLIItem(itemID: uuid) {
            case .success(let totp):
                return okResponse(id: reqID, result: [
                    "code": totp.code,
                    "period": totp.period,
                ])
            case .failure(let err):
                return errorResponse(id: reqID, message: err.localizedDescription)
            }

        default:
            return errorResponse(id: reqID, message: "Unknown CLI RPC method: \(method)")
        }
    }

    private func issueGrantToken(expectedGeneration: UInt64) -> String? {
        var raw = [UInt8](repeating: 0, count: 32)
        _ = SecRandomCopyBytes(kSecRandomDefault, raw.count, &raw)
        let token = raw.map { String(format: "%02x", $0) }.joined()
        let expiry = Date().addingTimeInterval(grantTTL)
        return lock.withLock {
            guard revocationGeneration == expectedGeneration else { return nil }
            let now = Date()
            grants = grants.filter { $0.value > now }
            grants[token] = expiry
            return token
        }
    }

    private func validateGrantToken(_ token: String) -> Bool {
        lock.withLock {
            let now = Date()
            grants = grants.filter { $0.value > now }
            guard let expiry = grants[token] else { return false }
            return expiry > now
        }
    }

    private func okResponse(id: Any?, result: Any) -> [String: Any] {
        var out: [String: Any] = ["version": Self.protocolVersion, "ok": true, "result": result]
        if let id { out["id"] = id }
        return out
    }

    private func errorResponse(id: Any?, message: String) -> [String: Any] {
        var out: [String: Any] = ["version": Self.protocolVersion, "ok": false, "error": message]
        if let id { out["id"] = id }
        return out
    }

    public static func readFrame(fd: Int32) -> Data? {
        guard let lenBytes = readExact(fd: fd, count: 4) else { return nil }
        let length = lenBytes.withUnsafeBytes { ptr -> UInt32 in
            UInt32(littleEndian: ptr.load(as: UInt32.self))
        }
        guard length > 0, Int(length) <= maxFrameBytes else { return nil }
        return readExact(fd: fd, count: Int(length))
    }

    @discardableResult
    public static func writeFrame(fd: Int32, payload: Data) -> Bool {
        guard payload.count <= maxFrameBytes else { return false }
        var lenLE = UInt32(payload.count).littleEndian
        let header = Data(bytes: &lenLE, count: 4)
        return writeExact(fd: fd, data: header) && writeExact(fd: fd, data: payload)
    }

    private static func readExact(fd: Int32, count: Int) -> Data? {
        var buffer = Data(count: count)
        var offset = 0
        while offset < count {
            let n = buffer.withUnsafeMutableBytes { ptr -> Int in
                Darwin.read(fd, ptr.baseAddress!.advanced(by: offset), count - offset)
            }
            if n < 0 {
                if errno == EINTR { continue }
                return nil
            }
            if n == 0 { return nil }
            offset += n
        }
        return buffer
    }

    private static func writeExact(fd: Int32, data: Data) -> Bool {
        var offset = 0
        while offset < data.count {
            let n = data.withUnsafeBytes { ptr -> Int in
                Darwin.write(fd, ptr.baseAddress!.advanced(by: offset), data.count - offset)
            }
            if n < 0 {
                if errno == EINTR { continue }
                return false
            }
            offset += n
        }
        return true
    }
}
