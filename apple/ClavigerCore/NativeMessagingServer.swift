import Foundation
#if os(macOS)
import Darwin
#endif

public struct NativeMessagingActiveTab: Codable, Sendable, Equatable {
    public let url: String
    public let title: String?
    public let origin: String?
    public let updatedAt: Date

    public init(url: String, title: String? = nil, origin: String? = nil, updatedAt: Date = Date()) {
        self.url = url
        self.title = title
        self.origin = origin ?? URL(string: url).flatMap { parsed -> String? in
            guard let scheme = parsed.scheme?.lowercased(), let host = parsed.host?.lowercased() else { return nil }
            if let port = parsed.port {
                return "\(scheme)://\(host):\(port)"
            }
            return "\(scheme)://\(host)"
        }
        self.updatedAt = updatedAt
    }

    public var parsedURL: URL? {
        UniversalAutofillEngine.normalizeBrowserURL(url)
    }
}

public struct NativeMessagingMatch: Codable, Sendable, Equatable {
    public let id: UUID
    public let name: String
    public let username: String?
    public let host: String?
    public let hasTOTP: Bool
    public let reprompt: Bool
    public let score: Int

    public init(
        id: UUID,
        name: String,
        username: String?,
        host: String?,
        hasTOTP: Bool,
        reprompt: Bool,
        score: Int
    ) {
        self.id = id
        self.name = name
        self.username = username
        self.host = host
        self.hasTOTP = hasTOTP
        self.reprompt = reprompt
        self.score = score
    }
}

public struct NativeMessagingStatus: Codable, Sendable, Equatable {
    public let unlocked: Bool
    public let phase: String
    public let isLocalVault: Bool
    public let touchIDEnrolled: Bool
    public let pinEnrolled: Bool
    public let vaultLabel: String?
    public let activeTab: NativeMessagingActiveTab?

    public init(
        unlocked: Bool,
        phase: String,
        isLocalVault: Bool = false,
        touchIDEnrolled: Bool = false,
        pinEnrolled: Bool = false,
        vaultLabel: String? = nil,
        activeTab: NativeMessagingActiveTab? = nil
    ) {
        self.unlocked = unlocked
        self.phase = phase
        self.isLocalVault = isLocalVault
        self.touchIDEnrolled = touchIDEnrolled
        self.pinEnrolled = pinEnrolled
        self.vaultLabel = vaultLabel
        self.activeTab = activeTab
    }
}

public struct NativeMessagingFillPayload: Codable, Sendable, Equatable {
    public let itemId: UUID
    public let username: String
    public let password: String
    public let totp: String?
    public let totpCopied: Bool

    public init(
        itemId: UUID,
        username: String,
        password: String,
        totp: String? = nil,
        totpCopied: Bool = false
    ) {
        self.itemId = itemId
        self.username = username
        self.password = password
        self.totp = totp
        self.totpCopied = totpCopied
    }
}

public struct NativeMessagingSaveResult: Codable, Sendable, Equatable {
    public let saved: Bool
    public let itemId: UUID?
    public let error: String?

    public init(saved: Bool, itemId: UUID? = nil, error: String? = nil) {
        self.saved = saved
        self.itemId = itemId
        self.error = error
    }
}

public enum NativeMessagingError: Error, Sendable, Equatable {
    case locked
    case notFound
    case repromptRequired
    case invalidRequest(String)
    case failed(String)

    public var message: String {
        switch self {
        case .locked: "Vault is locked"
        case .notFound: "Item not found"
        case .repromptRequired: "Master password reprompt required"
        case .invalidRequest(let detail): detail
        case .failed(let detail): detail
        }
    }
}

public struct NativeMessagingRequest: Codable, Sendable, Equatable {
    public let type: String
    public let requestId: String?
    public let origin: String?
    public let url: String?
    public let title: String?
    public let id: String?
    public let itemId: String?
    public let username: String?
    public let password: String?
    public let name: String?
    public let method: String?
    public let mode: String?
    public let userAction: String?
    public let tabId: Int?
    public let isJsonRpc: Bool

    private struct ParamsPayload: Codable, Sendable, Equatable {
        let origin: String?
        let url: String?
        let title: String?
        let id: String?
        let itemId: String?
        let username: String?
        let password: String?
        let name: String?
        let method: String?
        let mode: String?
        let userAction: String?
        let tabId: Int?
    }

    private enum CodingKeys: String, CodingKey {
        case type, action, methodName = "op", requestId, params
        case origin, url, title, id, itemId, username, password, name, method
        case mode, userAction, tabId
    }

    public init(
        type: String,
        requestId: String? = nil,
        origin: String? = nil,
        url: String? = nil,
        title: String? = nil,
        id: String? = nil,
        itemId: String? = nil,
        username: String? = nil,
        password: String? = nil,
        name: String? = nil,
        method: String? = nil,
        mode: String? = nil,
        userAction: String? = nil,
        tabId: Int? = nil,
        isJsonRpc: Bool = false
    ) {
        self.type = type
        self.requestId = requestId
        self.origin = origin
        self.url = url
        self.title = title
        self.id = id
        self.itemId = itemId
        self.username = username
        self.password = password
        self.name = name
        self.method = method
        self.mode = mode
        self.userAction = userAction
        self.tabId = tabId
        self.isJsonRpc = isJsonRpc
    }

    public init(from decoder: Decoder) throws {
        let container = try decoder.container(keyedBy: CodingKeys.self)
        let legacyType = try container.decodeIfPresent(String.self, forKey: .type)
            ?? container.decodeIfPresent(String.self, forKey: .action)
            ?? container.decodeIfPresent(String.self, forKey: .methodName)
        let rpcMethod = try container.decodeIfPresent(String.self, forKey: .method)
        let params = try container.decodeIfPresent(ParamsPayload.self, forKey: .params)

        if let legacyType, !legacyType.isEmpty {
            self.isJsonRpc = false
            self.type = legacyType
            self.requestId = try container.decodeIfPresent(String.self, forKey: .requestId)
            self.id = try params?.id ?? container.decodeIfPresent(String.self, forKey: .id)
            self.method = params?.method ?? rpcMethod
        } else if let rpcMethod, !rpcMethod.isEmpty {
            self.isJsonRpc = true
            self.type = rpcMethod
            if let strID = try? container.decodeIfPresent(String.self, forKey: .id) {
                self.requestId = strID
            } else if let intID = try? container.decodeIfPresent(Int.self, forKey: .id) {
                self.requestId = String(intID)
            } else {
                self.requestId = try container.decodeIfPresent(String.self, forKey: .requestId)
            }
            self.id = params?.id
            self.method = params?.method
        } else {
            throw DecodingError.keyNotFound(
                CodingKeys.type,
                DecodingError.Context(codingPath: decoder.codingPath, debugDescription: "Missing request type or JSON-RPC method")
            )
        }

        self.origin = try params?.origin ?? container.decodeIfPresent(String.self, forKey: .origin)
        self.url = try params?.url ?? container.decodeIfPresent(String.self, forKey: .url)
        self.title = try params?.title ?? container.decodeIfPresent(String.self, forKey: .title)
        self.itemId = try params?.itemId ?? container.decodeIfPresent(String.self, forKey: .itemId)
        self.username = try params?.username ?? container.decodeIfPresent(String.self, forKey: .username)
        self.password = try params?.password ?? container.decodeIfPresent(String.self, forKey: .password)
        self.name = try params?.name ?? container.decodeIfPresent(String.self, forKey: .name)
        self.mode = try params?.mode ?? container.decodeIfPresent(String.self, forKey: .mode)
        self.userAction = try params?.userAction ?? container.decodeIfPresent(String.self, forKey: .userAction)
        self.tabId = try params?.tabId ?? container.decodeIfPresent(Int.self, forKey: .tabId)
    }

    public func encode(to encoder: Encoder) throws {
        var container = encoder.container(keyedBy: CodingKeys.self)
        if isJsonRpc {
            try container.encodeIfPresent(requestId, forKey: .id)
            try container.encode(type, forKey: .method)
            let params = ParamsPayload(
                origin: origin,
                url: url,
                title: title,
                id: id,
                itemId: itemId,
                username: username,
                password: password,
                name: name,
                method: method,
                mode: mode,
                userAction: userAction,
                tabId: tabId
            )
            try container.encode(params, forKey: .params)
        } else {
            try container.encode(type, forKey: .type)
            try container.encodeIfPresent(requestId, forKey: .requestId)
            try container.encodeIfPresent(origin, forKey: .origin)
            try container.encodeIfPresent(url, forKey: .url)
            try container.encodeIfPresent(title, forKey: .title)
            try container.encodeIfPresent(id, forKey: .id)
            try container.encodeIfPresent(itemId, forKey: .itemId)
            try container.encodeIfPresent(username, forKey: .username)
            try container.encodeIfPresent(password, forKey: .password)
            try container.encodeIfPresent(name, forKey: .name)
            try container.encodeIfPresent(method, forKey: .method)
            try container.encodeIfPresent(mode, forKey: .mode)
            try container.encodeIfPresent(userAction, forKey: .userAction)
            try container.encodeIfPresent(tabId, forKey: .tabId)
        }
    }

    public var resolvedItemUUID: UUID? {
        if let itemId, let uuid = UUID(uuidString: itemId) { return uuid }
        if let id, let uuid = UUID(uuidString: id) { return uuid }
        return nil
    }

    public var resolvedOriginURL: URL? {
        if let origin, let parsed = UniversalAutofillEngine.normalizeBrowserURL(origin) {
            return parsed
        }
        if let url, let parsed = UniversalAutofillEngine.normalizeBrowserURL(url) {
            return parsed
        }
        return nil
    }
}

public struct NativeMessagingResult: Codable, Sendable, Equatable {
    public let unlocked: Bool?
    public let phase: String?
    public let isLocalVault: Bool?
    public let touchIDEnrolled: Bool?
    public let pinEnrolled: Bool?
    public let vaultLabel: String?
    public let activeTab: NativeMessagingActiveTab?
    public let items: [NativeMessagingMatch]?
    public let matches: [NativeMessagingMatch]?
    public let itemId: UUID?
    public let username: String?
    public let password: String?
    public let totp: String?
    public let totpCopied: Bool?
    public let code: String?
    public let value: String?
    public let mode: String?
    public let saved: Bool?
    public let updated: Bool?
    public let acknowledged: Bool?

    public init(
        unlocked: Bool? = nil,
        phase: String? = nil,
        isLocalVault: Bool? = nil,
        touchIDEnrolled: Bool? = nil,
        pinEnrolled: Bool? = nil,
        vaultLabel: String? = nil,
        activeTab: NativeMessagingActiveTab? = nil,
        items: [NativeMessagingMatch]? = nil,
        matches: [NativeMessagingMatch]? = nil,
        itemId: UUID? = nil,
        username: String? = nil,
        password: String? = nil,
        totp: String? = nil,
        totpCopied: Bool? = nil,
        code: String? = nil,
        value: String? = nil,
        mode: String? = nil,
        saved: Bool? = nil,
        updated: Bool? = nil,
        acknowledged: Bool? = nil
    ) {
        self.unlocked = unlocked
        self.phase = phase
        self.isLocalVault = isLocalVault
        self.touchIDEnrolled = touchIDEnrolled
        self.pinEnrolled = pinEnrolled
        self.vaultLabel = vaultLabel
        self.activeTab = activeTab
        self.items = items
        self.matches = matches
        self.itemId = itemId
        self.username = username
        self.password = password
        self.totp = totp
        self.totpCopied = totpCopied
        self.code = code
        self.value = value
        self.mode = mode
        self.saved = saved
        self.updated = updated
        self.acknowledged = acknowledged
    }
}

public struct NativeMessagingResponse: Codable, Sendable, Equatable {
    public let ok: Bool
    public let type: String
    public let id: String?
    public let requestId: String?
    public let result: NativeMessagingResult?
    public let error: String?
    public let unlocked: Bool?
    public let phase: String?
    public let isLocalVault: Bool?
    public let touchIDEnrolled: Bool?
    public let pinEnrolled: Bool?
    public let vaultLabel: String?
    public let activeTab: NativeMessagingActiveTab?
    public let matches: [NativeMessagingMatch]?
    public let items: [NativeMessagingMatch]?
    public let itemId: UUID?
    public let username: String?
    public let password: String?
    public let totp: String?
    public let totpCopied: Bool?
    public let code: String?
    public let value: String?
    public let mode: String?
    public let saved: Bool?
    public let updated: Bool?
    public let acknowledged: Bool?

    public init(
        ok: Bool,
        type: String,
        requestId: String? = nil,
        error: String? = nil,
        unlocked: Bool? = nil,
        phase: String? = nil,
        isLocalVault: Bool? = nil,
        touchIDEnrolled: Bool? = nil,
        pinEnrolled: Bool? = nil,
        vaultLabel: String? = nil,
        activeTab: NativeMessagingActiveTab? = nil,
        matches: [NativeMessagingMatch]? = nil,
        itemId: UUID? = nil,
        username: String? = nil,
        password: String? = nil,
        totp: String? = nil,
        totpCopied: Bool? = nil,
        code: String? = nil,
        value: String? = nil,
        mode: String? = nil,
        saved: Bool? = nil,
        updated: Bool? = nil,
        acknowledged: Bool? = nil
    ) {
        self.ok = ok
        self.type = type
        self.id = requestId
        self.requestId = requestId
        self.error = error
        self.unlocked = unlocked
        self.phase = phase
        self.isLocalVault = isLocalVault
        self.touchIDEnrolled = touchIDEnrolled
        self.pinEnrolled = pinEnrolled
        self.vaultLabel = vaultLabel
        self.activeTab = activeTab
        self.matches = matches
        self.items = matches
        self.itemId = itemId
        self.username = username
        self.password = password
        self.totp = totp
        self.totpCopied = totpCopied
        self.code = code
        self.value = value
        self.mode = mode
        self.saved = saved
        self.updated = updated
        self.acknowledged = acknowledged
        self.result = ok ? NativeMessagingResult(
            unlocked: unlocked,
            phase: phase,
            isLocalVault: isLocalVault,
            touchIDEnrolled: touchIDEnrolled,
            pinEnrolled: pinEnrolled,
            vaultLabel: vaultLabel,
            activeTab: activeTab,
            items: matches,
            matches: matches,
            itemId: itemId,
            username: username,
            password: password,
            totp: totp,
            totpCopied: totpCopied,
            code: code,
            value: value,
            mode: mode,
            saved: saved,
            updated: updated,
            acknowledged: acknowledged
        ) : nil
    }

    public static func failure(type: String, requestId: String?, error: String) -> NativeMessagingResponse {
        NativeMessagingResponse(ok: false, type: type, requestId: requestId, error: error)
    }
}

public struct NativeMessagingEvent: Codable, Sendable, Equatable {
    public let type: String
    public let event: String
    public let unlocked: Bool
    public let phase: String
    public let isLocalVault: Bool
    public let touchIDEnrolled: Bool
    public let pinEnrolled: Bool
    public let vaultLabel: String?

    public init(event: String = "vault.stateChanged", status: NativeMessagingStatus) {
        self.type = "event"
        self.event = event
        self.unlocked = status.unlocked
        self.phase = status.phase
        self.isLocalVault = status.isLocalVault
        self.touchIDEnrolled = status.touchIDEnrolled
        self.pinEnrolled = status.pinEnrolled
        self.vaultLabel = status.vaultLabel
    }
}

public protocol NativeMessagingVaultDelegate: Sendable {
    func nativeMessagingStatus() async -> NativeMessagingStatus
    func nativeMessagingMatches(for originURL: URL) async -> [NativeMessagingMatch]
    func nativeMessagingFillItem(id: UUID, origin: URL?, copyTotp: Bool) async -> Result<NativeMessagingFillPayload, NativeMessagingError>
    func nativeMessagingTOTP(id: UUID, origin: URL?) async -> Result<String, NativeMessagingError>
    func nativeMessagingGeneratePassword(mode: String) async -> Result<String, NativeMessagingError>
    func nativeMessagingSaveLogin(
        origin: URL,
        username: String,
        password: String,
        name: String?
    ) async -> NativeMessagingSaveResult
    func nativeMessagingUpdatePassword(
        id: UUID,
        password: String,
        origin: URL?
    ) async -> NativeMessagingSaveResult
    func nativeMessagingActiveTabUpdated(_ tab: NativeMessagingActiveTab) async
    func nativeMessagingRequestUnlock(method: String, secret: String?) async -> Bool
    func nativeMessagingRequestLock() async
}

public extension NativeMessagingVaultDelegate {
    func nativeMessagingTOTP(id: UUID, origin: URL?) async -> Result<String, NativeMessagingError> {
        let fill = await nativeMessagingFillItem(id: id, origin: origin, copyTotp: false)
        switch fill {
        case .success(let payload):
            if let totp = payload.totp, !totp.isEmpty {
                return .success(totp)
            }
            return .failure(.notFound)
        case .failure(let err):
            return .failure(err)
        }
    }

    func nativeMessagingGeneratePassword(mode: String) async -> Result<String, NativeMessagingError> {
        do {
            if mode == "passphrase" {
                return .success(try PassphraseOptions().generate())
            }
            return .success(try PasswordOptions().generate())
        } catch {
            return .failure(.failed("Could not generate password"))
        }
    }

    func nativeMessagingUpdatePassword(
        id: UUID,
        password: String,
        origin: URL?
    ) async -> NativeMessagingSaveResult {
        NativeMessagingSaveResult(saved: false, itemId: id, error: "Password update not supported")
    }

    func nativeMessagingRequestUnlock(method: String, secret: String?) async -> Bool { false }
    func nativeMessagingRequestLock() async {}
}

#if os(macOS)
public final class NativeMessagingServer: @unchecked Sendable {
    public enum WireFraming: Sendable {
        case ndjson
        case lengthPrefixed
    }

    public enum ServerError: Error, Sendable {
        case pathTooLong
        case socketCreateFailed(Int32)
        case bindFailed(Int32)
        case listenFailed(Int32)
    }

    public static var defaultSocketURL: URL {
        FileManager.default.homeDirectoryForCurrentUser
            .appendingPathComponent(".claviger", isDirectory: true)
            .appendingPathComponent("nm.sock", isDirectory: false)
    }

    public let socketURL: URL
    private let stateLock = NSLock()
    private let acceptQueue = DispatchQueue(label: "pro.claviger.native-messaging.accept", qos: .userInitiated)
    private var listenFD: Int32 = -1
    private var running = false
    private var delegate: (any NativeMessagingVaultDelegate)?
    private var activeClients: [Int32: WireFraming] = [:]
    private var latestActiveTab: NativeMessagingActiveTab?
    private let encoder: JSONEncoder
    private let decoder: JSONDecoder

    public init(socketURL: URL = NativeMessagingServer.defaultSocketURL) {
        self.socketURL = socketURL
        let enc = JSONEncoder()
        enc.dateEncodingStrategy = .iso8601
        self.encoder = enc
        let dec = JSONDecoder()
        dec.dateDecodingStrategy = .iso8601
        self.decoder = dec
    }

    deinit {
        stop()
    }

    public var currentActiveTab: NativeMessagingActiveTab? {
        stateLock.lock()
        defer { stateLock.unlock() }
        return latestActiveTab
    }

    public var connectedClientCount: Int {
        stateLock.lock()
        defer { stateLock.unlock() }
        return activeClients.count
    }

    public static func verifyPeerUID(fd: Int32, expectedUID: uid_t = getuid()) -> Bool {
        var cred = xucred()
        var len = socklen_t(MemoryLayout<xucred>.size)
        let rc = withUnsafeMutablePointer(to: &cred) { ptr in
            getsockopt(fd, SOL_LOCAL, LOCAL_PEERCRED, ptr, &len)
        }
        guard rc == 0, cred.cr_version == XUCRED_VERSION else {
            return false
        }
        return cred.cr_uid == expectedUID
    }

    public func start(delegate: any NativeMessagingVaultDelegate) throws {
        stateLock.lock()
        if running {
            self.delegate = delegate
            stateLock.unlock()
            return
        }
        self.delegate = delegate
        stateLock.unlock()

        let parentDir = socketURL.deletingLastPathComponent()
        try FileManager.default.createDirectory(
            at: parentDir,
            withIntermediateDirectories: true,
            attributes: [.posixPermissions: 0o700]
        )
        _ = chmod(parentDir.path, 0o700)

        let pathBytes = Array(socketURL.path.utf8)
        var addr = sockaddr_un()
        let maxLen = MemoryLayout.size(ofValue: addr.sun_path)
        guard pathBytes.count < maxLen else {
            throw ServerError.pathTooLong
        }

        unlink(socketURL.path)

        let fd = Darwin.socket(AF_UNIX, SOCK_STREAM, 0)
        guard fd >= 0 else {
            throw ServerError.socketCreateFailed(errno)
        }

        var noSigPipe: Int32 = 1
        _ = setsockopt(fd, SOL_SOCKET, SO_NOSIGPIPE, &noSigPipe, socklen_t(MemoryLayout<Int32>.size))

        addr.sun_family = sa_family_t(AF_UNIX)
        withUnsafeMutableBytes(of: &addr.sun_path) { rawBuf in
            rawBuf.initializeMemory(as: UInt8.self, repeating: 0)
            for (i, byte) in pathBytes.enumerated() {
                rawBuf[i] = byte
            }
        }

        let bindResult = withUnsafePointer(to: &addr) { ptr in
            ptr.withMemoryRebound(to: sockaddr.self, capacity: 1) { sockPtr in
                Darwin.bind(fd, sockPtr, socklen_t(MemoryLayout<sockaddr_un>.size))
            }
        }
        guard bindResult == 0 else {
            let err = errno
            Darwin.close(fd)
            throw ServerError.bindFailed(err)
        }

        _ = chmod(socketURL.path, 0o600)

        guard Darwin.listen(fd, 16) == 0 else {
            let err = errno
            Darwin.close(fd)
            unlink(socketURL.path)
            throw ServerError.listenFailed(err)
        }

        stateLock.lock()
        listenFD = fd
        running = true
        stateLock.unlock()

        acceptQueue.async { [weak self] in
            self?.acceptLoop(listenFD: fd)
        }
    }

    public func stop() {
        stateLock.lock()
        let fd = listenFD
        listenFD = -1
        running = false
        let clients = Array(activeClients.keys)
        activeClients.removeAll()
        stateLock.unlock()

        if fd >= 0 {
            Darwin.shutdown(fd, SHUT_RDWR)
            Darwin.close(fd)
        }
        for clientFD in clients {
            Darwin.shutdown(clientFD, SHUT_RDWR)
            Darwin.close(clientFD)
        }
        unlink(socketURL.path)
    }

    public func broadcastStatus(_ status: NativeMessagingStatus) {
        let event = NativeMessagingEvent(status: status)
        guard let payload = try? encoder.encode(event) else { return }

        stateLock.lock()
        let clients = activeClients
        stateLock.unlock()

        for (clientFD, framing) in clients {
            _ = writeFrame(payload, to: clientFD, framing: framing)
        }
    }

    public func handleRequestData(_ data: Data) async -> Data {
        do {
            let request = try decoder.decode(NativeMessagingRequest.self, from: data)
            let response = await dispatch(request)
            return (try? encoder.encode(response)) ?? Data("{\"ok\":false,\"type\":\"error\"}".utf8)
        } catch {
            let failure = NativeMessagingResponse.failure(
                type: "error",
                requestId: nil,
                error: "Malformed JSON request"
            )
            return (try? encoder.encode(failure)) ?? Data("{\"ok\":false,\"type\":\"error\"}".utf8)
        }
    }

    private func acceptLoop(listenFD: Int32) {
        while true {
            var clientAddr = sockaddr_un()
            var addrLen = socklen_t(MemoryLayout<sockaddr_un>.size)
            let clientFD = withUnsafeMutablePointer(to: &clientAddr) { ptr in
                ptr.withMemoryRebound(to: sockaddr.self, capacity: 1) { sockPtr in
                    Darwin.accept(listenFD, sockPtr, &addrLen)
                }
            }
            if clientFD < 0 {
                stateLock.lock()
                let stillRunning = running
                stateLock.unlock()
                if !stillRunning { break }
                if errno == EINTR { continue }
                break
            }

            var noSigPipe: Int32 = 1
            _ = setsockopt(clientFD, SOL_SOCKET, SO_NOSIGPIPE, &noSigPipe, socklen_t(MemoryLayout<Int32>.size))

            guard Self.verifyPeerUID(fd: clientFD) else {
                Darwin.close(clientFD)
                continue
            }

            stateLock.lock()
            activeClients[clientFD] = .ndjson
            stateLock.unlock()

            DispatchQueue.global(qos: .userInitiated).async { [weak self] in
                self?.serveClient(fd: clientFD)
            }
        }
    }

    private func serveClient(fd: Int32) {
        defer {
            stateLock.lock()
            activeClients.removeValue(forKey: fd)
            stateLock.unlock()
            Darwin.close(fd)
        }

        var framing: WireFraming?
        var buffer = Data()
        var chunk = [UInt8](repeating: 0, count: 4096)
        let maxFrameBytes = 1_048_576

        while true {
            let count = Darwin.read(fd, &chunk, chunk.count)
            if count <= 0 { break }
            buffer.append(chunk, count: count)

            if framing == nil {
                guard buffer.count >= 5 else { continue }
                let s = buffer.startIndex
                let isLengthPrefixed = buffer[s + 3] == 0 && (
                    buffer[s + 4] == UInt8(ascii: "{") ||
                    buffer[s + 4] == UInt8(ascii: " ") ||
                    buffer[s + 4] == UInt8(ascii: "\t")
                )
                let first = buffer[s]
                let detected: WireFraming = isLengthPrefixed
                    ? .lengthPrefixed
                    : ((first == UInt8(ascii: "{") || first == UInt8(ascii: " ") ||
                        first == UInt8(ascii: "\t") || first == UInt8(ascii: "\r") || first == UInt8(ascii: "\n"))
                        ? .ndjson
                        : .lengthPrefixed)
                framing = detected
                stateLock.lock()
                if activeClients[fd] != nil {
                    activeClients[fd] = detected
                }
                stateLock.unlock()
            }

            guard let activeFraming = framing else { continue }

            switch activeFraming {
            case .ndjson:
                while let newlineIndex = buffer.firstIndex(of: UInt8(ascii: "\n")) {
                    let line = Data(buffer[..<newlineIndex])
                    buffer.removeSubrange(...newlineIndex)
                    if line.isEmpty { continue }
                    if line.count > maxFrameBytes { return }
                    let responseData = runBlocking { await self.handleRequestData(line) }
                    if !writeFrame(responseData, to: fd, framing: .ndjson) { return }
                }
            case .lengthPrefixed:
                while buffer.count >= 4 {
                    let s = buffer.startIndex
                    let length = buffer.prefix(4).enumerated().reduce(UInt32(0)) { acc, pair in
                        acc | (UInt32(pair.element) << (pair.offset * 8))
                    }
                    let frameLen = Int(length)
                    guard frameLen > 0 && frameLen <= maxFrameBytes else { return }
                    guard buffer.count >= 4 + frameLen else { break }
                    let payload = Data(buffer[(s + 4)..<(s + 4 + frameLen)])
                    buffer.removeFirst(4 + frameLen)
                    let responseData = runBlocking { await self.handleRequestData(payload) }
                    if !writeFrame(responseData, to: fd, framing: .lengthPrefixed) { return }
                }
            }
        }
    }

    private func writeFrame(_ payload: Data, to fd: Int32, framing: WireFraming) -> Bool {
        var wire = Data()
        switch framing {
        case .ndjson:
            wire.append(payload)
            wire.append(UInt8(ascii: "\n"))
        case .lengthPrefixed:
            var len = UInt32(payload.count).littleEndian
            withUnsafeBytes(of: &len) { wire.append(contentsOf: $0) }
            wire.append(payload)
        }
        return wire.withUnsafeBytes { rawBuf -> Bool in
            guard let base = rawBuf.baseAddress else { return false }
            var totalWritten = 0
            while totalWritten < wire.count {
                let written = Darwin.write(fd, base.advanced(by: totalWritten), wire.count - totalWritten)
                if written <= 0 {
                    if errno == EINTR { continue }
                    return false
                }
                totalWritten += written
            }
            return true
        }
    }

    private func dispatch(_ request: NativeMessagingRequest) async -> NativeMessagingResponse {
        let currentDelegate = stateLock.withLock { delegate }

        guard let currentDelegate else {
            return .failure(type: request.type, requestId: request.requestId, error: "Vault delegate unavailable")
        }

        switch request.type {
        case "status", "vault.status":
            let st = await currentDelegate.nativeMessagingStatus()
            return NativeMessagingResponse(
                ok: true,
                type: request.type,
                requestId: request.requestId,
                unlocked: st.unlocked,
                phase: st.phase,
                isLocalVault: st.isLocalVault,
                touchIDEnrolled: st.touchIDEnrolled,
                pinEnrolled: st.pinEnrolled,
                vaultLabel: st.vaultLabel,
                activeTab: st.activeTab ?? currentActiveTab
            )

        case "get_matches", "vault.queryOrigin":
            guard let originURL = request.resolvedOriginURL else {
                return .failure(type: request.type, requestId: request.requestId, error: "Invalid or missing origin")
            }
            let st = await currentDelegate.nativeMessagingStatus()
            let matches = st.unlocked ? await currentDelegate.nativeMessagingMatches(for: originURL) : []
            return NativeMessagingResponse(
                ok: true,
                type: request.type,
                requestId: request.requestId,
                unlocked: st.unlocked,
                phase: st.phase,
                matches: matches
            )

        case "fill_item", "vault.resolveFill":
            guard let itemUUID = request.resolvedItemUUID else {
                return .failure(type: request.type, requestId: request.requestId, error: "Invalid or missing item id")
            }
            if request.userAction == "copyTOTP" {
                let totpResult = await currentDelegate.nativeMessagingTOTP(
                    id: itemUUID,
                    origin: request.resolvedOriginURL
                )
                switch totpResult {
                case .success(let code):
                    return NativeMessagingResponse(
                        ok: true,
                        type: request.type,
                        requestId: request.requestId,
                        itemId: itemUUID,
                        totp: code,
                        code: code,
                        value: code
                    )
                case .failure(let err):
                    return .failure(type: request.type, requestId: request.requestId, error: err.message)
                }
            }
            let shouldCopyTotp = request.userAction == nil || request.userAction == "fill"
            let result = await currentDelegate.nativeMessagingFillItem(
                id: itemUUID,
                origin: request.resolvedOriginURL,
                copyTotp: shouldCopyTotp
            )
            switch result {
            case .success(let payload):
                let resolvedValue: String?
                switch request.userAction {
                case "copyUsername": resolvedValue = payload.username
                case "copyPassword": resolvedValue = payload.password
                default: resolvedValue = nil
                }
                return NativeMessagingResponse(
                    ok: true,
                    type: request.type,
                    requestId: request.requestId,
                    itemId: payload.itemId,
                    username: payload.username,
                    password: payload.password,
                    totp: payload.totp,
                    totpCopied: payload.totpCopied,
                    value: resolvedValue
                )
            case .failure(let err):
                return .failure(type: request.type, requestId: request.requestId, error: err.message)
            }

        case "get_totp", "vault.totp":
            guard let itemUUID = request.resolvedItemUUID else {
                return .failure(type: request.type, requestId: request.requestId, error: "Invalid or missing item id")
            }
            let result = await currentDelegate.nativeMessagingTOTP(
                id: itemUUID,
                origin: request.resolvedOriginURL
            )
            switch result {
            case .success(let code):
                return NativeMessagingResponse(
                    ok: true,
                    type: request.type,
                    requestId: request.requestId,
                    itemId: itemUUID,
                    totp: code,
                    code: code,
                    value: code
                )
            case .failure(let err):
                return .failure(type: request.type, requestId: request.requestId, error: err.message)
            }

        case "generate_password", "vault.generatePassword":
            let mode = request.mode ?? "password"
            let result = await currentDelegate.nativeMessagingGeneratePassword(mode: mode)
            switch result {
            case .success(let generated):
                return NativeMessagingResponse(
                    ok: true,
                    type: request.type,
                    requestId: request.requestId,
                    password: generated,
                    mode: mode
                )
            case .failure(let err):
                return .failure(type: request.type, requestId: request.requestId, error: err.message)
            }

        case "save_login", "vault.saveLogin":
            guard let originURL = request.resolvedOriginURL else {
                return .failure(type: request.type, requestId: request.requestId, error: "Invalid or missing origin")
            }
            guard let password = request.password, !password.isEmpty else {
                return .failure(type: request.type, requestId: request.requestId, error: "Missing password")
            }
            let username = request.username ?? ""
            let result = await currentDelegate.nativeMessagingSaveLogin(
                origin: originURL,
                username: username,
                password: password,
                name: request.name
            )
            return NativeMessagingResponse(
                ok: result.saved,
                type: request.type,
                requestId: request.requestId,
                error: result.error,
                itemId: result.itemId,
                saved: result.saved
            )

        case "update_password", "vault.updatePassword":
            guard let itemUUID = request.resolvedItemUUID else {
                return .failure(type: request.type, requestId: request.requestId, error: "Invalid or missing item id")
            }
            guard let password = request.password, !password.isEmpty else {
                return .failure(type: request.type, requestId: request.requestId, error: "Missing password")
            }
            let result = await currentDelegate.nativeMessagingUpdatePassword(
                id: itemUUID,
                password: password,
                origin: request.resolvedOriginURL
            )
            return NativeMessagingResponse(
                ok: result.saved,
                type: request.type,
                requestId: request.requestId,
                error: result.error,
                itemId: result.itemId ?? itemUUID,
                saved: result.saved,
                updated: result.saved
            )

        case "active_tab_update", "quickAccess.activeTabChanged":
            guard let rawURL = request.url ?? request.origin, !rawURL.isEmpty else {
                return .failure(type: request.type, requestId: request.requestId, error: "Missing url")
            }
            let tab = NativeMessagingActiveTab(url: rawURL, title: request.title)
            stateLock.withLock { latestActiveTab = tab }
            await currentDelegate.nativeMessagingActiveTabUpdated(tab)
            return NativeMessagingResponse(
                ok: true,
                type: request.type,
                requestId: request.requestId,
                activeTab: tab,
                acknowledged: true
            )

        case "unlock", "vault.unlock":
            let method = request.method ?? "touchID"
            let unlocked = await currentDelegate.nativeMessagingRequestUnlock(
                method: method,
                secret: request.password
            )
            let st = await currentDelegate.nativeMessagingStatus()
            return NativeMessagingResponse(
                ok: unlocked,
                type: request.type,
                requestId: request.requestId,
                error: unlocked ? nil : "Unlock failed or cancelled",
                unlocked: st.unlocked,
                phase: st.phase
            )

        case "lock", "vault.lock":
            await currentDelegate.nativeMessagingRequestLock()
            return NativeMessagingResponse(
                ok: true,
                type: request.type,
                requestId: request.requestId,
                unlocked: false,
                phase: "locked",
                acknowledged: true
            )

        default:
            return .failure(type: request.type, requestId: request.requestId, error: "Unsupported message type: \(request.type)")
        }
    }

    private final class AsyncBox<V>: @unchecked Sendable {
        var value: V?
    }

    private func runBlocking<T: Sendable>(_ work: @escaping @Sendable () async -> T) -> T {
        let semaphore = DispatchSemaphore(value: 0)
        let box = AsyncBox<T>()
        Task {
            box.value = await work()
            semaphore.signal()
        }
        semaphore.wait()
        return box.value!
    }
}
#endif
