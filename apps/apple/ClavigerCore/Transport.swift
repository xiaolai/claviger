import Foundation
import Security
#if CLAVIGER_DEVICE_FIXTURE_BUILD
import Network
#endif

public enum PilotError: String, LocalizedError, Equatable, Sendable {
    case invalidServer, invalidCredentials, invalidInput, authenticationCode, unsupportedMFA, reauthenticate, signInRequired
    case wrongPassword, invalidSnapshot, unsupportedKey, unsupportedPolicy, storage, storeInUse, network, locked, localVaultOffline, unavailable
    case touchIDUnavailable, touchIDCancelled, extensionMemoryLimit
    case duplicateCreate, createRejected, createHistoryUnavailable
    case editUnsupported, editConflict, editUncertain, editSavedNeedsSync
    case attachmentIntegrity, attachmentPending, attachmentUncertain

    public var errorDescription: String? {
        switch self {
        case .invalidServer: "Enter a Vaultwarden HTTPS address without a path, username, or query."
        case .invalidCredentials: "Check your email, master password, and authenticator code."
        case .invalidInput: "Enter a valid value before continuing."
        case .authenticationCode: "Enter the six-digit code from your authenticator app."
        case .unsupportedMFA: "This account’s sign-in method is unavailable in this pilot."
        case .reauthenticate, .signInRequired: "Sign in again to refresh this vault."
        case .wrongPassword: "The master password was not accepted."
        case .touchIDUnavailable: "Touch ID could not unlock this vault. Use your master password."
        case .touchIDCancelled: nil
        case .extensionMemoryLimit: "Master password unlock requires more memory than iOS AutoFill allows. Unlock with Face ID, Touch ID, PIN, or open the main Claviger app."
        case .invalidSnapshot: "Claviger could not validate the encrypted vault snapshot."
        case .unsupportedKey: "This account uses encryption settings outside the pilot’s supported range."
        case .unsupportedPolicy: "This vault has an account policy the pilot cannot apply."
        case .storage: "Claviger could not access its protected local storage."
        case .storeInUse: "Another Claviger instance has this vault open. Close it to continue."
        case .network: "Could not connect securely to the configured server."
        case .locked: "Unlock the vault before completing this action."
        case .localVaultOffline: "This local vault is in read-only offline mode because the vault file could not be accessed. Reconnect or reselect the local vault file to save changes or import items."
        case .unavailable: "This action is unavailable for the selected item."
        case .duplicateCreate: "A save for this exact draft is still unconfirmed. Check your vault before recreating the item."
        case .createRejected: "Vaultwarden rejected this save. The draft is still available."
        case .createHistoryUnavailable: "Claviger could not verify its local save history."
        case .editUnsupported: "The server does not offer conditional editing for this item."
        case .editConflict: "The item changed. Reopen it before editing."
        case .editUncertain: "Claviger could not confirm the save. Check the item before trying again."
        case .editSavedNeedsSync: "The edit was saved. Sync to display the updated item."
        case .attachmentPending: "Retry or discard the pending attachment change before starting another."
        case .attachmentUncertain: "The attachment change could not be confirmed. Retry the saved operation."
        case .attachmentIntegrity: "Claviger could not verify the attachment. Sync the vault and try again."
        }
    }
}

public struct VaultEndpoint: Equatable, Sendable {
    public let canonical: String
    let origin: URL

    public init(_ input: String) throws {
        let trimmed = input.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.contains(where: { $0.isWhitespace || $0.isNewline || $0 == "\\" }),
              var parts = URLComponents(string: trimmed), parts.scheme?.lowercased() == "https",
              let host = parts.percentEncodedHost?.lowercased(), !host.isEmpty, !host.hasSuffix("."),
              host.utf8.allSatisfy({ (97...122).contains($0) || (48...57).contains($0) || [45, 46, 58, 91, 93].contains($0) }),
              parts.user == nil, parts.password == nil, parts.query == nil, parts.fragment == nil,
              parts.percentEncodedPath.isEmpty || parts.percentEncodedPath == "/",
              parts.port.map({ (1...65535).contains($0) }) ?? true else { throw PilotError.invalidServer }
        parts.scheme = "https"
        parts.percentEncodedHost = host
        if parts.port == 443 { parts.port = nil }
        parts.path = ""
        guard let url = parts.url, url.host != nil else { throw PilotError.invalidServer }
        origin = url
        canonical = url.absoluteString
    }

    enum Operation: Sendable {
        case prelogin(email: String)
        case login(email: String, hash: String, otp: String, device: UUID)
        case refresh(token: String)
        case sync
        case attachment(UUID, String)
        case attachmentWriteConfig
        case attachmentRevision(UUID)
        case uploadAttachment(UUID, AttachmentUpload)
        case removeAttachment(UUID, String, AttachmentMutationRequest)
        case initStandardAttachment(UUID, StandardAttachmentInit)
        case uploadStandardAttachmentData(UUID, String, StandardAttachmentData)
        case removeStandardAttachment(UUID, String)
        case createItem(EncryptedItem, account: UUID, keyID: String?)
        case createStandardCipher(Data)
        case importCiphers(Data)
        case itemEditConfig
        case getItemEdit(UUID)
        case patchItemEdit(UUID, ConditionalItemEditRequest)
        case getStandardCipher(UUID)
        case putStandardCipher(UUID, Data)
        case deleteStandardCipher(UUID)
        case createFolder(String)
        case renameFolder(UUID, String)
        case deleteFolder(UUID)
        case getLifecycle(UUID)
        case patchLifecycle(UUID, ItemLifecycleRequest)
        case standardLifecycle(UUID, ItemLifecycleAction)
        case websitePasskeyConfig
        case saveWebsitePasskey(UUID?, Data)

        var route: String {
            switch self {
            case .prelogin: "/identity/accounts/prelogin"
            case .login, .refresh: "/identity/connect/token"
            case .sync: "/api/sync"
            case .attachmentWriteConfig, .itemEditConfig: "/api/config"
            case .attachmentRevision(let item), .uploadAttachment(let item, _):
                "/api/ciphers/\(item.uuidString.lowercased())/claviger-attachments-v1"
            case .removeAttachment(let item, let id, _):
                "/api/ciphers/\(item.uuidString.lowercased())/claviger-attachments-v1/\(id)"
            case .attachment(let item, let id), .removeStandardAttachment(let item, let id),
                 .uploadStandardAttachmentData(let item, let id, _):
                "/api/ciphers/\(item.uuidString.lowercased())/attachment/\(id)"
            case .initStandardAttachment(let item, _):
                "/api/ciphers/\(item.uuidString.lowercased())/attachment/v2"
            case .createItem, .createStandardCipher: "/api/ciphers"
            case .importCiphers: "/api/ciphers/import"
            case .getItemEdit(let id), .patchItemEdit(let id, _):
                "/api/ciphers/\(id.uuidString.lowercased())/claviger-edit-v1"
            case .getStandardCipher(let id), .putStandardCipher(let id, _), .deleteStandardCipher(let id):
                "/api/ciphers/\(id.uuidString.lowercased())"
            case .createFolder: "/api/folders"
            case .renameFolder(let id, _), .deleteFolder(let id):
                "/api/folders/\(id.uuidString.lowercased())"
            case .getLifecycle(let id), .patchLifecycle(let id, _):
                "/api/ciphers/\(id.uuidString.lowercased())/claviger-lifecycle-v1"
            case .standardLifecycle(let id, let action):
                switch action {
                case .trash: "/api/ciphers/\(id.uuidString.lowercased())/delete"
                case .restore: "/api/ciphers/\(id.uuidString.lowercased())/restore"
                case .archive: "/api/ciphers/\(id.uuidString.lowercased())/archive"
                case .unarchive: "/api/ciphers/\(id.uuidString.lowercased())/unarchive"
                }
            case .websitePasskeyConfig: "/api/config"
            case .saveWebsitePasskey(let id, _):
                id.map { "/api/ciphers/\($0.uuidString.lowercased())/claviger-edit-v1" }
                    ?? "/api/ciphers/claviger-create-v1"
            }
        }
    }

    func request(_ operation: Operation, token: String? = nil, allowItemCreate: Bool = false, allowItemEdit: Bool = false,
                 allowWebsitePasskey: Bool = false, allowAttachmentWrite: Bool = false) throws -> URLRequest {
        guard let url = URL(string: canonical + operation.route) else { throw PilotError.invalidServer }
        var request = URLRequest(url: url)
        #if os(iOS)
        let clientAgent = "Claviger iOS"
        #else
        let clientAgent = "Claviger macOS"
        #endif
        request.setValue("application/json", forHTTPHeaderField: "Accept")
        request.setValue(clientAgent, forHTTPHeaderField: "User-Agent")
        request.setValue("desktop", forHTTPHeaderField: "Bitwarden-Client-Name")
        request.setValue("2026.11.1", forHTTPHeaderField: "Bitwarden-Client-Version")
        request.setValue("7", forHTTPHeaderField: "Device-Type")
        switch operation {
        case .prelogin(let email):
            request.httpMethod = "POST"
            request.setValue("application/json", forHTTPHeaderField: "Content-Type")
            request.httpBody = try JSONEncoder().encode(["email": email])
        case .login(let email, let hash, let otp, let device):
            var form = [
                "grant_type": "password", "username": email, "password": hash, "scope": "api offline_access",
                "client_id": "desktop", "deviceType": "7", "deviceIdentifier": device.uuidString.lowercased(),
                "deviceName": clientAgent,
            ]
            if !otp.isEmpty {
                form["twoFactorProvider"] = "0"
                form["twoFactorToken"] = otp
                form["twoFactorRemember"] = "0"
            }
            request.setValue(Data(email.utf8).base64EncodedString().replacingOccurrences(of: "+", with: "-")
                .replacingOccurrences(of: "/", with: "_").replacingOccurrences(of: "=", with: ""),
                             forHTTPHeaderField: "Auth-Email")
            writeForm(form, to: &request)
        case .refresh(let refreshToken):
            writeForm(["grant_type": "refresh_token", "client_id": "desktop", "refresh_token": refreshToken], to: &request)
        case .attachmentWriteConfig:
            guard allowAttachmentWrite else { throw PilotError.unavailable }
            request.httpMethod = "GET"
            return request
        case .itemEditConfig:
            guard allowItemEdit else { throw PilotError.unavailable }
            request.httpMethod = "GET"
            return request
        case .websitePasskeyConfig:
            guard allowWebsitePasskey else { throw PilotError.unavailable }
            request.httpMethod = "GET"
            return request
        case .sync, .attachment, .attachmentRevision, .uploadAttachment, .removeAttachment, .initStandardAttachment, .uploadStandardAttachmentData, .removeStandardAttachment, .createItem, .createStandardCipher, .importCiphers, .getItemEdit, .patchItemEdit, .getStandardCipher, .putStandardCipher, .deleteStandardCipher, .createFolder, .renameFolder, .deleteFolder, .getLifecycle, .patchLifecycle, .standardLifecycle, .saveWebsitePasskey:
            guard let token, !token.isEmpty, token.utf8.allSatisfy({ (33...126).contains($0) }) else {
                throw PilotError.reauthenticate
            }
            request.httpMethod = "GET"
            request.setValue("Bearer \(token)", forHTTPHeaderField: "Authorization")
            if case .createItem(let note, let account, let keyID) = operation {
                guard allowItemCreate else { throw PilotError.unavailable }
                request.httpMethod = "POST"
                request.setValue("application/json", forHTTPHeaderField: "Content-Type")
                request.httpBody = try note.requestBody(account: account, keyID: keyID)
                return request
            }
            if case .createStandardCipher(let body) = operation {
                guard allowItemCreate || allowWebsitePasskey else { throw PilotError.unavailable }
                request.httpMethod = "POST"
                request.setValue("application/json", forHTTPHeaderField: "Content-Type")
                request.httpBody = body
                return request
            }
            if case .importCiphers(let body) = operation {
                guard allowItemCreate, !body.isEmpty else { throw PilotError.unavailable }
                request.httpMethod = "POST"
                request.setValue("application/json", forHTTPHeaderField: "Content-Type")
                request.httpBody = body
                return request
            }
            switch operation {
            case .saveWebsitePasskey(let id, let body):
                guard allowWebsitePasskey, !body.isEmpty, body.count <= 32 * 1024 else { throw PilotError.unavailable }
                request.httpMethod = id == nil ? "POST" : "PATCH"
                request.setValue("application/json", forHTTPHeaderField: "Content-Type")
                request.httpBody = body
                return request
            case .attachment(_, let id):
                guard VaultAttachment.validID(id) else { throw PilotError.unavailable }
                return request
            case .attachmentRevision:
                guard allowAttachmentWrite else { throw PilotError.unavailable }
                return request
            case .uploadAttachment(_, let upload):
                guard allowAttachmentWrite else { throw PilotError.unavailable }
                let multipart = try upload.multipart()
                request.httpMethod = "POST"
                request.setValue("multipart/form-data; boundary=" + multipart.boundary, forHTTPHeaderField: "Content-Type")
                request.httpBody = multipart.body
                return request
            case .initStandardAttachment(_, let initPayload):
                guard allowAttachmentWrite else { throw PilotError.unavailable }
                request.httpMethod = "POST"
                request.setValue("application/json", forHTTPHeaderField: "Content-Type")
                request.httpBody = try JSONEncoder().encode(initPayload)
                return request
            case .uploadStandardAttachmentData(_, let id, let dataPayload):
                guard allowAttachmentWrite, VaultAttachment.validID(id) else { throw PilotError.unavailable }
                let multipart = dataPayload.multipart()
                request.httpMethod = "POST"
                request.setValue("multipart/form-data; boundary=" + multipart.boundary, forHTTPHeaderField: "Content-Type")
                request.httpBody = multipart.body
                return request
            case .removeAttachment(_, let id, let removal):
                guard allowAttachmentWrite, VaultAttachment.validID(id) else { throw PilotError.unavailable }
                request.httpMethod = "DELETE"
                request.setValue("application/json", forHTTPHeaderField: "Content-Type")
                request.httpBody = try JSONEncoder().encode(removal)
                return request
            case .removeStandardAttachment(_, let id):
                guard allowAttachmentWrite, VaultAttachment.validID(id) else { throw PilotError.unavailable }
                request.httpMethod = "DELETE"
                return request
            case .getItemEdit, .getLifecycle:
                guard allowItemEdit else { throw PilotError.unavailable }
                return request
            case .getStandardCipher:
                guard allowItemEdit || allowWebsitePasskey else { throw PilotError.unavailable }
                return request
            case .patchItemEdit(_, let edit):
                guard allowItemEdit else { throw PilotError.unavailable }
                request.httpMethod = "PATCH"
                request.setValue("application/json", forHTTPHeaderField: "Content-Type")
                request.httpBody = try JSONEncoder().encode(edit)
                return request
            case .putStandardCipher(_, let body):
                guard allowItemEdit || allowWebsitePasskey, !body.isEmpty else { throw PilotError.unavailable }
                request.httpMethod = "PUT"
                request.setValue("application/json", forHTTPHeaderField: "Content-Type")
                request.httpBody = body
                return request
            case .deleteStandardCipher:
                guard allowItemEdit else { throw PilotError.unavailable }
                request.httpMethod = "DELETE"
                return request
            case .createFolder(let encryptedName):
                guard allowItemEdit, !encryptedName.isEmpty else { throw PilotError.unavailable }
                request.httpMethod = "POST"
                request.setValue("application/json", forHTTPHeaderField: "Content-Type")
                request.httpBody = try JSONSerialization.data(withJSONObject: ["name": encryptedName])
                return request
            case .renameFolder(_, let encryptedName):
                guard allowItemEdit, !encryptedName.isEmpty else { throw PilotError.unavailable }
                request.httpMethod = "PUT"
                request.setValue("application/json", forHTTPHeaderField: "Content-Type")
                request.httpBody = try JSONSerialization.data(withJSONObject: ["name": encryptedName])
                return request
            case .deleteFolder:
                guard allowItemEdit else { throw PilotError.unavailable }
                request.httpMethod = "DELETE"
                return request
            case .patchLifecycle(_, let edit):
                guard allowItemEdit else { throw PilotError.unavailable }
                request.httpMethod = "PATCH"
                request.setValue("application/json", forHTTPHeaderField: "Content-Type")
                request.httpBody = try JSONEncoder().encode(edit)
                return request
            case .standardLifecycle:
                guard allowItemEdit else { throw PilotError.unavailable }
                request.httpMethod = "PUT"
                return request
            default: break
            }
        }
        guard allows(request) else { throw PilotError.invalidServer }
        return request
    }

    func attachmentURL(_ raw: String, item: UUID, id: String) throws -> URL {
        guard VaultAttachment.validID(id) else { throw PilotError.unavailable }
        let prefix = "\(canonical)/attachments/\(item.uuidString.lowercased())/\(id)?token="
        guard raw.hasPrefix(prefix), raw.utf8.count <= 4096 else { throw PilotError.attachmentIntegrity }
        let token = raw.dropFirst(prefix.count).utf8
        guard !token.isEmpty, token.allSatisfy({
            (48...57).contains($0) || (65...90).contains($0) || (97...122).contains($0) || [45, 46, 95].contains($0)
        }), let url = URL(string: raw), url.absoluteString == raw else { throw PilotError.attachmentIntegrity }
        return url
    }

    func allows(_ request: URLRequest) -> Bool {
        let authorized = request.value(forHTTPHeaderField: "Authorization")
        guard request.httpBodyStream == nil, request.value(forHTTPHeaderField: "Device-Type") == "7" else { return false }
        switch (request.httpMethod, request.url?.absoluteString) {
        case ("GET", canonical + "/api/sync"):
            return request.httpBody == nil && authorized?.hasPrefix("Bearer ") == true
        case ("POST", canonical + "/identity/accounts/prelogin"):
            guard authorized == nil, request.value(forHTTPHeaderField: "Content-Type") == "application/json",
                  let data = request.httpBody, let form = try? JSONDecoder().decode([String: String].self, from: data) else { return false }
            return Set(form.keys) == ["email"]
        case ("POST", canonical + "/identity/connect/token"):
            guard authorized == nil, request.value(forHTTPHeaderField: "Content-Type") == "application/x-www-form-urlencoded",
                  let data = request.httpBody, let body = String(data: data, encoding: .utf8),
                  let items = URLComponents(string: "?" + body)?.queryItems else { return false }
            let keys = Set(items.map(\.name))
            guard keys.count == items.count, items.first(where: { $0.name == "client_id" })?.value == "desktop" else { return false }
            switch items.first(where: { $0.name == "grant_type" })?.value {
            case "refresh_token": return keys == ["client_id", "grant_type", "refresh_token"]
            case "password":
                let login: Set<String> = ["client_id", "deviceIdentifier", "deviceName", "deviceType", "grant_type", "password", "scope", "username"]
                guard items.first(where: { $0.name == "deviceType" })?.value == "7",
                      items.first(where: { $0.name == "scope" })?.value == "api offline_access" else { return false }
                if keys == login { return true }
                return keys == login.union(["twoFactorProvider", "twoFactorRemember", "twoFactorToken"])
                    && items.first(where: { $0.name == "twoFactorProvider" })?.value == "0"
                    && items.first(where: { $0.name == "twoFactorRemember" })?.value == "0"
            default: return false
            }
        default: return false
        }
    }

    private func writeForm(_ form: [String: String], to request: inout URLRequest) {
        let allowed = CharacterSet(charactersIn: "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-._~")
        let body = form.sorted { $0.key < $1.key }.map { key, value in
            "\(key)=\(value.addingPercentEncoding(withAllowedCharacters: allowed) ?? "")"
        }.joined(separator: "&")
        request.httpMethod = "POST"
        request.setValue("application/x-www-form-urlencoded", forHTTPHeaderField: "Content-Type")
        request.httpBody = Data(body.utf8)
    }
}

protocol VaultTransport: Sendable {
    func performSend(_ operation: VaultEndpoint.Operation, token: String?,
                     allowAttachmentWrite: Bool, allowItemCreate: Bool,
                     allowItemEdit: Bool, allowWebsitePasskey: Bool) async throws -> (Data, Int)
    func attachmentLocation(item: UUID, expected: AttachmentRecord, token: String) async throws -> URL
    func attachmentBytes(_ location: URL, size: Int) async throws -> Data
    func downloadedAttachmentBytes(_ location: URL, maxBytes: Int) async throws -> Data
}

extension VaultTransport {
    func downloadedAttachmentBytes(_ location: URL, maxBytes: Int) async throws -> Data {
        try await attachmentBytes(location, size: maxBytes)
    }

    func send(_ operation: VaultEndpoint.Operation, token: String? = nil,
              allowAttachmentWrite: Bool = false, allowItemCreate: Bool = false,
              allowItemEdit: Bool = false, allowWebsitePasskey: Bool = false) async throws -> (Data, Int) {
        try await performSend(operation, token: token,
                              allowAttachmentWrite: allowAttachmentWrite, allowItemCreate: allowItemCreate,
                              allowItemEdit: allowItemEdit, allowWebsitePasskey: allowWebsitePasskey)
    }
}

final class ReadOnlyTransport: VaultTransport, Sendable {
    private let endpoint: VaultEndpoint
    private let session: URLSession
    private let delegate: RedirectBlocker
    #if CLAVIGER_DEVICE_FIXTURE_BUILD
    private let fixturePath: NWPathMonitor?
    #endif

    init(endpoint: VaultEndpoint, fixtureCA: Data?) throws {
        self.endpoint = endpoint
        let config = URLSessionConfiguration.ephemeral
        config.httpCookieStorage = nil
        config.urlCredentialStorage = nil
        config.urlCache = nil
        config.httpShouldSetCookies = false
        config.requestCachePolicy = .reloadIgnoringLocalCacheData
        config.timeoutIntervalForRequest = 12
        config.timeoutIntervalForResource = 30
        #if CLAVIGER_DEVICE_FIXTURE_BUILD
        // Give a newly launched fixture time to acquire its local network path.
        let diagnoseFixture = CommandLine.arguments.contains("--fixture-run")
        config.waitsForConnectivity = diagnoseFixture
        fixturePath = diagnoseFixture ? NWPathMonitor() : nil
        #endif
        delegate = try RedirectBlocker(endpoint: endpoint, fixtureCA: fixtureCA)
        session = URLSession(configuration: config, delegate: delegate, delegateQueue: nil)
        #if CLAVIGER_DEVICE_FIXTURE_BUILD
        fixturePath?.start(queue: DispatchQueue(label: "pro.claviger.fixture-network"))
        #endif
    }

    func attachmentLocation(item: UUID, expected: AttachmentRecord, token: String) async throws -> URL {
        let request = try endpoint.request(.attachment(item, expected.id), token: token)
        let metadata = try await attachmentResponse(request, limit: 8192, allowsAuthenticationFailure: true)
        let fresh = try wireDecoder().decode(AttachmentRecord.self, from: metadata)
        guard fresh.matches(expected), let raw = fresh.url else { throw PilotError.attachmentIntegrity }
        return try endpoint.attachmentURL(raw, item: item, id: expected.id)
    }

    func attachmentBytes(_ url: URL, size: Int) async throws -> Data {
        let encrypted = try await downloadedAttachmentBytes(url, maxBytes: size)
        guard encrypted.count == size else { throw PilotError.attachmentIntegrity }
        return encrypted
    }

    func downloadedAttachmentBytes(_ url: URL, maxBytes: Int) async throws -> Data {
        guard (1...VaultAttachment.maximumSize).contains(maxBytes) else { throw PilotError.attachmentIntegrity }
        return try await attachmentResponse(URLRequest(url: url), limit: maxBytes, allowsAuthenticationFailure: false)
    }

    private func attachmentResponse(_ request: URLRequest, limit: Int, allowsAuthenticationFailure: Bool) async throws -> Data {
        let (bytes, response) = try await session.bytes(for: request, delegate: delegate)
        defer { bytes.task.cancel() }
        guard let http = response as? HTTPURLResponse, http.url == request.url else { throw PilotError.network }
        if http.statusCode == 401 && allowsAuthenticationFailure { throw PilotError.reauthenticate }
        if http.statusCode == 404 || http.statusCode == 410 { throw PilotError.unavailable }
        if http.statusCode != 200 { throw PilotError.network }
        guard http.expectedContentLength <= Int64(limit) else {
            throw PilotError.attachmentIntegrity
        }
        var result = Data()
        if http.expectedContentLength > 0 { result.reserveCapacity(Int(http.expectedContentLength)) }
        for try await byte in bytes {
            guard result.count < limit else { throw PilotError.attachmentIntegrity }
            result.append(byte)
        }
        return result
    }

    deinit {
        session.invalidateAndCancel()
        #if CLAVIGER_DEVICE_FIXTURE_BUILD
        fixturePath?.cancel()
        #endif
    }

    func waitForVaultChange(token: String) async throws {
        guard !token.isEmpty, token.utf8.allSatisfy({ (33...126).contains($0) }),
              var parts = URLComponents(url: endpoint.origin, resolvingAgainstBaseURL: false) else {
            throw PilotError.reauthenticate
        }
        parts.scheme = "wss"
        parts.path = "/notifications/hub"
        guard let url = parts.url else { throw PilotError.invalidServer }
        var request = URLRequest(url: url)
        request.setValue("Bearer \(token)", forHTTPHeaderField: "Authorization")
        let socket = session.webSocketTask(with: request)
        try await VaultNotifications.wait(using: socket)
    }

    func performSend(_ operation: VaultEndpoint.Operation, token: String?,
                     allowAttachmentWrite: Bool, allowItemCreate: Bool,
                     allowItemEdit: Bool, allowWebsitePasskey: Bool) async throws -> (Data, Int) {
        var request = try endpoint.request(operation, token: token, allowItemCreate: allowItemCreate,
                                           allowItemEdit: allowItemEdit, allowWebsitePasskey: allowWebsitePasskey,
                                           allowAttachmentWrite: allowAttachmentWrite)
        if ["POST", "PATCH", "DELETE"].contains(request.httpMethod), token != nil, let body = request.httpBody {
            request.httpBody = nil
            request.httpBodyStream = InputStream(data: body)
            request.setValue(String(body.count), forHTTPHeaderField: "Content-Length")
        }
        let cap = 24 * 1024 * 1024
        do {
            let (bytes, response) = try await session.bytes(for: request, delegate: delegate)
            defer { bytes.task.cancel() }
            guard let http = response as? HTTPURLResponse, http.url == request.url,
                  !(300..<400).contains(http.statusCode), response.expectedContentLength <= Int64(cap) else {
                throw PilotError.network
            }
            var payload = Data()
            if response.expectedContentLength > 0 { payload.reserveCapacity(Int(response.expectedContentLength)) }
            for try await byte in bytes {
                guard payload.count < cap else { throw PilotError.network }
                payload.append(byte)
            }
            return (payload, http.statusCode)
        } catch {
            if case .createItem = operation, let failure = error as? URLError,
               [.cannotFindHost, .cannotConnectToHost, .serverCertificateUntrusted,
                .serverCertificateHasBadDate, .serverCertificateHasUnknownRoot,
                .serverCertificateNotYetValid].contains(failure.code) {
                throw PilotError.createRejected
            }
            #if CLAVIGER_DEVICE_FIXTURE_BUILD
            if CommandLine.arguments.contains("--fixture-run"), let failure = error as? URLError {
                throw DeviceFixtureNetworkFailure(failure, path: fixturePath?.currentPath)
            }
            #endif
            throw PilotError.network
        }
    }
}

#if CLAVIGER_DEVICE_FIXTURE_BUILD
private struct DeviceFixtureNetworkFailure: LocalizedError {
    let code: Int
    let localNetworkProhibited: Bool
    let pathStatus: String
    let supportsIPv4: Bool
    let usesWiFi: Bool
    let transportCode: Int?

    init(_ failure: URLError, path: NWPath?) {
        code = failure.errorCode
        localNetworkProhibited = failure.userInfo.values.contains {
            String(describing: $0).localizedCaseInsensitiveContains("local network prohibited")
        }
        switch path?.status {
        case .satisfied: pathStatus = "satisfied"
        case .unsatisfied: pathStatus = "unsatisfied"
        case .requiresConnection: pathStatus = "requires connection"
        default: pathStatus = "unavailable"
        }
        supportsIPv4 = path?.supportsIPv4 ?? false
        usesWiFi = path?.usesInterfaceType(.wifi) ?? false
        let underlying = failure.userInfo[NSUnderlyingErrorKey] as? NSError
        transportCode = underlying?.domain == NSPOSIXErrorDomain ? underlying?.code : nil
    }

    var errorDescription: String? {
        let transport = transportCode.map(String.init) ?? "none"
        return "Fixture HTTPS failed (URL error \(code), local network prohibited: \(localNetworkProhibited), " +
            "path: \(pathStatus), IPv4: \(supportsIPv4), Wi-Fi: \(usesWiFi), POSIX: \(transport))."
    }
}
#endif

#if CLAVIGER_FIXTURE_BUILD
enum FixtureTLS {
    static func permits(host: String) -> Bool {
        #if CLAVIGER_DEVICE_FIXTURE_BUILD
        let parts = host.split(separator: ".", omittingEmptySubsequences: false)
        let address = parts.compactMap { UInt8($0) }
        guard address.count == 4, address.map({ String($0) }).joined(separator: ".") == host else { return false }
        return address[0] == 10 || (address[0] == 100 && (64...127).contains(address[1])) ||
            (address[0] == 172 && (16...31).contains(address[1])) ||
            (address[0] == 192 && address[1] == 168)
        #else
        return host == "localhost"
        #endif
    }
}
#endif

private final class RedirectBlocker: NSObject, URLSessionTaskDelegate, Sendable {
    func urlSession(_ session: URLSession, task: URLSessionTask,
                    needNewBodyStream completionHandler: @escaping @Sendable (InputStream?) -> Void) {
        // Never replay an authenticated mutation whose delivery is uncertain.
        completionHandler(nil)
    }

    #if CLAVIGER_FIXTURE_BUILD
    private let fixtureCA: Data?
    private let fixtureHost: String
    private let fixturePort: Int
    #endif

    init(endpoint: VaultEndpoint, fixtureCA: Data?) throws {
        #if CLAVIGER_FIXTURE_BUILD
        let host = endpoint.origin.host ?? ""
        guard fixtureCA == nil || FixtureTLS.permits(host: host) else { throw PilotError.invalidServer }
        self.fixtureCA = fixtureCA
        fixtureHost = host
        fixturePort = endpoint.origin.port ?? 443
        #else
        guard fixtureCA == nil else { throw PilotError.invalidServer }
        #endif
    }

    func urlSession(_ session: URLSession, task: URLSessionTask,
                    willPerformHTTPRedirection response: HTTPURLResponse, newRequest request: URLRequest,
                    completionHandler: @escaping @Sendable (URLRequest?) -> Void) {
        completionHandler(nil)
    }

    func urlSession(_ session: URLSession, task: URLSessionTask, didReceive challenge: URLAuthenticationChallenge,
                    completionHandler: @escaping @Sendable (URLSession.AuthChallengeDisposition, URLCredential?) -> Void) {
        urlSession(session, didReceive: challenge, completionHandler: completionHandler)
    }

    func urlSession(_ session: URLSession, didReceive challenge: URLAuthenticationChallenge,
                    completionHandler: @escaping @Sendable (URLSession.AuthChallengeDisposition, URLCredential?) -> Void) {
        guard challenge.protectionSpace.authenticationMethod == NSURLAuthenticationMethodServerTrust else {
            completionHandler(.cancelAuthenticationChallenge, nil)
            return
        }
        #if CLAVIGER_FIXTURE_BUILD
        if let fixtureCA {
            let space = challenge.protectionSpace
            guard space.host == fixtureHost, space.port == fixturePort,
                  let trust = space.serverTrust,
                  let certificate = SecCertificateCreateWithData(nil, fixtureCA as CFData),
                  SecTrustSetPolicies(trust, SecPolicyCreateSSL(true, fixtureHost as CFString)) == errSecSuccess,
                  SecTrustSetAnchorCertificates(trust, [certificate] as CFArray) == errSecSuccess,
                  SecTrustSetAnchorCertificatesOnly(trust, true) == errSecSuccess,
                  SecTrustEvaluateWithError(trust, nil) else {
                completionHandler(.cancelAuthenticationChallenge, nil)
                return
            }
            completionHandler(.useCredential, URLCredential(trust: trust))
            return
        }
        #endif
        completionHandler(.performDefaultHandling, nil)
    }
}
