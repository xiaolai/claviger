import Darwin
import Foundation
import Security

struct SafariVaultTransport {
    static let applicationIdentifier = "pro.claviger.native"
    private static let maxBodyBytes = 32 * 1024
    private static let maxResponseBytes = 32 * 1024 * 1024
    private static let tokenRoute = "/identity/connect/token"
    private static let createRoute = "/api/ciphers/claviger-create-v1"
    private static let createFields: [String: Set<String>] = [
        "secureNote": ["notes"],
        "card": ["cardholderName", "brand", "number", "expMonth", "expYear", "code"],
        "identity": ["title", "firstName", "middleName", "lastName", "username", "company", "email",
                     "phone", "address1", "address2", "address3", "city", "state", "postalCode",
                     "country", "ssn", "passportNumber", "licenseNumber"],
    ]
    private static let permittedHeaders: Set<String> = [
        "accept", "auth-email", "authorization", "bitwarden-client-name", "bitwarden-client-version",
        "bitwarden-package-type", "content-type", "device-type", "x-device-identifier", "x-request-email",
    ]
    private static let tokenFields: Set<String> = [
        "grant_type", "client_id", "scope", "username", "password", "refresh_token", "devicetype",
        "deviceidentifier", "devicename", "authrequest", "twofactortoken", "twofactorprovider",
        "twofactorremember", "newdeviceotp",
    ]
    private static let formBytes = Set("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-._~*%&=+".utf8)

    private struct Configuration: Decodable {
        let origin: URL
        let routes: [String: Set<String>]
        let conditionalWrites: Bool?
        let personalCreates: Bool?
        let websitePasskeyWrites: Bool?
        let attachmentWrites: Bool?
    }

    private let config: Configuration
    private let fixtureCA: Data?
    var origin: URL { config.origin }

    enum RecoveryKind: String {
        case attachment = "attachment-recovery-v1"
        case create = "create-recovery-v1"
        case passkey = "passkey-recovery-v1"

        var directory: String {
            switch self {
            case .attachment: "ClavigerAttachmentRecovery-v1"
            case .create: "ClavigerCreateRecovery-v1"
            case .passkey: "ClavigerPasskeyRecovery-v1"
            }
        }

        var sealedLimit: Int { self == .attachment ? 128 * 1024 : 64 * 1024 }
    }

    init(configuration: Data, fixtureCA: Data? = nil) throws {
        let config = try JSONDecoder().decode(Configuration.self, from: configuration)
        guard let origin = URLComponents(url: config.origin, resolvingAgainstBaseURL: false),
              origin.scheme == "https", let host = origin.host, !host.isEmpty,
              origin.user == nil, origin.password == nil, origin.path.isEmpty, origin.query == nil,
              origin.fragment == nil, origin.port.map({ (1...65535).contains($0) }) ?? true,
              fixtureCA == nil || (host == "localhost" && origin.port != nil),
              config.personalCreates != true || config.conditionalWrites == true,
              config.websitePasskeyWrites != true || config.personalCreates == true,
              config.attachmentWrites != true || config.conditionalWrites == true,
              config.routes.keys.allSatisfy({ $0 == "GET" || $0 == "POST" }),
              config.routes.values.joined().allSatisfy(Self.isCanonicalRoute) else {
            throw URLError(.badURL)
        }
        self.config = config
        self.fixtureCA = fixtureCA
    }

    func handle(_ request: URLRequest) async -> [String: Any] {
        do {
            let configuration = URLSessionConfiguration.ephemeral
            configuration.urlCache = nil
            configuration.httpCookieStorage = nil
            configuration.httpShouldSetCookies = false
            configuration.urlCredentialStorage = nil
            configuration.timeoutIntervalForRequest = 12
            configuration.timeoutIntervalForResource = 18
            let delegate = SafariVaultSessionDelegate(origin: config.origin, fixtureCA: fixtureCA)
            let session = URLSession(configuration: configuration, delegate: delegate, delegateQueue: nil)
            defer { session.invalidateAndCancel() }
            let (bytes, result) = try await session.bytes(for: request)
            guard let response = result as? HTTPURLResponse, response.url == request.url,
                  (200...599).contains(response.statusCode), !(300...399).contains(response.statusCode),
                  response.expectedContentLength <= Int64(Self.maxResponseBytes) else {
                throw URLError(.badServerResponse)
            }
            var body = Data()
            if response.expectedContentLength > 0 {
                body.reserveCapacity(Int(response.expectedContentLength))
            }
            for try await byte in bytes {
                guard body.count < Self.maxResponseBytes else { throw URLError(.dataLengthExceedsMaximum) }
                body.append(byte)
            }
            return [
                "status": response.statusCode,
                "bodyBase64": body.base64EncodedString(),
                "contentType": response.value(forHTTPHeaderField: "Content-Type") ?? "",
            ]
        } catch {
            return ["failed": true]
        }
    }

    func makeRequest(_ message: Any) throws -> URLRequest {
        if let attachment = message as? [String: Any], attachment["type"] as? String == "attachment-request-v1" {
            return try makeAttachmentRequest(attachment)
        }
        guard let message = message as? [String: Any], message["type"] as? String == "vault-request-v1",
              message["origin"] as? String == config.origin.absoluteString,
              let method = message["method"] as? String,
              let route = message["route"] as? String,
              let url = URL(string: config.origin.absoluteString + route),
              let headers = message["headers"] as? [String: String], headers.count <= 32,
              let body = message["body"] as? String, body.utf8.count <= Self.maxBodyBytes else {
            throw URLError(.unsupportedURL)
        }
        let itemRoute = config.conditionalWrites == true && Self.isConditionalItemRoute(route)
        let creation = config.personalCreates == true && route == Self.createRoute && method == "POST"
        guard itemRoute
                ? ((method == "GET" && body.isEmpty) || method == "PATCH")
                : (creation || (config.routes[method]?.contains(route) == true && (method == "POST" || body.isEmpty))) else {
            throw URLError(.unsupportedURL)
        }
        if itemRoute || creation {
            guard let authorization = headers["authorization"], authorization.hasPrefix("Bearer "),
                  !authorization.dropFirst(7).isEmpty,
                  authorization.dropFirst(7).utf8.allSatisfy({ (33...126).contains($0) }) else {
                throw URLError(.userAuthenticationRequired)
            }
            if method == "PATCH" {
                guard headers["content-type"] == "application/json",
                      Self.validConditionalBody(body, route: route, passkeys: config.websitePasskeyWrites == true) else {
                    throw URLError(.badURL)
                }
            }
            if creation {
                guard headers["content-type"] == "application/json",
                      Self.validCreateBody(body, passkeys: config.websitePasskeyWrites == true) else {
                    throw URLError(.badURL)
                }
            }
        }

        if route == Self.tokenRoute {
            guard headers["content-type"]?.split(separator: ";", maxSplits: 1).first?
                .trimmingCharacters(in: .whitespacesAndNewlines).lowercased() == "application/x-www-form-urlencoded",
                  body.utf8.allSatisfy(Self.formBytes.contains), body.removingPercentEncoding != nil else {
                throw URLError(.badURL)
            }
            let form = URLComponents(string: "https://localhost/?" + body.replacingOccurrences(of: "+", with: "%20"))
            var fields: [String: String] = [:]
            for item in form?.queryItems ?? [] {
                let key = item.name.lowercased()
                guard item.name.utf8.allSatisfy({ $0 < 128 }), Self.tokenFields.contains(key),
                      fields[key] == nil, let value = item.value else {
                    throw URLError(.badURL)
                }
                fields[key] = value
            }
            guard fields["grant_type"] == "password" || fields["grant_type"] == "refresh_token" else {
                throw URLError(.badURL)
            }
        }

        var request = URLRequest(url: url, cachePolicy: .reloadIgnoringLocalCacheData)
        request.httpMethod = method
        for (name, value) in headers where Self.permittedHeaders.contains(name) {
            guard value.utf8.count <= 8192, value.utf8.allSatisfy({ (32...126).contains($0) }) else {
                throw URLError(.badURL)
            }
            request.setValue(value, forHTTPHeaderField: name)
        }
        if route == Self.tokenRoute {
            request.setValue("application/x-www-form-urlencoded", forHTTPHeaderField: "Content-Type")
        }
        if method == "POST" || method == "PATCH" {
            request.httpBody = Data(body.utf8)
        }
        return request
    }

    private struct RecoveryRecord: Codable, Equatable {
        let id: String
        let sealed: String
        let ciphertext: String?

        var wire: [String: Any] {
            ["id": id, "sealed": sealed, "ciphertext": ciphertext as Any? ?? NSNull()]
        }
    }

    func recover(_ message: [String: Any], applicationSupport: URL) throws -> [String: Any] {
        guard let type = message["type"] as? String, let kind = RecoveryKind(rawValue: type),
              recoveryEnabled(kind),
              message["origin"] as? String == origin.absoluteString,
              let scope = message["scope"] as? String, Self.isAttachmentDigest(scope),
              let action = message["action"] as? String else {
            throw URLError(.unsupportedURL)
        }
        let fields: Set<String> = ["type", "origin", "scope", "action"]
        let maximum = kind == .attachment ? 16 * 1024 * 1024 : 0
        let encodedLimit = ((maximum + 2) / 3) * 4
        let record: RecoveryRecord?
        switch action {
        case "retain":
            guard Set(message.keys) == fields.union(["id", "sealed", "ciphertext"]),
                  let id = message["id"] as? String, Self.isOperationID(id),
                  let sealed = message["sealed"] as? String, sealed.utf8.count <= kind.sealedLimit,
                  Self.isAuthenticatedCiphertext(sealed) else { throw URLError(.badURL) }
            let ciphertext = message["ciphertext"] as? String
            if let ciphertext {
                guard ciphertext.utf8.count <= encodedLimit, let bytes = Data(base64Encoded: ciphertext),
                      (65...maximum).contains(bytes.count), bytes.first == 2 else {
                    throw URLError(.badURL)
                }
            } else if !(message["ciphertext"] is NSNull) {
                throw URLError(.badURL)
            }
            record = RecoveryRecord(id: id, sealed: sealed, ciphertext: ciphertext)
        case "clear":
            guard Set(message.keys) == fields.union(["id"]), Self.isOperationID(message["id"]) else {
                throw URLError(.badURL)
            }
            record = nil
        case "read":
            guard Set(message.keys) == fields else { throw URLError(.badURL) }
            record = nil
        default:
            throw URLError(.badURL)
        }

        let directory = applicationSupport.appendingPathComponent(kind.directory, isDirectory: true)
        let files = FileManager.default
        try files.createDirectory(at: directory, withIntermediateDirectories: true,
                                  attributes: [.posixPermissions: 0o700])
        let lock = open(directory.appendingPathComponent(".lock").path, O_CREAT | O_RDWR | O_NOFOLLOW, 0o600)
        guard lock >= 0 else { throw URLError(.cannotOpenFile) }
        defer { close(lock) }
        guard flock(lock, LOCK_EX) == 0 else { throw URLError(.cannotOpenFile) }
        let file = directory.appendingPathComponent(scope + ".json")
        let existing: RecoveryRecord?
        do {
            let properties = try file.resourceValues(forKeys: [.isRegularFileKey, .fileSizeKey])
            guard properties.isRegularFile == true, let size = properties.fileSize,
                  size <= encodedLimit + kind.sealedLimit + 256 else { throw URLError(.cannotDecodeContentData) }
            existing = try JSONDecoder().decode(RecoveryRecord.self, from: Data(contentsOf: file))
        } catch let error as NSError where error.domain == NSCocoaErrorDomain &&
            [NSFileNoSuchFileError, NSFileReadNoSuchFileError].contains(error.code) {
            existing = nil
        }

        switch action {
        case "retain":
            guard let record, existing == nil || existing == record else { throw URLError(.cannotWriteToFile) }
            if existing == nil {
                let encoder = JSONEncoder()
                encoder.outputFormatting = .withoutEscapingSlashes
                try encoder.encode(record).write(to: file, options: .atomic)
            }
        case "clear":
            if existing?.id == message["id"] as? String { try files.removeItem(at: file) }
        default:
            return ["record": existing.map { $0.wire as Any } ?? NSNull()]
        }
        return ["ok": true]
    }

    private func recoveryEnabled(_ kind: RecoveryKind) -> Bool {
        switch kind {
        case .attachment: config.attachmentWrites == true
        case .create: config.personalCreates == true
        case .passkey: config.websitePasskeyWrites == true
        }
    }

    private func makeAttachmentRequest(_ message: [String: Any]) throws -> URLRequest {
        let routePattern = #"/api/ciphers/[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12}/claviger-attachments-v1"#
        let maximum = 16 * 1024 * 1024
        guard config.attachmentWrites == true, message["origin"] as? String == config.origin.absoluteString,
              let method = message["method"] as? String, let route = message["route"] as? String,
              let authorization = message["authorization"] as? String, authorization.hasPrefix("Bearer "),
              (8...8192).contains(authorization.utf8.count),
              authorization.dropFirst(7).utf8.allSatisfy({ (33...126).contains($0) }),
              let metadata = message["metadata"] as? String, metadata.utf8.count <= Self.maxBodyBytes,
              let ciphertext = message["ciphertext"] as? String, ciphertext.utf8.count <= ((maximum + 2) / 3) * 4,
              ["GET", "POST", "DELETE"].contains(method),
              route.range(of: "^" + routePattern + (method == "DELETE" ? "/[a-f0-9]{20}" : "") + #"\z"#,
                          options: .regularExpression) != nil,
              let url = URL(string: origin.absoluteString + route) else {
            throw URLError(.unsupportedURL)
        }
        var result = URLRequest(url: url, cachePolicy: .reloadIgnoringLocalCacheData)
        result.httpMethod = method
        result.setValue(authorization, forHTTPHeaderField: "Authorization")
        result.setValue("application/json", forHTTPHeaderField: "Accept")
        if method == "GET" {
            guard metadata.isEmpty, ciphertext.isEmpty else { throw URLError(.badURL) }
            return result
        }
        guard let json = try JSONSerialization.jsonObject(with: Data(metadata.utf8)) as? [String: Any] else {
            throw URLError(.badURL)
        }
        if method == "DELETE" {
            guard ciphertext.isEmpty, Self.validAttachmentRevision(json) else { throw URLError(.badURL) }
            result.setValue("application/json", forHTTPHeaderField: "Content-Type")
            result.httpBody = try JSONSerialization.data(withJSONObject: json)
            return result
        }
        guard Set(json.keys) == ["request", "fileName", "key", "sha256"],
              let revision = json["request"] as? [String: Any], Self.validAttachmentRevision(revision),
              Self.isAuthenticatedCiphertext(json["fileName"]), Self.isAuthenticatedCiphertext(json["key"]),
              Self.isAttachmentDigest(json["sha256"]),
              let bytes = Data(base64Encoded: ciphertext), (65...maximum).contains(bytes.count), bytes.first == 2 else {
            throw URLError(.badURL)
        }
        let boundary = "Claviger-" + UUID().uuidString
        var upload = Data("--\(boundary)\r\nContent-Disposition: form-data; name=\"metadata\"\r\n\r\n".utf8)
        upload.append(try JSONSerialization.data(withJSONObject: json))
        upload.append(Data(("\r\n--\(boundary)\r\nContent-Disposition: form-data; name=\"data\"; filename=\"sealed.bin\"\r\n"
                           + "Content-Type: application/octet-stream\r\n\r\n").utf8))
        upload.append(bytes)
        upload.append(Data("\r\n--\(boundary)--\r\n".utf8))
        result.setValue("multipart/form-data; boundary=\(boundary)", forHTTPHeaderField: "Content-Type")
        result.httpBody = upload
        return result
    }

    private static func validAttachmentRevision(_ value: [String: Any]) -> Bool {
        guard Set(value.keys) == ["revision", "encryptedByKeyId", "operation"],
              isOperationID(value["operation"]), isAttachmentDigest(value["revision"]) else { return false }
        if value["encryptedByKeyId"] is NSNull { return true }
        guard let key = value["encryptedByKeyId"] as? String else { return false }
        return (1...128).contains(key.utf8.count) && key.utf8.allSatisfy { (33...126).contains($0) }
    }

    private static func isAttachmentDigest(_ value: Any?) -> Bool {
        guard let text = value as? String else { return false }
        return text.range(of: #"^[a-f0-9]{64}\z"#, options: .regularExpression) != nil
    }

    private static func isConditionalItemRoute(_ route: String) -> Bool {
        route.range(
            of: #"^/api/ciphers/[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12}/claviger-(?:edit|lifecycle)-v1\z"#,
            options: .regularExpression
        ) != nil
    }

    private static func validConditionalBody(_ body: String, route: String, passkeys: Bool) -> Bool {
        guard let value = try? JSONSerialization.jsonObject(with: Data(body.utf8)) as? [String: Any],
              let revision = value["revision"] as? String,
              revision.range(of: #"^[a-f0-9]{64}\z"#, options: .regularExpression) != nil else { return false }
        if route.hasSuffix("/claviger-lifecycle-v1") {
            guard Set(value.keys) == ["revision", "userKeyId", "action", "operation"],
                  value["userKeyId"] is NSNull || value["userKeyId"] is String,
                  let operation = value["operation"] as? String,
                  UUID(uuidString: operation)?.uuidString.lowercased() == operation,
                  let action = value["action"] as? String else { return false }
            return ["archive", "trash", "restore", "unarchive"].contains(action)
        }
        let keys = Set(value.keys)
        let base: Set<String> = ["revision", "encryptedByKeyId", "change"]
        guard keys == base || (keys == base.union(["operation"]) && isOperationID(value["operation"])),
              value["encryptedByKeyId"] is NSNull || value["encryptedByKeyId"] is String,
              let change = value["change"] as? [String: Any], let field = change["field"] as? String else { return false }
        switch field {
        case "clearNotes", "removeFolder":
            return Set(change.keys) == ["field"]
        case "name", "notes":
            return Set(change.keys) == ["field", "value"] && isAuthenticatedCiphertext(change["value"])
        case "changePassword":
            return isOperationID(value["operation"]) && Set(change.keys) == ["field", "value"] &&
                isAuthenticatedCiphertext(change["value"])
        case "moveFolder":
            guard Set(change.keys) == ["field", "value"], let folder = change["value"] as? String else { return false }
            return UUID(uuidString: folder)?.uuidString.lowercased() == folder
        case "favorite":
            guard Set(change.keys) == ["field", "value"], let value = change["value"] as? NSNumber else { return false }
            return CFGetTypeID(value) == CFBooleanGetTypeID()
        case "addPasskey":
            return passkeys && isOperationID(value["operation"]) && Set(change.keys) == ["field", "value"] &&
                validPasskey(change["value"])
        default:
            return false
        }
    }

    private static func validCreateBody(_ body: String, passkeys: Bool) -> Bool {
        guard let value = try? JSONSerialization.jsonObject(with: Data(body.utf8)) as? [String: Any],
              isOperationID(value["operation"]),
              let owner = value["encryptedFor"] as? String, UUID(uuidString: owner)?.uuidString.lowercased() == owner,
              isAuthenticatedCiphertext(value["name"]),
              value["key"] == nil || value["key"] is NSNull || isAuthenticatedCiphertext(value["key"]),
              value["encryptedByKeyId"] == nil || value["encryptedByKeyId"] is NSNull ||
                  value["encryptedByKeyId"] is String else { return false }
        let common: Set<String> = ["operation", "encryptedFor", "encryptedByKeyId", "key", "name"]
        let fields = Set(value.keys).subtracting(common)
        if let item = value["item"] as? [String: Any] {
            guard fields == ["item"], Set(item.keys) == ["type", "fields"],
                  let kind = item["type"] as? String, let typed = item["fields"] as? [String: Any] else { return false }
            if kind == "passkeyLogin" {
                guard passkeys, Set(typed.keys).isSubset(of: ["username", "website", "passkey"]),
                      typed["username"] == nil || isAuthenticatedCiphertext(typed["username"]),
                      let website = typed["website"] as? [String: Any], Set(website.keys) == ["uri", "uriChecksum"],
                      website.values.allSatisfy({ isAuthenticatedCiphertext($0) }) else { return false }
                return validPasskey(typed["passkey"])
            }
            guard let allowed = createFields[kind], Set(typed.keys).isSubset(of: allowed) else { return false }
            return typed.values.allSatisfy { isAuthenticatedCiphertext($0) }
        }
        guard fields.isSubset(of: ["username", "password", "website"]),
              isAuthenticatedCiphertext(value["password"]),
              value["username"] == nil || isAuthenticatedCiphertext(value["username"]) else { return false }
        guard let website = value["website"] else { return true }
        guard let address = website as? [String: Any], Set(address.keys) == ["uri", "uriChecksum"] else { return false }
        return address.values.allSatisfy { isAuthenticatedCiphertext($0) }
    }

    private static func isOperationID(_ value: Any?) -> Bool {
        guard let operation = value as? String else { return false }
        return operation.range(of: #"^[a-f0-9]{8}-[a-f0-9]{4}-4[a-f0-9]{3}-[89ab][a-f0-9]{3}-[a-f0-9]{12}\z"#,
                               options: .regularExpression) != nil
    }

    private static func validPasskey(_ value: Any?) -> Bool {
        let required = ["credentialId", "keyType", "keyAlgorithm", "keyCurve", "keyValue", "rpId", "counter", "discoverable"]
        let optional = ["userHandle", "userName", "rpName", "userDisplayName"]
        guard let fields = value as? [String: Any],
              Set(fields.keys).isSubset(of: Set(required + optional + ["creationDate"])),
              let date = fields["creationDate"] as? String, date.utf8.count <= 40, date.hasSuffix("Z"),
              (try? Date.ISO8601FormatStyle(includingFractionalSeconds: true).parse(date)) != nil,
              required.allSatisfy({ isAuthenticatedCiphertext(fields[$0]) }) else { return false }
        return optional.allSatisfy { fields[$0] == nil || fields[$0] is NSNull || isAuthenticatedCiphertext(fields[$0]) }
    }

    private static func isAuthenticatedCiphertext(_ value: Any?) -> Bool {
        guard let value = value as? String, value.hasPrefix("2.") else { return false }
        let parts = value.dropFirst(2).split(separator: "|", omittingEmptySubsequences: false)
        guard parts.count == 3, let iv = Data(base64Encoded: String(parts[0])), iv.count == 16,
              let cipher = Data(base64Encoded: String(parts[1])), !cipher.isEmpty, cipher.count.isMultiple(of: 16),
              let mac = Data(base64Encoded: String(parts[2])), mac.count == 32 else { return false }
        return true
    }

    private static func isCanonicalRoute(_ route: String) -> Bool {
        if route == "/api/sync?excludeDomains=true" {
            return true
        }
        return route.range(of: #"^/[a-z]+(?:/[a-z-]+)+\z"#, options: .regularExpression) != nil
    }
}

private final class SafariVaultSessionDelegate: NSObject, URLSessionTaskDelegate {
    let origin: URL
    let fixtureCA: Data?

    init(origin: URL, fixtureCA: Data?) {
        self.origin = origin
        self.fixtureCA = fixtureCA
    }

    func urlSession(_ session: URLSession, task: URLSessionTask, willPerformHTTPRedirection response: HTTPURLResponse,
                    newRequest request: URLRequest, completionHandler: @escaping @Sendable (URLRequest?) -> Void) {
        completionHandler(nil)
    }

    func urlSession(_ session: URLSession, didReceive challenge: URLAuthenticationChallenge,
                    completionHandler: @escaping @Sendable (URLSession.AuthChallengeDisposition, URLCredential?) -> Void) {
        guard challenge.protectionSpace.authenticationMethod == NSURLAuthenticationMethodServerTrust else {
            completionHandler(.cancelAuthenticationChallenge, nil)
            return
        }
        guard let fixtureCA else {
            completionHandler(.performDefaultHandling, nil)
            return
        }
        let space = challenge.protectionSpace
        guard space.host == origin.host, space.port == origin.port,
              let trust = space.serverTrust, let certificate = SecCertificateCreateWithData(nil, fixtureCA as CFData),
              SecTrustSetAnchorCertificates(trust, [certificate] as CFArray) == errSecSuccess,
              SecTrustSetAnchorCertificatesOnly(trust, true) == errSecSuccess,
              SecTrustEvaluateWithError(trust, nil) else {
            completionHandler(.cancelAuthenticationChallenge, nil)
            return
        }
        completionHandler(.useCredential, URLCredential(trust: trust))
    }

    func urlSession(_ session: URLSession, task: URLSessionTask, didReceive challenge: URLAuthenticationChallenge,
                    completionHandler: @escaping @Sendable (URLSession.AuthChallengeDisposition, URLCredential?) -> Void) {
        urlSession(session, didReceive: challenge, completionHandler: completionHandler)
    }
}
