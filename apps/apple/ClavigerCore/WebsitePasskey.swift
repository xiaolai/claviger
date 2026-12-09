import CryptoKit
import Foundation

public struct PasskeySummary: Identifiable, Hashable, Codable, Sendable {
    public let credentialId: String
    public let rpId: String
    public let userName: String?
    public let userDisplayName: String?
    public let creationDate: Date?

    public var id: String { credentialId }

    public init(credentialId: String, rpId: String, userName: String? = nil,
                userDisplayName: String? = nil, creationDate: Date? = nil) {
        self.credentialId = credentialId
        self.rpId = rpId
        self.userName = userName
        self.userDisplayName = userDisplayName
        self.creationDate = creationDate
    }

    private enum CodingKeys: String, CodingKey {
        case credentialId, rpId, userName, userDisplayName, creationDate
    }

    public init(from decoder: Decoder) throws {
        let container = try decoder.container(keyedBy: CodingKeys.self)
        credentialId = try container.decode(String.self, forKey: .credentialId)
        rpId = try container.decode(String.self, forKey: .rpId)
        userName = try container.decodeIfPresent(String.self, forKey: .userName)
        userDisplayName = try container.decodeIfPresent(String.self, forKey: .userDisplayName)
        if let dateStr = try? container.decodeIfPresent(String.self, forKey: .creationDate) {
            creationDate = Self.parseDate(dateStr)
        } else if let epoch = try? container.decodeIfPresent(Double.self, forKey: .creationDate) {
            creationDate = Date(timeIntervalSince1970: epoch)
        } else {
            creationDate = nil
        }
    }

    public static func parse(fromJSONData data: Data) -> [PasskeySummary] {
        guard let raw = try? JSONSerialization.jsonObject(with: data) else { return [] }
        return parse(from: raw)
    }

    public static func parse(fromJSONString json: String) -> [PasskeySummary] {
        guard let data = json.data(using: .utf8) else { return [] }
        return parse(fromJSONData: data)
    }

    public static func parse(from raw: Any?) -> [PasskeySummary] {
        guard let entries = raw as? [[String: Any]] else { return [] }
        return entries.compactMap { entry in
            guard let credentialId = nonEmptyString(entry, keys: ["credentialId", "CredentialId"]),
                  let rpId = nonEmptyString(entry, keys: ["rpId", "RpId"]) else {
                return nil
            }
            let userName = nonEmptyString(entry, keys: ["userName", "UserName"])
            let userDisplayName = nonEmptyString(entry, keys: ["userDisplayName", "UserDisplayName"])
            let creationDate = parseDate(entry["creationDate"] ?? entry["CreationDate"])
            return PasskeySummary(
                credentialId: credentialId,
                rpId: rpId,
                userName: userName,
                userDisplayName: userDisplayName,
                creationDate: creationDate
            )
        }
    }

    private static func nonEmptyString(_ dict: [String: Any], keys: [String]) -> String? {
        for key in keys {
            if let value = dict[key] as? String {
                let trimmed = value.trimmingCharacters(in: .whitespacesAndNewlines)
                if !trimmed.isEmpty { return trimmed }
            }
        }
        return nil
    }

    private static func parseDate(_ raw: Any?) -> Date? {
        if let text = raw as? String {
            let fractional = ISO8601DateFormatter()
            fractional.formatOptions = [.withInternetDateTime, .withFractionalSeconds]
            if let date = fractional.date(from: text) { return date }
            let standard = ISO8601DateFormatter()
            standard.formatOptions = [.withInternetDateTime]
            return standard.date(from: text)
        }
        if let epoch = raw as? TimeInterval {
            return Date(timeIntervalSince1970: epoch)
        }
        return nil
    }
}

public struct WebsitePasskeyRequest: Sendable {
    public let relyingPartyID: String
    public let allowedCredentialIDs: [Data]
    public let clientDataHash: Data

    public init(relyingPartyID: String, allowedCredentialIDs: [Data], clientDataHash: Data) {
        self.relyingPartyID = relyingPartyID
        self.allowedCredentialIDs = allowedCredentialIDs
        self.clientDataHash = clientDataHash
    }
}

public struct WebsitePasskeyOffer: Sendable {
    public let id: UUID
    public let choices: [WebsitePasskeyChoice]
}

public struct WebsitePasskeyChoice: Decodable, Sendable {
    public let itemID: UUID
    public let title: String
    public let requiresPassword: Bool
    public let userName: String?
    private let encodedID: String
    private let encodedUserHandle: String?

    public var credentialID: Data? { WebsitePasskeyEncoding.decode(encodedID) }
    public var userHandle: Data? { encodedUserHandle.flatMap(WebsitePasskeyEncoding.decode) }

    private enum CodingKeys: String, CodingKey {
        case itemID = "itemId"
        case title, requiresPassword, userName
        case encodedID = "credentialId"
        case encodedUserHandle = "userHandle"
    }
}

public struct WebsitePasskeyAssertion: Sendable {
    public let credentialID: Data
    public let userHandle: Data?
    public let authenticatorData: Data
    public let signature: Data
}

public struct PasskeyIdentityIndexEntry: Codable, Hashable, Sendable {
    public let itemId: UUID
    public let rpId: String
    public let userName: String
    public let credentialId: String
    public let userHandle: String
    public let reprompt: Bool

    public init(
        itemId: UUID,
        rpId: String,
        userName: String,
        credentialId: String,
        userHandle: String,
        reprompt: Bool = false
    ) {
        self.itemId = itemId
        self.rpId = rpId
        self.userName = userName
        self.credentialId = credentialId
        self.userHandle = userHandle
        self.reprompt = reprompt
    }

    public var credentialIDData: Data? { WebsitePasskeyEncoding.decode(credentialId) }
    public var userHandleData: Data? { WebsitePasskeyEncoding.decode(userHandle) }
}

public struct WebsitePasskeyRegistrationRequest: Sendable {
    public let relyingPartyID: String
    public let relyingPartyName: String?
    public let origin: String
    public let clientDataHash: Data
    public let userHandle: Data
    public let userName: String
    public let userDisplayName: String
    public let excludedCredentialIDs: [Data]

    public init(relyingPartyID: String, relyingPartyName: String? = nil, origin: String, clientDataHash: Data,
                userHandle: Data, userName: String, userDisplayName: String, excludedCredentialIDs: [Data]) {
        self.relyingPartyID = relyingPartyID
        self.relyingPartyName = relyingPartyName
        self.origin = origin
        self.clientDataHash = clientDataHash
        self.userHandle = userHandle
        self.userName = userName
        self.userDisplayName = userDisplayName
        self.excludedCredentialIDs = excludedCredentialIDs
    }
}

public struct WebsitePasskeyRegistration: Sendable {
    public let credentialID: Data
    public let attestationObject: Data
    public let authenticatorData: Data
    public let publicKey: Data

    public init(credentialID: Data, attestationObject: Data, authenticatorData: Data = Data(), publicKey: Data) {
        self.credentialID = credentialID
        self.attestationObject = attestationObject
        self.authenticatorData = authenticatorData
        self.publicKey = publicKey
    }
}

struct PasskeyPreparation: Sendable {
    struct Response: Codable, Sendable {
        let credentialId: String
        let attestationObject: String
        let authenticatorData: String?
        let publicKey: String

        func value() throws -> WebsitePasskeyRegistration {
            guard let id = WebsitePasskeyEncoding.decode(credentialId), id.count == 16,
                  let object = WebsitePasskeyEncoding.decode(attestationObject),
                  let key = WebsitePasskeyEncoding.decode(publicKey) else { throw PilotError.invalidSnapshot }
            let authData: Data
            if let encodedAuth = authenticatorData {
                guard let decoded = WebsitePasskeyEncoding.decode(encodedAuth) else { throw PilotError.invalidSnapshot }
                authData = decoded
            } else {
                authData = Data()
            }
            return WebsitePasskeyRegistration(
                credentialID: id,
                attestationObject: object,
                authenticatorData: authData,
                publicKey: key
            )
        }
    }

    struct StandardCipher: Sendable {
        let mode: String
        let itemId: UUID?
        let lastKnownRevisionDate: String?
        let encryptedCredentialId: String
        let bodyData: Data

        func requestBody(account: UUID, keyID: String?, includeOwnerMetadata: Bool) throws -> Data {
            guard var object = try JSONSerialization.jsonObject(with: bodyData) as? [String: Any] else {
                throw PilotError.invalidSnapshot
            }
            if includeOwnerMetadata {
                object["encryptedFor"] = account.uuidString.lowercased()
                if let keyID, !keyID.isEmpty {
                    object["encryptedByKeyId"] = keyID
                } else {
                    object.removeValue(forKey: "encryptedByKeyId")
                }
            }
            if let rev = lastKnownRevisionDate, !rev.isEmpty, mode == "update" {
                object["lastKnownRevisionDate"] = rev
            }
            return try JSONSerialization.data(withJSONObject: object, options: [.sortedKeys])
        }
    }

    struct Mutation: Decodable, Sendable {
        struct Change: Codable, Sendable {
            let field: String
            let value: [String: String]
        }

        struct NewItem: Codable, Sendable {
            struct Fields: Codable, Sendable {
                let username: String
                let website: [String: String]
                let passkey: [String: String]
            }
            let type: String
            let fields: Fields
        }

        let operation: String
        let itemId: UUID?
        let change: Change?
        let key: String?
        let name: String?
        let item: NewItem?

        func body(account: UUID, keyID: String?, base: ConditionalItemSnapshot?) throws -> Data {
            let encoder = JSONEncoder()
            encoder.outputFormatting = [.sortedKeys]
            if let change, let base, itemId != nil, change.field == "addPasskey" {
                struct Edit: Encodable {
                    let operation: String
                    let revision: String
                    let encryptedByKeyId: String?
                    let change: Change
                }
                // The compare-and-swap route needs an explicit null key ID for legacy keys.
                let encoded = try encoder.encode(Edit(operation: operation, revision: base.revision,
                    encryptedByKeyId: keyID, change: change))
                guard var object = try JSONSerialization.jsonObject(with: encoded) as? [String: Any] else {
                    throw PilotError.invalidSnapshot
                }
                object["encryptedByKeyId"] = keyID as Any? ?? NSNull()
                return try JSONSerialization.data(withJSONObject: object, options: [.sortedKeys])
            }
            guard base == nil, itemId == nil, let item, item.type == "passkeyLogin",
                  let key, let name else { throw PilotError.invalidSnapshot }
            struct Create: Encodable {
                let operation: String
                let encryptedFor: String
                let encryptedByKeyId: String?
                let name: String
                let key: String
                let item: NewItem
            }
            return try encoder.encode(Create(operation: operation, encryptedFor: account.uuidString.lowercased(),
                encryptedByKeyId: keyID, name: name, key: key, item: item))
        }
    }

    let response: Response
    let mutation: Mutation
    let standardCipher: StandardCipher?

    static func parse(fromJSONObject object: [String: Any]) throws -> PasskeyPreparation {
        guard let respObj = object["response"], let mutObj = object["mutation"] else {
            throw PilotError.invalidSnapshot
        }
        let decoder = JSONDecoder()
        let response = try decoder.decode(Response.self, from: try JSONSerialization.data(withJSONObject: respObj))
        let mutation = try decoder.decode(Mutation.self, from: try JSONSerialization.data(withJSONObject: mutObj))

        let standardCipher: StandardCipher?
        if let scObj = object["standardCipher"] as? [String: Any],
           let mode = scObj["mode"] as? String,
           let encryptedCredentialId = scObj["encryptedCredentialId"] as? String,
           let bodyObj = scObj["body"] as? [String: Any] {
            let itemId = (scObj["itemId"] as? String).flatMap(UUID.init(uuidString:))
            let lastKnownRevisionDate = scObj["lastKnownRevisionDate"] as? String
            let bodyData = try JSONSerialization.data(withJSONObject: bodyObj, options: [.sortedKeys])
            standardCipher = StandardCipher(
                mode: mode,
                itemId: itemId,
                lastKnownRevisionDate: lastKnownRevisionDate,
                encryptedCredentialId: encryptedCredentialId,
                bodyData: bodyData
            )
        } else {
            standardCipher = nil
        }

        return PasskeyPreparation(response: response, mutation: mutation, standardCipher: standardCipher)
    }
}

struct PasskeyRegistrationJournal {
    struct Entry: Codable, Sendable {
        let binding: String
        let item: UUID?
        let keyID: String?
        let mutation: Data
        let response: PasskeyPreparation.Response
        let baseRevision: String?
        let encryptedCredentialID: String?
    }

    let directory: URL
    let binding: String

    init(directory: URL, account: Account, request: WebsitePasskeyRegistrationRequest) throws {
        self.directory = directory
        let fields = [account.server, account.id.uuidString, request.relyingPartyID, request.origin,
                      WebsitePasskeyEncoding.encode(request.clientDataHash),
                      WebsitePasskeyEncoding.encode(request.userHandle), request.userName, request.userDisplayName] +
            request.excludedCredentialIDs.map(WebsitePasskeyEncoding.encode).sorted()
        let bytes = try JSONEncoder().encode(fields)
        binding = SHA256.hash(data: bytes).map { String(format: "%02x", $0) }.joined()
    }

    private var path: URL { directory.appendingPathComponent("passkey-registration-\(binding).sealed") }

    func read(key: LocalVaultKey, keyID: String?) throws -> Entry? {
        let bytes: Data
        do {
            bytes = try Data(contentsOf: path)
        } catch let error as CocoaError where error.code == .fileReadNoSuchFile {
            return nil
        }
        guard bytes.count <= 128 * 1024, let envelope = String(data: bytes, encoding: .utf8) else {
            throw PilotError.storage
        }
        let plain = try NativeSDK.openPasskeyRegistration(envelope, key: key)
        let entry = try JSONDecoder().decode(Entry.self, from: Data(plain.utf8))
        guard entry.binding == binding, entry.keyID == keyID else { throw PilotError.storage }
        return entry
    }

    func write(_ entry: Entry, key: LocalVaultKey) throws {
        let clear = String(decoding: try JSONEncoder().encode(entry), as: UTF8.self)
        let sealed = try NativeSDK.sealPasskeyRegistration(clear, key: key)
        try DurableVaultFile.write(Data(sealed.utf8), to: path)
    }
}

enum PasskeyRegistrationDestinations: Sendable {
    case available([CredentialCandidate])
    case resume(UUID?)
}

public enum WebsitePasskeyEncoding {
    public static func encode(_ data: Data) -> String {
        data.base64EncodedString().replacingOccurrences(of: "+", with: "-")
            .replacingOccurrences(of: "/", with: "_").replacingOccurrences(of: "=", with: "")
    }

    public static func decode(_ text: String) -> Data? {
        let base64 = text.replacingOccurrences(of: "-", with: "+").replacingOccurrences(of: "_", with: "/")
        let padding = String(repeating: "=", count: (4 - base64.utf8.count % 4) % 4)
        guard let data = Data(base64Encoded: base64 + padding), !data.isEmpty, encode(data) == text else { return nil }
        return data
    }
}
