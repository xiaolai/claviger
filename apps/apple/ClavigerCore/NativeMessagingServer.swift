import CryptoKit
import Foundation
#if os(macOS)
import Darwin
#endif

public struct NativeMessagingActiveTab: Codable, Sendable, Equatable {
    public let url: String
    public let title: String?
    public let origin: String?
    public let tabId: Int?
    public let updatedAt: Date

    public init(url: String, title: String? = nil, origin: String? = nil, tabId: Int? = nil, updatedAt: Date = Date()) {
        self.url = url
        self.title = title
        self.origin = origin ?? URL(string: url).flatMap { parsed -> String? in
            guard let scheme = parsed.scheme?.lowercased(), let host = parsed.host?.lowercased() else { return nil }
            if let port = parsed.port {
                return "\(scheme)://\(host):\(port)"
            }
            return "\(scheme)://\(host)"
        }
        self.tabId = tabId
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
    public let lastUsedMs: UInt64?
    public let titleRanges: [OmniSearchHighlightRange]?
    public let subtitleRanges: [OmniSearchHighlightRange]?
    public let matchReason: OmniSearchMatchReason?

    public init(
        id: UUID,
        name: String,
        username: String?,
        host: String?,
        hasTOTP: Bool,
        reprompt: Bool,
        score: Int,
        lastUsedMs: UInt64? = nil,
        titleRanges: [OmniSearchHighlightRange]? = nil,
        subtitleRanges: [OmniSearchHighlightRange]? = nil,
        matchReason: OmniSearchMatchReason? = nil
    ) {
        self.id = id
        self.name = name
        self.username = username
        self.host = host
        self.hasTOTP = hasTOTP
        self.reprompt = reprompt
        self.score = score
        self.lastUsedMs = lastUsedMs
        self.titleRanges = titleRanges
        self.subtitleRanges = subtitleRanges
        self.matchReason = matchReason
    }
}

public struct NativeMessagingStatus: Codable, Sendable, Equatable {
    public let unlocked: Bool
    public let phase: String
    public let isLocalVault: Bool
    public let touchIDEnrolled: Bool
    public let pinEnrolled: Bool
    public let pinLength: Int?
    public let vaultLabel: String?
    public let activeTab: NativeMessagingActiveTab?

    public init(
        unlocked: Bool,
        phase: String,
        isLocalVault: Bool = false,
        touchIDEnrolled: Bool = false,
        pinEnrolled: Bool = false,
        pinLength: Int? = nil,
        vaultLabel: String? = nil,
        activeTab: NativeMessagingActiveTab? = nil
    ) {
        self.unlocked = unlocked
        self.phase = phase
        self.isLocalVault = isLocalVault
        self.touchIDEnrolled = touchIDEnrolled
        self.pinEnrolled = pinEnrolled
        self.pinLength = pinLength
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

public struct NativeMessagingPasskeyCandidate: Codable, Sendable, Equatable {
    public let itemId: UUID
    public let title: String
    public let credentialId: String
    public let userName: String?
    public let userHandle: String?
    public let requiresPassword: Bool

    public init(
        itemId: UUID,
        title: String,
        credentialId: String,
        userName: String? = nil,
        userHandle: String? = nil,
        requiresPassword: Bool = false
    ) {
        self.itemId = itemId
        self.title = title
        self.credentialId = credentialId
        self.userName = userName
        self.userHandle = userHandle
        self.requiresPassword = requiresPassword
    }
}

public struct NativeMessagingPasskeyAssertionResult: Codable, Sendable, Equatable {
    public let credentialId: String
    public let userHandle: String?
    public let authenticatorData: String
    public let signature: String

    public init(credentialId: String, userHandle: String?, authenticatorData: String, signature: String) {
        self.credentialId = credentialId
        self.userHandle = userHandle
        self.authenticatorData = authenticatorData
        self.signature = signature
    }
}

public struct NativeMessagingPasskeyCreateResult: Codable, Sendable, Equatable {
    public let credentialId: String
    public let attestationObject: String
    public let authenticatorData: String
    public let publicKey: String
    public let publicKeyAlgorithm: Int

    public init(
        credentialId: String,
        attestationObject: String,
        authenticatorData: String,
        publicKey: String,
        publicKeyAlgorithm: Int = -7
    ) {
        self.credentialId = credentialId
        self.attestationObject = attestationObject
        self.authenticatorData = authenticatorData
        self.publicKey = publicKey
        self.publicKeyAlgorithm = publicKeyAlgorithm
    }
}

/// Validates WebAuthn origin/RP ID binding and `clientDataJSON` natively inside ClavigerCore
/// before invoking passkey query, assertion, or registration.
public enum NativeMessagingWebAuthnPolicy {
    public static func normalizedHTTPSOrigin(_ rawOrigin: String, matchingRPID rpId: String) -> String? {
        let trimmedRP = rpId.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        guard isValidRPID(trimmedRP),
              let url = URL(string: rawOrigin.trimmingCharacters(in: .whitespacesAndNewlines)),
              url.scheme?.lowercased() == "https",
              url.user == nil,
              url.password == nil,
              let host = url.host?.lowercased(),
              !host.isEmpty,
              url.query == nil,
              url.fragment == nil,
              (url.path.isEmpty || url.path == "/") else {
            return nil
        }
        guard hostMatchesRPID(host: host, rpId: trimmedRP) else {
            return nil
        }
        if let port = url.port {
            return "https://\(host):\(port)"
        }
        return "https://\(host)"
    }

    public static func validateClientDataJSON(
        _ rawJSON: String,
        expectedType: String,
        expectedOrigin: String
    ) -> Data? {
        guard !rawJSON.isEmpty, rawJSON.utf8.count <= 16_384 else { return nil }
        let rawBytes = Data(rawJSON.utf8)
        guard let object = try? JSONSerialization.jsonObject(with: rawBytes) as? [String: Any],
              let type = object["type"] as? String, type == expectedType,
              let origin = object["origin"] as? String,
              let parsedClient = URL(string: origin),
              let parsedExpected = URL(string: expectedOrigin),
              parsedClient.scheme?.lowercased() == "https",
              parsedClient.scheme?.lowercased() == parsedExpected.scheme?.lowercased(),
              parsedClient.host?.lowercased() == parsedExpected.host?.lowercased(),
              parsedClient.port == parsedExpected.port,
              parsedClient.user == nil,
              parsedClient.password == nil else {
            return nil
        }
        return Data(SHA256.hash(data: rawBytes))
    }

    public static func isValidRPID(_ rpId: String) -> Bool {
        guard !rpId.isEmpty, rpId.utf8.count <= 253 else { return false }
        return rpId.split(separator: ".", omittingEmptySubsequences: false).allSatisfy { label in
            !label.isEmpty && label.utf8.count <= 63 && label.first != "-" && label.last != "-" &&
                label.utf8.allSatisfy { ($0 >= 97 && $0 <= 122) || ($0 >= 48 && $0 <= 57) || $0 == 45 }
        }
    }

    private static func hostMatchesRPID(host: String, rpId: String) -> Bool {
        if host == rpId { return true }
        return rpId.contains(".") && host.hasSuffix(".\(rpId)")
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
    public let query: String?
    public let tabTitle: String?
    public let limit: Int?
    public let rpId: String?
    public let rpName: String?
    public let credentialId: String?
    public let userHandle: String?
    public let userName: String?
    public let userDisplayName: String?
    public let allowedCredentialIds: [String]?
    public let excludedCredentialIds: [String]?
    public let clientDataJSON: String?
    public let fillRequestId: String?
    public let ok: Bool?
    public let filledCount: Int?
    public let totpCopied: Bool?
    public let error: String?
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
        let query: String?
        let tabTitle: String?
        let limit: Int?
        let rpId: String?
        let rpName: String?
        let credentialId: String?
        let userHandle: String?
        let userName: String?
        let userDisplayName: String?
        let allowedCredentialIds: [String]?
        let excludedCredentialIds: [String]?
        let clientDataJSON: String?
        let requestId: String?
        let fillRequestId: String?
        let ok: Bool?
        let filledCount: Int?
        let totpCopied: Bool?
        let error: String?
    }

    private enum CodingKeys: String, CodingKey {
        case type, action, methodName = "op", requestId, params
        case origin, url, title, id, itemId, username, password, name, method
        case mode, userAction, tabId, query, tabTitle, limit
        case rpId, rpName, credentialId, userHandle, userName, userDisplayName
        case allowedCredentialIds, excludedCredentialIds, clientDataJSON
        case fillRequestId, ok, filledCount, totpCopied, error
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
        query: String? = nil,
        tabTitle: String? = nil,
        limit: Int? = nil,
        rpId: String? = nil,
        rpName: String? = nil,
        credentialId: String? = nil,
        userHandle: String? = nil,
        userName: String? = nil,
        userDisplayName: String? = nil,
        allowedCredentialIds: [String]? = nil,
        excludedCredentialIds: [String]? = nil,
        clientDataJSON: String? = nil,
        fillRequestId: String? = nil,
        ok: Bool? = nil,
        filledCount: Int? = nil,
        totpCopied: Bool? = nil,
        error: String? = nil,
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
        self.query = query
        self.tabTitle = tabTitle
        self.limit = limit
        self.rpId = rpId
        self.rpName = rpName
        self.credentialId = credentialId
        self.userHandle = userHandle
        self.userName = userName
        self.userDisplayName = userDisplayName
        self.allowedCredentialIds = allowedCredentialIds
        self.excludedCredentialIds = excludedCredentialIds
        self.clientDataJSON = clientDataJSON
        self.fillRequestId = fillRequestId
        self.ok = ok
        self.filledCount = filledCount
        self.totpCopied = totpCopied
        self.error = error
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
        self.query = try params?.query ?? container.decodeIfPresent(String.self, forKey: .query)
        self.tabTitle = try params?.tabTitle ?? container.decodeIfPresent(String.self, forKey: .tabTitle)
        self.limit = try params?.limit ?? container.decodeIfPresent(Int.self, forKey: .limit)
        self.rpId = try params?.rpId ?? container.decodeIfPresent(String.self, forKey: .rpId)
        self.rpName = try params?.rpName ?? container.decodeIfPresent(String.self, forKey: .rpName)
        self.credentialId = try params?.credentialId ?? container.decodeIfPresent(String.self, forKey: .credentialId)
        self.userHandle = try params?.userHandle ?? container.decodeIfPresent(String.self, forKey: .userHandle)
        self.userName = try params?.userName ?? container.decodeIfPresent(String.self, forKey: .userName)
        self.userDisplayName = try params?.userDisplayName ?? container.decodeIfPresent(String.self, forKey: .userDisplayName)
        self.allowedCredentialIds = try params?.allowedCredentialIds ?? container.decodeIfPresent([String].self, forKey: .allowedCredentialIds)
        self.excludedCredentialIds = try params?.excludedCredentialIds ?? container.decodeIfPresent([String].self, forKey: .excludedCredentialIds)
        self.clientDataJSON = try params?.clientDataJSON ?? container.decodeIfPresent(String.self, forKey: .clientDataJSON)
        self.fillRequestId = try params?.fillRequestId ?? params?.requestId ?? container.decodeIfPresent(String.self, forKey: .fillRequestId)
        self.ok = try params?.ok ?? container.decodeIfPresent(Bool.self, forKey: .ok)
        self.filledCount = try params?.filledCount ?? container.decodeIfPresent(Int.self, forKey: .filledCount)
        self.totpCopied = try params?.totpCopied ?? container.decodeIfPresent(Bool.self, forKey: .totpCopied)
        self.error = try params?.error ?? container.decodeIfPresent(String.self, forKey: .error)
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
                tabId: tabId,
                query: query,
                tabTitle: tabTitle,
                limit: limit,
                rpId: rpId,
                rpName: rpName,
                credentialId: credentialId,
                userHandle: userHandle,
                userName: userName,
                userDisplayName: userDisplayName,
                allowedCredentialIds: allowedCredentialIds,
                excludedCredentialIds: excludedCredentialIds,
                clientDataJSON: clientDataJSON,
                requestId: fillRequestId,
                fillRequestId: fillRequestId,
                ok: ok,
                filledCount: filledCount,
                totpCopied: totpCopied,
                error: error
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
            try container.encodeIfPresent(query, forKey: .query)
            try container.encodeIfPresent(tabTitle, forKey: .tabTitle)
            try container.encodeIfPresent(limit, forKey: .limit)
            try container.encodeIfPresent(rpId, forKey: .rpId)
            try container.encodeIfPresent(rpName, forKey: .rpName)
            try container.encodeIfPresent(credentialId, forKey: .credentialId)
            try container.encodeIfPresent(userHandle, forKey: .userHandle)
            try container.encodeIfPresent(userName, forKey: .userName)
            try container.encodeIfPresent(userDisplayName, forKey: .userDisplayName)
            try container.encodeIfPresent(allowedCredentialIds, forKey: .allowedCredentialIds)
            try container.encodeIfPresent(excludedCredentialIds, forKey: .excludedCredentialIds)
            try container.encodeIfPresent(clientDataJSON, forKey: .clientDataJSON)
        }
    }

    public var resolvedItemUUID: UUID? {
        if let itemId, let uuid = UUID(uuidString: itemId) { return uuid }
        if let id, let uuid = UUID(uuidString: id) { return uuid }
        return nil
    }

    public var hasSuppliedOriginOrURL: Bool {
        url != nil || origin != nil
    }

    public var resolvedOriginURL: URL? {
        if let url {
            // If a full URL was provided, fail closed when it cannot be normalized instead of
            // falling back to a bare origin (which would drop path/query/fragment for Exact rules).
            guard let parsedURL = UniversalAutofillEngine.normalizeBrowserURL(url) else {
                return nil
            }
            if let origin, let parsedOrigin = UniversalAutofillEngine.normalizeBrowserURL(origin) {
                guard UniversalAutofillEngine.originsMatch(parsedURL, parsedOrigin) else {
                    return nil
                }
            }
            return parsedURL
        }
        if let origin, let parsed = UniversalAutofillEngine.normalizeBrowserURL(origin) {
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
    public let pinLength: Int?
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
    public let candidates: [NativeMessagingPasskeyCandidate]?
    public let credentialId: String?
    public let userHandle: String?
    public let authenticatorData: String?
    public let signature: String?
    public let attestationObject: String?
    public let publicKey: String?
    public let publicKeyAlgorithm: Int?

    public init(
        unlocked: Bool? = nil,
        phase: String? = nil,
        isLocalVault: Bool? = nil,
        touchIDEnrolled: Bool? = nil,
        pinEnrolled: Bool? = nil,
        pinLength: Int? = nil,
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
        acknowledged: Bool? = nil,
        candidates: [NativeMessagingPasskeyCandidate]? = nil,
        credentialId: String? = nil,
        userHandle: String? = nil,
        authenticatorData: String? = nil,
        signature: String? = nil,
        attestationObject: String? = nil,
        publicKey: String? = nil,
        publicKeyAlgorithm: Int? = nil
    ) {
        self.unlocked = unlocked
        self.phase = phase
        self.isLocalVault = isLocalVault
        self.touchIDEnrolled = touchIDEnrolled
        self.pinEnrolled = pinEnrolled
        self.pinLength = pinLength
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
        self.candidates = candidates
        self.credentialId = credentialId
        self.userHandle = userHandle
        self.authenticatorData = authenticatorData
        self.signature = signature
        self.attestationObject = attestationObject
        self.publicKey = publicKey
        self.publicKeyAlgorithm = publicKeyAlgorithm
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
    public let pinLength: Int?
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
    public let candidates: [NativeMessagingPasskeyCandidate]?
    public let credentialId: String?
    public let userHandle: String?
    public let authenticatorData: String?
    public let signature: String?
    public let attestationObject: String?
    public let publicKey: String?
    public let publicKeyAlgorithm: Int?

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
        pinLength: Int? = nil,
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
        acknowledged: Bool? = nil,
        candidates: [NativeMessagingPasskeyCandidate]? = nil,
        credentialId: String? = nil,
        userHandle: String? = nil,
        authenticatorData: String? = nil,
        signature: String? = nil,
        attestationObject: String? = nil,
        publicKey: String? = nil,
        publicKeyAlgorithm: Int? = nil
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
        self.pinLength = pinLength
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
        self.candidates = candidates
        self.credentialId = credentialId
        self.userHandle = userHandle
        self.authenticatorData = authenticatorData
        self.signature = signature
        self.attestationObject = attestationObject
        self.publicKey = publicKey
        self.publicKeyAlgorithm = publicKeyAlgorithm
        self.result = ok ? NativeMessagingResult(
            unlocked: unlocked,
            phase: phase,
            isLocalVault: isLocalVault,
            touchIDEnrolled: touchIDEnrolled,
            pinEnrolled: pinEnrolled,
            pinLength: pinLength,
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
            acknowledged: acknowledged,
            candidates: candidates,
            credentialId: credentialId,
            userHandle: userHandle,
            authenticatorData: authenticatorData,
            signature: signature,
            attestationObject: attestationObject,
            publicKey: publicKey,
            publicKeyAlgorithm: publicKeyAlgorithm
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
    public let pinLength: Int?
    public let vaultLabel: String?

    public init(event: String = "vault.stateChanged", status: NativeMessagingStatus) {
        self.type = "event"
        self.event = event
        self.unlocked = status.unlocked
        self.phase = status.phase
        self.isLocalVault = status.isLocalVault
        self.touchIDEnrolled = status.touchIDEnrolled
        self.pinEnrolled = status.pinEnrolled
        self.pinLength = status.pinLength
        self.vaultLabel = status.vaultLabel
    }
}

public struct QuickAccessFillRequestEvent: Codable, Sendable, Equatable {
    public let type: String
    public let event: String
    public let requestId: String
    public let tabId: Int
    public let origin: String
    public let itemId: UUID

    public init(requestId: String, tabId: Int, origin: String, itemId: UUID) {
        self.type = "event"
        self.event = "quickAccess.fillRequested"
        self.requestId = requestId
        self.tabId = tabId
        self.origin = origin
        self.itemId = itemId
    }
}

public struct QuickAccessFillResult: Sendable, Equatable {
    public let ok: Bool
    public let filledCount: Int
    public let totpCopied: Bool
    public let error: String?

    public init(ok: Bool, filledCount: Int = 0, totpCopied: Bool = false, error: String? = nil) {
        self.ok = ok
        self.filledCount = filledCount
        self.totpCopied = totpCopied
        self.error = error
    }
}

public protocol NativeMessagingVaultDelegate: Sendable {
    func nativeMessagingStatus() async -> NativeMessagingStatus
    func nativeMessagingMatches(for originURL: URL) async -> [NativeMessagingMatch]
    func nativeMessagingSearch(query: String, origin: URL?, tabTitle: String?, limit: Int) async -> [NativeMessagingMatch]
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
    func nativeMessagingPasskeyQuery(
        origin: String,
        rpId: String,
        allowedCredentialIds: [Data]
    ) async -> Result<[NativeMessagingPasskeyCandidate], NativeMessagingError>
    func nativeMessagingPasskeyAssert(
        origin: String,
        rpId: String,
        itemId: UUID,
        credentialId: Data,
        allowedCredentialIds: [Data],
        clientDataHash: Data
    ) async -> Result<NativeMessagingPasskeyAssertionResult, NativeMessagingError>
    func nativeMessagingPasskeyCreate(
        origin: String,
        rpId: String,
        rpName: String?,
        userHandle: Data,
        userName: String,
        userDisplayName: String,
        excludedCredentialIds: [Data],
        clientDataHash: Data,
        itemId: UUID?
    ) async -> Result<NativeMessagingPasskeyCreateResult, NativeMessagingError>
}

public extension NativeMessagingVaultDelegate {
    func nativeMessagingPasskeyQuery(
        origin: String,
        rpId: String,
        allowedCredentialIds: [Data]
    ) async -> Result<[NativeMessagingPasskeyCandidate], NativeMessagingError> {
        .failure(.failed("Passkey query not supported"))
    }

    func nativeMessagingPasskeyAssert(
        origin: String,
        rpId: String,
        itemId: UUID,
        credentialId: Data,
        allowedCredentialIds: [Data],
        clientDataHash: Data
    ) async -> Result<NativeMessagingPasskeyAssertionResult, NativeMessagingError> {
        .failure(.failed("Passkey assertion not supported"))
    }

    func nativeMessagingPasskeyCreate(
        origin: String,
        rpId: String,
        rpName: String?,
        userHandle: Data,
        userName: String,
        userDisplayName: String,
        excludedCredentialIds: [Data],
        clientDataHash: Data,
        itemId: UUID?
    ) async -> Result<NativeMessagingPasskeyCreateResult, NativeMessagingError> {
        .failure(.failed("Passkey creation not supported"))
    }
    func nativeMessagingSearch(query: String, origin: URL?, tabTitle: String?, limit: Int) async -> [NativeMessagingMatch] {
        []
    }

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
        #if CLAVIGER_APP_STORE
        if let container = ClavigerAppGroup.macOSContainerURL() {
            return container.appendingPathComponent("claviger-nm.sock", isDirectory: false)
        }
        return FileManager.default.temporaryDirectory
            .appendingPathComponent("claviger-nm.sock", isDirectory: false)
        #else
        FileManager.default.homeDirectoryForCurrentUser
            .appendingPathComponent(".claviger", isDirectory: true)
            .appendingPathComponent("nm.sock", isDirectory: false)
        #endif
    }

    private final class ClientConnection: @unchecked Sendable {
        private let lock = NSLock()
        private var fd: Int32
        private var framing: WireFraming = .ndjson

        init(fd: Int32) {
            self.fd = fd
        }

        func setFraming(_ newFraming: WireFraming) {
            lock.lock()
            framing = newFraming
            lock.unlock()
        }

        func close() {
            lock.lock()
            let toClose = fd
            fd = -1
            lock.unlock()
            if toClose >= 0 {
                Darwin.shutdown(toClose, SHUT_RDWR)
                Darwin.close(toClose)
            }
        }

        func writeFrame(_ payload: Data, framing overrideFraming: WireFraming? = nil, nonBlocking: Bool = false) -> Bool {
            lock.lock()
            defer { lock.unlock() }
            guard fd >= 0 else { return false }
            let activeFraming = overrideFraming ?? framing
            var wire = Data()
            switch activeFraming {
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
                    let written: Int
                    if nonBlocking {
                        written = Darwin.send(fd, base.advanced(by: totalWritten), wire.count - totalWritten, MSG_DONTWAIT)
                    } else {
                        written = Darwin.write(fd, base.advanced(by: totalWritten), wire.count - totalWritten)
                    }
                    if written <= 0 {
                        if errno == EINTR { continue }
                        return false
                    }
                    totalWritten += written
                }
                return true
            }
        }
    }

    public let socketURL: URL
    private let stateLock = NSLock()
    private let acceptQueue = DispatchQueue(label: "pro.claviger.native-messaging.accept", qos: .userInitiated)
    private let broadcastQueue = DispatchQueue(label: "pro.claviger.native-messaging.broadcast", qos: .utility)
    private var listenFD: Int32 = -1
    private var running = false
    private var delegate: (any NativeMessagingVaultDelegate)?
    private var activeClients: [Int32: ClientConnection] = [:]
    private var pendingQuickAccessFills: [String: CheckedContinuation<QuickAccessFillResult?, Never>] = [:]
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
        let clients = Array(activeClients.values)
        activeClients.removeAll()
        let pendingFills = Array(pendingQuickAccessFills.values)
        pendingQuickAccessFills.removeAll()
        stateLock.unlock()

        for continuation in pendingFills {
            continuation.resume(returning: nil)
        }

        if fd >= 0 {
            Darwin.shutdown(fd, SHUT_RDWR)
            Darwin.close(fd)
        }
        for client in clients {
            client.close()
        }
        unlink(socketURL.path)
    }

    public func broadcastStatus(_ status: NativeMessagingStatus) {
        let event = NativeMessagingEvent(status: status)
        guard let payload = try? encoder.encode(event) else { return }

        broadcastQueue.async { [weak self] in
            guard let self else { return }
            self.stateLock.lock()
            let clients = Array(self.activeClients.values)
            self.stateLock.unlock()

            for client in clients {
                _ = client.writeFrame(payload, nonBlocking: true)
            }
        }
    }

    public func requestQuickAccessFill(
        tabId: Int,
        origin: String,
        itemId: UUID,
        timeoutMs: Int = 350
    ) async -> QuickAccessFillResult? {
        let clients = stateLock.withLock { Array(activeClients.values) }
        guard !clients.isEmpty else { return nil }

        let requestId = "qa_\(UUID().uuidString)"
        let event = QuickAccessFillRequestEvent(
            requestId: requestId,
            tabId: tabId,
            origin: origin,
            itemId: itemId
        )
        guard let payload = try? encoder.encode(event) else { return nil }

        return await withCheckedContinuation { (continuation: CheckedContinuation<QuickAccessFillResult?, Never>) in
            stateLock.withLock {
                pendingQuickAccessFills[requestId] = continuation
            }

            broadcastQueue.async {
                for client in clients {
                    _ = client.writeFrame(payload, nonBlocking: true)
                }
            }

            let delayMs = max(50, timeoutMs)
            Task { [weak self] in
                try? await Task.sleep(for: .milliseconds(delayMs))
                self?.completePendingQuickAccessFill(requestId: requestId, result: nil)
            }
        }
    }

    @discardableResult
    public func completePendingQuickAccessFill(requestId: String, result: QuickAccessFillResult?) -> Bool {
        stateLock.lock()
        let continuation = pendingQuickAccessFills.removeValue(forKey: requestId)
        stateLock.unlock()
        guard let continuation else { return false }
        continuation.resume(returning: result)
        return true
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

            let client = ClientConnection(fd: clientFD)
            stateLock.lock()
            activeClients[clientFD] = client
            stateLock.unlock()

            DispatchQueue.global(qos: .userInitiated).async { [weak self] in
                self?.serveClient(client: client, fd: clientFD)
            }
        }
    }

    private func serveClient(client: ClientConnection, fd: Int32) {
        defer {
            stateLock.lock()
            activeClients.removeValue(forKey: fd)
            stateLock.unlock()
            client.close()
        }

        var framing: WireFraming?
        var buffer = Data()
        var chunk = [UInt8](repeating: 0, count: 4096)
        let maxFrameBytes = 1_048_576

        while true {
            let count = Darwin.read(fd, &chunk, chunk.count)
            if count <= 0 { break }
            buffer.append(chunk, count: count)
            if framing != .lengthPrefixed && buffer.count > maxFrameBytes { return }
            if buffer.count > maxFrameBytes + 4 { return }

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
                client.setFraming(detected)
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
                    if !client.writeFrame(responseData, framing: .ndjson) { return }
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
                    if !client.writeFrame(responseData, framing: .lengthPrefixed) { return }
                }
            }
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
                pinLength: st.pinLength,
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

        case "search", "vault.search":
            let st = await currentDelegate.nativeMessagingStatus()
            let clampedLimit = min(max(request.limit ?? 50, 1), 200)
            let matches = st.unlocked
                ? await currentDelegate.nativeMessagingSearch(
                    query: request.query ?? "",
                    origin: request.resolvedOriginURL,
                    tabTitle: request.tabTitle ?? request.title,
                    limit: clampedLimit
                )
                : []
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
            if request.hasSuppliedOriginOrURL && request.resolvedOriginURL == nil {
                return .failure(type: request.type, requestId: request.requestId, error: "Invalid origin or URL")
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
                if request.userAction == "fillUsername" {
                    return NativeMessagingResponse(
                        ok: true,
                        type: request.type,
                        requestId: request.requestId,
                        itemId: payload.itemId,
                        username: payload.username,
                        password: "",
                        totp: nil,
                        totpCopied: false,
                        value: payload.username
                    )
                }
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
            if request.hasSuppliedOriginOrURL && request.resolvedOriginURL == nil {
                return .failure(type: request.type, requestId: request.requestId, error: "Invalid origin or URL")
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
            if request.hasSuppliedOriginOrURL && request.resolvedOriginURL == nil {
                return .failure(type: request.type, requestId: request.requestId, error: "Invalid origin or URL")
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
            let tab = NativeMessagingActiveTab(url: rawURL, title: request.title, tabId: request.tabId)
            stateLock.withLock { latestActiveTab = tab }
            await currentDelegate.nativeMessagingActiveTabUpdated(tab)
            return NativeMessagingResponse(
                ok: true,
                type: request.type,
                requestId: request.requestId,
                activeTab: tab,
                acknowledged: true
            )

        case "quickAccess.fillResult":
            guard let targetID = request.fillRequestId ?? request.requestId, !targetID.isEmpty else {
                return .failure(type: request.type, requestId: request.requestId, error: "Missing requestId")
            }
            let fillResult = QuickAccessFillResult(
                ok: request.ok ?? false,
                filledCount: request.filledCount ?? 0,
                totpCopied: request.totpCopied ?? false,
                error: request.error
            )
            _ = completePendingQuickAccessFill(requestId: targetID, result: fillResult)
            return NativeMessagingResponse(
                ok: true,
                type: request.type,
                requestId: request.requestId,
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
                phase: st.phase,
                pinEnrolled: st.pinEnrolled,
                pinLength: st.pinLength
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

        case "passkey_query", "vault.passkeyQuery":
            let responseType = "passkey_query_result"
            guard let rawOrigin = request.origin,
                  let rawRP = request.rpId?.trimmingCharacters(in: .whitespacesAndNewlines).lowercased(),
                  let normalizedOrigin = NativeMessagingWebAuthnPolicy.normalizedHTTPSOrigin(rawOrigin, matchingRPID: rawRP) else {
                return .failure(type: responseType, requestId: request.requestId, error: "invalid_origin")
            }
            let st = await currentDelegate.nativeMessagingStatus()
            guard st.unlocked else {
                return .failure(type: responseType, requestId: request.requestId, error: "locked")
            }
            var allowed: [Data] = []
            for encoded in request.allowedCredentialIds ?? [] {
                guard let decoded = WebsitePasskeyEncoding.decode(encoded) else {
                    return .failure(type: responseType, requestId: request.requestId, error: "invalid_credential_id")
                }
                allowed.append(decoded)
            }
            let result = await currentDelegate.nativeMessagingPasskeyQuery(
                origin: normalizedOrigin,
                rpId: rawRP,
                allowedCredentialIds: allowed
            )
            switch result {
            case .success(let candidates):
                return NativeMessagingResponse(
                    ok: true,
                    type: responseType,
                    requestId: request.requestId,
                    candidates: candidates
                )
            case .failure(let err):
                let code = err == .locked ? "locked" : err.message
                return .failure(type: responseType, requestId: request.requestId, error: code)
            }

        case "passkey_assert", "vault.passkeyAssert":
            let responseType = "passkey_assert_result"
            guard let rawOrigin = request.origin,
                  let rawRP = request.rpId?.trimmingCharacters(in: .whitespacesAndNewlines).lowercased(),
                  let normalizedOrigin = NativeMessagingWebAuthnPolicy.normalizedHTTPSOrigin(rawOrigin, matchingRPID: rawRP) else {
                return .failure(type: responseType, requestId: request.requestId, error: "invalid_origin")
            }
            guard let clientDataJSON = request.clientDataJSON,
                  let clientDataHash = NativeMessagingWebAuthnPolicy.validateClientDataJSON(
                      clientDataJSON,
                      expectedType: "webauthn.get",
                      expectedOrigin: normalizedOrigin
                  ) else {
                return .failure(type: responseType, requestId: request.requestId, error: "invalid_client_data")
            }
            guard let itemUUID = request.resolvedItemUUID,
                  let rawCredID = request.credentialId,
                  let credID = WebsitePasskeyEncoding.decode(rawCredID) else {
                return .failure(type: responseType, requestId: request.requestId, error: "invalid_request")
            }
            let st = await currentDelegate.nativeMessagingStatus()
            guard st.unlocked else {
                return .failure(type: responseType, requestId: request.requestId, error: "locked")
            }
            var allowed: [Data] = []
            for encoded in request.allowedCredentialIds ?? [] {
                guard let decoded = WebsitePasskeyEncoding.decode(encoded) else {
                    return .failure(type: responseType, requestId: request.requestId, error: "invalid_credential_id")
                }
                allowed.append(decoded)
            }
            let result = await currentDelegate.nativeMessagingPasskeyAssert(
                origin: normalizedOrigin,
                rpId: rawRP,
                itemId: itemUUID,
                credentialId: credID,
                allowedCredentialIds: allowed,
                clientDataHash: clientDataHash
            )
            switch result {
            case .success(let payload):
                return NativeMessagingResponse(
                    ok: true,
                    type: responseType,
                    requestId: request.requestId,
                    credentialId: payload.credentialId,
                    userHandle: payload.userHandle,
                    authenticatorData: payload.authenticatorData,
                    signature: payload.signature
                )
            case .failure(let err):
                let code: String
                switch err {
                case .locked: code = "locked"
                case .repromptRequired: code = "reprompt_required"
                default: code = err.message
                }
                return .failure(type: responseType, requestId: request.requestId, error: code)
            }

        case "passkey_create", "vault.passkeyCreate":
            let responseType = "passkey_create_result"
            guard let rawOrigin = request.origin,
                  let rawRP = request.rpId?.trimmingCharacters(in: .whitespacesAndNewlines).lowercased(),
                  let normalizedOrigin = NativeMessagingWebAuthnPolicy.normalizedHTTPSOrigin(rawOrigin, matchingRPID: rawRP) else {
                return .failure(type: responseType, requestId: request.requestId, error: "invalid_origin")
            }
            guard let clientDataJSON = request.clientDataJSON,
                  let clientDataHash = NativeMessagingWebAuthnPolicy.validateClientDataJSON(
                      clientDataJSON,
                      expectedType: "webauthn.create",
                      expectedOrigin: normalizedOrigin
                  ) else {
                return .failure(type: responseType, requestId: request.requestId, error: "invalid_client_data")
            }
            guard let rawHandle = request.userHandle,
                  let userHandle = WebsitePasskeyEncoding.decode(rawHandle),
                  let userName = request.userName else {
                return .failure(type: responseType, requestId: request.requestId, error: "invalid_request")
            }
            let st = await currentDelegate.nativeMessagingStatus()
            guard st.unlocked else {
                return .failure(type: responseType, requestId: request.requestId, error: "locked")
            }
            var excluded: [Data] = []
            for encoded in request.excludedCredentialIds ?? [] {
                guard let decoded = WebsitePasskeyEncoding.decode(encoded) else {
                    return .failure(type: responseType, requestId: request.requestId, error: "invalid_credential_id")
                }
                excluded.append(decoded)
            }
            let targetItemUUID: UUID?
            if let rawItemId = request.itemId, !rawItemId.isEmpty {
                guard let parsed = UUID(uuidString: rawItemId) else {
                    return .failure(type: responseType, requestId: request.requestId, error: "invalid_item_id")
                }
                targetItemUUID = parsed
            } else {
                targetItemUUID = nil
            }
            let result = await currentDelegate.nativeMessagingPasskeyCreate(
                origin: normalizedOrigin,
                rpId: rawRP,
                rpName: request.rpName,
                userHandle: userHandle,
                userName: userName,
                userDisplayName: request.userDisplayName ?? userName,
                excludedCredentialIds: excluded,
                clientDataHash: clientDataHash,
                itemId: targetItemUUID
            )
            switch result {
            case .success(let created):
                return NativeMessagingResponse(
                    ok: true,
                    type: responseType,
                    requestId: request.requestId,
                    credentialId: created.credentialId,
                    authenticatorData: created.authenticatorData,
                    attestationObject: created.attestationObject,
                    publicKey: created.publicKey,
                    publicKeyAlgorithm: created.publicKeyAlgorithm
                )
            case .failure(let err):
                let code = err == .locked ? "locked" : err.message
                return .failure(type: responseType, requestId: request.requestId, error: code)
            }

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
