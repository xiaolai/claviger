import Foundation
#if canImport(AuthenticationServices)
import AuthenticationServices

public struct AutoFillPasswordIdentityRecord: Sendable, Hashable {
    public let recordID: UUID
    public let serviceIdentifier: String
    public let isURL: Bool
    public let user: String

    public init(recordID: UUID, serviceIdentifier: String, isURL: Bool, user: String) {
        self.recordID = recordID
        self.serviceIdentifier = serviceIdentifier
        self.isURL = isURL
        self.user = user
    }
}

public struct AutoFillPasskeyIdentityRecord: Sendable, Hashable {
    public let recordID: UUID
    public let relyingPartyIdentifier: String
    public let userName: String
    public let credentialID: Data
    public let userHandle: Data

    public init(
        recordID: UUID,
        relyingPartyIdentifier: String,
        userName: String,
        credentialID: Data,
        userHandle: Data
    ) {
        self.recordID = recordID
        self.relyingPartyIdentifier = relyingPartyIdentifier
        self.userName = userName
        self.credentialID = credentialID
        self.userHandle = userHandle
    }

    @available(macOS 14.0, iOS 17.0, *)
    public func makePasskeyIdentity() -> ASPasskeyCredentialIdentity {
        ASPasskeyCredentialIdentity(
            relyingPartyIdentifier: relyingPartyIdentifier,
            userName: userName,
            credentialID: credentialID,
            userHandle: userHandle,
            recordIdentifier: recordID.uuidString
        )
    }
}

public protocol AutoFillIdentityStoreClient: Sendable {
    func isStoreEnabled() async -> Bool
    func replaceIdentities(
        passwords: [AutoFillPasswordIdentityRecord],
        passkeys: [AutoFillPasskeyIdentityRecord]
    ) async throws
    func removeAllIdentities() async throws
}

public struct SystemAutoFillIdentityStoreClient: AutoFillIdentityStoreClient {
    public init() {}

    public func isStoreEnabled() async -> Bool {
        await ASCredentialIdentityStore.shared.state().isEnabled
    }

    public func replaceIdentities(
        passwords: [AutoFillPasswordIdentityRecord],
        passkeys: [AutoFillPasskeyIdentityRecord]
    ) async throws {
        let store = ASCredentialIdentityStore.shared
        let passwordIdentities = passwords.map { record in
            let service = ASCredentialServiceIdentifier(
                identifier: record.serviceIdentifier,
                type: record.isURL ? .URL : .domain
            )
            return ASPasswordCredentialIdentity(
                serviceIdentifier: service,
                user: record.user,
                recordIdentifier: record.recordID.uuidString
            )
        }
        if #available(macOS 14.0, iOS 17.0, *) {
            let passkeyIdentities = passkeys.map { $0.makePasskeyIdentity() }
            let combined: [any ASCredentialIdentity] = passwordIdentities + passkeyIdentities
            try await store.replaceCredentialIdentities(combined)
        } else {
            try await store.replaceCredentialIdentities(with: passwordIdentities)
        }
    }

    public func removeAllIdentities() async throws {
        try await ASCredentialIdentityStore.shared.removeAllCredentialIdentities()
    }
}

/// Synchronizes secret-free Password and Passkey identities into `ASCredentialIdentityStore`
/// for macOS/iOS QuickType & AutoFill suggestions. Never touches passwords or private keys.
public struct AutoFillIdentityCoordinator: Sendable {
    private let store: any AutoFillIdentityStoreClient

    public init(store: any AutoFillIdentityStoreClient = SystemAutoFillIdentityStoreClient()) {
        self.store = store
    }

    public static func buildPasswordRecords(
        from metadata: [VaultSession.CredentialIndexMetadata]
    ) -> [AutoFillPasswordIdentityRecord] {
        var seen = Set<AutoFillPasswordIdentityRecord>()
        var records: [AutoFillPasswordIdentityRecord] = []
        for entry in metadata {
            guard !entry.reprompt, !entry.isShared else { continue }
            let user = entry.username.trimmingCharacters(in: .whitespacesAndNewlines)
            guard !user.isEmpty else { continue }
            for rawURI in entry.uris {
                let trimmed = rawURI.trimmingCharacters(in: .whitespacesAndNewlines)
                guard !trimmed.isEmpty else { continue }
                let (identifier, isURL): (String, Bool)
                if let url = URL(string: trimmed), let scheme = url.scheme?.lowercased(),
                   (scheme == "https" || scheme == "http"), let host = url.host?.lowercased(), !host.isEmpty {
                    identifier = host
                    isURL = false
                } else if !trimmed.contains("://"), !trimmed.contains(where: \.isWhitespace) {
                    identifier = trimmed.lowercased()
                    isURL = false
                } else {
                    continue
                }
                let record = AutoFillPasswordIdentityRecord(
                    recordID: entry.id,
                    serviceIdentifier: identifier,
                    isURL: isURL,
                    user: user
                )
                if seen.insert(record).inserted {
                    records.append(record)
                }
            }
        }
        return records.sorted { lhs, rhs in
            if lhs.serviceIdentifier != rhs.serviceIdentifier { return lhs.serviceIdentifier < rhs.serviceIdentifier }
            if lhs.user != rhs.user { return lhs.user < rhs.user }
            return lhs.recordID.uuidString < rhs.recordID.uuidString
        }
    }

    public static func buildPasskeyRecords(
        from entries: [PasskeyIdentityIndexEntry]
    ) -> [AutoFillPasskeyIdentityRecord] {
        var seen = Set<AutoFillPasskeyIdentityRecord>()
        var records: [AutoFillPasskeyIdentityRecord] = []
        for entry in entries {
            guard !entry.reprompt else { continue }
            let rpId = entry.rpId.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
            guard !rpId.isEmpty,
                  let credID = entry.credentialIDData, !credID.isEmpty,
                  let userHandle = entry.userHandleData, !userHandle.isEmpty else {
                continue
            }
            let record = AutoFillPasskeyIdentityRecord(
                recordID: entry.itemId,
                relyingPartyIdentifier: rpId,
                userName: entry.userName.trimmingCharacters(in: .whitespacesAndNewlines),
                credentialID: credID,
                userHandle: userHandle
            )
            if seen.insert(record).inserted {
                records.append(record)
            }
        }
        return records.sorted { lhs, rhs in
            if lhs.relyingPartyIdentifier != rhs.relyingPartyIdentifier {
                return lhs.relyingPartyIdentifier < rhs.relyingPartyIdentifier
            }
            if lhs.userName != rhs.userName { return lhs.userName < rhs.userName }
            return lhs.recordID.uuidString < rhs.recordID.uuidString
        }
    }

    @discardableResult
    public func sync(
        passwords: [VaultSession.CredentialIndexMetadata],
        passkeys: [PasskeyIdentityIndexEntry]
    ) async -> (passwords: Int, passkeys: Int) {
        guard !Task.isCancelled else { return (0, 0) }
        guard await store.isStoreEnabled() else { return (0, 0) }
        guard !Task.isCancelled else { return (0, 0) }
        let passwordRecords = Self.buildPasswordRecords(from: passwords)
        let passkeyRecords = Self.buildPasskeyRecords(from: passkeys)
        guard !Task.isCancelled else { return (0, 0) }
        do {
            try await store.replaceIdentities(passwords: passwordRecords, passkeys: passkeyRecords)
            return (passwordRecords.count, passkeyRecords.count)
        } catch {
            return (0, 0)
        }
    }

    public func clearAll() async {
        do {
            guard await store.isStoreEnabled() else { return }
            try await store.removeAllIdentities()
        } catch {
            // Best-effort clear when AutoFill is disabled or unavailable.
        }
    }
}
#endif
