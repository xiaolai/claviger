import AuthenticationServices
import Foundation

struct PasswordIdentityRecord: Sendable, Hashable {
    let recordID: UUID
    let serviceIdentifier: String
    let isURL: Bool
    let user: String
}

struct PasskeyIdentityRecord: Sendable, Hashable {
    let recordID: UUID
    let relyingPartyIdentifier: String
    let userName: String
    let credentialID: Data
    let userHandle: Data
}

enum CredentialIdentityStoreSync {
    static func replaceAll(passwords: [PasswordIdentityRecord], passkeys: [PasskeyIdentityRecord]) async throws {
        let store = ASCredentialIdentityStore.shared
        let state = await store.state()
        guard state.isEnabled else { return }

        let passwordIdentities = passwords.map(makePasswordIdentity)
        if #available(macOS 14.0, iOS 17.0, *) {
            let passkeyIdentities = passkeys.map(makePasskeyIdentity)
            let combined: [any ASCredentialIdentity] = passwordIdentities + passkeyIdentities
            try await store.replaceCredentialIdentities(combined)
        } else {
            try await store.replaceCredentialIdentities(with: passwordIdentities)
        }
    }

    static func save(passwords: [PasswordIdentityRecord], passkeys: [PasskeyIdentityRecord]) async throws {
        let store = ASCredentialIdentityStore.shared
        let state = await store.state()
        guard state.isEnabled else { return }

        let passwordIdentities = passwords.map(makePasswordIdentity)
        if #available(macOS 14.0, iOS 17.0, *) {
            let passkeyIdentities = passkeys.map(makePasskeyIdentity)
            let combined: [any ASCredentialIdentity] = passwordIdentities + passkeyIdentities
            guard !combined.isEmpty else { return }
            try await store.saveCredentialIdentities(combined)
        } else {
            guard !passwordIdentities.isEmpty else { return }
            try await store.saveCredentialIdentities(passwordIdentities)
        }
    }

    static func removeAll() async throws {
        let store = ASCredentialIdentityStore.shared
        let state = await store.state()
        guard state.isEnabled else { return }
        try await store.removeAllCredentialIdentities()
    }

    private static func makePasswordIdentity(_ record: PasswordIdentityRecord) -> ASPasswordCredentialIdentity {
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

    @available(macOS 14.0, iOS 17.0, *)
    private static func makePasskeyIdentity(_ record: PasskeyIdentityRecord) -> ASPasskeyCredentialIdentity {
        ASPasskeyCredentialIdentity(
            relyingPartyIdentifier: record.relyingPartyIdentifier,
            userName: record.userName,
            credentialID: record.credentialID,
            userHandle: record.userHandle,
            recordIdentifier: record.recordID.uuidString
        )
    }
}
