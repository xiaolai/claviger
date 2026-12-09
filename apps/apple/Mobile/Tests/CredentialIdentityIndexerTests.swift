import AuthenticationServices
import Foundation
import XCTest
@testable import ClavigerMobileIndexing

private actor MockCredentialIdentityStore: CredentialIdentityStoreClient {
    var enabled: Bool
    private(set) var storedRecords: [IndexedCredentialIdentity] = []
    private(set) var storedPasskeys: [IndexedPasskeyIdentity] = []
    private(set) var replaceCallCount = 0
    private(set) var removeAllCallCount = 0

    init(enabled: Bool = true) {
        self.enabled = enabled
    }

    func setEnabled(_ value: Bool) {
        enabled = value
    }

    func isStoreEnabled() async -> Bool {
        enabled
    }

    func replaceIdentities(_ records: [IndexedCredentialIdentity]) async throws {
        try await replaceIdentities(passwords: records, passkeys: [])
    }

    func replaceIdentities(
        passwords: [IndexedCredentialIdentity],
        passkeys: [IndexedPasskeyIdentity]
    ) async throws {
        replaceCallCount += 1
        storedRecords = passwords
        storedPasskeys = passkeys
    }

    func removeAllIdentities() async throws {
        removeAllCallCount += 1
        storedRecords = []
        storedPasskeys = []
    }
}

final class CredentialIdentityIndexerTests: XCTestCase {
    func testDomainNormalizationAcceptsValidWebURIs() {
        XCTAssertEqual(CredentialIdentityIndexer.normalizeDomain("https://Example.COM/login?next=1#frag"), "example.com")
        XCTAssertEqual(CredentialIdentityIndexer.normalizeDomain("  http://Sub.Example.COM:8080/auth  "), "sub.example.com")
        XCTAssertEqual(CredentialIdentityIndexer.normalizeDomain("github.com/login"), "github.com")
        XCTAssertEqual(CredentialIdentityIndexer.normalizeDomain("vault.example.org:8443/signin"), "vault.example.org")
        XCTAssertEqual(CredentialIdentityIndexer.normalizeDomain("https://example.com./"), "example.com")
    }

    func testDomainNormalizationRejectsUnsafeAndNonWebURIs() {
        XCTAssertNil(CredentialIdentityIndexer.normalizeDomain(""))
        XCTAssertNil(CredentialIdentityIndexer.normalizeDomain("   "))
        XCTAssertNil(CredentialIdentityIndexer.normalizeDomain("https://alice:TopSecret123@example.com/login"))
        XCTAssertNil(CredentialIdentityIndexer.normalizeDomain("androidapp://com.example.app"))
        XCTAssertNil(CredentialIdentityIndexer.normalizeDomain("mailto:alice@example.com"))
        XCTAssertNil(CredentialIdentityIndexer.normalizeDomain("javascript:alert(1)"))
        XCTAssertNil(CredentialIdentityIndexer.normalizeDomain("ftp://files.example.com"))
        XCTAssertNil(CredentialIdentityIndexer.normalizeDomain("https://exam ple.com"))
        XCTAssertNil(CredentialIdentityIndexer.normalizeDomain("https://example.com\\evil"))
        XCTAssertNil(CredentialIdentityIndexer.normalizeDomain("https://-bad.example.com"))
        XCTAssertNil(CredentialIdentityIndexer.normalizeDomain("https://bad-.example.com"))
        XCTAssertNil(CredentialIdentityIndexer.normalizeDomain("https://a..b.com"))
    }

    func testIdentityMappingUsesDomainTypeUUIDRecordAndLeaksZeroSecrets() {
        let id1 = UUID()
        let id2 = UUID()
        let repromptID = UUID()
        let sharedID = UUID()
        let secretSentinel = "S3cr3t-P@ssw0rd-Never-Index"

        let items = [
            CredentialIdentityInput(
                cipherID: id1,
                username: "  alice@example.com  ",
                uris: [
                    "https://Example.com/login",
                    "https://example.com/settings",
                    "https://alice:\(secretSentinel)@example.com/bad",
                    "https://accounts.example.com/signin",
                ],
                isFavorite: false
            ),
            CredentialIdentityInput(
                cipherID: id2,
                username: "fav@example.com",
                uris: ["https://example.com"],
                isFavorite: true
            ),
            CredentialIdentityInput(
                cipherID: repromptID,
                username: "protected@example.com",
                uris: ["https://protected.example.com"],
                reprompt: true
            ),
            CredentialIdentityInput(
                cipherID: sharedID,
                username: "shared@example.com",
                uris: ["https://shared.example.com"],
                isShared: true
            ),
            CredentialIdentityInput(
                cipherID: UUID(),
                username: "   ",
                uris: ["https://empty-user.example.com"]
            ),
        ]

        let identities = CredentialIdentityIndexer.buildIdentities(from: items)
        XCTAssertEqual(identities.count, 3)

        // Sorted by domain, then favorite rank descending.
        XCTAssertEqual(identities[0].serviceIdentifier.type, .domain)
        XCTAssertEqual(identities[0].serviceIdentifier.identifier, "accounts.example.com")
        XCTAssertEqual(identities[0].user, "alice@example.com")
        XCTAssertEqual(identities[0].recordIdentifier, id1.uuidString)
        XCTAssertEqual(identities[0].rank, CredentialIdentityIndexer.standardRank)

        XCTAssertEqual(identities[1].serviceIdentifier.type, .domain)
        XCTAssertEqual(identities[1].serviceIdentifier.identifier, "example.com")
        XCTAssertEqual(identities[1].user, "fav@example.com")
        XCTAssertEqual(identities[1].recordIdentifier, id2.uuidString)
        XCTAssertEqual(identities[1].rank, CredentialIdentityIndexer.favoriteRank)

        XCTAssertEqual(identities[2].serviceIdentifier.type, .domain)
        XCTAssertEqual(identities[2].serviceIdentifier.identifier, "example.com")
        XCTAssertEqual(identities[2].user, "alice@example.com")
        XCTAssertEqual(identities[2].recordIdentifier, id1.uuidString)
        XCTAssertEqual(identities[2].rank, CredentialIdentityIndexer.standardRank)

        for identity in identities {
            XCTAssertNotNil(identity.recordIdentifier.flatMap(UUID.init(uuidString:)))
            XCTAssertFalse(identity.user.contains(secretSentinel))
            XCTAssertFalse((identity.recordIdentifier ?? "").contains(secretSentinel))
            XCTAssertFalse(identity.serviceIdentifier.identifier.contains(secretSentinel))
            XCTAssertNotEqual(identity.recordIdentifier, repromptID.uuidString)
            XCTAssertNotEqual(identity.recordIdentifier, sharedID.uuidString)
        }
    }

    func testPrioritizedServiceIdentifiersPrefersValidHTTPSURLsOverDomains() {
        let input = [
            ASCredentialServiceIdentifier(identifier: "http://insecure.example.com/login", type: .URL),
            ASCredentialServiceIdentifier(identifier: "Example.COM", type: .domain),
            ASCredentialServiceIdentifier(identifier: "https://app.example.com/login", type: .URL),
            ASCredentialServiceIdentifier(identifier: "example.com", type: .domain),
            ASCredentialServiceIdentifier(identifier: "invalid host", type: .domain),
        ]

        let prioritized = CredentialIdentityIndexer.prioritizedServiceIdentifiers(input)
        XCTAssertEqual(prioritized.count, 2)
        XCTAssertEqual(prioritized[0].type, .URL)
        XCTAssertEqual(prioritized[0].identifier, "https://app.example.com/login")
        XCTAssertEqual(prioritized[1].type, .domain)
        XCTAssertEqual(prioritized[1].identifier, "example.com")
    }

    func testSyncReplacesIdentitiesAndSignOutWipesStore() async {
        let store = MockCredentialIdentityStore(enabled: true)
        let indexer = CredentialIdentityIndexer(store: store)

        let id = UUID()
        let count = await indexer.sync(items: [
            CredentialIdentityInput(cipherID: id, username: "alice@example.com", uris: ["https://example.com/login"]),
        ])
        XCTAssertEqual(count, 1)

        var replaceCount = await store.replaceCallCount
        var records = await store.storedRecords
        XCTAssertEqual(replaceCount, 1)
        XCTAssertEqual(records.count, 1)
        XCTAssertEqual(records[0].recordIdentifier, id.uuidString)

        // Edit/delete sync replaces store contents cleanly.
        let countAfterDelete = await indexer.sync(items: [])
        XCTAssertEqual(countAfterDelete, 0)
        replaceCount = await store.replaceCallCount
        records = await store.storedRecords
        XCTAssertEqual(replaceCount, 2)
        XCTAssertTrue(records.isEmpty)

        // Re-populate, then sign out -> removeAllCredentialIdentities wipes store.
        _ = await indexer.sync(items: [
            CredentialIdentityInput(cipherID: id, username: "alice@example.com", uris: ["https://example.com"]),
        ])
        await indexer.clearAll()

        let removeCount = await store.removeAllCallCount
        records = await store.storedRecords
        XCTAssertEqual(removeCount, 1)
        XCTAssertTrue(records.isEmpty)
    }

    func testSyncSkipsReplaceWhenStoreDisabled() async {
        let store = MockCredentialIdentityStore(enabled: false)
        let indexer = CredentialIdentityIndexer(store: store)

        let count = await indexer.sync(items: [
            CredentialIdentityInput(cipherID: UUID(), username: "alice@example.com", uris: ["https://example.com"]),
        ])
        XCTAssertEqual(count, 0)
        let replaceCount = await store.replaceCallCount
        XCTAssertEqual(replaceCount, 0)
    }

    func testCancelledSyncDoesNotMutateStore() async {
        let store = MockCredentialIdentityStore(enabled: true)
        let indexer = CredentialIdentityIndexer(store: store)
        let item = CredentialIdentityInput(cipherID: UUID(), username: "alice@example.com", uris: ["https://example.com"])

        let task = Task {
            try? await Task.sleep(for: .milliseconds(20))
            return await indexer.sync(items: [item])
        }
        task.cancel()
        let count = await task.value

        XCTAssertEqual(count, 0)
        let replaceCount = await store.replaceCallCount
        XCTAssertEqual(replaceCount, 0)
    }

    func testLargeBatchIndexingCompletesDeterministicallyWithoutSecrets() async {
        let store = MockCredentialIdentityStore(enabled: true)
        let indexer = CredentialIdentityIndexer(store: store)

        let items = (0..<2_000).map { index in
            CredentialIdentityInput(
                cipherID: UUID(),
                username: "user\(index)@example.com",
                uris: ["https://service-\(index % 250).example.com/login"],
                isFavorite: index.isMultiple(of: 10)
            )
        }

        let syncedCount = await indexer.sync(items: items)
        XCTAssertEqual(syncedCount, 2_000)
        let records = await store.storedRecords
        XCTAssertEqual(records.count, 2_000)
    }

    func testPasskeyIdentityIndexingFiltersDeduplicatesAndClearsOnSignOut() async {
        let store = MockCredentialIdentityStore(enabled: true)
        let indexer = CredentialIdentityIndexer(store: store)
        let validID = UUID()
        let repromptID = UUID()
        let sharedID = UUID()
        let credID = Data([1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16])
        let handle = Data([0xAA, 0xBB, 0xCC])

        let passkeys = [
            PasskeyIdentityInput(
                cipherID: validID,
                relyingPartyIdentifier: "Example.COM",
                userName: "  alice@example.com ",
                credentialID: credID,
                userHandle: handle
            ),
            // Duplicate of validID -> deduplicated
            PasskeyIdentityInput(
                cipherID: validID,
                relyingPartyIdentifier: "example.com",
                userName: "alice@example.com",
                credentialID: credID,
                userHandle: handle
            ),
            // Reprompt -> skipped
            PasskeyIdentityInput(
                cipherID: repromptID,
                relyingPartyIdentifier: "protected.example.com",
                userName: "protected",
                credentialID: credID,
                userHandle: handle,
                reprompt: true
            ),
            // Shared -> skipped
            PasskeyIdentityInput(
                cipherID: sharedID,
                relyingPartyIdentifier: "shared.example.com",
                userName: "shared",
                credentialID: credID,
                userHandle: handle,
                isShared: true
            ),
            // Invalid RP ID / empty credentialID -> skipped
            PasskeyIdentityInput(
                cipherID: UUID(),
                relyingPartyIdentifier: "bad host",
                userName: "bad",
                credentialID: credID,
                userHandle: handle
            ),
            PasskeyIdentityInput(
                cipherID: UUID(),
                relyingPartyIdentifier: "empty.example.com",
                userName: "empty",
                credentialID: Data(),
                userHandle: handle
            ),
        ]

        let total = await indexer.sync(
            items: [CredentialIdentityInput(cipherID: validID, username: "alice@example.com", uris: ["https://example.com"])],
            passkeys: passkeys
        )
        XCTAssertEqual(total, 2)
        let storedPks = await store.storedPasskeys
        XCTAssertEqual(storedPks.count, 1)
        XCTAssertEqual(storedPks[0].relyingPartyIdentifier, "example.com")
        XCTAssertEqual(storedPks[0].userName, "alice@example.com")
        XCTAssertEqual(storedPks[0].credentialID, credID)
        XCTAssertEqual(storedPks[0].userHandle, handle)
        XCTAssertEqual(storedPks[0].recordIdentifier, validID.uuidString)

        if #available(iOS 17.0, macOS 14.0, *) {
            let asIdentities = CredentialIdentityIndexer.buildPasskeyIdentities(from: passkeys)
            XCTAssertEqual(asIdentities.count, 1)
            XCTAssertEqual(asIdentities[0].relyingPartyIdentifier, "example.com")
            XCTAssertEqual(asIdentities[0].userName, "alice@example.com")
            XCTAssertEqual(asIdentities[0].credentialID, credID)
            XCTAssertEqual(asIdentities[0].userHandle, handle)
            XCTAssertEqual(asIdentities[0].recordIdentifier, validID.uuidString)
        }

        await indexer.clearAll()
        let clearedPks = await store.storedPasskeys
        XCTAssertTrue(clearedPks.isEmpty)
    }
}
