import AuthenticationServices
@testable import ClavigerCore
import CryptoKit
import Foundation
import Testing

private actor MockAutoFillStore: AutoFillIdentityStoreClient {
    var enabled: Bool
    private(set) var passwords: [AutoFillPasswordIdentityRecord] = []
    private(set) var passkeys: [AutoFillPasskeyIdentityRecord] = []
    private(set) var replaceCalls = 0
    private(set) var removeCalls = 0

    init(enabled: Bool = true) {
        self.enabled = enabled
    }

    func isStoreEnabled() async -> Bool { enabled }

    func replaceIdentities(
        passwords: [AutoFillPasswordIdentityRecord],
        passkeys: [AutoFillPasskeyIdentityRecord]
    ) async throws {
        replaceCalls += 1
        self.passwords = passwords
        self.passkeys = passkeys
    }

    func removeAllIdentities() async throws {
        removeCalls += 1
        passwords = []
        passkeys = []
    }
}

private actor StockVaultwardenMockTransport: VaultTransport {
    private var payload: Data
    private(set) var createdPayloads: [Data] = []
    private(set) var putPayloads: [Data] = []
    private(set) var probedConfigCount = 0

    init(initialPayload: Data) {
        self.payload = initialPayload
    }

    func attachmentLocation(item: UUID, expected: AttachmentRecord, token: String) async throws -> URL {
        throw PilotError.unavailable
    }

    func attachmentBytes(_ location: URL, size: Int) async throws -> Data {
        throw PilotError.unavailable
    }

    func performSend(
        _ operation: VaultEndpoint.Operation,
        token: String?,
        allowAttachmentWrite: Bool,
        allowItemCreate: Bool,
        allowItemEdit: Bool,
        allowWebsitePasskey: Bool
    ) async throws -> (Data, Int) {
        switch operation {
        case .sync:
            return (payload, 200)
        case .websitePasskeyConfig:
            probedConfigCount += 1
            // Stock Vaultwarden: no claviger-passkey-write feature state
            let body = try JSONSerialization.data(withJSONObject: ["version": "1.37.5", "featureStates": [:]])
            return (body, 200)
        case .createStandardCipher(let body):
            guard allowWebsitePasskey || allowItemCreate else { throw PilotError.unavailable }
            guard var req = try JSONSerialization.jsonObject(with: body) as? [String: Any] else {
                throw PilotError.invalidSnapshot
            }
            createdPayloads.append(body)
            let newID = UUID().uuidString.lowercased()
            req["id"] = newID
            req["revisionDate"] = "2026-12-09T01:00:00.000Z"
            req["creationDate"] = "2026-12-09T01:00:00.000Z"
            req["deletedDate"] = NSNull()
            req["archivedDate"] = NSNull()
            req["organizationId"] = NSNull()
            req["edit"] = true
            req["viewPassword"] = true
            req["permissions"] = ["delete": true, "restore": true]
            var root = try JSONSerialization.jsonObject(with: payload) as? [String: Any] ?? [:]
            var ciphers = root["ciphers"] as? [[String: Any]] ?? []
            ciphers.append(req)
            root["ciphers"] = ciphers
            payload = try JSONSerialization.data(withJSONObject: root, options: [.sortedKeys])
            return (try JSONSerialization.data(withJSONObject: req, options: [.sortedKeys]), 200)
        case .getStandardCipher(let id):
            guard allowWebsitePasskey || allowItemEdit else { throw PilotError.unavailable }
            let root = try JSONSerialization.jsonObject(with: payload) as? [String: Any] ?? [:]
            let ciphers = root["ciphers"] as? [[String: Any]] ?? []
            guard let match = ciphers.first(where: { ($0["id"] as? String)?.lowercased() == id.uuidString.lowercased() }) else {
                return (Data(), 404)
            }
            return (try JSONSerialization.data(withJSONObject: match, options: [.sortedKeys]), 200)
        case .putStandardCipher(let id, let body):
            guard allowWebsitePasskey || allowItemEdit else { throw PilotError.unavailable }
            guard var incoming = try JSONSerialization.jsonObject(with: body) as? [String: Any] else {
                throw PilotError.invalidSnapshot
            }
            putPayloads.append(body)
            var root = try JSONSerialization.jsonObject(with: payload) as? [String: Any] ?? [:]
            var ciphers = root["ciphers"] as? [[String: Any]] ?? []
            guard let idx = ciphers.firstIndex(where: { ($0["id"] as? String)?.lowercased() == id.uuidString.lowercased() }) else {
                return (Data(), 404)
            }
            let existing = ciphers[idx]
            incoming["id"] = id.uuidString.lowercased()
            incoming["revisionDate"] = "2026-12-09T02:00:00.000Z"
            incoming["creationDate"] = existing["creationDate"] ?? "2026-12-09T01:00:00.000Z"
            incoming["deletedDate"] = NSNull()
            incoming["archivedDate"] = NSNull()
            incoming["organizationId"] = NSNull()
            incoming["edit"] = true
            incoming["viewPassword"] = true
            incoming["permissions"] = ["delete": true, "restore": true]
            ciphers[idx] = incoming
            root["ciphers"] = ciphers
            payload = try JSONSerialization.data(withJSONObject: root, options: [.sortedKeys])
            return (try JSONSerialization.data(withJSONObject: incoming, options: [.sortedKeys]), 200)
        default:
            return (Data(), 404)
        }
    }
}

private final class SessionPasskeyMessagingDelegate: NativeMessagingVaultDelegate, @unchecked Sendable {
    let session: VaultSession
    var unlocked: Bool = true

    init(session: VaultSession) {
        self.session = session
    }

    func nativeMessagingStatus() async -> NativeMessagingStatus {
        NativeMessagingStatus(unlocked: unlocked, phase: unlocked ? "open" : "locked", isLocalVault: true)
    }

    func nativeMessagingMatches(for originURL: URL) async -> [NativeMessagingMatch] { [] }
    func nativeMessagingFillItem(id: UUID, origin: URL?, copyTotp: Bool) async -> Result<NativeMessagingFillPayload, NativeMessagingError> { .failure(.notFound) }
    func nativeMessagingSaveLogin(origin: URL, username: String, password: String, name: String?) async -> NativeMessagingSaveResult { NativeMessagingSaveResult(saved: false) }
    func nativeMessagingActiveTabUpdated(_ tab: NativeMessagingActiveTab) async {}

    func nativeMessagingPasskeyQuery(
        origin: String,
        rpId: String,
        allowedCredentialIds: [Data]
    ) async -> Result<[NativeMessagingPasskeyCandidate], NativeMessagingError> {
        guard unlocked else { return .failure(.locked) }
        do {
            let offer = try await session.websitePasskeyOffer(
                for: WebsitePasskeyRequest(
                    relyingPartyID: rpId,
                    allowedCredentialIDs: allowedCredentialIds,
                    clientDataHash: Data(repeating: 0, count: 32)
                )
            )
            await session.cancelWebsitePasskeyOffer()
            let out: [NativeMessagingPasskeyCandidate] = offer.choices.compactMap { choice in
                guard let credID = choice.credentialID else { return nil }
                return NativeMessagingPasskeyCandidate(
                    itemId: choice.itemID,
                    title: choice.title,
                    credentialId: WebsitePasskeyEncoding.encode(credID),
                    userName: choice.userName,
                    userHandle: choice.userHandle.map(WebsitePasskeyEncoding.encode),
                    requiresPassword: choice.requiresPassword
                )
            }
            return .success(out)
        } catch {
            return .failure(.failed(error.localizedDescription))
        }
    }

    func nativeMessagingPasskeyAssert(
        origin: String,
        rpId: String,
        itemId: UUID,
        credentialId: Data,
        allowedCredentialIds: [Data],
        clientDataHash: Data
    ) async -> Result<NativeMessagingPasskeyAssertionResult, NativeMessagingError> {
        guard unlocked else { return .failure(.locked) }
        do {
            let offer = try await session.websitePasskeyOffer(
                for: WebsitePasskeyRequest(
                    relyingPartyID: rpId,
                    allowedCredentialIDs: allowedCredentialIds,
                    clientDataHash: clientDataHash
                )
            )
            let assertion = try await session.assertWebsitePasskey(
                offerID: offer.id,
                item: itemId,
                credentialID: credentialId,
                passwordProof: "",
                biometricVerified: true
            )
            return .success(NativeMessagingPasskeyAssertionResult(
                credentialId: WebsitePasskeyEncoding.encode(assertion.credentialID),
                userHandle: assertion.userHandle.map(WebsitePasskeyEncoding.encode),
                authenticatorData: WebsitePasskeyEncoding.encode(assertion.authenticatorData),
                signature: WebsitePasskeyEncoding.encode(assertion.signature)
            ))
        } catch {
            return .failure(.failed(error.localizedDescription))
        }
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
        guard unlocked else { return .failure(.locked) }
        do {
            let reg = try await session.registerWebsitePasskey(
                WebsitePasskeyRegistrationRequest(
                    relyingPartyID: rpId,
                    relyingPartyName: rpName,
                    origin: origin,
                    clientDataHash: clientDataHash,
                    userHandle: userHandle,
                    userName: userName,
                    userDisplayName: userDisplayName,
                    excludedCredentialIDs: excludedCredentialIds
                ),
                item: itemId,
                passwordProof: "",
                biometricVerified: true
            )
            return .success(NativeMessagingPasskeyCreateResult(
                credentialId: WebsitePasskeyEncoding.encode(reg.credentialID),
                attestationObject: WebsitePasskeyEncoding.encode(reg.attestationObject),
                authenticatorData: WebsitePasskeyEncoding.encode(reg.authenticatorData),
                publicKey: WebsitePasskeyEncoding.encode(reg.publicKey),
                publicKeyAlgorithm: -7
            ))
        } catch {
            return .failure(.failed(error.localizedDescription))
        }
    }
}

#if CLAVIGER_WRITE_BUILD
@Test func localClavigerVaultPasskeyCreateAppend0600PermissionsAndQuickTypeSync() async throws {
    let tempDir = FileManager.default.temporaryDirectory.appendingPathComponent("claviger-w2a-local-\(UUID().uuidString)", isDirectory: true)
    let stateDir = tempDir.appendingPathComponent("state", isDirectory: true)
    let vaultFile = tempDir.appendingPathComponent("test.claviger")
    try FileManager.default.createDirectory(at: stateDir, withIntermediateDirectories: true)
    defer { try? FileManager.default.removeItem(at: tempDir) }

    let password = "local-passkey-master-password"
    let session = VaultSession(stateDirectory: stateDir)
    _ = try await session.createLocalVault(at: vaultFile, password: password)

    // Verify 0600 permissions on newly created .claviger file
    let createAttrs = try FileManager.default.attributesOfItem(atPath: vaultFile.path)
    #expect((createAttrs[.posixPermissions] as? Int) == 0o600)

    // 1. Create a brand-new passwordless passkey login in the local .claviger vault
    let rpCreate = "passkey-local.example.test"
    let hash1 = Data(SHA256.hash(data: Data("create-challenge-1".utf8)))
    let createReq = WebsitePasskeyRegistrationRequest(
        relyingPartyID: rpCreate,
        relyingPartyName: "Local Example",
        origin: "https://\(rpCreate)/",
        clientDataHash: hash1,
        userHandle: Data([1, 2, 3, 4]),
        userName: "alice@example.test",
        userDisplayName: "Alice",
        excludedCredentialIDs: []
    )
    let created = try await session.registerWebsitePasskey(createReq, item: nil, passwordProof: password)
    #expect(created.credentialID.count == 16)
    #expect(!created.authenticatorData.isEmpty)
    #expect(!created.attestationObject.isEmpty)

    // Verify 0600 permissions preserved after atomic .claviger passkey write
    let updateAttrs = try FileManager.default.attributesOfItem(atPath: vaultFile.path)
    #expect((updateAttrs[.posixPermissions] as? Int) == 0o600)

    // Verify immediate assertion against the created local passkey
    let offer1 = try await session.websitePasskeyOffer(for: WebsitePasskeyRequest(
        relyingPartyID: rpCreate,
        allowedCredentialIDs: [created.credentialID],
        clientDataHash: hash1
    ))
    let choice1 = try #require(offer1.choices.first)
    let assertion1 = try await session.assertWebsitePasskey(
        offerID: offer1.id,
        item: choice1.itemID,
        credentialID: created.credentialID,
        passwordProof: password
    )
    let pubKey1 = try P256.Signing.PublicKey(derRepresentation: created.publicKey)
    let sig1 = try P256.Signing.ECDSASignature(derRepresentation: assertion1.signature)
    #expect(pubKey1.isValidSignature(sig1, for: assertion1.authenticatorData + hash1))

    // 2. Append a passkey onto an existing Login item in the local .claviger vault
    let rpAppend = "append-local.example.test"
    let afterLoginCreate = try await session.createItem(
        name: "Append Target",
        notes: "keep notes",
        login: NewLogin(username: "bob@example.test", password: "pw", website: "https://\(rpAppend)/login")
    )
    let targetItem = try #require(afterLoginCreate.items.first(where: { $0.name == "Append Target" }))
    let hash2 = Data(SHA256.hash(data: Data("append-challenge-2".utf8)))
    let appendReq = WebsitePasskeyRegistrationRequest(
        relyingPartyID: rpAppend,
        relyingPartyName: "Append Corp",
        origin: "https://\(rpAppend)/",
        clientDataHash: hash2,
        userHandle: Data([5, 6, 7, 8]),
        userName: "bob@example.test",
        userDisplayName: "Bob",
        excludedCredentialIDs: []
    )
    let appended = try await session.registerWebsitePasskey(appendReq, item: targetItem.id, passwordProof: password)
    let offer2 = try await session.websitePasskeyOffer(for: WebsitePasskeyRequest(
        relyingPartyID: rpAppend,
        allowedCredentialIDs: [appended.credentialID],
        clientDataHash: hash2
    ))
    let choice2 = try #require(offer2.choices.first)
    #expect(choice2.itemID == targetItem.id)

    // 3. Verify list-passkey-identities FFI & ASPasskeyCredentialIdentity QuickType sync
    let indexedEntries = try await session.passkeyIndexMetadata()
    #expect(indexedEntries.count == 2)
    #expect(Set(indexedEntries.map(\.rpId)) == Set([rpCreate, rpAppend]))

    let mockStore = MockAutoFillStore(enabled: true)
    let coordinator = AutoFillIdentityCoordinator(store: mockStore)
    let pwMeta = try await session.credentialIndexMetadata()
    let synced = await coordinator.sync(passwords: pwMeta, passkeys: indexedEntries)
    #expect(synced.passkeys == 2)
    let storedPasskeys = await mockStore.passkeys
    #expect(storedPasskeys.count == 2)
    let asIdentity = storedPasskeys[0].makePasskeyIdentity()
    #expect(!asIdentity.relyingPartyIdentifier.isEmpty)
    #expect(!asIdentity.credentialID.isEmpty)

    await coordinator.clearAll()
    #expect(await mockStore.passkeys.isEmpty)
    #expect(await mockStore.removeCalls == 1)
}
#endif

@Test func stockVaultwardenPasskeyCreateAndUpdateFallbackUsesStandardCipherEndpoints() async throws {
    let tempDir = FileManager.default.temporaryDirectory.appendingPathComponent("claviger-w2a-stock-\(UUID().uuidString)", isDirectory: true)
    let stateDir = tempDir.appendingPathComponent("state", isDirectory: true)
    let vaultFile = tempDir.appendingPathComponent("seed.claviger")
    try FileManager.default.createDirectory(at: stateDir, withIntermediateDirectories: true)
    defer { try? FileManager.default.removeItem(at: tempDir) }

    // Seed a valid encrypted sync payload using a temporary local vault, then exercise StockVaultwardenMockTransport
    let password = "stock-vw-test-password"
    let seedDir = stateDir.appendingPathComponent("seed", isDirectory: true)
    try FileManager.default.createDirectory(at: seedDir, withIntermediateDirectories: true)
    let seedSession = VaultSession(stateDirectory: seedDir)
    _ = try await seedSession.createLocalVault(at: vaultFile, password: password)
    let initialPayload = try #require(await seedSession.currentSnapshotPayloadForTest())
    let stockTransport = StockVaultwardenMockTransport(initialPayload: initialPayload)

    // Inject stock transport into seedSession and run create + append through standardCipher endpoints directly
    await seedSession.setTestTransportOverride(stockTransport)
    let rp = "stock-vw.example.test"
    let hash = Data(SHA256.hash(data: Data("stock-challenge".utf8)))
    let regReq = WebsitePasskeyRegistrationRequest(
        relyingPartyID: rp,
        relyingPartyName: "Stock VW",
        origin: "https://\(rp)/",
        clientDataHash: hash,
        userHandle: Data([9, 8, 7]),
        userName: "stock@example.test",
        userDisplayName: "Stock User",
        excludedCredentialIDs: []
    )
    let created = try await seedSession.registerWebsitePasskey(regReq, item: nil, passwordProof: password)
    #expect(await stockTransport.createdPayloads.count == 1)

    // Fetch created item ID via offer, then append a second passkey via PUT /api/ciphers/{id}
    let offer = try await seedSession.websitePasskeyOffer(for: WebsitePasskeyRequest(
        relyingPartyID: rp,
        allowedCredentialIDs: [created.credentialID],
        clientDataHash: hash
    ))
    let firstChoice = try #require(offer.choices.first)

    let hash2 = Data(SHA256.hash(data: Data("stock-append-challenge".utf8)))
    let appendReq = WebsitePasskeyRegistrationRequest(
        relyingPartyID: rp,
        relyingPartyName: "Stock VW",
        origin: "https://\(rp)/",
        clientDataHash: hash2,
        userHandle: Data([4, 5, 6]),
        userName: "stock2@example.test",
        userDisplayName: "Stock User 2",
        excludedCredentialIDs: []
    )
    let appended = try await seedSession.registerWebsitePasskey(appendReq, item: firstChoice.itemID, passwordProof: password)
    #expect(await stockTransport.putPayloads.count == 1)
    let putData = try #require(await stockTransport.putPayloads.first)
    let putBody = try #require(try JSONSerialization.jsonObject(with: putData) as? [String: Any])
    #expect(putBody["lastKnownRevisionDate"] as? String == "2026-12-09T01:00:00.000Z")

    // Both passkeys verify cleanly on the updated cipher
    let offerBoth = try await seedSession.websitePasskeyOffer(for: WebsitePasskeyRequest(
        relyingPartyID: rp,
        allowedCredentialIDs: [],
        clientDataHash: hash2
    ))
    #expect(offerBoth.choices.count == 2)
    let assertion = try await seedSession.assertWebsitePasskey(
        offerID: offerBoth.id,
        item: firstChoice.itemID,
        credentialID: appended.credentialID,
        passwordProof: password
    )
    let pubKey = try P256.Signing.PublicKey(derRepresentation: appended.publicKey)
    let sig = try P256.Signing.ECDSASignature(derRepresentation: assertion.signature)
    #expect(pubKey.isValidSignature(sig, for: assertion.authenticatorData + hash2))
}

@Test func nativeMessagingPasskeyCreateQueryAssertRPCAndZeroPrivateKeyExposure() async throws {
    let tempDir = FileManager.default.temporaryDirectory.appendingPathComponent("claviger-w2a-nm-\(UUID().uuidString)", isDirectory: true)
    let stateDir = tempDir.appendingPathComponent("state", isDirectory: true)
    let vaultFile = tempDir.appendingPathComponent("nm.claviger")
    let sockURL = URL(fileURLWithPath: "/tmp/clv-w2a-\(UUID().uuidString.prefix(8)).sock")
    try FileManager.default.createDirectory(at: stateDir, withIntermediateDirectories: true)
    defer {
        try? FileManager.default.removeItem(at: tempDir)
        try? FileManager.default.removeItem(at: sockURL)
    }

    let session = VaultSession(stateDirectory: stateDir)
    _ = try await session.createLocalVault(at: vaultFile, password: "nm-test-password")

    let delegate = SessionPasskeyMessagingDelegate(session: session)
    let server = NativeMessagingServer(socketURL: sockURL)
    try server.start(delegate: delegate)
    defer { server.stop() }

    let origin = "https://auth.example.test"
    let rpId = "example.test"
    let createClientData = #"{"type":"webauthn.create","challenge":"Y2hhbGxlbmdlMQ","origin":"https://auth.example.test"}"#

    // 1. passkey_create RPC
    let createPayload = try JSONSerialization.data(withJSONObject: [
        "type": "passkey_create",
        "requestId": "req-create-1",
        "origin": origin,
        "rpId": rpId,
        "rpName": "Example",
        "userHandle": WebsitePasskeyEncoding.encode(Data([10, 20, 30])),
        "userName": "nm@example.test",
        "userDisplayName": "NM User",
        "excludedCredentialIds": [] as [String],
        "clientDataJSON": createClientData,
    ])
    let createRespData = await server.handleRequestData(createPayload)
    let createRespText = String(decoding: createRespData, as: UTF8.self)
    #expect(!createRespText.contains("keyValue"))
    let createResp = try JSONDecoder().decode(NativeMessagingResponse.self, from: createRespData)
    #expect(createResp.ok == true)
    #expect(createResp.type == "passkey_create_result")
    #expect(createResp.requestId == "req-create-1")
    #expect(createResp.publicKeyAlgorithm == -7)
    let credIDB64 = try #require(createResp.credentialId)
    let pubKeyB64 = try #require(createResp.publicKey)
    #expect(createResp.attestationObject?.isEmpty == false)
    #expect(createResp.authenticatorData?.isEmpty == false)

    // 2. passkey_query RPC
    let queryPayload = try JSONSerialization.data(withJSONObject: [
        "type": "passkey_query",
        "requestId": "req-query-1",
        "origin": origin,
        "rpId": rpId,
        "allowedCredentialIds": [] as [String],
    ])
    let queryRespData = await server.handleRequestData(queryPayload)
    let queryRespText = String(decoding: queryRespData, as: UTF8.self)
    #expect(!queryRespText.contains("keyValue"))
    let queryResp = try JSONDecoder().decode(NativeMessagingResponse.self, from: queryRespData)
    #expect(queryResp.ok == true)
    #expect(queryResp.type == "passkey_query_result")
    let candidate = try #require(queryResp.candidates?.first)
    #expect(candidate.credentialId == credIDB64)
    #expect(candidate.userName == "nm@example.test")

    // 3. passkey_assert RPC + cryptographic signature verification over SHA-256(clientDataJSON)
    let getClientData = #"{"type":"webauthn.get","challenge":"Y2hhbGxlbmdlMg","origin":"https://auth.example.test"}"#
    let assertPayload = try JSONSerialization.data(withJSONObject: [
        "type": "passkey_assert",
        "requestId": "req-assert-1",
        "origin": origin,
        "rpId": rpId,
        "itemId": candidate.itemId.uuidString,
        "credentialId": credIDB64,
        "allowedCredentialIds": [credIDB64],
        "clientDataJSON": getClientData,
    ])
    let assertRespData = await server.handleRequestData(assertPayload)
    let assertRespText = String(decoding: assertRespData, as: UTF8.self)
    #expect(!assertRespText.contains("keyValue"))
    let assertResp = try JSONDecoder().decode(NativeMessagingResponse.self, from: assertRespData)
    #expect(assertResp.ok == true)
    #expect(assertResp.type == "passkey_assert_result")
    let authDataBytes = try #require(assertResp.authenticatorData.flatMap(WebsitePasskeyEncoding.decode))
    let sigBytes = try #require(assertResp.signature.flatMap(WebsitePasskeyEncoding.decode))
    let pubKeyBytes = try #require(WebsitePasskeyEncoding.decode(pubKeyB64))
    let pubKey = try P256.Signing.PublicKey(derRepresentation: pubKeyBytes)
    let sig = try P256.Signing.ECDSASignature(derRepresentation: sigBytes)
    let expectedHash = Data(SHA256.hash(data: Data(getClientData.utf8)))
    #expect(pubKey.isValidSignature(sig, for: authDataBytes + expectedHash))

    // 4. Security negative tests: mismatched origin/RP, wrong clientDataJSON type, and locked vault
    let badOriginPayload = try JSONSerialization.data(withJSONObject: [
        "type": "passkey_query",
        "requestId": "req-bad-origin",
        "origin": "https://evil.other.test",
        "rpId": rpId,
    ])
    let badOriginResp = try JSONDecoder().decode(NativeMessagingResponse.self, from: await server.handleRequestData(badOriginPayload))
    #expect(badOriginResp.ok == false)
    #expect(badOriginResp.error == "invalid_origin")

    let badClientDataPayload = try JSONSerialization.data(withJSONObject: [
        "type": "passkey_assert",
        "requestId": "req-bad-cd",
        "origin": origin,
        "rpId": rpId,
        "itemId": candidate.itemId.uuidString,
        "credentialId": credIDB64,
        "clientDataJSON": #"{"type":"webauthn.create","challenge":"x","origin":"https://auth.example.test"}"#,
    ])
    let badClientDataResp = try JSONDecoder().decode(NativeMessagingResponse.self, from: await server.handleRequestData(badClientDataPayload))
    #expect(badClientDataResp.ok == false)
    #expect(badClientDataResp.error == "invalid_client_data")

    delegate.unlocked = false
    let lockedResp = try JSONDecoder().decode(NativeMessagingResponse.self, from: await server.handleRequestData(queryPayload))
    #expect(lockedResp.ok == false)
    #expect(lockedResp.error == "locked")
}
