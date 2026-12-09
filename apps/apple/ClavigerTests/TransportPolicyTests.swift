import CryptoKit
import Foundation
import Testing
@testable import ClavigerCore

@Test func rejectsUnsafeServerURLsAndNormalizesDefaultPort() throws {
    for url in ["http://localhost", "https://person:password@example.test", "https://example.test/vault", "https://example.test/?account=test", "https://example.test/#x", "https://example.test/%2e%2e"] {
        #expect(throws: PilotError.invalidServer) { try VaultEndpoint(url) }
    }
    #expect(try VaultEndpoint(" https://EXAMPLE.test:443/ ").canonical == "https://example.test")
    #expect(try VaultEndpoint("https://localhost:18443").canonical == "https://localhost:18443")
    #expect(try VaultEndpoint("https://[::1]:8443").canonical == "https://[::1]:8443")
}

@Test func onlyAllowsExpectedReadOnlyRequestShapes() throws {
    let server = try VaultEndpoint("https://localhost:18443")
    let sync = try server.request(.sync, token: "test-token")
    #expect(server.allows(sync))
    for url in ["https://localhost:18443/api/ciphers", "https://localhost:18443/api/sync?include=all", "https://localhost:18442/api/sync", "https://localhost:18443/api/%73ync", "https://example.test/api/sync", "http://localhost:18443/api/sync"] {
        var denied = sync
        denied.url = URL(string: url)
        #expect(!server.allows(denied))
    }
    for verb in ["POST", "PUT", "PATCH", "DELETE"] {
        var denied = sync
        denied.httpMethod = verb
        #expect(!server.allows(denied))
    }
    try #expect(server.allows(server.request(.prelogin(email: "fixture@example.test"))))
    try #expect(server.allows(server.request(.refresh(token: "fixture-refresh"))))
    let device = UUID()
    let login = try server.request(.login(email: "fixture@example.test", hash: "fixture-hash", otp: "012345", device: device))
    let body = try #require(login.httpBody)
    let form = String(decoding: body, as: UTF8.self)
    #expect(login.value(forHTTPHeaderField: "Device-Type") == "7")
    #expect(form.contains("deviceType=7"))
    #expect(form.contains("deviceIdentifier=" + device.uuidString.lowercased()))
    #expect(server.allows(login))
    var wrongDevice = login
    wrongDevice.httpBody = Data(form.replacingOccurrences(of: "deviceType=7", with: "deviceType=2").utf8)
    #expect(!server.allows(wrongDevice))
}

@Test func conditionalEditUsesOnlyTheOptInVersionedRoute() throws {
    let server = try VaultEndpoint("https://localhost:18443")
    let id = try #require(UUID(uuidString: "9d0635bc-a0ab-49f5-87ba-8753771ff10d"))
    let change = ConditionalItemEditChange(field: "clearNotes", value: nil)
    let edit = ConditionalItemEditRequest(revision: String(repeating: "a", count: 64), encryptedByKeyId: nil, change: change)
    #expect(throws: PilotError.unavailable) { try server.request(.getItemEdit(id), token: "fixture") }
    #expect(throws: PilotError.unavailable) { try server.request(.patchItemEdit(id, edit), token: "fixture") }
    #expect(throws: PilotError.reauthenticate) { try server.request(.patchItemEdit(id, edit), allowItemEdit: true) }
    let get = try server.request(.getItemEdit(id), token: "fixture", allowItemEdit: true)
    let patch = try server.request(.patchItemEdit(id, edit), token: "fixture", allowItemEdit: true)
    let endpoint = "https://localhost:18443/api/ciphers/9d0635bc-a0ab-49f5-87ba-8753771ff10d/claviger-edit-v1"
    #expect(get.url?.absoluteString == endpoint && patch.url?.absoluteString == endpoint)
    #expect(get.httpMethod == "GET" && get.httpBody == nil)
    #expect(patch.httpMethod == "PATCH" && patch.httpBody != nil)
    #expect(!server.allows(patch))
}

@Test func standardPutFallbackWhenServerLacksConditionalEdit() throws {
    let server = try VaultEndpoint("https://localhost:18443")
    let id = try #require(UUID(uuidString: "9d0635bc-a0ab-49f5-87ba-8753771ff10d"))
    let stockCipher: [String: Any] = [
        "id": id.uuidString.lowercased(),
        "type": 1,
        "name": "2.oldname",
        "notes": "2.oldnotes",
        "favorite": false,
        "folderId": NSNull(),
        "login": ["password": "2.oldpass"],
    ]
    let raw = try JSONSerialization.data(withJSONObject: stockCipher)
    let snapshot = try ConditionalItemSnapshot(standardCipher: raw, for: id, keyID: nil)
    #expect(!snapshot.isConditional)
    #expect(snapshot.supportsMetadata)
    #expect(snapshot.supportsPasswordChange)

    let changes: [ConditionalItemEditChange] = [
        .init(field: "name", value: "2.newname"),
        .init(field: "username", value: "2.newuser"),
        .init(field: "changePassword", value: "2.newpass"),
        .init(field: "totp", value: "2.newtotp"),
        .init(field: "website", value: "2.newuri"),
    ]
    var updated = try snapshot.record()
    for change in changes {
        updated = change.applying(to: updated)
    }
    #expect(updated["name"] as? String == "2.newname")
    let updatedLogin = try #require(updated["login"] as? [String: Any])
    #expect(updatedLogin["username"] as? String == "2.newuser")
    #expect(updatedLogin["password"] as? String == "2.newpass")
    #expect(updatedLogin["totp"] as? String == "2.newtotp")
    let updatedURIs = try #require(updatedLogin["uris"] as? [[String: Any]])
    #expect(updatedURIs.first?["uri"] as? String == "2.newuri")

    let cardUpdated = ConditionalItemEditChange(field: "card.number", value: "2.4111")
        .applying(to: ["id": id.uuidString.lowercased(), "type": 3, "card": [:]])
    #expect((cardUpdated["card"] as? [String: Any])?["number"] as? String == "2.4111")

    let identityUpdated = ConditionalItemEditChange(field: "identity.email", value: "2.alice")
        .applying(to: ["id": id.uuidString.lowercased(), "type": 4, "identity": [:]])
    #expect((identityUpdated["identity"] as? [String: Any])?["email"] as? String == "2.alice")

    let putBody = try JSONSerialization.data(withJSONObject: updated, options: .sortedKeys)

    #expect(throws: PilotError.unavailable) { try server.request(.getStandardCipher(id), token: "fixture") }
    #expect(throws: PilotError.unavailable) { try server.request(.putStandardCipher(id, putBody), token: "fixture") }
    let get = try server.request(.getStandardCipher(id), token: "fixture", allowItemEdit: true)
    let put = try server.request(.putStandardCipher(id, putBody), token: "fixture", allowItemEdit: true)
    let standardURL = "https://localhost:18443/api/ciphers/9d0635bc-a0ab-49f5-87ba-8753771ff10d"
    #expect(get.url?.absoluteString == standardURL && put.url?.absoluteString == standardURL)
    #expect(get.httpMethod == "GET" && get.httpBody == nil)
    #expect(put.httpMethod == "PUT" && put.httpBody == putBody)
    #expect(!server.allows(put))
}

@Test func standardCipherPayloadPreservesExtendedFieldsAndSetsLastKnownRevisionDate() throws {
    let id = try #require(UUID(uuidString: "9d0635bc-a0ab-49f5-87ba-8753771ff10d"))
    var record: [String: Any] = [
        "id": id.uuidString.lowercased(),
        "object": "cipherDetails",
        "type": 1,
        "name": "2.name",
        "favorite": true,
        "folderId": "11111111-1111-1111-1111-111111111111",
        "reprompt": 1,
        "revisionDate": "2026-11-30T10:00:00.000Z",
        "creationDate": "2026-11-01T10:00:00.000Z",
        "attachments": [["id": "abc"]],
        "data": ["name": "2.name"],
        "fields": [
            ["name": "2.linked", "value": NSNull(), "type": 3, "linkedId": 100],
            ["name": "2.blank", "value": NSNull(), "type": 0],
        ],
        "passwordHistory": [["password": "2.oldpw", "lastUsedDate": "2026-11-29T10:00:00.000Z"]],
        "login": [
            "username": NSNull(),
            "password": "2.newpw",
            "uris": [
                ["uri": "2.u0", "match": NSNull()],
                ["uri": "2.u1", "match": 0],
                ["uri": "2.u2", "match": 3],
            ],
            "fido2Credentials": [["credentialId": "cred-1"]],
        ],
    ]
    let accountID = try #require(UUID(uuidString: "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee"))
    record["permissions"] = ["delete": true, "restore": true]
    VaultSession.prepareStandardCipherPayload(&record, encryptedFor: accountID, encryptedByKeyID: "user-key-1")
    #expect(record["lastKnownRevisionDate"] as? String == "2026-11-30T10:00:00.000Z")
    #expect(record["encryptedFor"] as? String == accountID.uuidString.lowercased())
    #expect(record["encryptedByKeyId"] as? String == "user-key-1")
    #expect(record["revisionDate"] == nil && record["object"] == nil && record["attachments"] == nil && record["data"] == nil && record["permissions"] == nil)
    #expect((record["fields"] as? [[String: Any]])?.count == 2)
    #expect((record["passwordHistory"] as? [[String: Any]])?.count == 1)
    #expect(record["reprompt"] as? Int == 1)
    #expect(record["favorite"] as? Bool == true)
    #expect(record["folderId"] as? String == "11111111-1111-1111-1111-111111111111")
    let login = try #require(record["login"] as? [String: Any])
    #expect((login["uris"] as? [[String: Any]])?.count == 3)
    #expect((login["fido2Credentials"] as? [[String: Any]])?.count == 1)
}

@Test(arguments: [nil as String?, ""])
func standardCipherPayloadOmitsAbsentOrEmptyKeyID(keyID: String?) throws {
    let accountID = try #require(UUID(uuidString: "A1B2C3D4-ABCD-ABCD-ABCD-ABCDEF123456"))
    var record: [String: Any] = ["name": "2.fixture"]
    VaultSession.prepareStandardCipherPayload(&record, encryptedFor: accountID, encryptedByKeyID: keyID)

    let body = try JSONSerialization.data(withJSONObject: record)
    let payload = try #require(JSONSerialization.jsonObject(with: body) as? [String: String])
    #expect(payload == ["name": "2.fixture", "encryptedFor": "a1b2c3d4-abcd-abcd-abcd-abcdef123456"])
}

@Test func localVaultStandardCipherRoundtripStripsRequestEncryptionMetadata() async throws {
    let directory = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
    let fileURL = directory.appendingPathComponent("Transport.claviger")
    defer { try? FileManager.default.removeItem(at: directory) }

    let id = UUID()
    let accountID = UUID()
    let original: [String: Any] = [
        "id": id.uuidString.lowercased(),
        "name": "2.original",
        "type": 2,
        "revisionDate": "2026-11-30T10:00:00.000Z",
    ]
    let empty = try LocalVaultTransport.emptySyncPayload(accountID: accountID, email: "fixture", wrappedKey: "fixture")
    var root = try #require(JSONSerialization.jsonObject(with: empty) as? [String: Any])
    root["ciphers"] = [original]
    let payload = try JSONSerialization.data(withJSONObject: root)
    let key = SymmetricKey(size: .bits256)
    let kdf = LocalVaultKDF.defaultArgon2id
    let salt = Data(repeating: 0, count: 32).base64EncodedString()
    let sealed = try LocalVaultEnvelope.seal(plaintext: payload, key: key, kdf: kdf, saltB64: salt)
    try LocalVaultEnvelope.coordinatedAtomicWrite(sealed, to: fileURL)
    let transport: any VaultTransport = LocalVaultTransport(
        fileURL: fileURL, envelopeKey: key, kdf: kdf, saltB64: salt,
        payload: payload, diskHash: Data(SHA256.hash(data: sealed))
    )

    var updated = original
    updated["name"] = "2.updated"
    VaultSession.prepareStandardCipherPayload(&updated, encryptedFor: accountID, encryptedByKeyID: "user-key-1")
    #expect(updated["encryptedFor"] as? String == accountID.uuidString.lowercased())
    #expect(updated["encryptedByKeyId"] as? String == "user-key-1")
    let body = try JSONSerialization.data(withJSONObject: updated)
    let (putResponse, putStatus) = try await transport.send(.putStandardCipher(id, body), allowItemEdit: true)
    #expect(putStatus == 200)
    let (getResponse, getStatus) = try await transport.send(.getStandardCipher(id), allowItemEdit: true)
    #expect(getStatus == 200)

    let disk = try LocalVaultEnvelope.coordinatedRead(at: fileURL)
    let (_, clear) = try LocalVaultEnvelope.open(envelopeData: disk, key: key)
    let savedRoot = try #require(JSONSerialization.jsonObject(with: clear) as? [String: Any])
    let savedCiphers = try #require(savedRoot["ciphers"] as? [[String: Any]])
    #expect(savedCiphers.count == 1)
    let saved = try #require(savedCiphers.first)
    let put = try #require(JSONSerialization.jsonObject(with: putResponse) as? [String: Any])
    let get = try #require(JSONSerialization.jsonObject(with: getResponse) as? [String: Any])
    for record in [put, get, saved] {
        #expect(record["id"] as? String == id.uuidString.lowercased())
        #expect(record["name"] as? String == "2.updated")
        #expect(record["encryptedFor"] == nil)
        #expect(record["encryptedByKeyId"] == nil)
    }
}

@Test func standardCipherPutStatusMaps422And428AccuratelyInsteadOfNetwork() {
    #expect(VaultSession.standardCipherPutError(forStatus: 200) == nil)
    #expect(VaultSession.standardCipherPutError(forStatus: 401) == .reauthenticate)
    #expect(VaultSession.standardCipherPutError(forStatus: 409) == .editConflict)
    #expect(VaultSession.standardCipherPutError(forStatus: 428) == .editConflict)
    #expect(VaultSession.standardCipherPutError(forStatus: 400) == .createRejected)
    #expect(VaultSession.standardCipherPutError(forStatus: 422) == .createRejected)
    #expect(VaultSession.standardCipherPutError(forStatus: 503) == .network)
}

@Test func standardLifecycleFallbackUsesStockVaultwardenRoutes() throws {
    let server = try VaultEndpoint("https://localhost:18443")
    let id = try #require(UUID(uuidString: "9d0635bc-a0ab-49f5-87ba-8753771ff10d"))
    let expected: [(ItemLifecycleAction, String)] = [
        (.trash, "/api/ciphers/9d0635bc-a0ab-49f5-87ba-8753771ff10d/delete"),
        (.restore, "/api/ciphers/9d0635bc-a0ab-49f5-87ba-8753771ff10d/restore"),
        (.archive, "/api/ciphers/9d0635bc-a0ab-49f5-87ba-8753771ff10d/archive"),
        (.unarchive, "/api/ciphers/9d0635bc-a0ab-49f5-87ba-8753771ff10d/unarchive"),
    ]
    for (action, path) in expected {
        let req = try server.request(.standardLifecycle(id, action), token: "fixture", allowItemEdit: true)
        #expect(req.httpMethod == "PUT")
        #expect(req.url?.path == path)
    }
}

@Test func standardAttachmentV2UploadUsesTwoStepVaultwardenRoutes() throws {
    let server = try VaultEndpoint("https://localhost:18443")
    let id = try #require(UUID(uuidString: "9d0635bc-a0ab-49f5-87ba-8753771ff10d"))
    let initPayload = StandardAttachmentInit(key: "2.enckey", fileName: "2.encname", fileSize: 128)
    let initReq = try server.request(.initStandardAttachment(id, initPayload), token: "fixture", allowAttachmentWrite: true)
    #expect(initReq.httpMethod == "POST")
    #expect(initReq.url?.path == "/api/ciphers/9d0635bc-a0ab-49f5-87ba-8753771ff10d/attachment/v2")
    #expect(initReq.value(forHTTPHeaderField: "Content-Type") == "application/json")

    let initResp = Data(#"{"attachmentId":"0123456789abcdef0123","cipherResponse":{"revisionDate":"2026-11-30T06:00:00.123456Z"}}"#.utf8)
    let attachmentID = try #require(StandardAttachmentInit.parseAttachmentID(from: initResp))
    #expect(attachmentID == "0123456789abcdef0123")

    let dataPayload = StandardAttachmentData(fileName: "2.encname", bytes: Data([2, 1, 2, 3]))
    let dataReq = try server.request(.uploadStandardAttachmentData(id, attachmentID, dataPayload), token: "fixture", allowAttachmentWrite: true)
    #expect(dataReq.httpMethod == "POST")
    #expect(dataReq.url?.path == "/api/ciphers/9d0635bc-a0ab-49f5-87ba-8753771ff10d/attachment/0123456789abcdef0123")
    let contentType = try #require(dataReq.value(forHTTPHeaderField: "Content-Type"))
    #expect(contentType.hasPrefix("multipart/form-data; boundary="))
    let bodyString = String(decoding: try #require(dataReq.httpBody), as: UTF8.self)
    #expect(bodyString.contains("name=\"data\""))
}

@Test func acceptsNumericAndStringAuthenticatorChallengeIdentifiers() throws {
    for body in [#"{"TwoFactorProviders":["0"]}"#, #"{"twoFactorProviders":[0]}"#] {
        #expect(TokenResponse.authenticationFailure(Data(body.utf8)) == .authenticationCode)
    }
    #expect(TokenResponse.authenticationFailure(Data(#"{"TwoFactorProviders":["3"]}"#.utf8)) == .unsupportedMFA)
    #expect(TokenResponse.authenticationFailure(Data(#"{"error":"invalid_grant"}"#.utf8)) == .invalidCredentials)
}

@Test func itemLifecycleRequiresTheOptInRoute() throws {
    let server = try VaultEndpoint("https://localhost:18443")
    let id = UUID()
    let revision = String(repeating: "a", count: 64)
    let operation = UUID().uuidString.lowercased()
    let mutation = ItemLifecycleRequest(revision: revision, userKeyId: nil, action: .archive, operation: operation)
    #expect(throws: PilotError.unavailable) { try server.request(.getLifecycle(id), token: "fixture") }
    #expect(throws: PilotError.unavailable) { try server.request(.patchLifecycle(id, mutation), token: "fixture") }
    let read = try server.request(.getLifecycle(id), token: "fixture", allowItemEdit: true)
    let write = try server.request(.patchLifecycle(id, mutation), token: "fixture", allowItemEdit: true)
    #expect(read.httpMethod == "GET" && write.httpMethod == "PATCH")
    #expect(read.url == write.url)
    #expect(read.url?.path == "/api/ciphers/\(id.uuidString.lowercased())/claviger-lifecycle-v1")
    let body = try #require(write.httpBody)
    let payload = try #require(JSONSerialization.jsonObject(with: body) as? [String: String])
    #expect(payload["operation"] == operation)
    let legacy = ItemLifecycleRequest(revision: revision, userKeyId: nil, action: .archive, operation: nil)
    let legacyRequest = try server.request(.patchLifecycle(id, legacy), token: "fixture", allowItemEdit: true)
    let legacyBody = try #require(legacyRequest.httpBody)
    let legacyPayload = try #require(JSONSerialization.jsonObject(with: legacyBody) as? [String: String])
    #expect(legacyPayload == ["revision": revision, "action": "archive"])
    #expect(!server.allows(write))
}

@Test func attachmentLocationRequiresExactVaultAndCipher() throws {
    let server = try VaultEndpoint("https://localhost:18443")
    let item = UUID()
    let id = "0123456789abcdef0123"
    let path = "/attachments/\(item.uuidString.lowercased())/\(id)?token=fixture-token.sig"
    let record = try server.request(.attachment(item, id), token: "fixture")
    #expect(record.httpMethod == "GET")
    #expect(record.url?.path == "/api/ciphers/\(item.uuidString.lowercased())/attachment/\(id)")
    #expect(record.value(forHTTPHeaderField: "Authorization") == "Bearer fixture")
    #expect(throws: PilotError.unavailable) { try server.request(.attachment(item, "../other"), token: "fixture") }
    #expect(try server.attachmentURL(server.canonical + path, item: item, id: id).absoluteString == server.canonical + path)
    for untrusted in ["https://other.example" + path, "https://localhost:19443" + path,
                      server.canonical + path + "&extra=1", server.canonical + path + "#fragment",
                      server.canonical + path.replacingOccurrences(of: id, with: "0123456789abcdef0124")] {
        #expect(throws: PilotError.attachmentIntegrity) { try server.attachmentURL(untrusted, item: item, id: id) }
    }
}


@Test func genericProxyErrorsCannotClassifyAsTokenRevocation() {
    let invalidGrant = Data(#"{"error":"invalid_grant"}"#.utf8)
    let proxyResponse = Data("Bad request at reverse proxy".utf8)
    #expect(TokenResponse.refreshFailure(status: 400, payload: invalidGrant) == .reauthenticate)
    #expect(TokenResponse.refreshFailure(status: 400, payload: proxyResponse) == .network)
    #expect(TokenResponse.refreshFailure(status: 403, payload: invalidGrant) == .network)
    #expect(TokenResponse.refreshFailure(status: 401, payload: proxyResponse) == .network)
}

@Test func attachmentMutationRequiresOptIn() throws {
    let server = try VaultEndpoint("https://localhost:18443")
    let item = UUID()
    let id = "0123456789abcdef0123"
    let request = AttachmentMutationRequest(revision: String(repeating: "a", count: 64),
                                            encryptedByKeyId: nil, operation: UUID().uuidString.lowercased())
    var bytes = Data([2])
    bytes.append(Data(repeating: 7, count: 64))
    let metadata = AttachmentUploadMetadata(fileName: "fixture-name-envelope", key: "fixture-key-envelope",
                                            sha256: AttachmentWriteEncoding.digest(bytes))
    let upload = AttachmentUpload(metadata: metadata, bytes: bytes, request: request)
    let commands: [VaultEndpoint.Operation] = [.attachmentWriteConfig, .attachmentRevision(item),
        .uploadAttachment(item, upload), .removeAttachment(item, id, request)]
    for command in commands {
        #expect(throws: PilotError.unavailable) { try server.request(command, token: "fixture") }
    }
    let config = try server.request(.attachmentWriteConfig, allowAttachmentWrite: true)
    #expect(config.url?.path == "/api/config" && config.value(forHTTPHeaderField: "Authorization") == nil)
    let removal = try server.request(.removeAttachment(item, id, request), token: "fixture", allowAttachmentWrite: true)
    #expect(removal.httpMethod == "DELETE")
    #expect(removal.url?.path == "/api/ciphers/\(item.uuidString.lowercased())/claviger-attachments-v1/\(id)")
    let payload = try #require(removal.httpBody)
    let json = try #require(JSONSerialization.jsonObject(with: payload) as? [String: Any])
    #expect(json["encryptedByKeyId"] is NSNull)
    #expect(!server.allows(removal))
    let post = try server.request(.uploadAttachment(item, upload), token: "fixture", allowAttachmentWrite: true)
    #expect(post.httpMethod == "POST")
    #expect(post.value(forHTTPHeaderField: "Content-Type")?.hasPrefix("multipart/form-data; boundary=") == true)
    #expect(post.httpBody?.range(of: bytes) != nil)
    #expect(!server.allows(post))
}

@Test func readOnlyTransportExistentialSendDispatchesWithoutWitnessRecursion() async throws {
    // Regression test for P0 protocol-witness infinite async recursion:
    // ReadOnlyTransport previously declared send(...) with a different parameter order than
    // protocol VaultTransport, causing calls via `any VaultTransport` (createItem, prepareItemEdit,
    // saveItemEdit, probeAttachmentWriteConfig) to recurse infinitely inside extension VaultTransport.send
    // until macOS Jetsam killed the app.
    let endpoint = try VaultEndpoint("https://localhost:1")
    let transport: any VaultTransport = try ReadOnlyTransport(endpoint: endpoint, fixtureCA: nil)
    let itemID = UUID()

    // 1. Disallowed opt-in flags must hit ReadOnlyTransport.performSend -> endpoint.request and fail immediately.
    await #expect(throws: PilotError.unavailable) {
        _ = try await transport.send(.attachmentWriteConfig)
    }
    await #expect(throws: PilotError.unavailable) {
        _ = try await transport.send(.getItemEdit(itemID), token: "fixture")
    }
    await #expect(throws: PilotError.unavailable) {
        _ = try await transport.send(.getStandardCipher(itemID), token: "fixture")
    }

    // 2. Allowed opt-in flags must reach URLSession on the closed loopback port and fail cleanly with .network.
    await #expect(throws: PilotError.network) {
        _ = try await transport.send(.attachmentWriteConfig, allowAttachmentWrite: true)
    }
    await #expect(throws: PilotError.network) {
        _ = try await transport.send(.getItemEdit(itemID), token: "fixture", allowItemEdit: true)
    }
}
