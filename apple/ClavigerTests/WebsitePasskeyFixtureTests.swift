#if CLAVIGER_FIXTURE_BUILD
import AuthenticationServices
import CryptoKit
import Foundation
import Testing
@testable import ClavigerCore

private struct WebsitePasskeyFixture: Decodable {
    let url: String
    let primaryEmail: String
    let password: String
    let certificate: String
    let itemID: UUID
    let relyingPartyID: String
    let credentialID: Data
    let publicKey: Data
}

@Test(.enabled(if: ProcessInfo.processInfo.environment["CLAVIGER_NATIVE_PASSKEY_FIXTURE"] != nil))
func websitePasskeyUsesASafariCredentialAndRequiresFreshProof() async throws {
    let path = try #require(ProcessInfo.processInfo.environment["CLAVIGER_NATIVE_PASSKEY_FIXTURE"])
    let fixture = try JSONDecoder().decode(WebsitePasskeyFixture.self, from: Data(contentsOf: URL(fileURLWithPath: path)))
    try #require(URLComponents(string: fixture.url)?.host == "localhost" &&
                 fixture.primaryEmail.hasSuffix("@claviger.invalid"))
    let pem = try String(contentsOfFile: fixture.certificate, encoding: .utf8)
    let ca = try #require(Data(base64Encoded: pem.split(whereSeparator: \.isNewline)
        .filter { !$0.hasPrefix("-----") }.joined()))
    let store = FileManager.default.temporaryDirectory.appendingPathComponent("claviger-passkey-\(UUID())")
    defer { try? FileManager.default.removeItem(at: store) }
    let session = VaultSession(stateDirectory: store, fixtureCA: ca)
    let hash = Data(SHA256.hash(data: Data("Claviger synthetic website challenge".utf8)))
    let request = WebsitePasskeyRequest(relyingPartyID: fixture.relyingPartyID,
        allowedCredentialIDs: [fixture.credentialID], clientDataHash: hash)
    await #expect(throws: PilotError.locked) { try await session.websitePasskeyOffer(for: request) }
    _ = try await session.signIn(server: fixture.url, email: fixture.primaryEmail,
                                 password: fixture.password, code: "", offline: false)
    let foreign = WebsitePasskeyRequest(relyingPartyID: "outside.invalid",
        allowedCredentialIDs: [fixture.credentialID], clientDataHash: hash)
    #expect(try await session.websitePasskeyOffer(for: foreign).choices.isEmpty)

    let offer = try await session.websitePasskeyOffer(for: request)
    let choice = try #require(offer.choices.first)
    #expect(offer.choices.count == 1)
    #expect(choice.itemID == fixture.itemID)
    #expect(choice.credentialID == fixture.credentialID)
    await #expect(throws: PilotError.unavailable) {
        try await session.assertWebsitePasskey(offerID: offer.id, item: fixture.itemID,
            credentialID: Data([1]), passwordProof: fixture.password)
    }
    await #expect(throws: PilotError.wrongPassword) {
        try await session.assertWebsitePasskey(offerID: offer.id, item: fixture.itemID,
            credentialID: fixture.credentialID, passwordProof: "wrong-fixture-password")
    }
    let assertion = try await session.assertWebsitePasskey(offerID: offer.id, item: fixture.itemID,
        credentialID: fixture.credentialID, passwordProof: fixture.password)
    #expect(assertion.credentialID == fixture.credentialID)
    #expect(assertion.userHandle == choice.userHandle)
    #expect(assertion.authenticatorData.prefix(32) == Data(SHA256.hash(data: Data(fixture.relyingPartyID.utf8))))
    #expect(assertion.authenticatorData.suffix(5) == Data([0x1d, 0, 0, 0, 0]))
    let verifier = try P256.Signing.PublicKey(derRepresentation: fixture.publicKey)
    let signature = try P256.Signing.ECDSASignature(derRepresentation: assertion.signature)
    #expect(verifier.isValidSignature(signature, for: assertion.authenticatorData + hash))
    await #expect(throws: PilotError.unavailable) {
        try await session.assertWebsitePasskey(offerID: offer.id, item: fixture.itemID,
            credentialID: fixture.credentialID, passwordProof: fixture.password)
    }
    let identity = ASPasskeyCredentialIdentity(relyingPartyIdentifier: fixture.relyingPartyID, userName: "Fixture",
        credentialID: fixture.credentialID, userHandle: choice.userHandle ?? Data(), recordIdentifier: fixture.itemID.uuidString)
    let system = ASPasskeyCredentialRequest(credentialIdentity: identity, clientDataHash: hash,
        userVerificationPreference: .required, supportedAlgorithms: [] as [ASCOSEAlgorithmIdentifier])
    let routed = try #require(CredentialProviderRequest(systemRequest: system))
    let routedChoices = try await routed.choices(in: session)
    #expect(routedChoices.count == 1)
    let picked = try #require(routedChoices.first)
    #expect(picked.requiresPassword)
    guard case .passkey(let challenge, let routedAssertion) = try await routed.response(in: session,
        for: picked, password: fixture.password) else {
        Issue.record("Expected a passkey response from the Apple request adapter")
        return
    }
    #expect(challenge.clientDataHash == hash)
    #expect(challenge.relyingPartyID == fixture.relyingPartyID)
    #expect(routedAssertion.credentialID == fixture.credentialID)
    let routedSignature = try P256.Signing.ECDSASignature(derRepresentation: routedAssertion.signature)
    #expect(verifier.isValidSignature(routedSignature, for: routedAssertion.authenticatorData + hash))
    let staleOffer = try await session.websitePasskeyOffer(for: request)
    _ = try await session.sync()
    await #expect(throws: PilotError.unavailable) {
        try await session.assertWebsitePasskey(offerID: staleOffer.id, item: fixture.itemID,
            credentialID: fixture.credentialID, passwordProof: fixture.password)
    }
    let replacement = try await session.websitePasskeyOffer(for: request)
    await session.lock()
    await #expect(throws: PilotError.locked) {
        try await session.assertWebsitePasskey(offerID: replacement.id, item: fixture.itemID,
            credentialID: fixture.credentialID, passwordProof: fixture.password)
    }
}

#if CLAVIGER_WRITE_BUILD
@Test(.enabled(if: ProcessInfo.processInfo.environment["CLAVIGER_PASSKEY_RECOVERY_PHASE"] != nil))
func nativePasskeyRegistrationResumesAfterExit() async throws {
    let environment = ProcessInfo.processInfo.environment
    let phase = try #require(environment["CLAVIGER_PASSKEY_RECOVERY_PHASE"])
    let path = try #require(environment["CLAVIGER_PASSKEY_RECOVERY_FIXTURE"])
    let directory = try #require(environment["CLAVIGER_PASSKEY_RECOVERY_DIRECTORY"])
    let fixture = try JSONDecoder().decode(WebsitePasskeyFixture.self, from: Data(contentsOf: URL(fileURLWithPath: path)))
    try #require(URLComponents(string: fixture.url)?.host == "localhost" &&
                 fixture.primaryEmail.hasSuffix("@claviger.invalid"))
    let pem = try String(contentsOfFile: fixture.certificate, encoding: .utf8)
    let ca = try #require(Data(base64Encoded: pem.split(whereSeparator: \.isNewline)
        .filter { !$0.hasPrefix("-----") }.joined()))
    let store = URL(fileURLWithPath: directory, isDirectory: true)
    let session = VaultSession(stateDirectory: store, fixtureCA: ca)
    _ = try await session.signIn(server: fixture.url, email: fixture.primaryEmail,
                                 password: fixture.password, code: "", offline: false)
    let append = environment["CLAVIGER_PASSKEY_RECOVERY_DESTINATION"] == "append"
    let rp = append ? "restart-append.claviger.invalid" : "restart-register.claviger.invalid"
    let origin = "https://\(rp)"
    let title = "Restart passkey destination"
    if phase == "seed-append" {
        try #require(append)
        _ = try await session.createItem(name: title, notes: "", login:
            NewLogin(username: "restart-passkey-fixture", password: "disposable-fixture-value", website: origin))
        return
    }
    let destination: UUID?
    if append {
        let existing = try await session.credentialCandidates(for: .url(origin))
        destination = try #require(existing.first { $0.title == title }).id
    } else {
        destination = nil
    }
    let hash = Data(SHA256.hash(data: Data("Restart registration fixture".utf8)))
    let request = WebsitePasskeyRegistrationRequest(relyingPartyID: rp, origin: origin,
        clientDataHash: hash, userHandle: Data([7, 8, 9]), userName: "restart-passkey-fixture",
        userDisplayName: "Restart registration fixture", excludedCredentialIDs: [])
    print("Passkey recovery \(append ? "append" : "create") phase \(phase), PID \(ProcessInfo.processInfo.processIdentifier)")
    if phase == "before-exit" {
        await #expect(throws: PilotError.network) {
            try await session.registerWebsitePasskey(request, item: destination, passwordProof: fixture.password)
        }
        return
    }
    try #require(phase == "after-restart")
    guard case .resume(let pending) = try await session.websitePasskeyRegistrationTargets(for: request),
          pending == destination else {
        Issue.record("The original ceremony did not offer its pending destination")
        return
    }
    let different = WebsitePasskeyRegistrationRequest(relyingPartyID: rp, origin: origin,
        clientDataHash: Data(repeating: 8, count: 32), userHandle: request.userHandle, userName: request.userName,
        userDisplayName: request.userDisplayName, excludedCredentialIDs: [])
    guard case .available = try await session.websitePasskeyRegistrationTargets(for: different) else {
        Issue.record("A different challenge accessed an earlier ceremony")
        return
    }
    await #expect(throws: PilotError.editConflict) {
        try await session.registerWebsitePasskey(request, item: UUID(), passwordProof: fixture.password)
    }
    let result = try await session.registerWebsitePasskey(request, item: destination, passwordProof: fixture.password)
    _ = try await session.sync()
    let requestForAssertion = WebsitePasskeyRequest(relyingPartyID: rp, allowedCredentialIDs: [result.credentialID],
        clientDataHash: hash)
    let offer = try await session.websitePasskeyOffer(for: requestForAssertion)
    #expect(offer.choices.count == 1)
    let chosen = try #require(offer.choices.first)
    if let destination { #expect(chosen.itemID == destination) }
    let assertion = try await session.assertWebsitePasskey(offerID: offer.id, item: chosen.itemID,
        credentialID: result.credentialID, passwordProof: fixture.password)
    let publicKey = try P256.Signing.PublicKey(derRepresentation: result.publicKey)
    let signature = try P256.Signing.ECDSASignature(derRepresentation: assertion.signature)
    #expect(publicKey.isValidSignature(signature, for: assertion.authenticatorData + hash))
}

@MainActor
@Test(.enabled(if: ProcessInfo.processInfo.environment["CLAVIGER_APPLE_REGISTRATION_FIXTURE"] != nil))
func appleRegistrationRequestSavesBothDestinations() async throws {
    guard #available(macOS 15.0, iOS 18.0, *) else { return }
    let path = try #require(ProcessInfo.processInfo.environment["CLAVIGER_APPLE_REGISTRATION_FIXTURE"])
    let fixture = try JSONDecoder().decode(WebsitePasskeyFixture.self, from: Data(contentsOf: URL(fileURLWithPath: path)))
    try #require(URLComponents(string: fixture.url)?.host == "localhost" &&
                 fixture.primaryEmail.hasSuffix("@claviger.invalid"))
    let pem = try String(contentsOfFile: fixture.certificate, encoding: .utf8)
    let ca = try #require(Data(base64Encoded: pem.split(whereSeparator: \.isNewline)
        .filter { !$0.hasPrefix("-----") }.joined()))
    let store = FileManager.default.temporaryDirectory.appendingPathComponent("claviger-apple-create-\(UUID())")
    defer { try? FileManager.default.removeItem(at: store) }
    let session = VaultSession(stateDirectory: store, fixtureCA: ca)
    _ = try await session.signIn(server: fixture.url, email: fixture.primaryEmail,
                                 password: fixture.password, code: "", offline: false)
    let rp = "apple-register.claviger.invalid"
    let hash = Data(SHA256.hash(data: Data("Apple registration fixture".utf8)))
    let identity = ASPasskeyCredentialIdentity(relyingPartyIdentifier: rp, userName: "apple-registration-fixture",
        credentialID: Data(), userHandle: Data([4, 5, 6]))
    func request(_ algorithms: [ASCOSEAlgorithmIdentifier], challenge: Data = hash) -> ASPasskeyCredentialRequest {
        ASPasskeyCredentialRequest(credentialIdentity: identity, clientDataHash: challenge,
            userVerificationPreference: .required, supportedAlgorithms: algorithms,
            extensionInput: nil as ASPasskeyRegistrationCredentialExtensionInput?)
    }
    #expect(CredentialProviderRequest(registrationRequest: request([])) == nil)
    let system = request([ASCOSEAlgorithmIdentifier(rawValue: -7)])
    let provider = try #require(CredentialProviderRequest(registrationRequest: system))
    let choices = try await provider.choices(in: session)
    #expect(choices.map(\.label) == ["Create a passkey-only login", "Apple registration fixture"])
    let requiresProof = choices.allSatisfy { $0.requiresPassword }
    #expect(requiresProof)
    let existing = try #require(choices.last)
    await #expect(throws: PilotError.wrongPassword) {
        try await provider.response(in: session, for: existing, password: "wrong-fixture-proof")
    }
    var identifiers = Set<Data>()
    let nextHash = Data(SHA256.hash(data: Data("Apple registration next challenge".utf8)))
    let nextProvider = try #require(CredentialProviderRequest(registrationRequest:
        request([ASCOSEAlgorithmIdentifier(rawValue: -7)], challenge: nextHash)))
    for (flow, challenge) in [(provider, hash), (nextProvider, nextHash)] {
        let destination: CredentialProviderChoice
        if challenge == hash { destination = existing }
        else { destination = try #require(try await flow.choices(in: session).first) }
        let answer = try await flow.response(in: session, for: destination, password: fixture.password)
        let certificate = try #require(answer.registrationCredential)
        #expect(certificate.relyingParty == rp)
        #expect(certificate.clientDataHash == challenge)
        #expect(!certificate.attestationObject.isEmpty)
        #expect(identifiers.insert(certificate.credentialID).inserted)
    }
    _ = try await session.sync()
    let matches = try await session.websitePasskeyOffer(for: WebsitePasskeyRequest(relyingPartyID: rp,
        allowedCredentialIDs: Array(identifiers), clientDataHash: hash))
    #expect(matches.choices.count == 2)
    #expect(Set(matches.choices.compactMap(\.credentialID)) == identifiers)
    #expect(try await provider.choices(in: session).map(\.label) == ["Resume passkey save"])
}

@Test(.enabled(if: ProcessInfo.processInfo.environment["CLAVIGER_NATIVE_PASSKEY_WRITE_FIXTURE"] != nil))
func nativeRegistrationRecoversBothSavedPasskeys() async throws {
    let path = try #require(ProcessInfo.processInfo.environment["CLAVIGER_NATIVE_PASSKEY_WRITE_FIXTURE"])
    let fixture = try JSONDecoder().decode(WebsitePasskeyFixture.self, from: Data(contentsOf: URL(fileURLWithPath: path)))
    try #require(URLComponents(string: fixture.url)?.host == "localhost" &&
                 fixture.primaryEmail.hasSuffix("@claviger.invalid"))
    let pem = try String(contentsOfFile: fixture.certificate, encoding: .utf8)
    let ca = try #require(Data(base64Encoded: pem.split(whereSeparator: \.isNewline)
        .filter { !$0.hasPrefix("-----") }.joined()))
    let store = FileManager.default.temporaryDirectory.appendingPathComponent("claviger-passkey-create-\(UUID())")
    defer { try? FileManager.default.removeItem(at: store) }
    let session = VaultSession(stateDirectory: store, fixtureCA: ca)
    _ = try await session.signIn(server: fixture.url, email: fixture.primaryEmail,
                                 password: fixture.password, code: "", offline: false)
    let rp = "selector.claviger.invalid"
    let origin = "https://\(rp):8443"
    let target = CredentialTarget.url(origin)
    let existing = try await session.credentialCandidates(for: target)
    let item = try #require(existing.first { $0.title == "Claviger protected fixture" })
    let hash = Data(SHA256.hash(data: Data("Claviger registration challenge".utf8)))
    let request = WebsitePasskeyRegistrationRequest(relyingPartyID: rp, origin: origin, clientDataHash: hash,
        userHandle: Data([4, 5, 6]), userName: "native-registration-fixture", userDisplayName: "Native fixture",
        excludedCredentialIDs: [])
    await #expect(throws: PilotError.wrongPassword) {
        try await session.registerWebsitePasskey(request, item: item.id, passwordProof: "wrong-fixture-proof")
    }
    let appended = try await session.registerWebsitePasskey(request, item: item.id, passwordProof: fixture.password)
    let create = WebsitePasskeyRegistrationRequest(relyingPartyID: rp, origin: origin,
        clientDataHash: Data(SHA256.hash(data: Data("Claviger new-login registration challenge".utf8))),
        userHandle: request.userHandle, userName: request.userName, userDisplayName: request.userDisplayName,
        excludedCredentialIDs: [])
    let created = try await session.registerWebsitePasskey(create, item: nil, passwordProof: fixture.password)
    #expect(appended.credentialID != created.credentialID)
    _ = try await session.sync()
    let preserved = try await session.credential(item: item.id, for: target, passwordProof: fixture.password)
    #expect(preserved.username == "fixture-protected-user")
    #expect(preserved.password == "fixture-protected-password")
    let assertionHash = Data(SHA256.hash(data: Data("Claviger assertion challenge".utf8)))
    for registration in [appended, created] {
        let request = WebsitePasskeyRequest(relyingPartyID: rp,
            allowedCredentialIDs: [registration.credentialID], clientDataHash: assertionHash)
        let offer = try await session.websitePasskeyOffer(for: request)
        #expect(offer.choices.count == 1)
        let candidate = try #require(offer.choices.first)
        if registration.credentialID == appended.credentialID { #expect(candidate.itemID == item.id) }
        let assertion = try await session.assertWebsitePasskey(offerID: offer.id, item: candidate.itemID,
            credentialID: registration.credentialID, passwordProof: fixture.password)
        let verifier = try P256.Signing.PublicKey(derRepresentation: registration.publicKey)
        let signature = try P256.Signing.ECDSASignature(derRepresentation: assertion.signature)
        #expect(verifier.isValidSignature(signature, for: assertion.authenticatorData + assertionHash))
    }
    let excluded = WebsitePasskeyRegistrationRequest(relyingPartyID: rp, origin: origin, clientDataHash: hash,
        userHandle: request.userHandle, userName: request.userName, userDisplayName: request.userDisplayName,
        excludedCredentialIDs: [appended.credentialID])
    await #expect(throws: PilotError.unavailable) {
        try await session.registerWebsitePasskey(excluded, item: nil, passwordProof: fixture.password)
    }
}
#endif
#endif
