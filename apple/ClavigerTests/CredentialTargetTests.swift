import AuthenticationServices
import Foundation
import Testing
@testable import ClavigerCore

@Test func systemCredentialRequestPreservesMostSpecificService() {
    let appHint = ASCredentialServiceIdentifier(identifier: "account.example", type: .domain)
    let parent = ASCredentialServiceIdentifier(identifier: "example", type: .domain)
    let page = ASCredentialServiceIdentifier(identifier: "https://account.example:8443/login", type: .URL)
    let invalid = ASCredentialServiceIdentifier(identifier: "http://account.example", type: .URL)
    let ambiguous = ASCredentialServiceIdentifier(identifier: "account.example:8443", type: .domain)

    #expect(CredentialTarget(systemServices: [appHint, parent]) == .domain("account.example"))
    #expect(CredentialTarget(systemServices: [page, appHint]) == .url("https://account.example:8443/login"))
    #expect(CredentialTarget(systemServices: [page])?.serviceLabel == "account.example:8443")
    #expect(CredentialTarget(systemServices: [invalid, appHint]) == nil)
    #expect(CredentialTarget(systemServices: [ambiguous]) == nil)
    #expect(CredentialTarget(systemServices: []) == nil)

    let domain = CredentialTarget(systemServices: [appHint])
    let login = CredentialURI(uri: "https://account.example/login", match: 1)
    let exact = CredentialURI(uri: "https://account.example/login", match: 3)
    #expect(domain.map { login.matches($0) } == true)
    #expect(domain.map { exact.matches($0) } == false)
}

@Test func exactCredentialTargetPreservesOriginPathAndQuery() {
    let login = CredentialURI(uri: "https://Vault.example:443/login?form=one", match: 3)
    #expect(login.matches(.url("https://vault.example/login?form=one")))
    #expect(!login.matches(.domain("vault.example")))
    #expect(!login.matches(.url("https://vault.example/login?form=two")))
    #expect(!login.matches(.url("https://vault.example/other?form=one")))
    #expect(!login.matches(.url("https://vault.example:8443/login?form=one")))
    #expect(!login.matches(.url("http://vault.example/login?form=one")))
    #expect(!login.matches(.url("https://user@vault.example/login?form=one")))
    #expect(!login.matches(.url("https://vault.example/login?form=one#different")))
}

@Test func hostCredentialTargetRejectsAmbiguousAndUnsupportedMatches() {
    let host = CredentialURI(uri: "https://Vault.example/login", match: 1)
    #expect(host.matches(.domain("vault.example")))
    #expect(host.matches(.url("https://vault.example/other")))
    #expect(!host.matches(.domain("m.vault.example")))
    #expect(!host.matches(.domain("vault.example.")))
    #expect(!host.matches(.domain("vault.example:443")))
    #expect(!host.matches(.url("https://other.example/login")))
    #expect(!host.matches(.url("https://vault.example:8443/login")))
    let customPort = CredentialURI(uri: "https://vault.example:8443/login", match: 1)
    #expect(customPort.matches(.url("https://vault.example:8443/other")))
    #expect(!customPort.matches(.domain("vault.example")))
    for mode in [0, 2, 4, 5, 7] {
        #expect(!CredentialURI(uri: "https://vault.example", match: mode).matches(.url("https://vault.example")))
    }
}

@Test func sameTitleCredentialChoicesPreserveRecordAndProof() {
    let first = CredentialCandidate(id: UUID(), title: "Account", requiresPassword: false)
    let other = CredentialCandidate(id: UUID(), title: "Other", requiresPassword: false)
    let protected = CredentialCandidate(id: UUID(), title: "Account", requiresPassword: true)
    let choices = CredentialCandidate.labelled([first, other, protected])
    #expect(choices.map(\.candidate) == [first, other, protected])
    #expect(choices.map(\.label) == ["Account (1 of 2)", "Other", "Account (2 of 2)"])
}

@Test func systemPasskeyIdentityRetainsTheSelectedRecordAndChallenge() throws {
    let record = UUID()
    let hash = Data(repeating: 0x6b, count: 32)
    let credential = Data([4, 5, 6, 7])

    func request(relyingParty: String, credentialID: Data, recordID: String?, hash: Data) -> ASPasskeyCredentialRequest {
        let identity = ASPasskeyCredentialIdentity(relyingPartyIdentifier: relyingParty, userName: "Fixture",
            credentialID: credentialID, userHandle: Data([1]), recordIdentifier: recordID)
        return ASPasskeyCredentialRequest(credentialIdentity: identity, clientDataHash: hash,
            userVerificationPreference: .required, supportedAlgorithms: [] as [ASCOSEAlgorithmIdentifier])
    }

    let selected = request(relyingParty: "login.example.test", credentialID: credential,
        recordID: record.uuidString, hash: hash)
    let parsed = try #require(CredentialProviderRequest(systemRequest: selected))
    guard case .passkey(let challenge, let selectedRecord) = parsed else {
        Issue.record("Expected a passkey assertion request")
        return
    }
    #expect(selectedRecord == record)
    #expect(challenge.relyingPartyID == "login.example.test")
    #expect(challenge.allowedCredentialIDs == [credential])
    #expect(challenge.clientDataHash == hash)
    #expect(CredentialProviderRequest(systemRequest: request(relyingParty: "https://login.example.test",
        credentialID: credential, recordID: nil, hash: hash)) == nil)
    #expect(CredentialProviderRequest(systemRequest: request(relyingParty: "login.example.test",
        credentialID: Data(), recordID: nil, hash: hash)) == nil)
    #expect(CredentialProviderRequest(systemRequest: request(relyingParty: "login.example.test",
        credentialID: credential, recordID: "malformed", hash: hash)) == nil)
    #expect(CredentialProviderRequest(systemRequest: request(relyingParty: "login.example.test",
        credentialID: credential, recordID: nil, hash: Data())) == nil)
}
