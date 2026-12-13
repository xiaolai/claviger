import AuthenticationServices
import Foundation
import Testing
@testable import ClavigerCore

private func appleSource(_ relativePath: String) throws -> String {
    let appleDir = URL(fileURLWithPath: #filePath)
        .deletingLastPathComponent()
        .deletingLastPathComponent()
    return try String(contentsOf: appleDir.appendingPathComponent(relativePath), encoding: .utf8)
}

@Test func oneTimeCodeRequestKeepsTheSelectedRecord() throws {
    guard #available(macOS 15.0, *) else { return }
    let record = UUID()
    let service = ASCredentialServiceIdentifier(identifier: "github.com", type: .domain)
    let identity = ASOneTimeCodeCredentialIdentity(
        serviceIdentifier: service,
        label: "GitHub",
        recordIdentifier: record.uuidString
    )
    let system = ASOneTimeCodeCredentialRequest(credentialIdentity: identity)
    let parsed = try #require(CredentialProviderRequest(systemRequest: system))
    guard case .oneTimeCode(let target, let selected) = parsed else {
        Issue.record("Expected a one-time code request")
        return
    }
    #expect(selected == record)
    #expect(target == .domain("github.com"))
    #expect(parsed.label == "github.com")
    #expect(parsed.actionTitle == "Fill verification code")
    #expect(ASOneTimeCodeCredential(code: "287082").code == "287082")
}

@Test func oneTimeCodeRequestRejectsAMalformedRecordAndAllowsAnEmptyServiceList() throws {
    guard #available(macOS 15.0, *) else { return }
    let service = ASCredentialServiceIdentifier(identifier: "github.com", type: .domain)
    let broken = ASOneTimeCodeCredentialIdentity(
        serviceIdentifier: service,
        label: "GitHub",
        recordIdentifier: "not-a-uuid"
    )
    #expect(CredentialProviderRequest(systemRequest: ASOneTimeCodeCredentialRequest(credentialIdentity: broken)) == nil)

    let open = try #require(CredentialProviderRequest(oneTimeCodeServices: []))
    guard case .oneTimeCode(nil, nil) = open else {
        Issue.record("Expected an unscoped one-time code list")
        return
    }
    #expect(open.label == "one-time code")
    #expect(open.actionTitle == "Fill verification code")
}

@Test func credentialProviderDeclaresProvidesOneTimeCodes() throws {
    for relative in [
        "project.yml",
        "CredentialProvider/project.yml",
        "Mobile/provider-project.yml",
    ] {
        let source = try appleSource(relative)
        #expect(source.contains("ProvidesPasswords: true"))
        #expect(source.contains("ProvidesPasskeys: true"))
        #expect(source.contains("ProvidesOneTimeCodes: true"))
    }
    let request = try appleSource("ClavigerCore/CredentialProviderRequest.swift")
    #expect(request.contains("completeOneTimeCodeRequest"))
    #expect(request.contains("ASOneTimeCodeCredential"))
    let mobile = try appleSource("Mobile/PasswordProvider.swift")
    #expect(mobile.contains("prepareOneTimeCodeCredentialList"))
    let mac = try appleSource("CredentialProvider/ProviderViewController.swift")
    #expect(mac.contains("prepareOneTimeCodeCredentialList"))
}
