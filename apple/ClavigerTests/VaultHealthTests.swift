import Foundation
import Testing
@testable import ClavigerCore

@Test func vaultHealthFindsReuseAndLengthWithoutInspectingRestrictedItems() {
    func login(_ name: String, _ password: String?, protected: Bool = false,
               organization: String? = nil, collections: [UUID]? = nil, kind: ItemKind = .login) -> DecryptedVault.Item {
        .init(id: UUID(), name: name, kind: kind, favorite: false, folderId: nil, reprompt: protected,
              fields: password.map { [.init(id: "password", label: "Password", value: $0, secret: true)] } ?? [],
              totp: nil, credentialURIs: nil, organizationId: organization, collectionIds: collections, attachments: nil)
    }

    let report = VaultHealthReport(items: [
        login("Reuse B", "selected phrase example"), login("Reuse A", "selected phrase example"),
        login("Short", "short"), login("Exact threshold", "123456789012345"),
        login("Boundary with combining character", "1234567890123e\u{301}"),
        login("Composed", "123456789012345\u{e9}"), login("Decomposed", "123456789012345e\u{301}"),
        login("Unprotected match", "should stand alone"), login("Protected match", "should stand alone", protected: true),
        login("Org", "short", organization: UUID().uuidString), login("Collection", "short", collections: [UUID()]),
        login("Note", "short", kind: .note), login("Empty", ""), login("Missing", nil),
    ])

    #expect(report.passwordsChecked == 8)
    #expect(report.reused.map(\.name) == ["Reuse A", "Reuse B"])
    #expect(report.short.map(\.name) == ["Short"])
}

@Test func vaultHealthRejectsLockedVault() async {
    let directory = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
    let session = VaultSession(stateDirectory: directory)
    await #expect(throws: PilotError.locked) { try await session.healthReport() }
}
