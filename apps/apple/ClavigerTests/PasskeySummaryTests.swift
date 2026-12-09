@testable import ClavigerCore
import Foundation
import XCTest

final class PasskeySummaryTests: XCTestCase {
    func testParsesCamelCaseAndPascalCaseFido2Credentials() {
        let json = """
        [
          {
            "credentialId": "cred-abc-123",
            "rpId": "github.com",
            "userName": "octocat",
            "userDisplayName": "The Octocat",
            "creationDate": "2026-03-15T10:20:30.500Z"
          },
          {
            "CredentialId": "cred-def-456",
            "RpId": "example.com",
            "UserName": "alice@example.com",
            "UserDisplayName": "",
            "CreationDate": "2026-04-01T08:00:00Z"
          }
        ]
        """

        let passkeys = PasskeySummary.parse(fromJSONString: json)
        XCTAssertEqual(passkeys.count, 2)

        XCTAssertEqual(passkeys[0].id, "cred-abc-123")
        XCTAssertEqual(passkeys[0].credentialId, "cred-abc-123")
        XCTAssertEqual(passkeys[0].rpId, "github.com")
        XCTAssertEqual(passkeys[0].userName, "octocat")
        XCTAssertEqual(passkeys[0].userDisplayName, "The Octocat")
        XCTAssertNotNil(passkeys[0].creationDate)

        XCTAssertEqual(passkeys[1].credentialId, "cred-def-456")
        XCTAssertEqual(passkeys[1].rpId, "example.com")
        XCTAssertEqual(passkeys[1].userName, "alice@example.com")
        XCTAssertNil(passkeys[1].userDisplayName)
        XCTAssertNotNil(passkeys[1].creationDate)
    }

    func testSkipsMalformedEntriesAndInvalidJSON() {
        let malformed = """
        [
          {"credentialId": "", "rpId": "example.com"},
          {"credentialId": "cred-only"},
          {"rpId": "missing-id.example"},
          {"credentialId": "valid-1", "rpId": "passkeys.io"}
        ]
        """

        let passkeys = PasskeySummary.parse(fromJSONString: malformed)
        XCTAssertEqual(passkeys.count, 1)
        XCTAssertEqual(passkeys[0].credentialId, "valid-1")
        XCTAssertEqual(passkeys[0].rpId, "passkeys.io")
        XCTAssertNil(passkeys[0].userName)
        XCTAssertNil(passkeys[0].creationDate)

        XCTAssertTrue(PasskeySummary.parse(fromJSONString: "not-json").isEmpty)
        XCTAssertTrue(PasskeySummary.parse(from: nil).isEmpty)
    }

    func testItemDetailExposesPasskeys() {
        let summary = ItemSummary(
            id: UUID(),
            name: "GitHub",
            kind: .login,
            favorite: false,
            folderID: nil,
            reprompt: false,
            collectionIDs: []
        )
        let pk = PasskeySummary(
            credentialId: "cred-1",
            rpId: "github.com",
            userName: "joker",
            userDisplayName: "Joker",
            creationDate: Date(timeIntervalSince1970: 1_700_000_000)
        )
        let detail = ItemDetail(
            summary: summary,
            fields: [],
            hasTOTP: false,
            attachments: [],
            passkeys: [pk]
        )
        XCTAssertEqual(detail.passkeys, [pk])
    }
}
