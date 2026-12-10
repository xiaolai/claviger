@testable import ClavigerCore
import Foundation
import XCTest

final class ItemSummaryMetadataTests: XCTestCase {
    func testDecryptedTimestampsReachSummaryAndProtectedDetail() throws {
        let item = try decodeItem(timestamps: [
            "creationDate": "2026-01-01T00:00:00Z",
            "revisionDate": "2026-01-01T02:00:01.125+02:00",
        ])
        let created = Date(timeIntervalSince1970: 1_767_225_600)
        let modified = created.addingTimeInterval(1.125)

        XCTAssertTrue(item.summary.reprompt)
        XCTAssertEqual(item.summary.creationDate, created)
        XCTAssertEqual(item.summary.revisionDate, modified)
        XCTAssertEqual(item.detail.creationDate, created)
        XCTAssertEqual(item.detail.revisionDate, modified)
        let namedSummary = item.summary.withVaultName("Personal")
        XCTAssertEqual(namedSummary.creationDate, created)
        XCTAssertEqual(namedSummary.revisionDate, modified)
    }

    func testMissingNullOrInvalidTimestampsAreIndependentlyOptional() throws {
        let undated = try decodeItem(timestamps: [:]).detail
        XCTAssertNil(undated.creationDate)
        XCTAssertNil(undated.revisionDate)

        let invalid = try decodeItem(timestamps: ["creationDate": NSNull(), "revisionDate": "invalid"]).detail
        XCTAssertNil(invalid.creationDate)
        XCTAssertNil(invalid.revisionDate)

        let partiallyDated = try decodeItem(timestamps: ["revisionDate": "2026-01-01T00:00:00.125"]).detail
        XCTAssertNil(partiallyDated.creationDate)
        XCTAssertEqual(partiallyDated.revisionDate, Date(timeIntervalSince1970: 1_767_225_600.125))
    }

    func testRepromptStrictlyRedactsSubtitleAndHost() {
        let protected = ItemSummary(
            id: UUID(),
            name: "Bank Login",
            kind: .login,
            favorite: false,
            folderID: nil,
            reprompt: true,
            collectionIDs: [],
            subtitle: "alice@example.com",
            host: "bank.example.com"
        )
        XCTAssertNil(protected.subtitle)
        XCTAssertNil(protected.host)
        XCTAssertTrue(ItemSummary.matching("alice", in: [protected]).isEmpty)
        XCTAssertTrue(ItemSummary.matching("bank.example.com", in: [protected]).isEmpty)
        XCTAssertEqual(ItemSummary.matching("Bank", in: [protected]).map(\.id), [protected.id])
    }

    func testNonRepromptPreservesSubtitleAndHostInMatching() {
        let normal = ItemSummary(
            id: UUID(),
            name: "Work Portal",
            kind: .login,
            favorite: true,
            folderID: nil,
            reprompt: false,
            collectionIDs: [],
            subtitle: "alice@company.example",
            host: "portal.company.example"
        )
        XCTAssertEqual(normal.subtitle, "alice@company.example")
        XCTAssertEqual(normal.host, "portal.company.example")
        XCTAssertEqual(ItemSummary.matching("alice@company", in: [normal]).map(\.id), [normal.id])
        XCTAssertEqual(ItemSummary.matching("portal.company", in: [normal]).map(\.id), [normal.id])
    }

    private func decodeItem(timestamps: [String: Any]) throws -> DecryptedVault.Item {
        let fields: [String: Any] = [
            "id": UUID().uuidString,
            "name": "Fixture Login",
            "kind": "login",
            "favorite": false,
            "reprompt": true,
            "fields": [],
        ]
        let data = try JSONSerialization.data(withJSONObject: fields.merging(timestamps) { _, timestamp in timestamp })
        return try wireDecoder().decode(DecryptedVault.Item.self, from: data)
    }
}
