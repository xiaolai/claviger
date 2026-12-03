@testable import ClavigerCore
import Foundation
import XCTest

final class ItemSummaryMetadataTests: XCTestCase {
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
}
