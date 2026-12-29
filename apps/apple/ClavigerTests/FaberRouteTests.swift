#if CLAVIGER_FIXTURE_BUILD
import Foundation
import Testing
@testable import ClavigerCore

@Test func faberRouteParsesAllSevenContractRoutesAndFixtures() throws {
    let routes: [FaberRoute.RouteID] = [
        .locked, .vault, .itemDetail, .generator, .settings, .syncConflict, .autofill,
        .health, .itemEdit, .itemCreate, .importWizard, .largeType, .verification,
        .touchIDSetup, .attachmentProof, .bulkMove, .itemLifecycle, .qrscanner, .confirm, .security,
    ]
    for route in routes {
        let url = try #require(URL(string: "claviger://route/\(route.rawValue)?fixture=Populated"))
        let parsed = try #require(FaberRoute.parse(url))
        #expect(parsed.route == route)
        #expect(parsed.fixture == .populated)
        #expect(parsed.itemID == nil)
    }

    let emptyGenURL = try #require(URL(string: "claviger://route/generator?fixture=Empty"))
    #expect(FaberRoute.parse(emptyGenURL)?.fixture == .empty)

    let detailURL = try #require(URL(string: "claviger://route/item-detail/11111111-1111-4111-8111-111111111002?fixture=Dark"))
    let detailParsed = try #require(FaberRoute.parse(detailURL))
    #expect(detailParsed.route == .itemDetail)
    #expect(detailParsed.itemID == "11111111-1111-4111-8111-111111111002")
    #expect(detailParsed.fixture == .dark)
    #expect(detailParsed.prefersDarkScheme == true)

    let lightURL = try #require(URL(string: "claviger://route/vault?fixture=Light"))
    #expect(FaberRoute.parse(lightURL)?.prefersDarkScheme == false)

    #expect(FaberRoute.parse(URL(string: "https://example.com/route/vault")!) == nil)
    #expect(FaberRoute.parse(URL(string: "claviger://other/vault")!) == nil)
    #expect(FaberRoute.parse(URL(string: "claviger://route/unknown")!) == nil)
}

@Test func faberSyntheticVaultProvidesDeterministicPopulatedAndEmptyStates() {
    let populated = FaberRoute.SyntheticVault.presentation(empty: false)
    #expect(populated.items.count == 4)
    #expect(populated.folders.count == 2)
    #expect(FaberRoute.SyntheticVault.detailsByID.count == 4)
    #expect(FaberRoute.SyntheticVault.resolveDetail(itemID: "fastmail").summary.name == "Fastmail")
    #expect(FaberRoute.SyntheticVault.resolveDetail(itemID: nil).summary.name == "GitHub")

    let empty = FaberRoute.SyntheticVault.presentation(empty: true)
    #expect(empty.items.isEmpty)
    #expect(empty.folders.isEmpty)

    let filtered = FaberRoute.SyntheticVault.search(items: populated.items, query: "fast")
    #expect(filtered.hits.count == 1)
    #expect(filtered.buckets.allVaultCount == 4)

    let populatedHealth = FaberRoute.SyntheticVault.healthReport(empty: false)
    let emptyHealth = FaberRoute.SyntheticVault.healthReport(empty: true)
    #expect(populatedHealth.passwordsChecked == 2)
    #expect(populatedHealth.twoFactorEligible.count == 1)
    #expect(emptyHealth.passwordsChecked == 0)
    #expect(emptyHealth.totalFindingsCount == 0)

    let populatedDraft = FaberRoute.SyntheticVault.editDraft(itemID: FaberRoute.SyntheticVault.githubID, empty: false)
    let emptyDraft = FaberRoute.SyntheticVault.editDraft(itemID: FaberRoute.SyntheticVault.githubID, empty: true)
    #expect(populatedDraft.name == "GitHub")
    #expect(emptyDraft.name.isEmpty)

    #expect(FaberRoute.SyntheticVault.importPlan(empty: false).totalCount == 1)
    #expect(FaberRoute.SyntheticVault.importPlan(empty: true).totalCount == 0)
}
#endif
