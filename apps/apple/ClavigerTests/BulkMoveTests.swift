import CryptoKit
import Foundation
import Testing
@testable import ClavigerCore

struct BulkMoveTests {
    private static func makeSummary(
        id: UUID = UUID(),
        name: String = "Item",
        folderID: UUID? = nil,
        reprompt: Bool = false,
        collectionIDs: [UUID] = [],
        vaultID: UUID? = nil
    ) -> ItemSummary {
        ItemSummary(
            id: id,
            name: name,
            kind: .login,
            favorite: false,
            folderID: folderID,
            reprompt: reprompt,
            collectionIDs: collectionIDs,
            vaultID: vaultID
        )
    }

    @Test func bulkMoveResultMatchesWave1SnakeCaseJSONContract() throws {
        let original = BulkMoveResult(
            ok: false,
            movedCount: 2,
            skippedCount: 1,
            failedCount: 1,
            movedIDs: ["a", "b"],
            skippedIDs: ["c"],
            failed: [BulkMoveFailure(id: "d", code: "reprompt_required")]
        )
        let data = try JSONEncoder().encode(original)
        let dict = try #require(JSONSerialization.jsonObject(with: data) as? [String: Any])
        #expect(dict["ok"] as? Bool == false)
        #expect(dict["moved_count"] as? Int == 2)
        #expect(dict["skipped_count"] as? Int == 1)
        #expect(dict["failed_count"] as? Int == 1)
        #expect(dict["moved_ids"] as? [String] == ["a", "b"])
        #expect(dict["skipped_ids"] as? [String] == ["c"])
        let failed = try #require(dict["failed"] as? [[String: String]])
        #expect(failed == [["id": "d", "code": "reprompt_required"]])
        let decoded = try JSONDecoder().decode(BulkMoveResult.self, from: data)
        #expect(decoded == original)
    }

    @Test func selectionPolicyGuardsCrossVaultStaleAndOrgItems() {
        let folder = VaultFolder(id: UUID(), name: "Work")
        let mountedID = UUID()
        let otherMountedID = UUID()
        let colID = UUID()

        let primaryA = Self.makeSummary(name: "A", folderID: folder.id, vaultID: nil)
        let primaryB = Self.makeSummary(name: "B", reprompt: true, vaultID: nil)
        let orgItem = Self.makeSummary(name: "Org", collectionIDs: [colID], vaultID: nil)
        let mountedA = Self.makeSummary(name: "M1", vaultID: mountedID)
        let mountedB = Self.makeSummary(name: "M2", vaultID: otherMountedID)

        let singleEval = BulkMoveSelectionPolicy.evaluate(
            selectedItems: [primaryA, primaryB, orgItem],
            availableFolders: [folder],
            isVaultStale: false
        )
        #expect(singleEval.isCrossVault == false)
        #expect(singleEval.targetVaultID == nil)
        #expect(singleEval.movableItems.map(\.id) == [primaryA.id, primaryB.id])
        #expect(singleEval.hasRepromptItems == true)
        #expect(singleEval.hasItemsInFolder == true)
        #expect(singleEval.canMoveToFolder == true)
        #expect(singleEval.canRemoveFromFolder == true)

        let crossPrimaryMounted = BulkMoveSelectionPolicy.evaluate(
            selectedItems: [primaryA, mountedA],
            availableFolders: [folder],
            isVaultStale: false
        )
        #expect(crossPrimaryMounted.isCrossVault == true)
        #expect(crossPrimaryMounted.canMoveToFolder == false)
        #expect(crossPrimaryMounted.canRemoveFromFolder == false)

        let crossTwoMounted = BulkMoveSelectionPolicy.evaluate(
            selectedItems: [mountedA, mountedB],
            availableFolders: [folder],
            isVaultStale: false
        )
        #expect(crossTwoMounted.isCrossVault == true)
        #expect(crossTwoMounted.canMoveToFolder == false)

        let primaryDropMounted = BulkMoveSelectionPolicy.evaluateForPrimaryDrop(
            selectedItems: [mountedA],
            primaryFolders: [folder],
            isPrimaryStale: false
        )
        #expect(primaryDropMounted.isCrossVault == true)
        #expect(primaryDropMounted.canMoveToFolder == false)

        let staleEval = BulkMoveSelectionPolicy.evaluate(
            selectedItems: [primaryA],
            availableFolders: [folder],
            isVaultStale: true
        )
        #expect(staleEval.canMoveToFolder == false)
        #expect(staleEval.canRemoveFromFolder == false)

        let noFoldersEval = BulkMoveSelectionPolicy.evaluate(
            selectedItems: [primaryA],
            availableFolders: [],
            isVaultStale: false
        )
        #expect(noFoldersEval.canMoveToFolder == false)
        #expect(noFoldersEval.canRemoveFromFolder == true)
    }

    @Test func feedbackFormattingUsesCleanAndPartialTemplates() {
        let clean = BulkMoveResult(
            ok: true, movedCount: 3, skippedCount: 0, failedCount: 0,
            movedIDs: ["1", "2", "3"], skippedIDs: [], failed: []
        )
        #expect(BulkMoveFeedback.message(for: clean) == L10n("bulk.moved_result_fmt", 3))

        let partial = BulkMoveResult(
            ok: false, movedCount: 2, skippedCount: 1, failedCount: 1,
            movedIDs: ["1", "2"], skippedIDs: ["3"],
            failed: [BulkMoveFailure(id: "4", code: "reprompt_required")]
        )
        #expect(BulkMoveFeedback.message(for: partial) == L10n("bulk.moved_partial_fmt", 2, 1, 1))
    }

    @MainActor
    @Test func dragRegistryConsumesOnceAndRejectsUnknownTokens() {
        let ref = WorkspaceItemRef(vaultID: nil, itemID: UUID())
        let token = BulkItemDragRegistry.shared.register([ref])
        #expect(BulkItemDragRegistry.shared.consume("not-a-uuid") == nil)
        #expect(BulkItemDragRegistry.shared.consume(token) == [ref])
        #expect(BulkItemDragRegistry.shared.consume(token) == nil)
        let staleToken = BulkItemDragRegistry.shared.register([ref])
        BulkItemDragRegistry.shared.invalidate()
        #expect(BulkItemDragRegistry.shared.consume(staleToken) == nil)
    }

    @Test func appleSourceContractsEnforceNativeMultiSelectAndFolderPicker() throws {
        let appleDir = URL(fileURLWithPath: #filePath)
            .deletingLastPathComponent()
            .deletingLastPathComponent()
        let windowSrc = try String(contentsOf: appleDir.appendingPathComponent("Claviger/VaultWindow.swift"), encoding: .utf8)
        let mobileSrc = try String(contentsOf: appleDir.appendingPathComponent("Mobile/MobileVault.swift"), encoding: .utf8)

        #expect(windowSrc.contains("List(selection: $model.workspaceSelections)"))
        #expect(windowSrc.contains(".dropDestination(for: String.self)"))
        #expect(windowSrc.contains("bulk.move_to_folder"))
        #expect(windowSrc.contains("bulk.remove_from_folder"))
        #expect(windowSrc.contains("bulk.cross_vault_blocked"))
        // Ensure no inner Button wraps ItemListRow inside List(selection: $model.workspaceSelections)
        let listRange = try #require(windowSrc.range(of: "List(selection: $model.workspaceSelections)"))
        let afterList = String(windowSrc[listRange.lowerBound...].prefix(1200))
        #expect(!afterList.contains("Button {"))

        #expect(mobileSrc.contains("EditButton()"))
        #expect(mobileSrc.contains("MobileBulkMoveFolderSheet"))
        #expect(mobileSrc.contains("[.data, .json, .commaSeparatedText, .zip, .folder]"))
        #expect(mobileSrc.contains("filenameExtension: \"1pif\""))
        #expect(!mobileSrc.contains("allowedContentTypes: [.data, .json, .commaSeparatedText, .zip],"))
    }

    #if CLAVIGER_WRITE_BUILD
    @Test func localVaultBulkMoveIsAtomicHandlesRepromptSkipsAndNoOp() async throws {
        let dir = FileManager.default.temporaryDirectory.appendingPathComponent("claviger-bulk-move-\(UUID().uuidString)")
        let stateDir = dir.appendingPathComponent("state")
        let vaultFile = dir.appendingPathComponent("Bulk.claviger")
        try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: dir) }

        let masterPassword = "bulk-move-test-password!"
        let fastKDF = LocalVaultKDF(type: 0, iterations: 5000)
        let session = VaultSession(stateDirectory: stateDir)
        _ = try await session.createLocalVault(at: vaultFile, password: masterPassword, kdf: fastKDF)

        let withFolder = try await session.createFolder(name: "Projects")
        let folderA = try #require(withFolder.folders.first)

        _ = try await session.createItem(name: "One", notes: "", details: nil)
        _ = try await session.acknowledgeCreate()
        _ = try await session.createItem(name: "Two", notes: "", details: nil)
        _ = try await session.acknowledgeCreate()
        let afterThree = try await session.createItem(name: "Protected", notes: "", details: nil)
        _ = try await session.acknowledgeCreate()

        let one = try #require(afterThree.items.first { $0.name == "One" })
        let two = try #require(afterThree.items.first { $0.name == "Two" })
        let protectedItem = try #require(afterThree.items.first { $0.name == "Protected" })

        // Mark Protected item as reprompt = true
        let protDraft = try await session.prepareItemEdit(item: protectedItem.id, passwordProof: nil)
        _ = try await session.saveItemEdits(protDraft.id, changes: [.reprompt(true)])

        // Move One into Projects first so it gets skipped as already-in-target next
        let oneDraft = try await session.prepareItemEdit(item: one.id, passwordProof: nil)
        _ = try await session.saveItemEdits(oneDraft.id, changes: [.folder(folderA.id)])

        // Invalid folder ID must fail without mutating vault bytes on disk
        let hashBeforeInvalid = Data(SHA256.hash(data: try Data(contentsOf: vaultFile)))
        await #expect(throws: PilotError.invalidInput) {
            _ = try await session.bulkMoveFolder([two.id], to: UUID())
        }
        let hashAfterInvalid = Data(SHA256.hash(data: try Data(contentsOf: vaultFile)))
        #expect(hashAfterInvalid == hashBeforeInvalid)

        // Bulk move: One (already there -> skip), Two (moved), Protected (no proof -> fail),
        // missing UUID (skip), duplicate Two UUID (deduped)
        let missingID = UUID()
        let outcome = try await session.bulkMoveFolder(
            [one.id, two.id, two.id, protectedItem.id, missingID],
            to: folderA.id,
            passwordProof: nil
        )
        #expect(outcome.result.ok == false)
        #expect(outcome.result.movedCount == 1)
        #expect(outcome.result.movedIDs == [two.id.uuidString.lowercased()])
        #expect(outcome.result.skippedCount == 2)
        #expect(outcome.result.skippedIDs == [one.id.uuidString.lowercased(), missingID.uuidString.lowercased()])
        #expect(outcome.result.failedCount == 1)
        #expect(outcome.result.failed == [BulkMoveFailure(id: protectedItem.id.uuidString.lowercased(), code: "reprompt_required")])
        #expect(outcome.presentation.items.first { $0.id == two.id }?.folderID == folderA.id)
        #expect(outcome.presentation.items.first { $0.id == protectedItem.id }?.folderID == nil)

        // No-op move (already in folder + missing) must NOT rewrite disk file
        let hashBeforeNoOp = Data(SHA256.hash(data: try Data(contentsOf: vaultFile)))
        let noOpOutcome = try await session.bulkMoveFolder([one.id, two.id, missingID], to: folderA.id)
        #expect(noOpOutcome.result.movedCount == 0)
        #expect(noOpOutcome.result.skippedCount == 3)
        #expect(noOpOutcome.result.failedCount == 0)
        let hashAfterNoOp = Data(SHA256.hash(data: try Data(contentsOf: vaultFile)))
        #expect(hashAfterNoOp == hashBeforeNoOp)

        // Wrong password proof must throw and leave Protected untouched
        await #expect(throws: PilotError.wrongPassword) {
            _ = try await session.bulkMoveFolder([protectedItem.id], to: folderA.id, passwordProof: "wrong-password")
        }

        // Valid password proof moves Protected into Projects
        let protOutcome = try await session.bulkMoveFolder(
            [protectedItem.id],
            to: folderA.id,
            passwordProof: masterPassword
        )
        #expect(protOutcome.result.ok == true)
        #expect(protOutcome.result.movedCount == 1)
        #expect(protOutcome.presentation.items.first { $0.id == protectedItem.id }?.folderID == folderA.id)

        // Remove from folder clears folderId atomically — require every item exists and persist across reopen.
        let removeOutcome = try await session.bulkMoveFolder(
            [one.id, two.id, protectedItem.id],
            to: nil,
            passwordProof: masterPassword
        )
        #expect(removeOutcome.result.ok == true)
        #expect(removeOutcome.result.movedCount == 3)
        for itemID in [one.id, two.id, protectedItem.id] {
            let found = try #require(removeOutcome.presentation.items.first { $0.id == itemID })
            #expect(found.folderID == nil)
        }

        // Reopen vault from disk in a fresh VaultSession to verify durable persistence.
        let reopenedSession = VaultSession(stateDirectory: dir.appendingPathComponent("state-reopen"))
        let reopened = try await reopenedSession.openLocalVault(at: vaultFile, password: masterPassword)
        #expect(reopened.items.count == 3)
        for itemID in [one.id, two.id, protectedItem.id] {
            let found = try #require(reopened.items.first { $0.id == itemID })
            #expect(found.folderID == nil)
        }
    }
    #endif
}
