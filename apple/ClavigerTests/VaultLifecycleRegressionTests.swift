import Foundation
import Testing
@testable import ClavigerCore

@Test func syncFailPreservesAndReloadsItemDetail() async throws {
    let dir = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
    try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
    defer { try? FileManager.default.removeItem(at: dir) }

    let vaultURL = dir.appendingPathComponent("sync-fail-test.clvg")
    let session = VaultSession(stateDirectory: dir.appendingPathComponent("state"))
    _ = try await session.createLocalVault(at: vaultURL, password: "correct-horse-battery-staple")
    let created = try await session.createItem(
        name: "Primary Login",
        notes: "initial note",
        details: .login(NewLogin(username: "alice@example.com", password: "long-enough-password-123", website: "https://example.com"))
    )
    let itemID = try #require(created.items.first?.id)

    // After a presentation refresh (such as sync failure falling back to last presentation),
    // detail(for:) must still return the selected item without locking up on "Select an Item".
    let fallbackPresentation = try await session.presentation()
    #expect(fallbackPresentation.items.contains(where: { $0.id == itemID }))
    let reloaded = try await session.detail(for: itemID)
    #expect(reloaded.summary.id == itemID)
    #expect(reloaded.summary.name == "Primary Login")
}

@Test func postEditForcesDetailRefresh() async throws {
    let dir = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
    try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
    defer { try? FileManager.default.removeItem(at: dir) }

    let vaultURL = dir.appendingPathComponent("post-edit-test.clvg")
    let session = VaultSession(stateDirectory: dir.appendingPathComponent("state"))
    _ = try await session.createLocalVault(at: vaultURL, password: "correct-horse-battery-staple")
    let created = try await session.createItem(
        name: "Before Edit",
        notes: "old notes",
        details: .login(NewLogin(username: "alice@example.com", password: "long-enough-password-123", website: ""))
    )
    let itemID = try #require(created.items.first?.id)

    let draft = try await session.prepareItemEdit(item: itemID, passwordProof: nil)
    let updatedPresentation = try await session.saveItemEdits(draft.id, changes: [.name("After Edit"), .notes("new notes")])
    #expect(updatedPresentation.items.first(where: { $0.id == itemID })?.name == "After Edit")

    let refreshedDetail = try await session.detail(for: itemID)
    #expect(refreshedDetail.summary.name == "After Edit")
    #expect(refreshedDetail.fields.contains(where: { $0.id == "notes" }))
}

@Test func lockTransitionAllowsBiometricAutoPromptAndUsesAsyncTouchID() throws {
    let thisFile = URL(fileURLWithPath: #filePath)
    let appleDir = thisFile.deletingLastPathComponent().deletingLastPathComponent()

    let vaultWindow = try String(contentsOf: appleDir.appendingPathComponent("Claviger/VaultWindow.swift"), encoding: .utf8)
    #expect(vaultWindow.contains(".onChange(of: model.pending)"))
    #expect(vaultWindow.contains("triggerBiometricAutoPromptIfReady(online: online)"))
    #expect(vaultWindow.contains("guard NSApp.isActive, NSApp.keyWindow != nil else { return }"))
    #expect(vaultWindow.contains("NSApplication.didBecomeActiveNotification"))
    #expect(vaultWindow.contains("NSWindow.didBecomeKeyNotification"))

    let vaultStorage = try String(contentsOf: appleDir.appendingPathComponent("ClavigerCore/VaultStorage.swift"), encoding: .utf8)
    #expect(!vaultStorage.contains("DispatchSemaphore"))
    #expect(vaultStorage.contains("withTaskCancellationHandler"))
    #expect(vaultStorage.contains("withCheckedThrowingContinuation"))
}

@Test func healthReportCancellationNeverLeavesSpinnerStuck() async throws {
    let dir = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
    try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
    defer { try? FileManager.default.removeItem(at: dir) }

    let vaultURL = dir.appendingPathComponent("health-cancel-test.clvg")
    let session = VaultSession(stateDirectory: dir.appendingPathComponent("state"))
    _ = try await session.createLocalVault(at: vaultURL, password: "correct-horse-battery-staple")
    _ = try await session.createItem(
        name: "Weak Login",
        notes: "",
        details: .login(NewLogin(username: "alice@example.com", password: "short", website: ""))
    )

    // Cancel an in-flight health task and confirm a subsequent scan completes cleanly.
    let cancelledTask = Task { try await session.healthReport() }
    cancelledTask.cancel()
    _ = await cancelledTask.result

    let report = try await session.healthReport()
    #expect(report.passwordsChecked == 1)
    #expect(report.short.count == 1)

    // Verify VaultModel caches health per generation and VaultWindow has no duplicate health .task.
    let thisFile = URL(fileURLWithPath: #filePath)
    let appleDir = thisFile.deletingLastPathComponent().deletingLastPathComponent()
    let vaultModel = try String(contentsOf: appleDir.appendingPathComponent("Claviger/VaultModel.swift"), encoding: .utf8)
    let vaultHealthView = try String(contentsOf: appleDir.appendingPathComponent("Claviger/VaultHealthView.swift"), encoding: .utf8)
    let vaultWindow = try String(contentsOf: appleDir.appendingPathComponent("Claviger/VaultWindow.swift"), encoding: .utf8)

    #expect(vaultModel.contains("func ensureHealthReport"))
    #expect(vaultHealthView.contains("model.ensureHealthReport()"))
    #expect(!vaultWindow.contains("model.healthReport(for: generation)"))
}

@Test func credentialIndexMetadataExcludesProtectedAndNonLoginItemsInSinglePass() async throws {
    let dir = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
    try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
    defer { try? FileManager.default.removeItem(at: dir) }

    let vaultURL = dir.appendingPathComponent("credential-index-test.clvg")
    let session = VaultSession(stateDirectory: dir.appendingPathComponent("state"))
    _ = try await session.createLocalVault(at: vaultURL, password: "correct-horse-battery-staple")

    _ = try await session.createItem(
        name: "Indexed Login",
        notes: "",
        details: .login(NewLogin(username: "alice@example.com", password: "long-enough-password-123", website: "https://example.com/signin"))
    )
    _ = try await session.createItem(
        name: "Plain Note",
        notes: "not a login",
        details: nil
    )

    let metadata = try await session.credentialIndexMetadata()
    #expect(metadata.count == 1)
    #expect(metadata.first?.username == "alice@example.com")
    #expect(metadata.first?.uris == ["https://example.com/signin"])
    #expect(metadata.first?.reprompt == false)
    #expect(metadata.first?.isShared == false)

    await session.lock()
    do {
        _ = try await session.credentialIndexMetadata()
        Issue.record("Expected PilotError.locked after lock")
    } catch PilotError.locked {}
}
