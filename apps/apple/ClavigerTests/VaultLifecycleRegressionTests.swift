import CryptoKit
import Foundation
import Testing
@testable import ClavigerCore

#if CLAVIGER_WRITE_BUILD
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
#endif

@Test func lockTransitionAllowsBiometricAutoPromptAndUsesAsyncTouchID() throws {
    let thisFile = URL(fileURLWithPath: #filePath)
    let appleDir = thisFile.deletingLastPathComponent().deletingLastPathComponent()

    let vaultWindow = try String(contentsOf: appleDir.appendingPathComponent("Claviger/VaultWindow.swift"), encoding: .utf8)
    #expect(vaultWindow.contains(".onChange(of: model.pending)"))
    #expect(vaultWindow.contains("triggerBiometricAutoPromptIfReady(online: online)"))
    #expect(vaultWindow.contains("VaultLockScreenPolicy.shouldAutoPromptTouchID("))
    #expect(vaultWindow.contains("ClavigerAppDelegate.isMainVaultWindow($0)"))
    #expect(vaultWindow.contains("NSApp.isActive"))
    #expect(vaultWindow.contains("NSApplication.didBecomeActiveNotification"))
    #expect(vaultWindow.contains("NSWindow.didBecomeKeyNotification"))

    let vaultStorage = try String(contentsOf: appleDir.appendingPathComponent("ClavigerCore/VaultStorage.swift"), encoding: .utf8)
    #expect(!vaultStorage.contains("DispatchSemaphore"))
    #expect(vaultStorage.contains("withTaskCancellationHandler"))
    #expect(vaultStorage.contains("withCheckedThrowingContinuation"))
}

#if CLAVIGER_WRITE_BUILD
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
#endif

@Test func titlebarConfiguratorAndSearchableAvoidPerFrameFeedbackLoop() throws {
    let thisFile = URL(fileURLWithPath: #filePath)
    let appleDir = thisFile.deletingLastPathComponent().deletingLastPathComponent()

    let vaultWindow = try String(contentsOf: appleDir.appendingPathComponent("Claviger/VaultWindow.swift"), encoding: .utf8)
    let vaultModel = try String(contentsOf: appleDir.appendingPathComponent("Claviger/VaultModel.swift"), encoding: .utf8)
    let clavigerApp = try String(contentsOf: appleDir.appendingPathComponent("Claviger/ClavigerApp.swift"), encoding: .utf8)

    // TitlebarChromeConfigurator, VaultWindowShortcutMonitor, and .safeAreaInset must be removed to avoid AppKit layout loops.
    #expect(!vaultWindow.contains("TitlebarChromeConfigurator"))
    #expect(!vaultWindow.contains("VaultWindowShortcutMonitor"))
    #expect(!vaultWindow.contains(".safeAreaInset("))
    #expect(!vaultWindow.contains("DispatchQueue.main.async { apply(to: nsView.window) }"))

    // ClavigerApp must use constant minWidth + windowResizability(.contentMinSize) and filter _NSGlassEffectWindow.
    #expect(clavigerApp.contains(".windowResizability(.contentMinSize)"))
    #expect(clavigerApp.contains("isMainVaultWindow"))
    #expect(clavigerApp.contains("GlassEffect"))
    #expect(!clavigerApp.contains("SMAppService.mainApp.status == .enabled\n    #if"))

    // QuickAccessPanel must set hosting.sizingOptions = [] and QuickAccessPanelFocus must not call layoutSubtreeIfNeeded().
    let quickAccessPanel = try String(contentsOf: appleDir.appendingPathComponent("Claviger/QuickAccessPanel.swift"), encoding: .utf8)
    let quickAccessFocus = try String(contentsOf: appleDir.appendingPathComponent("ClavigerCore/QuickAccessPanelFocus.swift"), encoding: .utf8)
    #expect(quickAccessPanel.contains("hosting.sizingOptions = []"))
    #expect(quickAccessPanel.contains("panel.setContentSize("))
    #expect(!quickAccessFocus.contains("layoutSubtreeIfNeeded()"))

    // .searchable must bind to local @State rather than mutating @Observable VaultModel during toolbar reconciliation.
    #expect(vaultWindow.contains(".searchable(text: $search, isPresented: $searchPresented"))
    #expect(!vaultWindow.contains("isPresented: $model.searchPresented"))
    #expect(vaultWindow.contains(".onChange(of: model.searchFocusRequest)"))
    #expect(!vaultModel.contains("var searchPresented"))

    // Heartbeat timer must be static, never recreated inline on every ClavigerApp.body evaluation.
    #expect(!clavigerApp.contains(".onReceive(Timer.publish("))
    #expect(clavigerApp.contains(".onReceive(Self.heartbeatTimer)"))

    // VaultPresentation precomputes sidebar counts once per snapshot instead of filtering every SwiftUI render.
    let items = [
        ItemSummary(id: UUID(), name: "Fav", kind: .login, favorite: true, folderID: nil, reprompt: false, collectionIDs: []),
        ItemSummary(id: UUID(), name: "Normal", kind: .note, favorite: false, folderID: nil, reprompt: false, collectionIDs: []),
        ItemSummary(id: UUID(), name: "Fav2", kind: .card, favorite: true, folderID: nil, reprompt: false, collectionIDs: []),
    ]
    let inactive = [
        InactiveVaultItem(id: UUID(), name: "Arch", kind: .login, reprompt: false, state: .archived),
        InactiveVaultItem(id: UUID(), name: "Del1", kind: .note, reprompt: false, state: .trash),
        InactiveVaultItem(id: UUID(), name: "Del2", kind: .card, reprompt: false, state: .trash),
    ]
    let presentation = VaultPresentation(
        items: items,
        folders: [],
        collections: [],
        inactive: inactive,
        unavailable: 0,
        lastSync: .now,
        stale: false,
        itemCreation: .available
    )
    #expect(presentation.favoritesCount == 2)
    #expect(presentation.archivedCount == 1)
    #expect(presentation.trashCount == 2)
}

#if CLAVIGER_FIXTURE_BUILD && CLAVIGER_WRITE_BUILD
@Test func copyWorksWhileBackgroundSyncIsActive() async throws {
    let dir = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
    try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
    defer { try? FileManager.default.removeItem(at: dir) }

    let vaultURL = dir.appendingPathComponent("copy-during-sync.clvg")
    let session = VaultSession(stateDirectory: dir.appendingPathComponent("state"))
    _ = try await session.createLocalVault(at: vaultURL, password: "correct-horse-battery-staple")
    let created = try await session.createItem(
        name: "Sync Copy Login",
        notes: "",
        details: .login(NewLogin(username: "copy-user@example.com", password: "copy-secret-password-999", website: "https://example.com"))
    )
    let itemID = try #require(created.items.first?.id)

    await session.fixtureSetSyncing(true)
    #expect(await session.fixtureIsSyncing() == true)

    // Local read/copy must succeed immediately even while a background sync is in progress.
    let userDisclosure = try await session.request(.copy(field: "username"), item: itemID)
    guard case .value(let copiedUser) = userDisclosure else {
        Issue.record("Expected username value while syncing")
        return
    }
    #expect(copiedUser == "copy-user@example.com")

    let passDisclosure = try await session.request(.copy(field: "password"), item: itemID)
    guard case .value(let copiedPass) = passDisclosure else {
        Issue.record("Expected password value while syncing")
        return
    }
    #expect(copiedPass == "copy-secret-password-999")

    await session.fixtureSetSyncing(false)
}

@Test func prepareItemEditWorksWhileBackgroundSyncIsActive() async throws {
    let dir = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
    try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
    defer { try? FileManager.default.removeItem(at: dir) }

    let vaultURL = dir.appendingPathComponent("edit-during-sync.clvg")
    let session = VaultSession(stateDirectory: dir.appendingPathComponent("state"))
    _ = try await session.createLocalVault(at: vaultURL, password: "correct-horse-battery-staple")
    let created = try await session.createItem(
        name: "Sync Edit Login",
        notes: "before",
        details: .login(NewLogin(username: "edit-user@example.com", password: "edit-secret-password-999", website: "https://example.com"))
    )
    let itemID = try #require(created.items.first?.id)

    await session.fixtureSetSyncing(true)

    let editTask = Task {
        try await session.prepareItemEdit(item: itemID, passwordProof: nil)
    }

    // Give prepareItemEdit a moment to suspend waiting on background sync, then finish sync.
    try await Task.sleep(for: .milliseconds(50))
    await session.fixtureSetSyncing(false)

    let draft = try await editTask.value
    #expect(draft.name == "Sync Edit Login")
    #expect(draft.username == "edit-user@example.com")
}
#endif

private struct InvalidConditionalEditFallbackTransport: VaultTransport {
    let standardCipherJSON: Data

    func performSend(
        _ operation: VaultEndpoint.Operation,
        token: String?,
        allowAttachmentWrite: Bool,
        allowItemCreate: Bool,
        allowItemEdit: Bool,
        allowWebsitePasskey: Bool
    ) async throws -> (Data, Int) {
        switch operation {
        case .getItemEdit:
            // Simulate a server returning HTTP 200 with a non-conditional payload (triggers PilotError.invalidSnapshot).
            return (Data("{\"unexpected\":true}".utf8), 200)
        case .getStandardCipher:
            return (standardCipherJSON, 200)
        default:
            throw PilotError.unavailable
        }
    }

    func attachmentLocation(item: UUID, expected: AttachmentRecord, token: String) async throws -> URL {
        throw PilotError.unavailable
    }

    func attachmentBytes(_ location: URL, size: Int) async throws -> Data {
        throw PilotError.unavailable
    }
}

@Test func readItemEditFallsBackToStandardCipherOnInvalidSnapshot() async throws {
    let dir = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
    try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
    defer { try? FileManager.default.removeItem(at: dir) }

    let session = VaultSession(stateDirectory: dir.appendingPathComponent("state"))
    let itemID = UUID()
    let standardRecord: [String: Any] = [
        "id": itemID.uuidString.lowercased(),
        "type": 1,
        "name": "2.abc|def|ghi",
        "revisionDate": "2026-01-01T00:00:00Z",
        "reprompt": 0,
        "favorite": false,
        "login": [
            "username": "2.user|iv|mac",
            "password": "2.pass|iv|mac",
        ],
    ]
    let standardData = try JSONSerialization.data(withJSONObject: standardRecord)
    let transport = InvalidConditionalEditFallbackTransport(standardCipherJSON: standardData)

    let snapshot = try await session.readEditSnapshotWithFallback(
        itemID,
        using: transport,
        token: "test-token",
        keyID: nil
    )
    #expect(!snapshot.isConditional)
    #expect(snapshot.supportsPasswordChange)
}

@Test func quickAccessPanelSizingOptionsAndFocusAvoidLayoutLoop() throws {
    let thisFile = URL(fileURLWithPath: #filePath)
    let appleDir = thisFile.deletingLastPathComponent().deletingLastPathComponent()

    let panelSource = try String(contentsOf: appleDir.appendingPathComponent("Claviger/QuickAccessPanel.swift"), encoding: .utf8)
    let hudSource = try String(contentsOf: appleDir.appendingPathComponent("Claviger/QuickAccessHUD.swift"), encoding: .utf8)
    let focusSource = try String(contentsOf: appleDir.appendingPathComponent("ClavigerCore/QuickAccessPanelFocus.swift"), encoding: .utf8)
    #expect(panelSource.contains("hosting.sizingOptions = []"))
    #expect(panelSource.contains("panel.setContentSize("))
    #expect(hudSource.contains("hosting.sizingOptions = []"))
    #expect(hudSource.contains("hudPanel.setContentSize("))
    #expect(!focusSource.contains("layoutSubtreeIfNeeded()"))

    // Every NSHostingView under apps/apple/ must disable SwiftUI window-sizing constraints
    // so borderless NSPanels never hit NSDisplayCycleFlush infinite constraint loops.
    let fm = FileManager.default
    let searchDirs = ["Claviger", "ClavigerCore", "CredentialProvider"]
    var hostingFiles: [String] = []
    for subdir in searchDirs {
        let dirURL = appleDir.appendingPathComponent(subdir)
        guard let enumerator = fm.enumerator(at: dirURL, includingPropertiesForKeys: nil) else { continue }
        for case let fileURL as URL in enumerator where fileURL.pathExtension == "swift" {
            let source = try String(contentsOf: fileURL, encoding: .utf8)
            if source.contains("NSHostingView(") {
                hostingFiles.append(fileURL.lastPathComponent)
                #expect(
                    source.contains("sizingOptions = []"),
                    "\(fileURL.lastPathComponent) creates NSHostingView without setting sizingOptions = []"
                )
            }
        }
    }
    #expect(hostingFiles.contains("QuickAccessPanel.swift"))
    #expect(hostingFiles.contains("QuickAccessHUD.swift"))
}

@Test func quickAccessActivationNativeFieldsAndFailClosedFocusGuard() throws {
    let thisFile = URL(fileURLWithPath: #filePath)
    let appleDir = thisFile.deletingLastPathComponent().deletingLastPathComponent()

    let panelSource = try String(contentsOf: appleDir.appendingPathComponent("Claviger/QuickAccessPanel.swift"), encoding: .utf8)
    let viewSource = try String(contentsOf: appleDir.appendingPathComponent("Claviger/QuickAccessView.swift"), encoding: .utf8)

    // Must force-activate .accessory agent on macOS 27.2.1; never regress to bare cooperative NSApp.activate()
    #expect(panelSource.contains("NSApp.activate(ignoringOtherApps: true)"))
    #expect(!panelSource.contains("NSApp.activate()"))
    #expect(panelSource.contains(".activateIgnoringOtherApps"))
    // Must never float an unfocused panel over previousApp when !NSApp.isActive
    #expect(!panelSource.contains("panel.orderFrontRegardless()"))
    #expect(panelSource.contains("NSApplication.didBecomeActiveNotification"))
    #expect(panelSource.contains("hasEditableTextFieldFirstResponder"))
    #expect(panelSource.contains("shouldFailClosedDismiss"))
    #expect(panelSource.contains("NSApp.yieldActivation(to: app)"))

    // Native AppKit fields with role tags; zero flaky SwiftUI @FocusState fighting NSHostingView
    #expect(viewSource.contains("NSSecureTextField"))
    #expect(viewSource.contains("NSTextField"))
    #expect(viewSource.contains("QuickAccessFocusRole"))
    #expect(!viewSource.contains("@FocusState"))
    #expect(!viewSource.contains(".focused("))
}

@Test func multiVaultOwnershipRespectsScopePrimaryPrecedenceAndNeverDeletesActiveBackupOnUUIDCollision() throws {
    let sharedCollisionID = UUID()
    let mountedOnlyActiveID = UUID()
    let mountedOnlyArchivedID = UUID()
    let mountedOnlyTrashedID = UUID()
    let mountedVaultID = UUID()

    let mountedDesc = MountedVaultDescriptor(id: mountedVaultID, name: "Backup", url: URL(fileURLWithPath: "/tmp/Backup.claviger"), itemCount: 2)
    let primaryTrashedCollision = InactiveVaultItem(id: sharedCollisionID, name: "Primary Trashed Copy", kind: .login, reprompt: false, state: .trash)
    let mountedArchived = InactiveVaultItem(id: mountedOnlyArchivedID, name: "Mounted Archived", kind: .note, reprompt: false, state: .archived)
    let mountedTrashed = InactiveVaultItem(id: mountedOnlyTrashedID, name: "Mounted Trashed", kind: .login, reprompt: false, state: .trash)

    // Scenario A: primary has sharedCollisionID in Trash while mounted backup still has the same UUID active.
    let activeID = MultiVaultWorkspace.resolveActiveVaultTarget(
        for: sharedCollisionID,
        scope: .allVaults,
        primaryActiveIDs: [],
        mounted: [(mountedVaultID, [sharedCollisionID, mountedOnlyActiveID])]
    )
    #expect(activeID == .mounted(mountedVaultID))

    // Scenario B: primary active item collides with mounted active item -> primary wins under .allVaults & .primary.
    let collisionActive = MultiVaultWorkspace.resolveActiveVaultTarget(
        for: sharedCollisionID,
        scope: .allVaults,
        primaryActiveIDs: [sharedCollisionID],
        mounted: [(mountedVaultID, [sharedCollisionID])]
    )
    #expect(collisionActive == .primary)

    // Scenario C: mounted archived/trashed items appear in mergedInactiveItems with explicit vaultID.
    let mergedAllInactive = MultiVaultWorkspace.mergedInactiveItems(
        primaryName: "Primary",
        primaryItems: [primaryTrashedCollision],
        mountedVaults: [(mountedDesc, [mountedArchived, mountedTrashed])],
        scope: .allVaults
    )
    #expect(Set(mergedAllInactive.map(\.item.id)) == Set([sharedCollisionID, mountedOnlyArchivedID, mountedOnlyTrashedID]))
    #expect(mergedAllInactive.first(where: { $0.item.id == sharedCollisionID })?.vaultID == nil)
    #expect(mergedAllInactive.first(where: { $0.item.id == mountedOnlyTrashedID })?.vaultID == mountedVaultID)

    let mergedPrimaryOnly = MultiVaultWorkspace.mergedInactiveItems(
        primaryName: "Primary",
        primaryItems: [primaryTrashedCollision],
        mountedVaults: [(mountedDesc, [mountedArchived, mountedTrashed])],
        scope: .primary
    )
    #expect(mergedPrimaryOnly.map(\.item.id) == [sharedCollisionID])

    // Scenario D (Codex P1-1): workspace OmniSearch composite IDs isolate colliding UUIDs across primary active & mounted trash.
    let primaryActive = ItemSummary(
        id: sharedCollisionID, name: "Prod Gateway", kind: .login, favorite: false,
        folderID: nil, reprompt: false, collectionIDs: [], tags: [], vaultID: nil, vaultName: "Primary"
    )
    let mountedTrashedCollision = WorkspaceInactiveItem(
        vaultID: mountedVaultID,
        vaultName: "Backup",
        item: InactiveVaultItem(id: sharedCollisionID, name: "Prod Gateway Backup", kind: .login, reprompt: false, state: .trash)
    )
    let engine = OmniSearchEngine()
    let rawDocs = MultiVaultWorkspace.searchRawItems(
        summaries: [primaryActive],
        inactive: [mountedTrashedCollision]
    )
    #expect(engine.rebuild(items: rawDocs))
    let activeHits = engine.search(OmniSearchRequest(query: "Prod Gateway")).hits
    let primaryHit = activeHits.first(where: { $0.workspaceRef == WorkspaceItemRef(vaultID: nil, itemID: sharedCollisionID) })
    #expect(primaryHit != nil)
    #expect(primaryHit?.uuid == sharedCollisionID)
    let trashedHits = engine.search(
        OmniSearchRequest(query: "Prod Gateway", scope: OmniSearchScope(lifecycle: "trashed"))
    ).hits
    let mountedHit = trashedHits.first(where: { $0.workspaceRef == WorkspaceItemRef(vaultID: mountedVaultID, itemID: sharedCollisionID) })
    #expect(mountedHit != nil)
    // P1-1: Primary-only consumers checking hit.uuid never see mounted hits collapse onto primary.
    #expect(mountedHit?.uuid == nil)

    // P0-1: ItemDetail.withVault preserves mounted vaultID and vaultName on inspector details.
    let rawDetail = ItemDetail(summary: primaryActive.withVaultName(nil, vaultID: nil), fields: [], hasTOTP: false, attachments: [])
    let taggedDetail = rawDetail.withVault(id: mountedVaultID, name: "Backup")
    #expect(taggedDetail.summary.vaultID == mountedVaultID)
    #expect(taggedDetail.summary.workspaceKey == WorkspaceItemRef(vaultID: mountedVaultID, itemID: sharedCollisionID))
}

@Test func createdItemRetryDeltaPlannerPreservesRemoteEditsIgnoresTransientFieldUUIDsAndBlocksKindSwitch() {
    let baseCustom = [EditableCustomField(id: UUID(), name: "Env", value: "prod", type: 0)]
    let sameContentNewUUID = [EditableCustomField(id: UUID(), name: "Env", value: "prod", type: 0)]
    let uriID1 = UUID()
    let uriID2 = UUID()

    let baseline = CreatedItemFormState(
        kind: .login,
        name: "GitHub",
        notes: "initial note",
        username: "alice",
        password: "pw1",
        totp: "JBSWY3DPEHPK3PXP",
        uris: [EditableURI(id: uriID1, uri: "https://github.com", match: nil)],
        customFields: baseCustom,
        folderID: nil,
        favorite: true,
        reprompt: true
    )
    let retryFormWithFreshIDs = CreatedItemFormState(
        kind: .login,
        name: "GitHub",
        notes: "initial note",
        username: "alice",
        password: "pw1",
        totp: "JBSWY3DPEHPK3PXP",
        uris: [EditableURI(id: uriID2, uri: "https://github.com", match: nil)],
        customFields: sameContentNewUUID,
        folderID: nil,
        favorite: true,
        reprompt: true
    )

    // P0-7 + P1-12: attachment-only retry after initial secondary save produces ZERO diff writes even with rotated UUIDs.
    #expect(retryFormWithFreshIDs == baseline)
    #expect(CreatedItemEditPlanner.buildBaselineDeltaEdits(
        from: baseline,
        to: retryFormWithFreshIDs,
        includePendingCreationExtras: false
    ).isEmpty)

    // P1-2: clearing an existing password during partial recovery emits .clearPassword instead of silently keeping old password.
    let clearedPasswordForm = CreatedItemFormState(
        kind: .login,
        name: "GitHub",
        notes: "initial note",
        username: "alice",
        password: "",
        totp: "JBSWY3DPEHPK3PXP",
        uris: [EditableURI(id: uriID2, uri: "https://github.com", match: nil)],
        customFields: sameContentNewUUID,
        folderID: nil,
        favorite: true,
        reprompt: true
    )
    let clearEdits = CreatedItemEditPlanner.buildBaselineDeltaEdits(
        from: baseline,
        to: clearedPasswordForm,
        includePendingCreationExtras: false
    )
    #expect(clearEdits.contains { if case .clearPassword = $0 { true } else { false } })

    // Unapplied secondary edits ARE sent when includePendingCreationExtras is true, while untouched primary fields are not.
    let pendingExtras = CreatedItemEditPlanner.buildBaselineDeltaEdits(
        from: baseline,
        to: retryFormWithFreshIDs,
        includePendingCreationExtras: true
    )
    #expect(!pendingExtras.isEmpty)

    // P0-6: mismatched kind after partial creation never emits nullifying diffs.
    let wrongKindForm = CreatedItemFormState(kind: .note, name: "GitHub")
    #expect(CreatedItemEditPlanner.buildBaselineDeltaEdits(
        from: baseline,
        to: wrongKindForm,
        includePendingCreationExtras: true
    ).isEmpty)
}

@Test func loginCreationURINormalizationHandlesLeadingBlanksAndMatchModes() {
    let leadingBlankDefault = MultiVaultWorkspace.normalizedLoginCreationURIs(
        [EditableURI(uri: "   ", match: nil), EditableURI(uri: "  https://mounted.example.com  ", match: nil)],
        primaryWebsite: ""
    )
    #expect(leadingBlankDefault.primaryWebsite == "https://mounted.example.com")
    #expect(leadingBlankDefault.urisToSave?.map(\.uri) == ["https://mounted.example.com"])
    #expect(leadingBlankDefault.urisToSave?.map(\.match) == [nil])

    let leadingBlankExact = MultiVaultWorkspace.normalizedLoginCreationURIs(
        [EditableURI(uri: "", match: nil), EditableURI(uri: "https://exact.example.com", match: 3)],
        primaryWebsite: ""
    )
    #expect(leadingBlankExact.primaryWebsite == "https://exact.example.com")
    #expect(leadingBlankExact.urisToSave == nil)

    let mismatchWebsite = MultiVaultWorkspace.normalizedLoginCreationURIs(
        [EditableURI(uri: "https://secondary.example.com", match: nil)],
        primaryWebsite: ""
    )
    #expect(mismatchWebsite.primaryWebsite == "https://secondary.example.com")
    #expect(mismatchWebsite.urisToSave?.map(\.uri) == ["https://secondary.example.com"])
    #expect(mismatchWebsite.urisToSave?.map(\.match) == [nil])

    let explicitExactMatchingPrimary = MultiVaultWorkspace.normalizedLoginCreationURIs(
        [EditableURI(uri: "https://exact.example.com", match: 3)],
        primaryWebsite: "https://exact.example.com"
    )
    #expect(explicitExactMatchingPrimary.urisToSave == nil)

    let explicitMismatch = MultiVaultWorkspace.normalizedLoginCreationURIs(
        [EditableURI(uri: "https://first.example.com", match: nil), EditableURI(uri: "https://second.example.com", match: 1)],
        primaryWebsite: "https://first.example.com"
    )
    #expect(explicitMismatch.urisToSave?.map(\.uri) == ["https://first.example.com", "https://second.example.com"])
}

#if CLAVIGER_WRITE_BUILD
@MainActor
@Test func mountedVaultStoreRoutesMountedLifecycleUpdatesInactiveAndRejectsStaleTrash() async throws {
    let dir = FileManager.default.temporaryDirectory.appendingPathComponent("claviger-multivault-store-\(UUID().uuidString)")
    try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
    defer { try? FileManager.default.removeItem(at: dir) }

    let fastKDF = LocalVaultKDF(type: 0, iterations: 5000)
    let primaryURL = dir.appendingPathComponent("primary.claviger")
    let backupURL = dir.appendingPathComponent("backup.claviger")
    let password = "shared-master-password-123"

    let primary = VaultSession(stateDirectory: dir.appendingPathComponent("primary-state"))
    _ = try await primary.createLocalVault(at: primaryURL, password: password, kdf: fastKDF)

    let normalized = MultiVaultWorkspace.normalizedLoginCreationURIs(
        [EditableURI(uri: "   "), EditableURI(uri: "https://shared.example.com"), EditableURI(uri: "https://alt.example.com", match: 3)],
        primaryWebsite: ""
    )
    let created = try await primary.createItem(
        name: "Shared UUID Login",
        notes: "initial",
        details: .login(NewLogin(username: "alice@example.com", password: "secret-password-123", website: normalized.primaryWebsite))
    )
    let sharedID = try #require(created.items.first?.id)
    _ = try await primary.acknowledgeCreate()
    let draft = try await primary.prepareItemEdit(item: sharedID, passwordProof: nil)
    _ = try await primary.saveItemEdits(draft.id, changes: [.uris(try #require(normalized.urisToSave))])

    // Clone exact vault file on disk so both primary and backup share the exact same item UUID.
    try FileManager.default.copyItem(at: primaryURL, to: backupURL)

    let mountRoot = dir.appendingPathComponent("mounts")
    try FileManager.default.createDirectory(at: mountRoot, withIntermediateDirectories: true)
    let store = MountedVaultStore(mountDirectoryRoot: mountRoot)
    // Duplicate mount of primary URL is rejected.
    await #expect(throws: PilotError.invalidInput) {
        _ = try await store.mount(
            url: primaryURL,
            password: password,
            keyfileURL: nil,
            primaryVaultURL: primaryURL,
            isStillValid: { true }
        )
    }

    let mounted = try await store.mount(
        url: backupURL,
        password: password,
        keyfileURL: nil,
        primaryVaultURL: primaryURL,
        isStillValid: { true }
    )
    let mountedID = mounted.descriptor.id
    #expect(mounted.itemCount == 1)

    // Duplicate mount of already-mounted backup URL is also rejected.
    await #expect(throws: PilotError.invalidInput) {
        _ = try await store.mount(
            url: backupURL,
            password: password,
            keyfileURL: nil,
            primaryVaultURL: primaryURL,
            isStillValid: { true }
        )
    }

    // Archiving / unarchiving / trashing mounted copy updates MountedVaultStore items & inactive while leaving primary active.
    let archived = try await store.changeItemLifecycle(
        itemID: sharedID,
        vaultID: mountedID,
        action: .archive,
        password: password,
        primary: primary
    )
    #expect(archived.mountedUpdated)
    #expect(store.entry(for: mountedID)?.items.isEmpty == true)
    #expect(store.entry(for: mountedID)?.descriptor.itemCount == 0)
    #expect(store.entry(for: mountedID)?.inactive.contains(where: { $0.id == sharedID && $0.state == .archived }) == true)
    #expect(try await primary.presentation().items.contains(where: { $0.id == sharedID }))

    _ = try await store.changeItemLifecycle(itemID: sharedID, vaultID: mountedID, action: .unarchive, password: password, primary: primary)
    _ = try await store.changeItemLifecycle(itemID: sharedID, vaultID: mountedID, action: .trash, password: password, primary: primary)
    #expect(store.entry(for: mountedID)?.inactive.contains(where: { $0.id == sharedID && $0.state == .trash }) == true)

    // Stale mounted Trash defense (Codex P0-2 & P0-4): externally restore on disk BEFORE permanentDelete OR emptyTrash runs.
    let external = VaultSession(stateDirectory: dir.appendingPathComponent("external-state"))
    _ = try await external.openLocalVault(at: backupURL, password: password)
    _ = try await external.changeItemLifecycle(sharedID, action: .restore, password: password)
    try? await external.logOut()

    await #expect(throws: PilotError.unavailable) {
        _ = try await store.permanentDelete(itemID: sharedID, vaultID: mountedID, primary: primary)
    }
    // Atomic LocalVaultTransport guard refuses deleting a non-trashed item inside emptyTrash.
    if let mountedSession = store.entry(for: mountedID)?.session {
        await #expect(throws: PilotError.editConflict) {
            _ = try await mountedSession.emptyTrash([sharedID])
        }
        #expect(try await mountedSession.presentation().items.contains(where: { $0.id == sharedID }))
    }
    // Cached state must now be refreshed cleanly and item preserved.
    #expect(store.entry(for: mountedID)?.items.contains(where: { $0.id == sharedID }) == true)
    #expect(store.entry(for: mountedID)?.inactive.isEmpty == true)

    // Trash BOTH copies; verify emptyTrash scoped strictly to mounted target leaves primary copy in Trash.
    _ = try await store.changeItemLifecycle(itemID: sharedID, vaultID: mountedID, action: .trash, password: password, primary: primary)
    let primaryTrashed = try await primary.changeItemLifecycle(sharedID, action: .trash, password: password)

    let allInactive = store.mergedInactiveItems(
        primaryName: "Primary",
        primaryItems: primaryTrashed.inactive,
        scope: .allVaults
    )
    #expect(allInactive.count == 2)
    let mountedTrashTarget = try #require(allInactive.first(where: { $0.vaultID == mountedID }))

    let emptyOutcome = try await store.emptyTrash(targets: [mountedTrashTarget], primary: primary)
    #expect(emptyOutcome.primaryResult == nil)
    #expect(emptyOutcome.mountedUpdated)
    #expect(store.entry(for: mountedID)?.inactive.isEmpty == true)
    #expect(try await primary.presentation().inactive.contains(where: { $0.id == sharedID && $0.state == .trash }))

    // P1-3: Partial emptyTrash failure after primary commits returns EmptyTrashPartialError with primaryResult preserved.
    let primaryTrashTarget = try #require(allInactive.first(where: { $0.vaultID == nil }))
    let missingMountedTrashTarget = WorkspaceInactiveItem(
        vaultID: UUID(),
        vaultName: "Unmounted",
        item: InactiveVaultItem(id: UUID(), name: "Ghost", kind: .note, reprompt: false, state: .trash)
    )
    do {
        _ = try await store.emptyTrash(targets: [primaryTrashTarget, missingMountedTrashTarget], primary: primary)
        Issue.record("Expected EmptyTrashPartialError when unmounted vault target is present")
    } catch let partial as EmptyTrashPartialError {
        #expect(partial.outcome.primaryResult?.inactive.isEmpty == true)
        #expect((partial.underlyingError as? PilotError) == .unavailable)
    }

    // P1-11: Unmounting removes the temporary storage directory and its Keychain snapshot entry.
    let mountedDir = try #require(store.entry(for: mountedID)?.storageDir)
    #expect(store.unmount(mountedID) != nil)
    for _ in 0..<40 {
        if !FileManager.default.fileExists(atPath: mountedDir.path) { break }
        try await Task.sleep(for: .milliseconds(25))
    }
    #expect(!FileManager.default.fileExists(atPath: mountedDir.path))
    // P1-2 + P0-6: submitNewItem confirms new draft ID and .clearPassword removes stored password cleanly.
    let sub = try await primary.submitNewItem(
        name: "TOTP Recovery Login",
        notes: "",
        details: .login(NewLogin(username: "bob", password: "initial-pw", website: "https://totp.example.com", hasTOTP: true))
    )
    let newID = try #require(sub.confirmedDraftID)
    #expect(!sub.reconciledOtherDraft)
    let clearDraft = try await primary.prepareItemEdit(item: newID, passwordProof: nil)
    _ = try await primary.saveItemEdits(clearDraft.id, changes: [.totp("JBSWY3DPEHPK3PXP"), .clearPassword])
    let postClearDraft = try await primary.prepareItemEdit(item: newID, passwordProof: nil)
    #expect((postClearDraft.password ?? "").isEmpty)
    await primary.cancelItemEdit(postClearDraft.id)

    try? await primary.logOut()
}

@Test func draftTagCoversAdditionalSecondaryFields() throws {
    let key = SymmetricKey(size: .bits256)
    let details = NewItemDetails.login(NewLogin(username: "alice", password: "pw", website: "https://a.test", hasTOTP: false))
    let base = try CreateJournal.draftTag(name: "Login", notes: "", details: details, key: key)
    let explicitEmpty = try CreateJournal.draftTag(name: "Login", notes: "", details: details, additionalFields: [], key: key)
    let withTOTP = try CreateJournal.draftTag(name: "Login", notes: "", details: details, additionalFields: ["totp", "JBSWY3DPEHPK3PXP"], key: key)
    let withAttachment = try CreateJournal.draftTag(name: "Login", notes: "", details: details, additionalFields: ["attachment", "/tmp/a.txt"], key: key)
    #expect(base == explicitEmpty)
    #expect(base != withTOTP)
    #expect(withTOTP != withAttachment)
}

@Test func permanentDeleteRejectsActiveItemAndFirstItemConflictSyncsRestoredState() async throws {
    let dir = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
    try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
    defer { try? FileManager.default.removeItem(at: dir) }

    let password = "correct-horse-battery-staple"
    let vaultURL = dir.appendingPathComponent("delete-conflict-sync.clvg")
    let primary = VaultSession(stateDirectory: dir.appendingPathComponent("primary-state"))
    _ = try await primary.createLocalVault(at: vaultURL, password: password)
    let created = try await primary.createItem(
        name: "Protected Note",
        notes: "keep me",
        details: nil
    )
    let itemID = try #require(created.items.first?.id)

    await #expect(throws: PilotError.editConflict) {
        _ = try await primary.permanentDelete(itemID)
    }

    _ = try await primary.changeItemLifecycle(itemID, action: .trash, password: password)
    let external = VaultSession(stateDirectory: dir.appendingPathComponent("external-state"))
    _ = try await external.openLocalVault(at: vaultURL, password: password)
    _ = try await external.changeItemLifecycle(itemID, action: .restore, password: password)
    try? await external.logOut()

    await #expect(throws: PilotError.editConflict) {
        _ = try await primary.emptyTrash([itemID])
    }
    let postConflict = try await primary.presentation()
    #expect(postConflict.items.contains(where: { $0.id == itemID }))
    #expect(!postConflict.inactive.contains(where: { $0.id == itemID }))

    try? await primary.logOut()
}

@Test func attachmentPlaintextDigestEnforcesSymlinkAndSizeLimits() throws {
    let dir = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
    try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
    defer { try? FileManager.default.removeItem(at: dir) }

    let regular = dir.appendingPathComponent("regular.bin")
    try Data("claviger-digest".utf8).write(to: regular)
    let regularDigest = try AttachmentWriteEncoding.plaintextDigest(regular)
    #expect(regularDigest.count == 64)

    let symlink = dir.appendingPathComponent("link.bin")
    try FileManager.default.createSymbolicLink(at: symlink, withDestinationURL: regular)
    #expect(throws: PilotError.unavailable) {
        _ = try AttachmentWriteEncoding.plaintextDigest(symlink)
    }

    let oversized = dir.appendingPathComponent("oversized.bin")
    FileManager.default.createFile(atPath: oversized.path, contents: nil)
    let handle = try FileHandle(forWritingTo: oversized)
    try handle.truncate(atOffset: UInt64(VaultAttachment.maximumSize))
    try handle.close()
    #expect(throws: PilotError.unavailable) {
        _ = try AttachmentWriteEncoding.plaintextDigest(oversized)
    }
}

@Test func defaultURIMatchPersistsNilAndWeakReusedHealthFeedsWorkspaceSearch() async throws {
    let dir = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
    try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
    defer { try? FileManager.default.removeItem(at: dir) }

    let password = "correct-horse-battery-staple"
    let vaultURL = dir.appendingPathComponent("uri-health.clvg")
    let session = VaultSession(stateDirectory: dir.appendingPathComponent("state"))
    _ = try await session.createLocalVault(at: vaultURL, password: password, kdf: LocalVaultKDF(type: 0, iterations: 5000))

    let uris = [EditableURI(uri: "https://app.example.com/login", match: nil)]
    let loginDetails = NewItemDetails.login(NewLogin(username: "u1", password: "short", website: "https://app.example.com/login", hasTOTP: false))
    let extra = CreatedItemEditPlanner.buildCreationExtraEdits(
        details: loginDetails,
        totp: nil,
        uris: uris,
        customFields: [],
        folderID: nil,
        favorite: false,
        reprompt: false
    )
    #expect(!extra.isEmpty)

    let created = try await session.createItem(name: "Login One", notes: "", details: loginDetails)
    let id1 = try #require(created.items.first?.id)
    let draft1 = try await session.prepareItemEdit(item: id1, passwordProof: nil)
    _ = try await session.saveItemEdits(draft1.id, changes: extra)
    let reloadedDraft = try await session.prepareItemEdit(item: id1, passwordProof: nil)
    #expect(reloadedDraft.uris.first?.match == nil)
    await session.cancelItemEdit(reloadedDraft.id)

    _ = try await session.createItem(
        name: "Login Two",
        notes: "",
        details: .login(NewLogin(username: "u2", password: "short", website: "https://two.example.com", hasTOTP: false))
    )
    let health = session.passwordHealthIDs()
    #expect(health.weak.contains(id1))
    #expect(health.reused.contains(id1))

    let pres = try await session.presentation()
    let mountedID = UUID()
    let mountedWeakItem = ItemSummary(
        id: UUID(),
        name: "Mounted Weak Login",
        kind: .login,
        favorite: false,
        folderID: nil,
        reprompt: false,
        collectionIDs: [],
        tags: [],
        vaultID: mountedID,
        vaultName: "Mounted"
    )
    let merged = MultiVaultWorkspace.mergedItems(
        primaryName: "Primary",
        primaryItems: pres.items,
        mountedVaults: [(MountedVaultDescriptor(id: mountedID, name: "Mounted", url: vaultURL, itemCount: 1), [mountedWeakItem])],
        scope: .allVaults
    )
    let weakRefs = Set(health.weak.map { WorkspaceItemRef(vaultID: nil, itemID: $0) } + [mountedWeakItem.workspaceKey])
    let reusedRefs = Set(health.reused.map { WorkspaceItemRef(vaultID: nil, itemID: $0) })
    let raw = MultiVaultWorkspace.searchRawItems(summaries: merged, inactive: [], weakRefs: weakRefs, reusedRefs: reusedRefs)
    let engine = OmniSearchEngine()
    _ = engine.rebuild(items: raw)
    let weakHits = engine.search(OmniSearchRequest(query: "is:weak", limit: 10)).hits
    #expect(weakHits.contains { $0.uuid == id1 })
    #expect(weakHits.contains { $0.workspaceRef == mountedWeakItem.workspaceKey })
    #expect(engine.search(OmniSearchRequest(query: "is:reused", limit: 10)).hits.contains { $0.uuid == id1 })

    // Also verify a >2048-byte default-match URL saves cleanly through create + follow-up URI edit.
    let longURL = "https://long.example.com/" + String(repeating: "a", count: 2040)
    #expect(longURL.utf8.count > 2048)
    let longLoginDetails = NewItemDetails.login(NewLogin(username: "u3", password: "StrongPassword!12345", website: longURL, hasTOTP: false))
    let longCreated = try await session.createItem(name: "Long URL Login", notes: "", details: longLoginDetails)
    let longID = try #require(longCreated.items.first(where: { $0.name == "Long URL Login" })?.id)
    let longDraft = try await session.prepareItemEdit(item: longID, passwordProof: nil)
    _ = try await session.saveItemEdits(longDraft.id, changes: [.uris([EditableURI(uri: longURL, match: nil)])])
    let verifyLongDraft = try await session.prepareItemEdit(item: longID, passwordProof: nil)
    #expect(verifyLongDraft.uris.first?.uri == longURL)
    #expect(verifyLongDraft.uris.first?.match == nil)
    await session.cancelItemEdit(verifyLongDraft.id)

    try? await session.logOut()
}

@Test func wireDecoderNormalizesPascalCaseDeletedDateAndCreateId() throws {
    struct DeletedCipherProbe: Decodable {
        let id: UUID?
        let deletedDate: String?
    }
    struct CreateCipherResponse: Decodable {
        let id: UUID?
    }
    let id = UUID()
    let deletedJSON = Data("{\"Id\":\"\(id.uuidString.lowercased())\",\"DeletedDate\":\"2026-12-17T00:00:00Z\"}".utf8)
    let probe = try wireDecoder().decode(DeletedCipherProbe.self, from: deletedJSON)
    #expect(probe.id == id)
    #expect(probe.deletedDate == "2026-12-17T00:00:00Z")

    let createJSON = Data("{\"Id\":\"\(id.uuidString.lowercased())\"}".utf8)
    let createReply = try wireDecoder().decode(CreateCipherResponse.self, from: createJSON)
    #expect(createReply.id == id)
}

@Test func sshAttachmentFallbackRevalidatesActiveCipherAndRejectsInactiveOrMismatched() async throws {
    let dir = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
    try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
    defer { try? FileManager.default.removeItem(at: dir) }

    let password = "ssh-fallback-master-password"
    let vaultURL = dir.appendingPathComponent("ssh-att.clvg")
    let primary = VaultSession(stateDirectory: dir.appendingPathComponent("primary"))
    _ = try await primary.createLocalVault(at: vaultURL, password: password, kdf: LocalVaultKDF(type: 0, iterations: 5000))

    let kp = try SSHKeySupport.generate(algorithm: .ed25519, comment: "att@example")
    let sshOutcome = try await primary.createSSHKeyItemOutcome(
        name: "Deploy Key",
        privateKey: kp.privateKey,
        publicKey: kp.publicKey,
        fingerprint: kp.keyFingerprint
    )
    let sshID = try #require(sshOutcome.createdID)

    let attFile = dir.appendingPathComponent("deploy.pub")
    try Data("ssh-ed25519 AAAA test\n".utf8).write(to: attFile)
    let upload = try await primary.changeAttachment(item: sshID, change: .upload(attFile), passwordProof: password)
    let attID = upload.attachmentID

    // External session trashes the SSH item while primary still holds an active stale snapshot.
    let external = VaultSession(stateDirectory: dir.appendingPathComponent("external"))
    _ = try await external.openLocalVault(at: vaultURL, password: password)
    _ = try await external.changeItemLifecycle(sshID, action: .trash, password: password)
    try? await external.logOut()

    await #expect(throws: PilotError.editConflict) {
        _ = try await primary.changeAttachment(item: sshID, change: .remove(attID), passwordProof: password)
    }

    // Also validate direct fallback cipher checks against inactive/mismatched vs active standard cipher responses.
    let activeKey = "2.itemkey|iv|mac"
    let matchingAtt: [String: Any] = [
        "id": attID,
        "fileName": "2.name|iv|mac",
        "size": "24",
        "key": "2.attkey|iv|mac",
    ]
    let originalJSON = try JSONSerialization.data(withJSONObject: [
        "id": sshID.uuidString.lowercased(),
        "type": 5,
        "key": activeKey,
        "edit": true,
        "viewPassword": true,
        "attachments": [matchingAtt],
    ])
    let original = try JSONDecoder().decode(AttachmentMutationReceipt.Cipher.self, from: originalJSON)

    let activeRecord = try JSONSerialization.data(withJSONObject: [
        "id": sshID.uuidString.lowercased(),
        "type": 5,
        "key": activeKey,
        "edit": true,
        "viewPassword": true,
        "attachments": [matchingAtt],
    ])
    try await primary.validateStandardAttachmentRemoval(
        sshID,
        attachmentID: attID,
        original: original,
        using: InvalidConditionalEditFallbackTransport(standardCipherJSON: activeRecord),
        token: "test-token",
        keyID: nil
    )

    let trashedRecord = try JSONSerialization.data(withJSONObject: [
        "id": sshID.uuidString.lowercased(),
        "type": 5,
        "key": activeKey,
        "edit": true,
        "viewPassword": true,
        "deletedDate": "2026-12-17T00:00:00Z",
        "attachments": [matchingAtt],
    ])
    await #expect(throws: PilotError.editConflict) {
        try await primary.validateStandardAttachmentRemoval(
            sshID,
            attachmentID: attID,
            original: original,
            using: InvalidConditionalEditFallbackTransport(standardCipherJSON: trashedRecord),
            token: "test-token",
            keyID: nil
        )
    }

    let mismatchedAttRecord = try JSONSerialization.data(withJSONObject: [
        "id": sshID.uuidString.lowercased(),
        "type": 5,
        "key": activeKey,
        "edit": true,
        "viewPassword": true,
        "attachments": [[
            "id": attID,
            "fileName": "2.other|iv|mac",
            "size": "99",
            "key": "2.attkey|iv|mac",
        ]],
    ])
    await #expect(throws: PilotError.editConflict) {
        try await primary.validateStandardAttachmentRemoval(
            sshID,
            attachmentID: attID,
            original: original,
            using: InvalidConditionalEditFallbackTransport(standardCipherJSON: mismatchedAttRecord),
            token: "test-token",
            keyID: nil
        )
    }

    try? await primary.logOut()
}

@Test func rejectedLocalDeletePreservesExactFileBytesAndCrossItemAttachmentJournalIsolated() async throws {
    let dir = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
    try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
    defer { try? FileManager.default.removeItem(at: dir) }

    let vaultURL = dir.appendingPathComponent("no-rewrite.clvg")
    let stateDir = dir.appendingPathComponent("state")
    let password = "correct-horse-battery-staple"
    let session = VaultSession(stateDirectory: stateDir)
    _ = try await session.createLocalVault(at: vaultURL, password: password, kdf: LocalVaultKDF(type: 0, iterations: 5000))
    let created = try await session.createItem(name: "Active A", notes: "a", details: nil)
    let itemA = try #require(created.items.first?.id)
    let createdB = try await session.createItem(name: "Active B", notes: "b", details: nil)
    let itemB = try #require(createdB.items.first(where: { $0.id != itemA })?.id)

    let beforeBytes = try Data(contentsOf: vaultURL)
    _ = try await session.changeItemLifecycle(itemA, action: .trash, password: password)
    let external = VaultSession(stateDirectory: dir.appendingPathComponent("external"))
    _ = try await external.openLocalVault(at: vaultURL, password: password)
    _ = try await external.changeItemLifecycle(itemA, action: .restore, password: password)
    try? await external.logOut()

    let restoredBytes = try Data(contentsOf: vaultURL)
    #expect(restoredBytes != beforeBytes)
    await #expect(throws: PilotError.editConflict) {
        _ = try await session.emptyTrash([itemA])
    }
    let afterRejectedDeleteBytes = try Data(contentsOf: vaultURL)
    #expect(afterRejectedDeleteBytes == restoredBytes)

    // Verify AttachmentRecoveryJournal written for itemA stays scoped strictly to itemA (not itemB).
    let account = Account(server: "https://mock.example.com", id: UUID(), email: "a@example.com", device: UUID())
    let journal = AttachmentRecoveryJournal(directory: stateDir, account: account)
    let dummyKey = try LocalVaultKey(protectedBytes: Data(repeating: 0x42, count: 64))
    let req = AttachmentMutationRequest(revision: String(repeating: "a", count: 64), encryptedByKeyId: nil, operation: UUID().uuidString.lowercased())
    let entry = AttachmentRecoveryJournal.Entry(
        plan: .init(binding: journal.binding, item: itemA, request: req, upload: nil, removal: "0123456789abcdef0123"),
        bytes: Data()
    )
    try journal.write(entry, key: dummyKey)
    let readBack = try journal.read(key: dummyKey, keyID: nil)
    #expect(readBack?.plan.item == itemA)
    #expect(readBack?.plan.item != itemB)
    try? journal.clear()
    try? await session.logOut()
}

private final class MockMobileCreateClient: MobileVaultCreateClient, @unchecked Sendable {
    var createCalls = 0
    var syncCalls = 0
    var prepareEditCalls = 0
    var saveEditCalls = 0
    var cancelCalls = 0
    var nextCreateOutcome: ItemCreation = .available
    var reconciledOtherDraft = false
    var submittedCurrentDraftOverride: Bool?
    var submitError: Error?
    var createdID = UUID()
    var totpSaveError: Error?
    var syncError: Error?
    var onAwaitHook: (() -> Void)?
    var onPrepareHook: (() -> Void)?

    private func presentation(creation: ItemCreation) -> VaultPresentation {
        VaultPresentation(
            items: [ItemSummary(id: createdID, name: "Login", kind: .login, favorite: false, folderID: nil, reprompt: false, collectionIDs: [], tags: [])],
            folders: [],
            collections: [],
            inactive: [],
            unavailable: 0,
            lastSync: .now,
            stale: false,
            itemCreation: creation
        )
    }

    func submitNewItem(
        name: String,
        notes: String,
        details: NewItemDetails?,
        additionalDraftFields: [String]
    ) async throws -> VaultSession.NewItemSubmissionOutcome {
        createCalls += 1
        onAwaitHook?()
        if let submitError { throw submitError }
        let pres = presentation(creation: nextCreateOutcome)
        let confirmed: UUID? = if case .saved(let savedID) = nextCreateOutcome, !reconciledOtherDraft {
            savedID
        } else {
            nil
        }
        return VaultSession.NewItemSubmissionOutcome(
            presentation: pres,
            confirmedDraftID: confirmed,
            reconciledOtherDraft: reconciledOtherDraft,
            submittedCurrentDraft: submittedCurrentDraftOverride ?? !reconciledOtherDraft
        )
    }

    func sync() async throws -> VaultPresentation {
        syncCalls += 1
        if let syncError { throw syncError }
        return presentation(creation: .available)
    }

    func presentation() async throws -> VaultPresentation {
        onAwaitHook?()
        return presentation(creation: nextCreateOutcome)
    }

    func prepareItemEdit(item: UUID, passwordProof: String?) async throws -> ItemEditDraft {
        prepareEditCalls += 1
        onPrepareHook?()
        return ItemEditDraft(
            id: UUID(), kind: .login, name: "Login", notes: nil, username: "u", password: "p",
            totp: nil, uris: [], cardFields: [:], identityFields: [:], sshFields: [:], customFields: [],
            reprompt: false, metadata: nil, passwordChangeNeedsProof: nil
        )
    }

    func saveItemEdits(_ ticket: UUID, changes: [ItemEdit], passwordProof: String?) async throws -> VaultPresentation {
        saveEditCalls += 1
        if let totpSaveError { throw totpSaveError }
        return presentation(creation: .saved(createdID))
    }

    func cancelItemEdit(_ ticket: UUID) async {
        cancelCalls += 1
    }
}

@MainActor
@Test func mobileCreateExecutorCoversTOTPRetrySyncOnlyUncertainAndLockRace() async {
    // 1. Failed TOTP write returns partialFailure(needsSyncRefresh: false), then retry edits only TOTP (createCalls stays 1).
    let c1 = MockMobileCreateClient()
    c1.nextCreateOutcome = .saved(c1.createdID)
    c1.totpSaveError = PilotError.network
    var presentations = [VaultPresentation]()
    var alerts = [String]()
    let firstOutcome = await MobileCreateExecutor.execute(
        client: c1, name: "L", notes: "", details: nil, totp: "JBSWY3DPEHPK3PXP",
        existingCreatedID: nil, needsSyncRefresh: false, existingItemIDs: [],
        isStillValid: { true }, onPresentation: { presentations.append($0) },
        onLock: {}, onError: { alerts.append($0) },
        unconfirmedMessage: "unconfirmed", saveFailedMessage: "failed"
    )
    #expect(firstOutcome == .partialFailure(createdID: c1.createdID, needsSyncRefresh: false))
    #expect(c1.createCalls == 1)
    #expect(c1.saveEditCalls == 1)
    #expect(presentations.last?.itemCreation == .saved(c1.createdID))
    #expect(!alerts.isEmpty)

    c1.totpSaveError = nil
    let retryEditOutcome = await MobileCreateExecutor.execute(
        client: c1, name: "L", notes: "", details: nil, totp: "JBSWY3DPEHPK3PXP",
        existingCreatedID: c1.createdID, needsSyncRefresh: false, existingItemIDs: [],
        isStillValid: { true }, onPresentation: { _ in },
        onLock: {}, onError: { _ in },
        unconfirmedMessage: "unconfirmed", saveFailedMessage: "failed"
    )
    #expect(retryEditOutcome == .completed)
    #expect(c1.createCalls == 1)
    #expect(c1.saveEditCalls == 2)

    // 2. editSavedNeedsSync + failed sync returns partialFailure(needsSyncRefresh: true); retry runs ONLY sync().
    let c2 = MockMobileCreateClient()
    c2.nextCreateOutcome = .saved(c2.createdID)
    c2.totpSaveError = PilotError.editSavedNeedsSync
    c2.syncError = PilotError.network
    let syncNeededOutcome = await MobileCreateExecutor.execute(
        client: c2, name: "L", notes: "", details: nil, totp: "JBSWY3DPEHPK3PXP",
        existingCreatedID: nil, needsSyncRefresh: false, existingItemIDs: [],
        isStillValid: { true }, onPresentation: { _ in },
        onLock: {}, onError: { _ in },
        unconfirmedMessage: "unconfirmed", saveFailedMessage: "failed"
    )
    #expect(syncNeededOutcome == .partialFailure(createdID: c2.createdID, needsSyncRefresh: true))
    #expect(c2.saveEditCalls == 1)

    c2.syncError = nil
    c2.totpSaveError = PilotError.network // Must NOT re-run TOTP edit on needsSyncRefresh retry!
    let retrySyncOutcome = await MobileCreateExecutor.execute(
        client: c2, name: "L", notes: "", details: nil, totp: "JBSWY3DPEHPK3PXP",
        existingCreatedID: c2.createdID, needsSyncRefresh: true, existingItemIDs: [],
        isStillValid: { true }, onPresentation: { _ in },
        onLock: {}, onError: { _ in },
        unconfirmedMessage: "unconfirmed", saveFailedMessage: "failed"
    )
    #expect(retrySyncOutcome == .completed)
    #expect(c2.saveEditCalls == 1)
    #expect(c2.syncCalls == 2)

    // 3. Unconfirmed creation (with or without TOTP) never silently dismisses, preserving user passwords/notes.
    let c3 = MockMobileCreateClient()
    c3.nextCreateOutcome = .uncertain
    let unconfirmedTOTP = await MobileCreateExecutor.execute(
        client: c3, name: "L", notes: "", details: nil, totp: "JBSWY3DPEHPK3PXP",
        existingCreatedID: nil, needsSyncRefresh: false, existingItemIDs: [],
        isStillValid: { true }, onPresentation: { _ in },
        onLock: {}, onError: { _ in },
        unconfirmedMessage: "unconfirmed", saveFailedMessage: "failed"
    )
    #expect(unconfirmedTOTP == .unconfirmedWithPendingTOTP)

    let unconfirmedPlain = await MobileCreateExecutor.execute(
        client: c3, name: "N", notes: "", details: .login(NewLogin(username: "alice", password: "generated-secret-password", website: "https://example.com")), totp: nil,
        existingCreatedID: nil, needsSyncRefresh: false, existingItemIDs: [],
        isStillValid: { true }, onPresentation: { _ in },
        onLock: {}, onError: { _ in },
        unconfirmedMessage: "unconfirmed", saveFailedMessage: "failed"
    )
    #expect(unconfirmedPlain == .unconfirmedWithPendingTOTP)

    // 4. Locking during await aborts cleanly and never calls onPresentation.
    let c4 = MockMobileCreateClient()
    c4.nextCreateOutcome = .saved(c4.createdID)
    var valid = true
    var restoredAfterLock = false
    c4.onAwaitHook = { valid = false }
    let lockedOutcome = await MobileCreateExecutor.execute(
        client: c4, name: "L", notes: "", details: nil, totp: "JBSWY3DPEHPK3PXP",
        existingCreatedID: nil, needsSyncRefresh: false, existingItemIDs: [],
        isStillValid: { valid }, onPresentation: { _ in restoredAfterLock = true },
        onLock: {}, onError: { _ in },
        unconfirmedMessage: "unconfirmed", saveFailedMessage: "failed"
    )
    #expect(lockedOutcome == .failed)
    #expect(!restoredAfterLock)

    // 5. After .unconfirmedWithPendingTOTP, syncing in-sheet resolves .saved(id) and finishes TOTP write.
    let c5 = MockMobileCreateClient()
    c5.nextCreateOutcome = .uncertain
    let blocked = await MobileCreateExecutor.execute(
        client: c5, name: "L", notes: "", details: nil, totp: "JBSWY3DPEHPK3PXP",
        existingCreatedID: nil, needsSyncRefresh: false, existingItemIDs: [],
        isStillValid: { true }, onPresentation: { _ in },
        onLock: {}, onError: { _ in },
        unconfirmedMessage: "unconfirmed", saveFailedMessage: "failed"
    )
    #expect(blocked == .unconfirmedWithPendingTOTP)
    let resumed = await MobileCreateExecutor.execute(
        client: c5, name: "L", notes: "", details: nil, totp: "JBSWY3DPEHPK3PXP",
        existingCreatedID: c5.createdID, needsSyncRefresh: false, existingItemIDs: [],
        isStillValid: { true }, onPresentation: { _ in },
        onLock: {}, onError: { _ in },
        unconfirmedMessage: "unconfirmed", saveFailedMessage: "failed"
    )
    #expect(resumed == .completed)
    #expect(c5.createCalls == 1)
    #expect(c5.saveEditCalls == 1)

    // 6. Locking during prepareItemEdit aborts cleanly, cancels the draft, and never calls saveItemEdits.
    let c6 = MockMobileCreateClient()
    c6.nextCreateOutcome = .saved(c6.createdID)
    var validDuringPrepare = true
    c6.onPrepareHook = { validDuringPrepare = false }
    let lockDuringPrepareOutcome = await MobileCreateExecutor.execute(
        client: c6, name: "L", notes: "", details: nil, totp: "JBSWY3DPEHPK3PXP",
        existingCreatedID: nil, needsSyncRefresh: false, existingItemIDs: [],
        isStillValid: { validDuringPrepare }, onPresentation: { _ in },
        onLock: {}, onError: { _ in },
        unconfirmedMessage: "unconfirmed", saveFailedMessage: "failed"
    )
    #expect(lockDuringPrepareOutcome == .failed)
    #expect(c6.prepareEditCalls == 1)
    #expect(c6.saveEditCalls == 0)
    #expect(c6.cancelCalls == 1)

    // 7. Reconciling another draft's saved ID must NEVER target that unrelated item with this draft's pending TOTP,
    // and when TOTP is empty it must return .reconciledOtherDraft (preserving the unsubmitted draft instead of dismissing!).
    let c7 = MockMobileCreateClient()
    c7.nextCreateOutcome = .saved(c7.createdID)
    c7.reconciledOtherDraft = true
    let wrongDraftWithTOTP = await MobileCreateExecutor.execute(
        client: c7, name: "Login B", notes: "", details: nil, totp: "JBSWY3DPEHPK3PXP",
        existingCreatedID: nil, needsSyncRefresh: false, existingItemIDs: [],
        isStillValid: { true }, onPresentation: { _ in },
        onLock: {}, onError: { _ in },
        unconfirmedMessage: "unconfirmed", saveFailedMessage: "failed"
    )
    #expect(wrongDraftWithTOTP == .reconciledOtherDraft)
    #expect(c7.saveEditCalls == 0)

    let wrongDraftPlain = await MobileCreateExecutor.execute(
        client: c7, name: "Note B", notes: "", details: nil, totp: nil,
        existingCreatedID: nil, needsSyncRefresh: false, existingItemIDs: [],
        isStillValid: { true }, onPresentation: { _ in },
        onLock: {}, onError: { _ in },
        unconfirmedMessage: "unconfirmed", saveFailedMessage: "failed"
    )
    #expect(wrongDraftPlain == .reconciledOtherDraft)
}

#if DEBUG || CLAVIGER_FIXTURE_BUILD
@Test func attachmentWriteStateReturnsDiscardOnlyForCorruptedAndOrphanedJournals() async throws {
    let dir = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
    try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
    defer { try? FileManager.default.removeItem(at: dir) }

    let vaultURL = dir.appendingPathComponent("discard-only.clvg")
    let stateDir = dir.appendingPathComponent("state")
    let password = "correct-horse-battery-staple"
    let session = VaultSession(stateDirectory: stateDir)
    _ = try await session.createLocalVault(at: vaultURL, password: password, kdf: LocalVaultKDF(type: 0, iterations: 5000))
    let created = try await session.createItem(name: "Host Item", notes: "", details: nil)
    let hostID = try #require(created.items.first?.id)
    let second = try await session.createItem(name: "Orphan Owner", notes: "", details: nil)
    let secondID = try #require(second.items.first(where: { $0.id != hostID })?.id)
    #expect(await session.attachmentWriteState(item: hostID) == .available)

    let account = try #require(await session.currentAccountForTesting)
    let vaultKey = try #require(await session.currentKeyForTesting)
    let journal = AttachmentRecoveryJournal(directory: stateDir, account: account)

    // 1. Corrupted/unreadable journal surfaces .discardOnly (even offline with hasAccess == false)
    // and clears cleanly via discardAttachmentRecovery().
    try Data("corrupt-unreadable-journal".utf8).write(to: journal.path)
    await session.lock()
    _ = try await session.openLocalVault(at: vaultURL, password: password)
    #expect(await session.attachmentWriteState(item: hostID) == .discardOnly)
    #if CLAVIGER_FIXTURE_BUILD
    session.fixtureSetHasAccessForTesting(false)
    #expect(await session.attachmentWriteState(item: hostID) == .discardOnly)
    session.fixtureSetHasAccessForTesting(true)
    #endif
    try await session.discardAttachmentRecovery()
    #expect(!journal.retained)
    #expect(await session.attachmentWriteState(item: hostID) == .available)

    // 2. While live owner secondID holds a freshly written journal (even BEFORE any subsequent sync!),
    // secondID surfaces .pending and unrelated live item hostID returns .unavailable (never .discardOnly!).
    // Also verify discarding secondID's conditional journal NEVER clears an unrelated item's standardUploadRecovery!
    let sshItemID = UUID()
    let sshRecoveryKey = "\(sshItemID.uuidString):/tmp/id_ed25519.pub"
    await session.setStandardUploadRecoveryForTesting(sshRecoveryKey, pending: .init(
        itemID: sshItemID,
        attachmentID: "fedcba9876543210fedc",
        contentDigest: String(repeating: "c", count: 64),
        expectedEncryptedSize: 64,
        expectedEncryptedDigest: String(repeating: "d", count: 64),
        committedOnServer: false
    ))
    let req = AttachmentMutationRequest(
        revision: String(repeating: "b", count: 64),
        encryptedByKeyId: nil,
        operation: UUID().uuidString.lowercased()
    )
    let entry = AttachmentRecoveryJournal.Entry(
        plan: .init(binding: journal.binding, item: secondID, request: req, upload: nil, removal: "0123456789abcdef0123"),
        bytes: Data()
    )
    try journal.write(entry, key: vaultKey)
    await session.recordPendingAttachmentItemForTesting(secondID)
    #expect(await session.attachmentWriteState(item: secondID) == .pending)
    #expect(await session.attachmentWriteState(item: hostID) == .unavailable)
    #if CLAVIGER_FIXTURE_BUILD
    session.fixtureSetHasAccessForTesting(false)
    #expect(await session.attachmentWriteState(item: secondID) == .discardOnly)
    #expect(await session.attachmentWriteState(item: hostID) == .unavailable)
    session.fixtureSetHasAccessForTesting(true)
    #endif
    try await session.discardAttachmentRecovery()
    #expect(await session.hasStandardUploadRecoveryForTesting(sshRecoveryKey))
    try journal.write(entry, key: vaultKey)
    _ = try await session.sync()
    #expect(await session.attachmentWriteState(item: secondID) == .pending)
    #expect(await session.attachmentWriteState(item: hostID) == .unavailable)

    let external = VaultSession(stateDirectory: dir.appendingPathComponent("external"))
    _ = try await external.openLocalVault(at: vaultURL, password: password)
    _ = try await external.changeItemLifecycle(secondID, action: .trash, password: password)
    _ = try await external.emptyTrash([secondID])
    try? await external.logOut()

    let syncedAfterExternalDelete = try await session.sync()
    #expect(!syncedAfterExternalDelete.items.contains(where: { $0.id == secondID }))
    #expect(await session.attachmentWriteState(item: hostID) == .discardOnly)
    try await session.discardAttachmentRecovery()
    #expect(!journal.retained)
    #expect(await session.attachmentWriteState(item: hostID) == .available)

    // 3. Verify rawCipherIDs extracts cipher IDs even when Restore permission is false / projection omits them.
    let rawJSON = """
    {
      "ciphers": [
        {"id": "\(hostID.uuidString.lowercased())", "deletedDate": "2026-01-01T00:00:00Z", "permissions": {"restore": false}},
        {"Id": "\(secondID.uuidString.lowercased())", "deletedDate": null}
      ]
    }
    """.data(using: .utf8)
    let parsedIDs = VaultSession.rawCipherIDs(in: rawJSON)
    #expect(parsedIDs.contains(hostID))
    #expect(parsedIDs.contains(secondID))
    try? await session.logOut()
}

private final class MockStandardUploadTransport: VaultTransport, @unchecked Sendable {
    var locationError: Error?
    var downloadResult: Result<Data, Error> = .success(Data())
    var removeStatus = 200
    var sendCalls = [VaultEndpoint.Operation]()

    func waitForVaultChange(token: String) async throws {}

    func performSend(
        _ operation: VaultEndpoint.Operation,
        token: String?,
        allowAttachmentWrite: Bool,
        allowItemCreate: Bool,
        allowItemEdit: Bool,
        allowWebsitePasskey: Bool
    ) async throws -> (Data, Int) {
        sendCalls.append(operation)
        if case .removeStandardAttachment = operation {
            return (Data(), removeStatus)
        }
        return (Data(), 200)
    }

    func attachmentLocation(item: UUID, expected: AttachmentRecord, token: String) async throws -> URL {
        if let locationError { throw locationError }
        return URL(string: "https://example.invalid/attachments/\(item.uuidString.lowercased())/\(expected.id)")!
    }

    func attachmentBytes(_ location: URL, size: Int) async throws -> Data {
        let data = try await downloadedAttachmentBytes(location, maxBytes: size)
        guard data.count == size else { throw PilotError.attachmentIntegrity }
        return data
    }

    func downloadedAttachmentBytes(_ location: URL, maxBytes: Int) async throws -> Data {
        try downloadResult.get()
    }
}

@Test func standardUploadRecoveryPreservesCommittedFileOnTransientErrorAndRequiresConfirmedCleanup() async throws {
    let dir = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
    try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
    defer { try? FileManager.default.removeItem(at: dir) }

    let vaultURL = dir.appendingPathComponent("std-recovery.clvg")
    let session = VaultSession(stateDirectory: dir.appendingPathComponent("state"))
    _ = try await session.createLocalVault(at: vaultURL, password: "correct-horse-battery-staple", kdf: LocalVaultKDF(type: 0, iterations: 5000))

    let itemID = UUID()
    let attachmentID = "0123456789abcdef0123"
    let sealedBytes = Data("sealed-ciphertext".utf8)
    let recoveryKey = "\(itemID.uuidString):/tmp/doc.txt"
    let pending = VaultSession.StandardUploadPending(
        itemID: itemID,
        attachmentID: attachmentID,
        contentDigest: String(repeating: "a", count: 64),
        expectedEncryptedSize: sealedBytes.count,
        expectedEncryptedDigest: AttachmentWriteEncoding.digest(sealedBytes),
        committedOnServer: false
    )
    let orphan = AttachmentRecord(
        id: attachmentID,
        fileName: "2.encname",
        size: String(sealedBytes.count),
        key: "2.enckey",
        url: nil
    )

    // 1. Metadata size mismatch, pre-download location error, attachmentIntegrity header rejection, OR transient network error
    // preserves attachment & recovery entry WITHOUT calling removeStandardAttachment.
    let transport = MockStandardUploadTransport()
    await session.setStandardUploadRecoveryForTesting(recoveryKey, pending: pending)

    let mismatchedSizeOrphan = AttachmentRecord(
        id: attachmentID,
        fileName: "2.encname",
        size: String(sealedBytes.count + 100),
        key: "2.enckey",
        url: nil
    )
    await #expect(throws: PilotError.attachmentIntegrity) {
        _ = try await session.resolveUnconfirmedStandardUpload(
            item: itemID, recoveryKey: recoveryKey, orphan: mismatchedSizeOrphan, pending: pending, token: "tok", transport: transport
        )
    }
    #expect(transport.sendCalls.isEmpty)
    #expect(await session.hasStandardUploadRecoveryForTesting(recoveryKey))

    transport.locationError = PilotError.attachmentIntegrity
    await #expect(throws: PilotError.attachmentIntegrity) {
        _ = try await session.resolveUnconfirmedStandardUpload(
            item: itemID, recoveryKey: recoveryKey, orphan: orphan, pending: pending, token: "tok", transport: transport
        )
    }
    #expect(transport.sendCalls.isEmpty)
    #expect(await session.hasStandardUploadRecoveryForTesting(recoveryKey))

    transport.locationError = nil
    transport.downloadResult = .failure(PilotError.attachmentIntegrity)
    await #expect(throws: PilotError.attachmentIntegrity) {
        _ = try await session.resolveUnconfirmedStandardUpload(
            item: itemID, recoveryKey: recoveryKey, orphan: orphan, pending: pending, token: "tok", transport: transport
        )
    }
    #expect(transport.sendCalls.isEmpty)
    #expect(await session.hasStandardUploadRecoveryForTesting(recoveryKey))

    transport.downloadResult = .failure(PilotError.network)
    await #expect(throws: PilotError.network) {
        _ = try await session.resolveUnconfirmedStandardUpload(
            item: itemID, recoveryKey: recoveryKey, orphan: orphan, pending: pending, token: "tok", transport: transport
        )
    }
    #expect(transport.sendCalls.isEmpty)
    #expect(await session.hasStandardUploadRecoveryForTesting(recoveryKey))

    // 2. Subsequent successful verification resolves .verifiedPresent with zero DELETE calls.
    transport.downloadResult = .success(sealedBytes)
    let present = try await session.resolveUnconfirmedStandardUpload(
        item: itemID, recoveryKey: recoveryKey, orphan: orphan, pending: pending, token: "tok", transport: transport
    )
    #expect(present == .verifiedPresent)
    #expect(transport.sendCalls.isEmpty)

    // 4. Short partial blob returned cleanly on HTTP 200 triggers orphan cleanup and clears recovery.
    transport.downloadResult = .success(Data("short".utf8))
    transport.removeStatus = 200
    let partialCleaned = try await session.resolveUnconfirmedStandardUpload(
        item: itemID, recoveryKey: recoveryKey, orphan: orphan, pending: pending, token: "tok", transport: transport
    )
    #expect(partialCleaned == .cleanedUp)
    #expect(transport.sendCalls.count == 1)
    #expect(!(await session.hasStandardUploadRecoveryForTesting(recoveryKey)))

    // 5. Confirmed 404 (.unavailable) attempts cleanup; HTTP 500 retains standardUploadRecovery (blocks duplicate upload!).
    await session.setStandardUploadRecoveryForTesting(recoveryKey, pending: pending)
    transport.downloadResult = .failure(PilotError.unavailable)
    transport.removeStatus = 500
    await #expect(throws: PilotError.network) {
        _ = try await session.resolveUnconfirmedStandardUpload(
            item: itemID, recoveryKey: recoveryKey, orphan: orphan, pending: pending, token: "tok", transport: transport
        )
    }
    #expect(transport.sendCalls.count == 2)
    #expect(await session.hasStandardUploadRecoveryForTesting(recoveryKey))

    // 6. Confirmed cleanup 200 clears standardUploadRecovery cleanly.
    transport.removeStatus = 200
    let cleaned = try await session.resolveUnconfirmedStandardUpload(
        item: itemID, recoveryKey: recoveryKey, orphan: orphan, pending: pending, token: "tok", transport: transport
    )
    #expect(cleaned == .cleanedUp)
    #expect(!(await session.hasStandardUploadRecoveryForTesting(recoveryKey)))
    try? await session.logOut()
}

@MainActor
@Test func attachmentWriteCipherIgnoresMalformedUnrelatedCiphersAndCapsSealMetadataSize() async throws {
    let dir = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
    try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
    defer { try? FileManager.default.removeItem(at: dir) }

    let vaultURL = dir.appendingPathComponent("cipher-isolation.clvg")
    let session = VaultSession(stateDirectory: dir.appendingPathComponent("state"))
    _ = try await session.createLocalVault(at: vaultURL, password: "correct-horse-battery-staple", kdf: LocalVaultKDF(type: 0, iterations: 5000))

    let largeNotes = String(repeating: "ssh-metadata-padding-", count: 600) // > 12 KB
    let created = try await session.createItem(name: "Large SSH", notes: largeNotes, details: nil)
    let targetID = try #require(created.items.first?.id)

    // Malformed attachment metadata on an UNRELATED cipher (numeric size, missing fileName) must not fail snapshot probe for targetID.
    let malformedSnapshotPayload = """
    {
      "ciphers": [
        {
          "id": "\(UUID().uuidString.lowercased())",
          "type": 1,
          "edit": true,
          "viewPassword": true,
          "organizationId": null,
          "deletedDate": null,
          "archivedDate": null,
          "partialData": null,
          "data": null,
          "attachments": [{"id": "0123456789abcdef0123", "size": 123}]
        },
        {
          "id": "\(targetID.uuidString.lowercased())",
          "type": 5,
          "edit": true,
          "viewPassword": true,
          "organizationId": null,
          "deletedDate": null,
          "archivedDate": null,
          "partialData": null,
          "data": null,
          "notes": "\(largeNotes)"
        }
      ]
    }
    """.data(using: .utf8)!
    let account = try #require(await session.currentAccountForTesting)
    let snap = Snapshot(
        account: account,
        settings: LocalVaultKDF(type: 0, iterations: 5000).passwordSettings,
        wrappedKey: "",
        payload: malformedSnapshotPayload
    )
    let isolatedCipher = try snap.attachmentWriteCipher(targetID)
    #expect(isolatedCipher.id == targetID)
    #expect(isolatedCipher.type == 5)

    // Large (> 12 KB) cipher JSON must seal cleanly because sealAttachmentWithDigest strips oversized non-policy fields.
    let largeFile = dir.appendingPathComponent("secret.txt")
    try Data("ssh-attachment-body".utf8).write(to: largeFile)
    let key = try #require(await session.currentKeyForTesting)
    let giantCipherData = try JSONSerialization.data(withJSONObject: [
        "id": targetID.uuidString.lowercased(),
        "type": 5,
        "edit": true,
        "viewPassword": true,
        "organizationId": NSNull(),
        "archivedDate": NSNull(),
        "deletedDate": NSNull(),
        "partialData": NSNull(),
        "data": NSNull(),
        "notes": largeNotes,
    ])
    #expect(giantCipherData.count > 8192)
    let (meta, sealed, _) = try key.sealAttachmentWithDigest(largeFile, cipher: giantCipherData)
    #expect(!meta.fileName.isEmpty)
    #expect(!sealed.isEmpty)

    // Browser Exact URI match (match: 3) produces urisToSave == nil (preserving Exact matching).
    let exact = MultiVaultWorkspace.normalizedLoginCreationURIs(
        [EditableURI(uri: "https://app.example.com/login", match: 3)],
        primaryWebsite: "https://app.example.com/login"
    )
    #expect(exact.urisToSave == nil)
    // MountedVaultStore detects alias URLs cleanly, rejects concurrent stale archive after external trash,
    // and unmountAllAndAwaitCleanup waits for full directory cleanup.
    let mountRoot = dir.appendingPathComponent("mounts")
    try FileManager.default.createDirectory(at: mountRoot, withIntermediateDirectories: true)
    let store = MountedVaultStore(mountDirectoryRoot: mountRoot)
    let mounted = try await store.mount(
        url: vaultURL,
        password: "correct-horse-battery-staple",
        keyfileURL: nil,
        primaryVaultURL: dir.appendingPathComponent("other.clvg"),
        isStillValid: { true }
    )
    #expect(store.containsURL(vaultURL))
    let mountedStorageDir = try #require(store.entry(for: mounted.descriptor.id)?.storageDir)
    let mountedSession = try #require(store.entry(for: mounted.descriptor.id)?.session)

    // Session trashes targetID on disk while mounted session still caches it active -> archive MUST fail closed with editConflict!
    _ = try await session.changeItemLifecycle(targetID, action: .trash, password: "correct-horse-battery-staple")
    await #expect(throws: PilotError.editConflict) {
        _ = try await mountedSession.changeItemLifecycle(targetID, action: .archive, password: "correct-horse-battery-staple")
    }
    _ = try await session.sync()
    let afterRejectedArchive = try await session.presentation()
    #expect(afterRejectedArchive.inactive.contains(where: { $0.id == targetID && $0.state == .trash }))

    await store.unmountAllAndAwaitCleanup()
    #expect(!FileManager.default.fileExists(atPath: mountedStorageDir.path))
    try? await session.logOut()
}

@Test func allLifecycleScopedSearchTotalLimitPreventsInactiveMatchesHidingActiveHits() throws {
    // Reproduce Codex P1-7: two same-named vaults each containing 125 archived exact "alpha" hits
    // and 125 active "xxalphayy" hits; active hits must NOT be truncated when querying is:all.
    let vaultA = UUID()
    let vaultB = UUID()
    var activeSummaries = [ItemSummary]()
    var archivedEntries = [WorkspaceInactiveItem]()

    for i in 0..<125 {
        let activeID = UUID()
        activeSummaries.append(ItemSummary(
            id: activeID, name: "xxalphayy \(i)", kind: .login, favorite: false,
            folderID: nil, reprompt: false, collectionIDs: [], tags: [],
            vaultID: vaultA, vaultName: "Shared"
        ))
        archivedEntries.append(WorkspaceInactiveItem(
            vaultID: vaultA,
            vaultName: "Shared",
            item: InactiveVaultItem(id: UUID(), name: "alpha", kind: .login, reprompt: false, state: .archived)
        ))
        archivedEntries.append(WorkspaceInactiveItem(
            vaultID: vaultB,
            vaultName: "Shared",
            item: InactiveVaultItem(id: UUID(), name: "alpha", kind: .login, reprompt: false, state: .archived)
        ))
    }

    let rawItems = MultiVaultWorkspace.searchRawItems(summaries: activeSummaries, inactive: archivedEntries)
    let engine = OmniSearchEngine()
    #expect(engine.rebuild(items: rawItems))

    // With active-only limit (200), the 250 archived exact "alpha" hits starve ALL active matches!
    let truncated = engine.search(OmniSearchRequest(
        query: "is:all alpha",
        context: OmniSearchContext(),
        scope: OmniSearchScope(lifecycle: nil, folder: nil, vault: "Shared", kind: nil, favoritesOnly: false),
        limit: 200
    ))
    let activeRefs = Set(activeSummaries.map(\.workspaceKey))
    let truncatedActiveHits = truncated.hits.compactMap(\.workspaceRef).filter { activeRefs.contains($0) }
    #expect(truncatedActiveHits.isEmpty)

    // With total record limit (active + inactive = 375), EVERY active substring match survives!
    let full = engine.search(OmniSearchRequest(
        query: "is:all alpha",
        context: OmniSearchContext(),
        scope: OmniSearchScope(lifecycle: nil, folder: nil, vault: "Shared", kind: nil, favoritesOnly: false),
        limit: max(rawItems.count, 200)
    ))
    let fullActiveHits = full.hits.compactMap(\.workspaceRef).filter { activeRefs.contains($0) }
    #expect(fullActiveHits.count == 125)
}

@MainActor
@Test func mobileCreateExecutorPreservesUnsubmittedDraftOnUncertainHistoryOrThrownSubmission() async throws {
    // 1. Pre-existing .uncertain / .historyUnavailable that was NOT submitted for THIS draft must preserve draft (.reconciledOtherDraft), even when TOTP is empty!
    for creation in [ItemCreation.uncertain, .historyUnavailable] {
        let client = MockMobileCreateClient()
        client.nextCreateOutcome = creation
        client.reconciledOtherDraft = false
        client.submittedCurrentDraftOverride = false
        let outcome = await MobileCreateExecutor.execute(
            client: client, name: "Draft B", notes: "body", details: nil, totp: nil,
            existingCreatedID: nil, needsSyncRefresh: false, existingItemIDs: [],
            isStillValid: { true }, onPresentation: { _ in },
            onLock: {}, onError: { _ in },
            unconfirmedMessage: "unconfirmed", saveFailedMessage: "failed"
        )
        #expect(outcome == .reconciledOtherDraft)
    }

    // 2. When submitNewItem throws while presentation shows .saved / .uncertain / .historyUnavailable,
    // empty-TOTP drafts must NEVER be treated as .completed and discarded.
    for creation in [ItemCreation.saved(UUID()), .uncertain, .historyUnavailable] {
        let client = MockMobileCreateClient()
        client.nextCreateOutcome = creation
        client.submitError = PilotError.duplicateCreate
        let outcome = await MobileCreateExecutor.execute(
            client: client, name: "Draft C", notes: "body", details: nil, totp: nil,
            existingCreatedID: nil, needsSyncRefresh: false, existingItemIDs: [],
            isStillValid: { true }, onPresentation: { _ in },
            onLock: {}, onError: { _ in },
            unconfirmedMessage: "unconfirmed", saveFailedMessage: "failed"
        )
        #expect(outcome == .reconciledOtherDraft)
    }

    // 3. VaultSession.draftConfirmationOutcome marks pre-existing .uncertain / .historyUnavailable with submittedCurrentDraft == false as reconciledOtherDraft.
    let dir = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
    try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
    defer { try? FileManager.default.removeItem(at: dir) }
    let session = VaultSession(stateDirectory: dir.appendingPathComponent("state"))
    _ = try await session.createLocalVault(
        at: dir.appendingPathComponent("confirm.clvg"),
        password: "correct-horse-battery-staple",
        kdf: LocalVaultKDF(type: 0, iterations: 5000)
    )
    let basePres = try await session.presentation()
    for state in [ItemCreation.uncertain, .historyUnavailable] {
        var pres = basePres
        pres.itemCreation = state
        let notCurrent = try await session.draftConfirmationOutcomeForTesting(
            for: pres, name: "Draft B", notes: "", details: nil, submittedCurrentDraft: false
        )
        #expect(notCurrent.reconciledOtherDraft)
        #expect(!notCurrent.submittedCurrentDraft)

        let wasCurrent = try await session.draftConfirmationOutcomeForTesting(
            for: pres, name: "Draft B", notes: "", details: nil, submittedCurrentDraft: true
        )
        #expect(!wasCurrent.reconciledOtherDraft)
        #expect(wasCurrent.submittedCurrentDraft)
    }
    try? await session.logOut()
}

@Test func changeAttachmentRejectsStandardRecoveryUploadWhileConditionalJournalRetained() async throws {
    let dir = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
    try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
    defer { try? FileManager.default.removeItem(at: dir) }

    let vaultURL = dir.appendingPathComponent("journal-vs-std.clvg")
    let stateDir = dir.appendingPathComponent("state")
    let session = VaultSession(stateDirectory: stateDir)
    _ = try await session.createLocalVault(
        at: vaultURL,
        password: "correct-horse-battery-staple",
        kdf: LocalVaultKDF(type: 0, iterations: 5000)
    )
    let created = try await session.createItem(name: "Host Item", notes: "", details: nil)
    let itemID = try #require(created.items.first?.id)
    let uploadURL = dir.appendingPathComponent("file.txt")
    try Data("payload".utf8).write(to: uploadURL)

    let account = try #require(await session.currentAccountForTesting)
    let key = try #require(await session.currentKeyForTesting)
    let journal = AttachmentRecoveryJournal(directory: stateDir, account: account)
    let req = AttachmentMutationRequest(
        revision: String(repeating: "a", count: 64),
        encryptedByKeyId: nil,
        operation: UUID().uuidString.lowercased()
    )
    let otherItemID = UUID()
    try journal.write(
        .init(plan: .init(binding: journal.binding, item: otherItemID, request: req, upload: nil, removal: "0123"), bytes: Data()),
        key: key
    )
    let recoveryKey = "\(itemID.uuidString):\(uploadURL.standardizedFileURL.path)"
    await session.setStandardUploadRecoveryForTesting(recoveryKey, pending: .init(
        itemID: itemID,
        attachmentID: "fedcba9876543210fedc",
        contentDigest: String(repeating: "b", count: 64),
        expectedEncryptedSize: 128,
        expectedEncryptedDigest: String(repeating: "c", count: 64),
        committedOnServer: false
    ))

    #if CLAVIGER_FIXTURE_BUILD
    session.fixtureSetAttachmentConfigProbe { true }
    defer { session.fixtureSetAttachmentConfigProbe(nil) }
    #endif

    await #expect(throws: PilotError.attachmentPending) {
        _ = try await session.changeAttachment(item: itemID, change: .upload(uploadURL), passwordProof: "")
    }
    #expect(await session.hasStandardUploadRecoveryForTesting(recoveryKey))
    #expect(journal.retained)

    // Discarding a conditional journal on the SAME item must NOT remove standardUploadRecovery for another file on that item.
    try journal.write(
        .init(plan: .init(binding: journal.binding, item: itemID, request: req, upload: nil, removal: "0123"), bytes: Data()),
        key: key
    )
    try await session.discardAttachmentRecovery()
    #expect(!journal.retained)
    #expect(await session.hasStandardUploadRecoveryForTesting(recoveryKey))
    try? await session.logOut()
}

@MainActor
@Test func mountedVaultStoreRefreshesPresentationOnLifecycleConflictAndCancelsInFlightMountOnTermination() async throws {
    let dir = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
    try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
    defer { try? FileManager.default.removeItem(at: dir) }

    let password = "correct-horse-battery-staple"
    let vaultURL = dir.appendingPathComponent("mounted-lifecycle.clvg")
    let external = VaultSession(stateDirectory: dir.appendingPathComponent("ext"))
    _ = try await external.createLocalVault(at: vaultURL, password: password, kdf: LocalVaultKDF(type: 0, iterations: 5000))
    let created = try await external.createItem(name: "Mounted Item", notes: "", details: nil)
    let itemID = try #require(created.items.first?.id)

    let primary = VaultSession(stateDirectory: dir.appendingPathComponent("primary"))
    _ = try await primary.createLocalVault(at: dir.appendingPathComponent("primary.clvg"), password: password, kdf: LocalVaultKDF(type: 0, iterations: 5000))

    let mountRoot = dir.appendingPathComponent("mounts")
    try FileManager.default.createDirectory(at: mountRoot, withIntermediateDirectories: true)
    let store = MountedVaultStore(mountDirectoryRoot: mountRoot)
    let mounted = try await store.mount(
        url: vaultURL,
        password: password,
        keyfileURL: nil,
        primaryVaultURL: dir.appendingPathComponent("primary.clvg"),
        isStillValid: { true }
    )
    #expect(store.descriptors.first?.itemCount == 1)

    // External session trashes itemID; mounted store's stale archive throws editConflict AND updates descriptor/inactive cache!
    _ = try await external.changeItemLifecycle(itemID, action: .trash, password: password)
    await #expect(throws: PilotError.editConflict) {
        _ = try await store.changeItemLifecycle(
            itemID: itemID,
            vaultID: mounted.descriptor.id,
            action: .archive,
            password: password,
            primary: primary
        )
    }
    #expect(store.descriptors.first?.itemCount == 0)
    let inactive = store.mergedInactiveItems(primaryName: "Primary", primaryItems: [], scope: .allVaults)
    #expect(inactive.contains(where: { $0.vaultID == mounted.descriptor.id && $0.item.id == itemID && $0.item.state == .trash }))

    // External session permanently deletes itemID; stale lifecycle call throws editConflict and removes item from cache!
    _ = try await external.emptyTrash([itemID])
    await #expect(throws: PilotError.editConflict) {
        _ = try await store.changeItemLifecycle(
            itemID: itemID,
            vaultID: mounted.descriptor.id,
            action: .restore,
            password: password,
            primary: primary
        )
    }
    #expect(store.descriptors.first?.itemCount == 0)
    let afterExternalDelete = store.mergedInactiveItems(primaryName: "Primary", primaryItems: [], scope: .allVaults)
    #expect(!afterExternalDelete.contains(where: { $0.vaultID == mounted.descriptor.id && $0.item.id == itemID }))

    // Overlapping in-flight mount during unmountAllAndAwaitCleanup() is cancelled and rolled back cleanly (deterministic barrier).
    let secondURL = dir.appendingPathComponent("second.clvg")
    let secondCreator = VaultSession(stateDirectory: dir.appendingPathComponent("sec-init"))
    _ = try await secondCreator.createLocalVault(at: secondURL, password: password, kdf: LocalVaultKDF(type: 0, iterations: 5000))
    try? await secondCreator.logOut()

    let barrier = MountBarrier()
    store.onMountStageForTesting = { stage in
        guard stage == .beforeOpenVault else { return }
        await barrier.signalEnteredAndWait()
    }
    let inFlightMountTask = Task {
        try await store.mount(
            url: secondURL,
            password: password,
            keyfileURL: nil,
            primaryVaultURL: dir.appendingPathComponent("primary.clvg"),
            isStillValid: { true }
        )
    }
    await barrier.waitUntilEntered()
    let cleanupTask = Task {
        await store.unmountAllAndAwaitCleanup()
    }
    await barrier.release()
    await cleanupTask.value
    let mountResult = await Result { try await inFlightMountTask.value }
    if case .success = mountResult {
        Issue.record("In-flight mount must fail/cancel when unmountAllAndAwaitCleanup runs")
    }
    store.onMountStageForTesting = nil
    let remainingMounts = ((try? FileManager.default.contentsOfDirectory(atPath: mountRoot.path)) ?? [])
        .filter { $0.hasPrefix("claviger-mount-") }
    #expect(remainingMounts.isEmpty)
    #expect(store.descriptors.isEmpty)
    #expect(!store.containsURL(secondURL))

    try? await external.logOut()
    try? await primary.logOut()
}

@Test func createdItemEditPlannerDetectsBytewisePasswordChangesBetweenCanonicalEquivalents() throws {
    let nfc = "caf\u{00E9}" // UTF-8: [0x63, 0x61, 0x66, 0xC3, 0xA9]
    let nfd = "cafe\u{0301}" // UTF-8: [0x63, 0x61, 0x66, 0x65, 0xCC, 0x81]
    #expect(nfc == nfd) // Standard String equality treats canonical forms equal!
    #expect(CreatedItemEditPlanner.bytesDiffer(nfc, nfd))

    let baseline = CreatedItemFormState(kind: .login, name: "Login", username: "alice", password: nfc)
    let modified = CreatedItemFormState(kind: .login, name: "Login", username: "alice", password: nfd)
    #expect(baseline != modified)

    let edits = CreatedItemEditPlanner.buildBaselineDeltaEdits(
        from: baseline,
        to: modified,
        includePendingCreationExtras: false
    )
    #expect(edits.count == 1)
    guard case .password(let updatedPassword) = edits[0] else {
        Issue.record("Expected bytewise .password edit when canonical UTF-8 bytes change")
        return
    }
    #expect(!CreatedItemEditPlanner.bytesDiffer(updatedPassword, nfd))
}

private final class MockDesktopCompletionClient: DesktopVaultCompletionClient, @unchecked Sendable {
    let itemID: UUID
    var syncCalls = 0
    var savedChanges = [[ItemEdit]]()
    var attachmentCalls = [(item: UUID, change: AttachmentChange)]()
    var journaledURL: URL?
    var presentAttachments = Set<URL>()

    init(itemID: UUID) {
        self.itemID = itemID
    }

    private func presentation() -> VaultPresentation {
        VaultPresentation(
            items: [ItemSummary(id: itemID, name: "Desktop Partial", kind: .login, favorite: true, folderID: nil, reprompt: false, collectionIDs: [], tags: [])],
            folders: [],
            collections: [],
            inactive: [],
            unavailable: 0,
            lastSync: .now,
            stale: false,
            itemCreation: .available
        )
    }

    func sync() async throws -> VaultPresentation {
        syncCalls += 1
        return presentation()
    }

    func prepareItemEdit(item: UUID, passwordProof: String?) async throws -> ItemEditDraft {
        ItemEditDraft(
            id: UUID(), kind: .login, name: "Desktop Partial", notes: nil, username: "alice", password: "caf\u{00E9}",
            totp: nil, uris: [], cardFields: [:], identityFields: [:], sshFields: [:], customFields: [],
            reprompt: false, metadata: nil, passwordChangeNeedsProof: nil
        )
    }

    func saveItemEdits(_ ticket: UUID, changes: [ItemEdit], passwordProof: String?) async throws -> VaultPresentation {
        savedChanges.append(changes)
        return presentation()
    }

    func cancelItemEdit(_ ticket: UUID) async {}

    func attachmentWriteState(item: UUID) async -> AttachmentWriteState {
        journaledURL != nil ? .pending : .available
    }

    func changeAttachment(item: UUID, change: AttachmentChange, passwordProof: String) async throws -> (vault: VaultPresentation, attachmentID: String, removed: Bool) {
        attachmentCalls.append((item, change))
        switch change {
        case .retry:
            guard let url = journaledURL else { throw PilotError.unavailable }
            journaledURL = nil
            presentAttachments.insert(url)
            return (presentation(), "att-retry", false)
        case .upload(let url):
            presentAttachments.insert(url)
            return (presentation(), "att-\(url.lastPathComponent)", false)
        case .remove(let aid):
            return (presentation(), aid, true)
        }
    }
}

@MainActor
@Test func desktopCreateCompletionExecutorResumesPartialCreateAfterFieldChangesWithoutDuplicateUploads() async throws {
    let dir = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
    try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
    defer { try? FileManager.default.removeItem(at: dir) }

    // Attachment 1 already succeeded on the prior attempt (omitted from remainingAttachments),
    // Attachment 2 hit a recoverable journaled failure, and user changed fields + staged Attachment 3 before retry.
    let att2 = dir.appendingPathComponent("second.txt")
    let att3 = dir.appendingPathComponent("third.txt")
    try Data("two".utf8).write(to: att2)
    try Data("three".utf8).write(to: att3)

    let itemID = UUID()
    let client = MockDesktopCompletionClient(itemID: itemID)
    client.journaledURL = att2

    let baseline = CreatedItemFormState(
        kind: .login,
        name: "Desktop Partial",
        username: "alice",
        password: "caf\u{00E9}",
        favorite: false
    )
    let modified = CreatedItemFormState(
        kind: .login,
        name: "Desktop Partial",
        username: "alice",
        password: "cafe\u{0301}", // canonical-equivalent NFC->NFD change
        totp: "JBSWY3DPEHPK3PXP",
        favorite: true
    )

    var presented = [VaultPresentation]()
    let outcome = await DesktopCreateCompletionExecutor.execute(
        id: itemID,
        currentForm: modified,
        baseline: baseline,
        needsSecondaryEdits: true,
        needsSyncRefresh: false,
        pendingAttachments: [att2, att3],
        journaledAttachmentURL: att2,
        passwordProof: "",
        client: client,
        isStillValid: { true },
        onPresentation: { presented.append($0) },
        onPendingAttachmentConflict: { Issue.record("Unexpected pending attachment conflict") },
        onSecondaryError: { err in
            Issue.record("Unexpected secondary error: \(err)")
            return false
        },
        onAttachmentError: { url, err in
            Issue.record("Unexpected attachment error on \(url.lastPathComponent): \(err)")
            return false
        }
    )

    #expect(outcome == .completed(itemID))
    #expect(client.attachmentCalls.count == 2)
    if client.attachmentCalls.count == 2 {
        if case .retry = client.attachmentCalls[0].change {} else {
            Issue.record("Expected first attachment call to retry journaled second.txt")
        }
        if case .upload(let uploadedURL) = client.attachmentCalls[1].change {
            #expect(uploadedURL == att3)
        } else {
            Issue.record("Expected second attachment call to upload third.txt")
        }
    }
    #expect(client.savedChanges.count == 1)
    let edits = try #require(client.savedChanges.first)
    #expect(edits.contains(where: {
        if case .password(let value) = $0 { return !CreatedItemEditPlanner.bytesDiffer(value, "cafe\u{0301}") }
        return false
    }))
    #expect(edits.contains(where: {
        if case .totp(let value) = $0 { return value == "JBSWY3DPEHPK3PXP" }
        return false
    }))
    #expect(edits.contains(where: {
        if case .favorite(true) = $0 { return true }
        return false
    }))
    #expect(client.presentAttachments == [att2, att3])
}

@Test func localVaultCreationRetainsCommittedIDAcrossSyncFailureAndConfirmsWithoutDuplication() async throws {
    let dir = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
    try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
    defer { try? FileManager.default.removeItem(at: dir) }

    let password = "correct-horse-battery-staple"
    let session = VaultSession(stateDirectory: dir.appendingPathComponent("state"))
    _ = try await session.createLocalVault(
        at: dir.appendingPathComponent("local-retry.clvg"),
        password: password,
        kdf: LocalVaultKDF(type: 0, iterations: 5000)
    )

    await session.setLocalCreatePostSyncFailureOnceForTesting()
    let initial = try await session.submitNewItem(
        name: "Local Retry Item",
        notes: "note",
        details: .login(NewLogin(username: "u", password: "secret-password-123", website: "https://example.com"))
    )
    #expect(initial.presentation.itemCreation == .uncertain)
    #expect(initial.confirmedDraftID == nil)
    #expect(initial.submittedCurrentDraft)

    // Mismatched draft must NOT match the committed local item on sync recovery.
    let mismatched = try await session.submitNewItem(
        name: "Different Local Item",
        notes: "other",
        details: nil
    )
    #expect(mismatched.reconciledOtherDraft)
    #expect(mismatched.confirmedDraftID == nil)
    guard case .saved(let originalID) = mismatched.presentation.itemCreation else {
        Issue.record("Expected local sync to reconcile .saved(id), got \(mismatched.presentation.itemCreation)")
        return
    }
    #expect(try await session.confirmSavedDraft(
        name: "Local Retry Item",
        notes: "note",
        details: .login(NewLogin(username: "u", password: "secret-password-123", website: "https://example.com"))
    ) == originalID)

    _ = try await session.acknowledgeCreate(closeUnconfirmed: false)
    let afterAck = try await session.presentation()
    #expect(afterAck.itemCreation == .available)
    #expect(afterAck.items.filter { $0.name == "Local Retry Item" }.count == 1)
    #expect(!afterAck.items.contains(where: { $0.name == "Different Local Item" }))
    try? await session.logOut()
}

private final class MockCommittedStandardUploadTransport: VaultTransport, @unchecked Sendable {
    let itemID: UUID
    let attachmentID: String
    let baseSyncPayload: Data
    var initCalls = 0
    var uploadCalls = 0
    var syncMode: SyncMode = .fail500
    var liveCipherHasAttachment = true
    var lastUploadedEncryptedSize = 0
    var lastUploadedFileName = "2.encname"
    var lastUploadedKey = "2.enckey"

    enum SyncMode {
        case fail500
        case snapshotWithoutAttachment
        case snapshotWithAttachment
    }

    init(itemID: UUID, baseSyncPayload: Data, attachmentID: String = "0123456789abcdef0123") {
        self.itemID = itemID
        self.baseSyncPayload = baseSyncPayload
        self.attachmentID = attachmentID
    }

    private func cipherDict(includeAttachment: Bool) throws -> [String: Any] {
        let rawObj = try JSONSerialization.jsonObject(with: baseSyncPayload) as? [String: Any]
        let ciphers = rawObj?["ciphers"] as? [[String: Any]] ?? []
        var cipher = ciphers.first { ($0["id"] as? String)?.lowercased() == itemID.uuidString.lowercased() } ?? [
            "id": itemID.uuidString.lowercased(),
            "type": 1,
            "edit": true,
            "viewPassword": true,
            "organizationId": NSNull(),
            "deletedDate": NSNull(),
            "archivedDate": NSNull(),
            "revisionDate": "2026-01-01T00:00:00Z",
        ]
        if includeAttachment {
            cipher["attachments"] = [[
                "id": attachmentID,
                "fileName": lastUploadedFileName,
                "size": String(lastUploadedEncryptedSize),
                "sizeName": "\(lastUploadedEncryptedSize) B",
                "key": lastUploadedKey,
                "url": NSNull(),
            ]]
        } else {
            cipher.removeValue(forKey: "attachments")
        }
        return cipher
    }

    func performSend(
        _ operation: VaultEndpoint.Operation,
        token: String?,
        allowAttachmentWrite: Bool,
        allowItemCreate: Bool,
        allowItemEdit: Bool,
        allowWebsitePasskey: Bool
    ) async throws -> (Data, Int) {
        switch operation {
        case .attachmentWriteConfig:
            return (Data(), 404)
        case .getStandardCipher:
            let dict = try cipherDict(includeAttachment: liveCipherHasAttachment)
            return (try JSONSerialization.data(withJSONObject: dict), 200)
        case .initStandardAttachment(_, let payload):
            initCalls += 1
            lastUploadedEncryptedSize = payload.fileSize
            lastUploadedFileName = payload.fileName
            lastUploadedKey = payload.key
            return (Data("{\"attachmentId\":\"\(attachmentID)\"}".utf8), 200)
        case .uploadStandardAttachmentData:
            uploadCalls += 1
            return (Data(), 200)
        case .sync:
            switch syncMode {
            case .fail500:
                throw PilotError.network
            case .snapshotWithoutAttachment:
                return (baseSyncPayload, 200)
            case .snapshotWithAttachment:
                var obj = (try JSONSerialization.jsonObject(with: baseSyncPayload) as? [String: Any]) ?? [:]
                let updatedCipher = try cipherDict(includeAttachment: true)
                obj["ciphers"] = [updatedCipher]
                return (try JSONSerialization.data(withJSONObject: obj), 200)
            }
        default:
            return (Data(), 404)
        }
    }

    func attachmentLocation(item: UUID, expected: AttachmentRecord, token: String) async throws -> URL {
        throw PilotError.unavailable
    }

    func attachmentBytes(_ location: URL, size: Int) async throws -> Data {
        throw PilotError.unavailable
    }
}

@Test func standardAttachmentCommittedOnServerSurvivesAutoLockAndHandlesSnapshotMismatch() async throws {
    let dir = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
    try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
    defer { try? FileManager.default.removeItem(at: dir) }

    let password = "correct-horse-battery-staple"
    let vaultURL = dir.appendingPathComponent("std-committed.clvg")
    let session = VaultSession(stateDirectory: dir.appendingPathComponent("state"))
    _ = try await session.createLocalVault(at: vaultURL, password: password, kdf: LocalVaultKDF(type: 0, iterations: 5000))
    let created = try await session.createItem(name: "Attachment Item", notes: "", details: nil)
    let itemID = try #require(created.items.first?.id)
    let uploadURL = dir.appendingPathComponent("doc.txt")
    try Data("attachment-secret-contents".utf8).write(to: uploadURL)

    let basePayload = try #require(await session.currentSnapshotPayloadForTest())
    let transport = MockCommittedStandardUploadTransport(itemID: itemID, baseSyncPayload: basePayload)
    await session.setTestTransportOverride(transport)

    // 1. Multipart upload commits on server (200), then immediate sync() fails (500 -> .network).
    await #expect(throws: PilotError.network) {
        _ = try await session.changeAttachment(item: itemID, change: .upload(uploadURL), passwordProof: "")
    }
    let recoveryKey = "\(itemID.uuidString):\(uploadURL.standardizedFileURL.path)"
    #expect(await session.hasStandardUploadRecoveryForTesting(recoveryKey))
    #expect(transport.uploadCalls == 1)

    // 2. Auto-lock followed by unlock of the SAME vault preserves standardUploadRecovery cleanly.
    await session.lock()
    #expect(await session.hasStandardUploadRecoveryForTesting(recoveryKey))
    _ = try await session.openLocalVault(at: vaultURL, password: password)
    #expect(await session.hasStandardUploadRecoveryForTesting(recoveryKey))

    // 3. Retry while sync() returns stale snapshot omitting attachment AND liveCipher still contains attachmentID:
    // MUST throw .editConflict, retain standardUploadRecovery, and make ZERO duplicate upload!
    transport.syncMode = .snapshotWithoutAttachment
    transport.liveCipherHasAttachment = true
    await #expect(throws: PilotError.editConflict) {
        _ = try await session.changeAttachment(item: itemID, change: .upload(uploadURL), passwordProof: "")
    }
    #expect(transport.uploadCalls == 1)
    #expect(await session.hasStandardUploadRecoveryForTesting(recoveryKey))

    // 4. Retry when sync() returns confirmed attachment: succeeds cleanly, clears standardUploadRecovery, ZERO extra upload!
    transport.syncMode = .snapshotWithAttachment
    let confirmed = try await session.changeAttachment(item: itemID, change: .upload(uploadURL), passwordProof: "")
    #expect(confirmed.attachmentID == transport.attachmentID)
    #expect(!confirmed.removed)
    #expect(transport.uploadCalls == 1)
    #expect(!(await session.hasStandardUploadRecoveryForTesting(recoveryKey)))
    try? await session.logOut()
}

private final class ProxyFailSecondAttachmentTransport: VaultTransport, @unchecked Sendable {
    let upstream: any VaultTransport
    var createItemCalls = 0
    var uploadAttachmentDataCalls = 0
    var failUploadCallNumber = 2

    init(upstream: any VaultTransport) {
        self.upstream = upstream
    }

    func performSend(
        _ operation: VaultEndpoint.Operation,
        token: String?,
        allowAttachmentWrite: Bool,
        allowItemCreate: Bool,
        allowItemEdit: Bool,
        allowWebsitePasskey: Bool
    ) async throws -> (Data, Int) {
        switch operation {
        case .createItem:
            createItemCalls += 1
        case .uploadStandardAttachmentData:
            uploadAttachmentDataCalls += 1
            if uploadAttachmentDataCalls == failUploadCallNumber {
                return (Data(), 500)
            }
        default:
            break
        }
        return try await upstream.performSend(
            operation,
            token: token,
            allowAttachmentWrite: allowAttachmentWrite,
            allowItemCreate: allowItemCreate,
            allowItemEdit: allowItemEdit,
            allowWebsitePasskey: allowWebsitePasskey
        )
    }

    func attachmentLocation(item: UUID, expected: AttachmentRecord, token: String) async throws -> URL {
        try await upstream.attachmentLocation(item: item, expected: expected, token: token)
    }

    func attachmentBytes(_ location: URL, size: Int) async throws -> Data {
        try await upstream.attachmentBytes(location, size: size)
    }
}

@MainActor
@Test func desktopPartialCreateEndToEndAgainstRealVaultSessionAndKindMismatchFailClosed() async throws {
    let dir = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
    try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
    defer { try? FileManager.default.removeItem(at: dir) }

    let password = "correct-horse-battery-staple"
    let vaultURL = dir.appendingPathComponent("e2e-partial.clvg")
    let session = VaultSession(stateDirectory: dir.appendingPathComponent("state"))
    _ = try await session.createLocalVault(at: vaultURL, password: password, kdf: LocalVaultKDF(type: 0, iterations: 5000))

    let att1 = dir.appendingPathComponent("first.txt")
    let att2 = dir.appendingPathComponent("second.txt")
    let att3 = dir.appendingPathComponent("third.txt")
    try Data("attachment-one".utf8).write(to: att1)
    try Data("attachment-two".utf8).write(to: att2)
    try Data("attachment-three".utf8).write(to: att3)

    let upstream = try #require(await session.currentLocalTransportForTesting)
    let proxy = ProxyFailSecondAttachmentTransport(upstream: upstream)
    await session.setTestTransportOverride(proxy)

    // Attempt 1: Create Login once + run DesktopCreateCompletionExecutor with [att1, att2, att3].
    // att1 commits to disk; att2 fails ambiguously on upload #2, returning .partialFailure([att2, att3]).
    let initialLogin = NewLogin(username: "alice", password: "caf\u{00E9}", website: "https://example.com")
    let sub1 = try await session.submitNewItem(
        name: "E2E Partial Item",
        notes: "initial notes",
        details: .login(initialLogin),
        additionalDraftFields: ["attachment", att1.path, "attachment", att2.path, "attachment", att3.path]
    )
    let itemID = try #require(sub1.confirmedDraftID)
    #expect(proxy.createItemCalls == 1)

    let initialForm = CreatedItemFormState(
        kind: .login,
        name: "E2E Partial Item",
        notes: "initial notes",
        username: "alice",
        password: "caf\u{00E9}",
        uris: [EditableURI(uri: "https://example.com", match: nil)],
        favorite: false
    )
    var sawAttempt1AttachmentError = false
    let firstCompletion = await DesktopCreateCompletionExecutor.execute(
        id: itemID,
        currentForm: initialForm,
        baseline: initialForm,
        needsSecondaryEdits: false,
        needsSyncRefresh: false,
        pendingAttachments: [att1, att2, att3],
        journaledAttachmentURL: nil,
        passwordProof: "",
        client: session,
        isStillValid: { true },
        onPresentation: { _ in },
        onPendingAttachmentConflict: { Issue.record("Unexpected pending conflict on attempt 1") },
        onSecondaryError: { err in
            Issue.record("Unexpected secondary error: \(err)")
            return false
        },
        onAttachmentError: { url, _ in
            #expect(url == att2)
            sawAttempt1AttachmentError = true
            return false
        }
    )
    #expect(sawAttempt1AttachmentError)
    #expect(proxy.uploadAttachmentDataCalls == 2)
    guard case .partialFailure(
        let partialID,
        let remainingAfterAttempt1,
        let journalAfterAttempt1,
        _,
        let needsSecondaryAfterAttempt1,
        let needsSyncAfterAttempt1,
        let returnedBaseline
    ) = firstCompletion else {
        Issue.record("Expected .partialFailure after att2 upload error, got \(firstCompletion)")
        return
    }
    #expect(partialID == itemID)
    #expect(remainingAfterAttempt1 == [att2, att3])

    // Verify P0 guard: mismatched item kind fails closed without wiping/no-oping edits or uploading.
    let mismatchedForm = CreatedItemFormState(kind: .note, name: "Switched Note", notes: "new note")
    let mismatchResult = await DesktopCreateCompletionExecutor.execute(
        id: partialID,
        currentForm: mismatchedForm,
        baseline: returnedBaseline,
        needsSecondaryEdits: needsSecondaryAfterAttempt1,
        needsSyncRefresh: needsSyncAfterAttempt1,
        pendingAttachments: remainingAfterAttempt1,
        journaledAttachmentURL: journalAfterAttempt1,
        passwordProof: "",
        client: session,
        isStillValid: { true },
        onPresentation: { _ in },
        onPendingAttachmentConflict: {},
        onSecondaryError: { _ in false },
        onAttachmentError: { _, _ in false }
    )
    #expect(mismatchResult == .failed)

    // Attempt 2: User modifies password (NFC->NFD same scalar text), adds TOTP, toggles favorite, and retries.
    let editedForm = CreatedItemFormState(
        kind: .login,
        name: "E2E Partial Item",
        notes: "initial notes",
        username: "alice",
        password: "cafe\u{0301}",
        totp: "JBSWY3DPEHPK3PXP",
        uris: [EditableURI(uri: "https://example.com", match: nil)],
        favorite: true
    )
    let secondCompletion = await DesktopCreateCompletionExecutor.execute(
        id: partialID,
        currentForm: editedForm,
        baseline: returnedBaseline,
        needsSecondaryEdits: needsSecondaryAfterAttempt1,
        needsSyncRefresh: needsSyncAfterAttempt1,
        pendingAttachments: remainingAfterAttempt1,
        journaledAttachmentURL: journalAfterAttempt1,
        passwordProof: "",
        client: session,
        isStillValid: { true },
        onPresentation: { _ in },
        onPendingAttachmentConflict: { Issue.record("Unexpected pending conflict on retry") },
        onSecondaryError: { err in
            Issue.record("Unexpected secondary error on retry: \(err)")
            return false
        },
        onAttachmentError: { url, err in
            Issue.record("Unexpected attachment error on retry \(url.lastPathComponent): \(err)")
            return false
        }
    )
    #expect(secondCompletion == .completed(itemID))
    #expect(proxy.createItemCalls == 1) // Never duplicated item creation!
    #expect(proxy.uploadAttachmentDataCalls == 4) // 1 (att1) + 1 (failed att2) + 1 (retried att2) + 1 (att3)

    let pres = try await session.presentation()
    #expect(pres.items.filter { $0.id == itemID }.count == 1)
    #expect(pres.items.count == 1)
    let detail = try await session.detail(for: itemID)
    #expect(detail.attachments.count == 3)
    let updatedDraft = try await session.prepareItemEdit(item: itemID, passwordProof: nil)
    #expect(updatedDraft.metadata?.favorite == true)
    #expect(updatedDraft.totp == "JBSWY3DPEHPK3PXP")
    let updatedPassword = try #require(updatedDraft.password)
    #expect(!CreatedItemEditPlanner.bytesDiffer(updatedPassword, "cafe\u{0301}"))
    await session.cancelItemEdit(updatedDraft.id)
    try? await session.logOut()
}

@MainActor
private final class MountBarrier {
    private var didEnter = false
    private var enterWaiter: CheckedContinuation<Void, Never>?
    private var released = false
    private var releaseWaiter: CheckedContinuation<Void, Never>?

    func signalEnteredAndWait() async {
        didEnter = true
        enterWaiter?.resume()
        enterWaiter = nil
        if !released {
            await withCheckedContinuation { releaseWaiter = $0 }
        }
    }

    func waitUntilEntered() async {
        if !didEnter {
            await withCheckedContinuation { enterWaiter = $0 }
        }
    }

    func release() {
        released = true
        releaseWaiter?.resume()
        releaseWaiter = nil
    }
}

@MainActor
@Test func mountedVaultStorePreservesStandardUploadRecoveryAcrossAutoLockAndRemount() async throws {
    let dir = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
    try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
    defer { try? FileManager.default.removeItem(at: dir) }

    let password = "correct-horse-battery-staple"
    let primaryURL = dir.appendingPathComponent("primary.clvg")
    let mountedURL = dir.appendingPathComponent("mounted.clvg")

    let initMounted = VaultSession(stateDirectory: dir.appendingPathComponent("init-m"))
    _ = try await initMounted.createLocalVault(at: mountedURL, password: password, kdf: LocalVaultKDF(type: 0, iterations: 5000))
    let created = try await initMounted.createItem(name: "Mounted Att Item", notes: "", details: nil)
    let itemID = try #require(created.items.first?.id)
    let mountedAccountID = try #require(await initMounted.currentAccountForTesting?.id)
    try? await initMounted.logOut()

    let mountRoot = dir.appendingPathComponent("mounts")
    try FileManager.default.createDirectory(at: mountRoot, withIntermediateDirectories: true)
    let store = MountedVaultStore(mountDirectoryRoot: mountRoot)
    let mounted = try await store.mount(
        url: mountedURL,
        password: password,
        keyfileURL: nil,
        primaryVaultURL: primaryURL,
        isStillValid: { true }
    )
    let entrySession = try #require(store.entry(for: mounted.descriptor.id)?.session)
    let docURL = dir.appendingPathComponent("mounted-doc.txt")
    try Data("mounted-bytes".utf8).write(to: docURL)
    let recoveryKey = "\(itemID.uuidString):\(docURL.standardizedFileURL.path)"
    await entrySession.setStandardUploadRecoveryForTesting(recoveryKey, pending: .init(
        accountID: mountedAccountID,
        itemID: itemID,
        attachmentID: "0123456789abcdef0123",
        contentDigest: String(repeating: "a", count: 64),
        expectedEncryptedSize: 128,
        expectedEncryptedDigest: String(repeating: "b", count: 64),
        committedOnServer: true
    ))
    #expect(await entrySession.hasStandardUploadRecoveryForTesting(recoveryKey))

    // Simulate desktop auto-lock unmounting all secondary sessions without clearing lock recovery.
    _ = store.unmountAll()

    // P0-1 regression: if unmountAll runs while a remount is suspended right before committing,
    // the canceled remount MUST NOT publish the unlocked vault AND preserved recovery stays retained.
    let cancelBarrier = MountBarrier()
    store.onMountStageForTesting = { stage in
        guard stage == .afterOpenBeforeCommit else { return }
        await cancelBarrier.signalEnteredAndWait()
    }
    let remountTask = Task {
        try await store.mount(
            url: mountedURL,
            password: password,
            keyfileURL: nil,
            primaryVaultURL: primaryURL,
            isStillValid: { true }
        )
    }
    await cancelBarrier.waitUntilEntered()
    _ = store.unmountAll()
    cancelBarrier.release()
    let canceledRemount = await Result { try await remountTask.value }
    store.onMountStageForTesting = nil
    if case .success = canceledRemount {
        Issue.record("Canceled remount must fail closed instead of publishing into cleared workspace")
    }
    #expect(store.descriptors.isEmpty)

    // Subsequent valid remount restores standardUploadRecovery onto the fresh secondary VaultSession.
    let remounted = try await store.mount(
        url: mountedURL,
        password: password,
        keyfileURL: nil,
        primaryVaultURL: primaryURL,
        isStillValid: { true }
    )
    let remountedSession = try #require(store.entry(for: remounted.descriptor.id)?.session)
    #expect(await remountedSession.hasStandardUploadRecoveryForTesting(recoveryKey))

    // Termination/sign-out cleanup wipes preserved recovery cleanly.
    await store.unmountAllAndAwaitCleanup()
    let afterQuit = try await store.mount(
        url: mountedURL,
        password: password,
        keyfileURL: nil,
        primaryVaultURL: primaryURL,
        isStillValid: { true }
    )
    let freshSession = try #require(store.entry(for: afterQuit.descriptor.id)?.session)
    #expect(!(await freshSession.hasStandardUploadRecoveryForTesting(recoveryKey)))
    await store.unmountAllAndAwaitCleanup()
}

private final class MissingSyncedItemMobileClient: MobileVaultCreateClient, @unchecked Sendable {
    let targetID = UUID()
    func submitNewItem(name: String, notes: String, details: NewItemDetails?, additionalDraftFields: [String]) async throws -> VaultSession.NewItemSubmissionOutcome {
        fatalError("Unused")
    }
    func sync() async throws -> VaultPresentation {
        VaultPresentation(items: [], folders: [], collections: [], inactive: [], unavailable: 0, lastSync: .now, stale: false, itemCreation: .available)
    }
    func presentation() async throws -> VaultPresentation { try await sync() }
    func prepareItemEdit(item: UUID, passwordProof: String?) async throws -> ItemEditDraft { fatalError("Unused") }
    func saveItemEdits(_ ticket: UUID, changes: [ItemEdit], passwordProof: String?) async throws -> VaultPresentation { fatalError("Unused") }
    func cancelItemEdit(_ ticket: UUID) async {}
}

private final class MissingSyncedItemDesktopClient: DesktopVaultCompletionClient, @unchecked Sendable {
    func sync() async throws -> VaultPresentation {
        VaultPresentation(items: [], folders: [], collections: [], inactive: [], unavailable: 0, lastSync: .now, stale: false, itemCreation: .available)
    }
    func prepareItemEdit(item: UUID, passwordProof: String?) async throws -> ItemEditDraft { fatalError("Unused") }
    func saveItemEdits(_ ticket: UUID, changes: [ItemEdit], passwordProof: String?) async throws -> VaultPresentation { fatalError("Unused") }
    func cancelItemEdit(_ ticket: UUID) async {}
    func attachmentWriteState(item: UUID) async -> AttachmentWriteState { .available }
    func changeAttachment(item: UUID, change: AttachmentChange, passwordProof: String) async throws -> (vault: VaultPresentation, attachmentID: String, removed: Bool) {
        fatalError("Unused")
    }
}

@MainActor
@Test func mobileAndDesktopCreateRecoveryRejectsCompletedWhenSyncedItemIsAbsent() async {
    let mobileClient = MissingSyncedItemMobileClient()
    var mobileErrors = [String]()
    let mobileOutcome = await MobileCreateExecutor.execute(
        client: mobileClient, name: "Removed", notes: "", details: nil, totp: "JBSWY3DPEHPK3PXP",
        existingCreatedID: mobileClient.targetID, needsSyncRefresh: true, existingItemIDs: [],
        isStillValid: { true }, onPresentation: { _ in },
        onLock: {}, onError: { mobileErrors.append($0) },
        unconfirmedMessage: "unconfirmed", saveFailedMessage: "save-failed"
    )
    #expect(mobileOutcome == .failed)
    #expect(mobileErrors == ["save-failed"])

    let desktopClient = MissingSyncedItemDesktopClient()
    let form = CreatedItemFormState(kind: .login, name: "Removed")
    var sawDesktopConflict = false
    let desktopOutcome = await DesktopCreateCompletionExecutor.execute(
        id: UUID(), currentForm: form, baseline: form,
        needsSecondaryEdits: false, needsSyncRefresh: true,
        pendingAttachments: [], journaledAttachmentURL: nil, passwordProof: "",
        client: desktopClient, isStillValid: { true },
        onPresentation: { _ in },
        onPendingAttachmentConflict: {},
        onSecondaryError: { err in
            sawDesktopConflict = (err as? PilotError) == .editConflict
            return false
        },
        onAttachmentError: { _, _ in false }
    )
    #expect(desktopOutcome == .failed)
    #expect(sawDesktopConflict)
}

@Test func draftConfirmationOutcomeRejectsMissingSavedItem() async throws {
    let dir = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
    try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
    defer { try? FileManager.default.removeItem(at: dir) }

    let vaultURL = dir.appendingPathComponent("missing-saved.clvg")
    let session = VaultSession(stateDirectory: dir.appendingPathComponent("state"))
    _ = try await session.createLocalVault(at: vaultURL, password: "correct-horse-battery-staple", kdf: LocalVaultKDF(type: 0, iterations: 5000))
    let created = try await session.createItem(name: "Vanished Draft", notes: "", details: nil)
    let savedID = try #require(created.items.first?.id)

    let strippedPresentation = VaultPresentation(
        items: [],
        folders: created.folders,
        collections: created.collections,
        inactive: created.inactive,
        unavailable: created.unavailable,
        lastSync: created.lastSync,
        stale: false,
        itemCreation: .saved(savedID)
    )
    let outcome = try await session.draftConfirmationOutcomeForTesting(
        for: strippedPresentation,
        name: "Vanished Draft",
        notes: "",
        details: nil,
        submittedCurrentDraft: true
    )
    #expect(outcome.confirmedDraftID == nil)
    #expect(outcome.reconciledOtherDraft)
    #expect(!outcome.submittedCurrentDraft)
    try? await session.logOut()
}

private final class LockingLocalCreateTransport: VaultTransport, @unchecked Sendable {
    let upstream: any VaultTransport
    let session: VaultSession
    var didLockDuringCreate = false

    init(upstream: any VaultTransport, session: VaultSession) {
        self.upstream = upstream
        self.session = session
    }

    func performSend(
        _ operation: VaultEndpoint.Operation,
        token: String?,
        allowAttachmentWrite: Bool,
        allowItemCreate: Bool,
        allowItemEdit: Bool,
        allowWebsitePasskey: Bool
    ) async throws -> (Data, Int) {
        let result = try await upstream.performSend(
            operation,
            token: token,
            allowAttachmentWrite: allowAttachmentWrite,
            allowItemCreate: allowItemCreate,
            allowItemEdit: allowItemEdit,
            allowWebsitePasskey: allowWebsitePasskey
        )
        if case .createItem = operation, !didLockDuringCreate, result.1 == 200 {
            didLockDuringCreate = true
            await session.lock()
        }
        return result
    }

    func attachmentLocation(item: UUID, expected: AttachmentRecord, token: String) async throws -> URL {
        try await upstream.attachmentLocation(item: item, expected: expected, token: token)
    }

    func attachmentBytes(_ location: URL, size: Int) async throws -> Data {
        try await upstream.attachmentBytes(location, size: size)
    }
}

@Test func localCreateReceiptSurvivesAutoLockDuringCreateTransport() async throws {
    let dir = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
    try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
    defer { try? FileManager.default.removeItem(at: dir) }

    let password = "correct-horse-battery-staple"
    let vaultURL = dir.appendingPathComponent("local-create-lock-race.clvg")
    let session = VaultSession(stateDirectory: dir.appendingPathComponent("state"))
    _ = try await session.createLocalVault(at: vaultURL, password: password, kdf: LocalVaultKDF(type: 0, iterations: 5000))
    let localTransport = try #require(await session.currentLocalTransportForTesting)
    let lockingTransport = LockingLocalCreateTransport(upstream: localTransport, session: session)
    await session.setTestTransportOverride(lockingTransport)

    await #expect(throws: PilotError.locked) {
        _ = try await session.createItem(name: "Race Created Item", notes: "body", details: nil)
    }
    #expect(lockingTransport.didLockDuringCreate)
    await session.setTestTransportOverride(nil)

    _ = try await session.openLocalVault(at: vaultURL, password: password)
    let synced = try await session.sync()
    #expect(synced.items.count == 1)
    let createdID = try #require(synced.items.first?.id)
    #expect(synced.itemCreation == .saved(createdID))
    try? await session.logOut()
}

private final class LockingStandardInitTransport: VaultTransport, @unchecked Sendable {
    let upstream: MockCommittedStandardUploadTransport
    let session: VaultSession
    var didLockAfterInit = false

    init(upstream: MockCommittedStandardUploadTransport, session: VaultSession) {
        self.upstream = upstream
        self.session = session
    }

    func performSend(
        _ operation: VaultEndpoint.Operation,
        token: String?,
        allowAttachmentWrite: Bool,
        allowItemCreate: Bool,
        allowItemEdit: Bool,
        allowWebsitePasskey: Bool
    ) async throws -> (Data, Int) {
        let result = try await upstream.performSend(
            operation,
            token: token,
            allowAttachmentWrite: allowAttachmentWrite,
            allowItemCreate: allowItemCreate,
            allowItemEdit: allowItemEdit,
            allowWebsitePasskey: allowWebsitePasskey
        )
        if case .initStandardAttachment = operation, !didLockAfterInit, result.1 == 200 {
            didLockAfterInit = true
            await session.lock()
        }
        return result
    }

    func attachmentLocation(item: UUID, expected: AttachmentRecord, token: String) async throws -> URL {
        try await upstream.attachmentLocation(item: item, expected: expected, token: token)
    }

    func attachmentBytes(_ location: URL, size: Int) async throws -> Data {
        try await upstream.attachmentBytes(location, size: size)
    }
}

@Test func standardAttachmentInitRecoveryRecordedBeforeCheckedOnAutoLock() async throws {
    let dir = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
    try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
    defer { try? FileManager.default.removeItem(at: dir) }

    let password = "correct-horse-battery-staple"
    let vaultURL = dir.appendingPathComponent("std-init-lock-race.clvg")
    let session = VaultSession(stateDirectory: dir.appendingPathComponent("state"))
    _ = try await session.createLocalVault(at: vaultURL, password: password, kdf: LocalVaultKDF(type: 0, iterations: 5000))
    let created = try await session.createItem(name: "Init Lock Race", notes: "", details: nil)
    let itemID = try #require(created.items.first?.id)
    let uploadURL = dir.appendingPathComponent("init-race.txt")
    try Data("init-race-bytes".utf8).write(to: uploadURL)

    let basePayload = try #require(await session.currentSnapshotPayloadForTest())
    let baseMock = MockCommittedStandardUploadTransport(itemID: itemID, baseSyncPayload: basePayload)
    let raceTransport = LockingStandardInitTransport(upstream: baseMock, session: session)
    await session.setTestTransportOverride(raceTransport)

    await #expect(throws: PilotError.locked) {
        _ = try await session.changeAttachment(item: itemID, change: .upload(uploadURL), passwordProof: "")
    }
    #expect(raceTransport.didLockAfterInit)
    #expect(baseMock.initCalls == 1)
    #expect(baseMock.uploadCalls == 0)
    let recoveryKey = "\(itemID.uuidString):\(uploadURL.standardizedFileURL.path)"
    #expect(await session.hasStandardUploadRecoveryForTesting(recoveryKey))
    try? await session.logOut()
}

private final class DelayedAttachmentInitTransport: VaultTransport, @unchecked Sendable {
    let baseSyncPayload: Data
    let attachmentID: String
    let initBarrier: MountBarrier

    init(baseSyncPayload: Data, attachmentID: String, initBarrier: MountBarrier) {
        self.baseSyncPayload = baseSyncPayload
        self.attachmentID = attachmentID
        self.initBarrier = initBarrier
    }

    func performSend(
        _ operation: VaultEndpoint.Operation,
        token: String?,
        allowAttachmentWrite: Bool,
        allowItemCreate: Bool,
        allowItemEdit: Bool,
        allowWebsitePasskey: Bool
    ) async throws -> (Data, Int) {
        switch operation {
        case .attachmentWriteConfig:
            return (Data(), 404)
        case .getStandardCipher:
            let dict = (try? JSONSerialization.jsonObject(with: baseSyncPayload) as? [String: Any])?["ciphers"] as? [[String: Any]] ?? []
            return (try JSONSerialization.data(withJSONObject: dict.first ?? [:]), 200)
        case .initStandardAttachment:
            await initBarrier.signalEnteredAndWait()
            return (Data("{\"attachmentId\":\"\(attachmentID)\"}".utf8), 200)
        case .sync:
            return (baseSyncPayload, 200)
        default:
            return (Data(), 404)
        }
    }

    func attachmentLocation(item: UUID, expected: AttachmentRecord, token: String) async throws -> URL {
        throw PilotError.unavailable
    }

    func attachmentBytes(_ location: URL, size: Int) async throws -> Data {
        throw PilotError.unavailable
    }
}

private final class LockDuringRejectedUploadTransport: VaultTransport, @unchecked Sendable {
    let upstream: MockCommittedStandardUploadTransport
    let session: VaultSession
    var removeCalls = 0
    var uploadLocked = false

    init(upstream: MockCommittedStandardUploadTransport, session: VaultSession) {
        self.upstream = upstream
        self.session = session
    }

    func performSend(
        _ operation: VaultEndpoint.Operation,
        token: String?,
        allowAttachmentWrite: Bool,
        allowItemCreate: Bool,
        allowItemEdit: Bool,
        allowWebsitePasskey: Bool
    ) async throws -> (Data, Int) {
        switch operation {
        case .uploadStandardAttachmentData:
            if !uploadLocked {
                uploadLocked = true
                await session.lock()
            }
            return (Data(), 422)
        case .removeStandardAttachment:
            removeCalls += 1
            return (Data(), 204)
        default:
            return try await upstream.performSend(
                operation,
                token: token,
                allowAttachmentWrite: allowAttachmentWrite,
                allowItemCreate: allowItemCreate,
                allowItemEdit: allowItemEdit,
                allowWebsitePasskey: allowWebsitePasskey
            )
        }
    }

    func attachmentLocation(item: UUID, expected: AttachmentRecord, token: String) async throws -> URL {
        try await upstream.attachmentLocation(item: item, expected: expected, token: token)
    }

    func attachmentBytes(_ location: URL, size: Int) async throws -> Data {
        try await upstream.attachmentBytes(location, size: size)
    }
}

private final class RetryFailUploadTransport: VaultTransport, @unchecked Sendable {
    let upstream: MockCommittedStandardUploadTransport

    init(upstream: MockCommittedStandardUploadTransport) {
        self.upstream = upstream
    }

    func performSend(
        _ operation: VaultEndpoint.Operation,
        token: String?,
        allowAttachmentWrite: Bool,
        allowItemCreate: Bool,
        allowItemEdit: Bool,
        allowWebsitePasskey: Bool
    ) async throws -> (Data, Int) {
        if case .uploadStandardAttachmentData = operation {
            return (Data(), 500)
        }
        return try await upstream.performSend(
            operation,
            token: token,
            allowAttachmentWrite: allowAttachmentWrite,
            allowItemCreate: allowItemCreate,
            allowItemEdit: allowItemEdit,
            allowWebsitePasskey: allowWebsitePasskey
        )
    }

    func attachmentLocation(item: UUID, expected: AttachmentRecord, token: String) async throws -> URL {
        try await upstream.attachmentLocation(item: item, expected: expected, token: token)
    }

    func attachmentBytes(_ location: URL, size: Int) async throws -> Data {
        try await upstream.attachmentBytes(location, size: size)
    }
}

@Test func lateStandardAttachmentInitCannotOverwriteNewerRetryRecovery() async throws {
    let dir = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
    try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
    defer { try? FileManager.default.removeItem(at: dir) }

    let password = "correct-horse-battery-staple"
    let vaultURL = dir.appendingPathComponent("late-init-overwrite.clvg")
    let session = VaultSession(stateDirectory: dir.appendingPathComponent("state"))
    _ = try await session.createLocalVault(at: vaultURL, password: password, kdf: LocalVaultKDF(type: 0, iterations: 5000))
    let created = try await session.createItem(name: "Late Init Item", notes: "", details: nil)
    let itemID = try #require(created.items.first?.id)
    let uploadURL = dir.appendingPathComponent("late-init.txt")
    try Data("late-init-bytes".utf8).write(to: uploadURL)

    let basePayload = try #require(await session.currentSnapshotPayloadForTest())
    let barrier = MountBarrier()
    let transportA = DelayedAttachmentInitTransport(
        baseSyncPayload: basePayload,
        attachmentID: "11111111111111111111",
        initBarrier: barrier
    )
    await session.setTestTransportOverride(transportA)

    let firstTask = Task {
        try await session.changeAttachment(item: itemID, change: .upload(uploadURL), passwordProof: "")
    }
    await barrier.waitUntilEntered()
    await session.lock()

    _ = try await session.openLocalVault(at: vaultURL, password: password)
    let mockB = MockCommittedStandardUploadTransport(
        itemID: itemID,
        baseSyncPayload: basePayload,
        attachmentID: "22222222222222222222"
    )
    await session.setTestTransportOverride(RetryFailUploadTransport(upstream: mockB))
    await #expect(throws: PilotError.network) {
        _ = try await session.changeAttachment(item: itemID, change: .upload(uploadURL), passwordProof: "")
    }
    let recoveryKey = "\(itemID.uuidString):\(uploadURL.standardizedFileURL.path)"
    #expect(await session.standardUploadRecoveryAttachmentIDForTesting(recoveryKey) == "22222222222222222222")

    await barrier.release()
    await #expect(throws: PilotError.locked) {
        _ = try await firstTask.value
    }
    #expect(await session.standardUploadRecoveryAttachmentIDForTesting(recoveryKey) == "22222222222222222222")
    try? await session.logOut()
}

@Test func rejectedStandardAttachmentUploadDoesNotSendDeleteAfterSessionLock() async throws {
    let dir = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
    try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
    defer { try? FileManager.default.removeItem(at: dir) }

    let password = "correct-horse-battery-staple"
    let vaultURL = dir.appendingPathComponent("reject-upload-lock.clvg")
    let session = VaultSession(stateDirectory: dir.appendingPathComponent("state"))
    _ = try await session.createLocalVault(at: vaultURL, password: password, kdf: LocalVaultKDF(type: 0, iterations: 5000))
    let created = try await session.createItem(name: "Reject Lock Item", notes: "", details: nil)
    let itemID = try #require(created.items.first?.id)
    let uploadURL = dir.appendingPathComponent("reject-lock.txt")
    try Data("reject-lock-bytes".utf8).write(to: uploadURL)

    let basePayload = try #require(await session.currentSnapshotPayloadForTest())
    let baseMock = MockCommittedStandardUploadTransport(
        itemID: itemID,
        baseSyncPayload: basePayload,
        attachmentID: "33333333333333333333"
    )
    let transport = LockDuringRejectedUploadTransport(upstream: baseMock, session: session)
    await session.setTestTransportOverride(transport)

    await #expect(throws: PilotError.locked) {
        _ = try await session.changeAttachment(item: itemID, change: .upload(uploadURL), passwordProof: "")
    }
    #expect(transport.uploadLocked)
    #expect(transport.removeCalls == 0)
    let recoveryKey = "\(itemID.uuidString):\(uploadURL.standardizedFileURL.path)"
    #expect(await session.standardUploadRecoveryAttachmentIDForTesting(recoveryKey) == "33333333333333333333")
    try? await session.logOut()
}
#endif
#endif

@Test func localVaultTransportMissingLifecycleReturns409WithoutRewritingFile() async throws {
    let dir = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
    try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
    defer { try? FileManager.default.removeItem(at: dir) }

    let url = dir.appendingPathComponent("lifecycle-409-no-write.claviger")
    let accountID = UUID()
    let empty = try LocalVaultTransport.emptySyncPayload(accountID: accountID, email: "fixture", wrappedKey: "fixture")
    let key = SymmetricKey(size: .bits256)
    let salt = Data(repeating: 1, count: 32).base64EncodedString()
    let sealed = try LocalVaultEnvelope.seal(plaintext: empty, key: key, kdf: .defaultArgon2id, saltB64: salt)
    try LocalVaultEnvelope.coordinatedAtomicWrite(sealed, to: url)

    let transport = LocalVaultTransport(
        fileURL: url,
        envelopeKey: key,
        kdf: .defaultArgon2id,
        saltB64: salt,
        payload: empty,
        diskHash: Data(SHA256.hash(data: sealed))
    )
    let createdPayload = try JSONSerialization.data(withJSONObject: [
        "type": 2,
        "name": "Existing Note",
        "notes": "2.abc|iv|mac",
    ])
    let (createdJSON, createStatus) = try await transport.send(
        .createStandardCipher(createdPayload),
        token: "fixture",
        allowItemCreate: true
    )
    #expect(createStatus == 200)
    struct Created: Decodable { let id: UUID }
    let existingID = try JSONDecoder().decode(Created.self, from: createdJSON).id

    let bytesBefore = try Data(contentsOf: url)
    let (_, missingStatus) = try await transport.send(
        .standardLifecycle(UUID(), .trash),
        token: "fixture",
        allowItemEdit: true
    )
    #expect(missingStatus == 409)
    #expect(try Data(contentsOf: url) == bytesBefore)

    let (_, conflictStatus) = try await transport.send(
        .standardLifecycle(existingID, .restore),
        token: "fixture",
        allowItemEdit: true
    )
    #expect(conflictStatus == 409)
    #expect(try Data(contentsOf: url) == bytesBefore)
}

private final class MissingAfterSaveMobileClient: MobileVaultCreateClient, @unchecked Sendable {
    let targetID = UUID()
    func submitNewItem(name: String, notes: String, details: NewItemDetails?, additionalDraftFields: [String]) async throws -> VaultSession.NewItemSubmissionOutcome {
        fatalError("Unused")
    }
    func sync() async throws -> VaultPresentation {
        VaultPresentation(items: [], folders: [], collections: [], inactive: [], unavailable: 0, lastSync: .now, stale: false, itemCreation: .available)
    }
    func presentation() async throws -> VaultPresentation { try await sync() }
    func prepareItemEdit(item: UUID, passwordProof: String?) async throws -> ItemEditDraft {
        ItemEditDraft(
            id: UUID(), kind: .login, name: "Edited", notes: nil, username: nil,
            password: nil, totp: nil, uris: [], cardFields: [:], identityFields: [:],
            customFields: [], reprompt: false, metadata: nil, passwordChangeNeedsProof: nil
        )
    }
    func saveItemEdits(_ ticket: UUID, changes: [ItemEdit], passwordProof: String?) async throws -> VaultPresentation {
        VaultPresentation(items: [], folders: [], collections: [], inactive: [], unavailable: 0, lastSync: .now, stale: false, itemCreation: .available)
    }
    func cancelItemEdit(_ ticket: UUID) async {}
}

private final class ConfigurableDesktopCompletionClient: DesktopVaultCompletionClient, @unchecked Sendable {
    var onPrepare: (() -> Void)?
    var onAttachmentWriteState: ((Int) -> Void)?
    var attachmentWriteStateCalls = 0
    var saveCallCount = 0
    var changeAttachmentCallCount = 0
    var canceledDraftIDs: [UUID] = []

    func sync() async throws -> VaultPresentation {
        VaultPresentation(items: [], folders: [], collections: [], inactive: [], unavailable: 0, lastSync: .now, stale: false, itemCreation: .available)
    }
    func prepareItemEdit(item: UUID, passwordProof: String?) async throws -> ItemEditDraft {
        let draftID = UUID()
        onPrepare?()
        return ItemEditDraft(
            id: draftID, kind: .login, name: "Draft", notes: nil, username: nil,
            password: nil, totp: nil, uris: [], cardFields: [:], identityFields: [:],
            customFields: [], reprompt: false, metadata: nil, passwordChangeNeedsProof: nil
        )
    }
    func saveItemEdits(_ ticket: UUID, changes: [ItemEdit], passwordProof: String?) async throws -> VaultPresentation {
        saveCallCount += 1
        return VaultPresentation(items: [], folders: [], collections: [], inactive: [], unavailable: 0, lastSync: .now, stale: false, itemCreation: .available)
    }
    func cancelItemEdit(_ ticket: UUID) async {
        canceledDraftIDs.append(ticket)
    }
    func attachmentWriteState(item: UUID) async -> AttachmentWriteState {
        attachmentWriteStateCalls += 1
        onAttachmentWriteState?(attachmentWriteStateCalls)
        return .available
    }
    func changeAttachment(item: UUID, change: AttachmentChange, passwordProof: String) async throws -> (vault: VaultPresentation, attachmentID: String, removed: Bool) {
        changeAttachmentCallCount += 1
        fatalError("Unused")
    }
}

@MainActor
@Test func completionExecutorsRejectLockAfterPrepareAndMissingItemAfterSave() async {
    let mobileClient = MissingAfterSaveMobileClient()
    var mobileErrors = [String]()
    let mobileOutcome = await MobileCreateExecutor.execute(
        client: mobileClient, name: "VanishedAfterTOTP", notes: "", details: nil, totp: "JBSWY3DPEHPK3PXP",
        existingCreatedID: mobileClient.targetID, needsSyncRefresh: false, existingItemIDs: [],
        isStillValid: { true }, onPresentation: { _ in },
        onLock: {}, onError: { mobileErrors.append($0) },
        unconfirmedMessage: "unconfirmed", saveFailedMessage: "save-failed"
    )
    #expect(mobileOutcome == .failed)
    #expect(mobileErrors == ["save-failed"])

    let baseline = CreatedItemFormState(kind: .login, name: "Edited")
    let updated = CreatedItemFormState(kind: .login, name: "Edited", totp: "JBSWY3DPEHPK3PXP")

    // 1. Auto-lock between prepareItemEdit and saveItemEdits cancels draft and avoids saveItemEdits.
    let lockClient = ConfigurableDesktopCompletionClient()
    var valid = true
    lockClient.onPrepare = { valid = false }
    let lockedOutcome = await DesktopCreateCompletionExecutor.execute(
        id: UUID(), currentForm: updated, baseline: baseline,
        needsSecondaryEdits: true, needsSyncRefresh: false,
        pendingAttachments: [], journaledAttachmentURL: nil, passwordProof: "",
        client: lockClient, isStillValid: { valid },
        onPresentation: { _ in }, onPendingAttachmentConflict: {},
        onSecondaryError: { _ in false }, onAttachmentError: { _, _ in false }
    )
    #expect(lockedOutcome == .failed)
    #expect(lockClient.saveCallCount == 0)
    #expect(lockClient.canceledDraftIDs.count == 1)

    // 2. If saveItemEdits omits the created item from its returned presentation, completion returns .failed with conflict.
    let missingClient = ConfigurableDesktopCompletionClient()
    var sawConflict = false
    let missingOutcome = await DesktopCreateCompletionExecutor.execute(
        id: UUID(), currentForm: updated, baseline: baseline,
        needsSecondaryEdits: true, needsSyncRefresh: false,
        pendingAttachments: [], journaledAttachmentURL: nil, passwordProof: "",
        client: missingClient, isStillValid: { true },
        onPresentation: { _ in }, onPendingAttachmentConflict: {},
        onSecondaryError: { err in
            sawConflict = (err as? PilotError) == .editConflict
            return false
        },
        onAttachmentError: { _, _ in false }
    )
    #expect(missingOutcome == .failed)
    #expect(missingClient.saveCallCount == 1)
    #expect(sawConflict)
}

@Test func explicitLifecycleQueryHelperPreventsEmptyAllItemsRecovery() {
    #expect(ItemSummary.explicitLifecycleTargetsInactive(in: "is:trash aws"))
    #expect(ItemSummary.explicitLifecycleTargetsInactive(in: "aws is:trashed"))
    #expect(ItemSummary.explicitLifecycleTargetsInactive(in: "is:deleted aws"))
    #expect(ItemSummary.explicitLifecycleTargetsInactive(in: "is:archived aws"))
    #expect(ItemSummary.explicitLifecycleTargetsInactive(in: "IS:ARCHIVE aws"))
    #expect(!ItemSummary.explicitLifecycleTargetsInactive(in: "aws"))
    #expect(!ItemSummary.explicitLifecycleTargetsInactive(in: "-is:trash aws"))
    #expect(!ItemSummary.explicitLifecycleTargetsInactive(in: "\"is:trash\" aws"))
    #expect(!ItemSummary.explicitLifecycleTargetsInactive(in: "is:trash aws is:all"))

    #expect(ItemSummary.strippingLifecycleOperators(from: "is:trash aws") == "aws")
    #expect(ItemSummary.strippingLifecycleOperators(from: "aws is:archived type:login") == "aws type:login")
    #expect(ItemSummary.strippingLifecycleOperators(from: "\"is:trash\" aws") == "\"is:trash\" aws")
    #expect(ItemSummary.strippingLifecycleOperators(from: "aws | gcp is:trash") == "aws | gcp")
    #expect(ItemSummary.strippingLifecycleOperators(from: "aws | is:trash") == "aws")
    #expect(ItemSummary.strippingLifecycleOperators(from: "is:trash | aws") == "aws")
    #expect(ItemSummary.strippingLifecycleOperators(from: "aws | is:trash | gcp") == "aws | gcp")
    #expect(ItemSummary.strippingLifecycleOperators(from: "aws OR is:archived OR gcp") == "aws OR gcp")
    #expect(ItemSummary.strippingLifecycleOperators(from: "folder:\"Work Ops\" is:archived | gcp") == "folder:\"Work Ops\" gcp")
    #expect(ItemSummary.strippingLifecycleOperators(from: "folder:\"Work Ops\" | -site:\"my site.com\" is:trash") == "folder:\"Work Ops\" | -site:\"my site.com\"")
    #expect(ItemSummary.strippingLifecycleOperators(from: "-is:trash aws") == "-is:trash aws")
}

@MainActor
@Test func uploadAttachmentsRechecksValidityAfterAttachmentWriteStateProbe() async {
    let client = ConfigurableDesktopCompletionClient()
    var valid = true
    client.onAttachmentWriteState = { callIndex in
        // Call 1 = preflight initialState, Call 2 = per-item probe before changeAttachment
        if callIndex == 2 {
            valid = false
        }
    }
    let attURL = URL(fileURLWithPath: "/tmp/recheck-probe.txt")
    let result = await DesktopCreateCompletionExecutor.uploadAttachments(
        [attURL],
        itemID: UUID(),
        journaledURL: nil,
        passwordProof: "",
        client: client,
        isStillValid: { valid },
        onPresentation: { _ in },
        onPendingAttachmentConflict: {},
        onAttachmentError: { _, _ in false }
    )
    #expect(client.attachmentWriteStateCalls == 2)
    #expect(client.changeAttachmentCallCount == 0)
    #expect(result.remaining == [attURL])
    #expect(!result.terminalSessionClosed)
}

@Test func inactiveItemsFilterMatchesOmniSearchQuerySemanticsAndBuckets() {
    let engine = OmniSearchEngine()
    let archLoginID = UUID()
    let archNoteID = UUID()
    let trashLoginID = UUID()
    let trashCardID = UUID()
    let inactive = [
        WorkspaceInactiveItem(
            vaultID: nil,
            vaultName: "Primary",
            item: InactiveVaultItem(id: archLoginID, name: "AWS Console", kind: .login, reprompt: false, state: .archived)
        ),
        WorkspaceInactiveItem(
            vaultID: nil,
            vaultName: "Primary",
            item: InactiveVaultItem(id: archNoteID, name: "AWS Recovery Note", kind: .note, reprompt: false, state: .archived)
        ),
        WorkspaceInactiveItem(
            vaultID: nil,
            vaultName: "Primary",
            item: InactiveVaultItem(id: trashLoginID, name: "GCP Console", kind: .login, reprompt: false, state: .trash)
        ),
        WorkspaceInactiveItem(
            vaultID: nil,
            vaultName: "Primary",
            item: InactiveVaultItem(id: trashCardID, name: "Corp Card", kind: .card, reprompt: false, state: .trash)
        ),
    ]
    let rawItems = MultiVaultWorkspace.searchRawItems(summaries: [], inactive: inactive)
    #expect(engine.rebuild(items: rawItems))

    let searchLogin = engine.search(OmniSearchRequest(query: "type:login"))
    #expect(searchLogin.buckets.archiveCount == 1)
    #expect(searchLogin.buckets.trashCount == 1)

    let archivedLogins = MultiVaultWorkspace.filterInactiveItems(
        inactive,
        state: .archived,
        query: "is:archived type:login",
        scopeVault: nil,
        limit: 50,
        omniSearch: { engine.search($0) }
    )
    #expect(archivedLogins.map(\.item.id) == [archLoginID])

    let orMatches = MultiVaultWorkspace.filterInactiveItems(
        inactive,
        state: .trash,
        query: "aws | gcp is:trash",
        scopeVault: nil,
        limit: 50,
        omniSearch: { engine.search($0) }
    )
    #expect(orMatches.map(\.item.id) == [trashLoginID])
}

#if CLAVIGER_WRITE_BUILD && (DEBUG || CLAVIGER_FIXTURE_BUILD)
private final class MissingSyncedSSHTransport: VaultTransport, @unchecked Sendable {
    let createdID: UUID
    let baseSyncPayload: Data

    init(createdID: UUID, baseSyncPayload: Data) {
        self.createdID = createdID
        self.baseSyncPayload = baseSyncPayload
    }

    func performSend(
        _ operation: VaultEndpoint.Operation,
        token: String?,
        allowAttachmentWrite: Bool,
        allowItemCreate: Bool,
        allowItemEdit: Bool,
        allowWebsitePasskey: Bool
    ) async throws -> (Data, Int) {
        switch operation {
        case .createStandardCipher:
            let body = Data("{\"id\":\"\(createdID.uuidString.lowercased())\"}".utf8)
            return (body, 200)
        case .sync:
            return (baseSyncPayload, 200)
        default:
            return (Data(), 404)
        }
    }

    func attachmentLocation(item: UUID, expected: AttachmentRecord, token: String) async throws -> URL {
        throw PilotError.unavailable
    }

    func attachmentBytes(_ location: URL, size: Int) async throws -> Data {
        throw PilotError.unavailable
    }
}

@Test func localCloseUnconfirmedCheckPreservesDuplicateProtection() async throws {
    let dir = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
    try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
    defer { try? FileManager.default.removeItem(at: dir) }

    let password = "correct-horse-battery-staple"
    let session = VaultSession(stateDirectory: dir.appendingPathComponent("state"))
    _ = try await session.createLocalVault(
        at: dir.appendingPathComponent("local-close-check.clvg"),
        password: password,
        kdf: LocalVaultKDF(type: 0, iterations: 5000)
    )

    await session.setLocalCreatePostSyncFailureOnceForTesting()
    let details = NewItemDetails.login(NewLogin(username: "alice", password: "secret-password-123", website: "https://example.com"))
    let initial = try await session.submitNewItem(
        name: "Local Close Check Item",
        notes: "note",
        details: details,
        additionalDraftFields: ["folder", "none"]
    )
    #expect(initial.presentation.itemCreation == .uncertain)

    let closed = try await session.acknowledgeCreate(closeUnconfirmed: true)
    #expect(closed.itemCreation == .available)

    // Unchanged draft must be blocked with duplicateCreate (no second UUID created), even across lock/unlock.
    await #expect(throws: PilotError.duplicateCreate) {
        _ = try await session.submitNewItem(
            name: "Local Close Check Item",
            notes: "note",
            details: details,
            additionalDraftFields: ["folder", "none"]
        )
    }

    await session.lock()
    _ = try await session.unlock(password: password)
    await #expect(throws: PilotError.duplicateCreate) {
        _ = try await session.submitNewItem(
            name: "Local Close Check Item",
            notes: "note",
            details: details,
            additionalDraftFields: ["folder", "none"]
        )
    }

    // Modifying the draft creates cleanly, while total count for original name remains 1.
    let modified = try await session.submitNewItem(
        name: "Local Close Check Item Updated",
        notes: "note",
        details: details,
        additionalDraftFields: ["folder", "none"]
    )
    #expect(modified.confirmedDraftID != nil)
    _ = try await session.acknowledgeCreate(closeUnconfirmed: false)
    let after = try await session.presentation()
    #expect(after.items.filter { $0.name == "Local Close Check Item" }.count == 1)
    #expect(after.items.filter { $0.name == "Local Close Check Item Updated" }.count == 1)
    try? await session.logOut()
}

@Test func sshKeyCreateDoesNotTreatMissingItemAfterSyncAsConfirmed() async throws {
    let dir = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
    try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
    defer { try? FileManager.default.removeItem(at: dir) }

    let password = "correct-horse-battery-staple"
    let session = VaultSession(stateDirectory: dir.appendingPathComponent("state"))
    _ = try await session.createLocalVault(
        at: dir.appendingPathComponent("ssh-missing-sync.clvg"),
        password: password,
        kdf: LocalVaultKDF(type: 0, iterations: 5000)
    )
    let basePayload = try #require(await session.currentSnapshotPayloadForTest())
    let ghostID = UUID()
    let transport = MissingSyncedSSHTransport(createdID: ghostID, baseSyncPayload: basePayload)
    await session.setTestTransportOverride(transport)

    let kp = try SSHKeySupport.generate(algorithm: .ed25519, comment: "ghost@example")
    let outcome = try await session.createSSHKeyItemOutcome(
        name: "Ghost Key",
        privateKey: kp.privateKey,
        publicKey: kp.publicKey,
        fingerprint: kp.keyFingerprint
    )
    #expect(outcome.createdID == ghostID)
    #expect((outcome.syncError as? PilotError) == .editConflict)
    #expect(outcome.presentation?.items.contains(where: { $0.id == ghostID }) == false)

    await #expect(throws: PilotError.editConflict) {
        _ = try await session.createSSHKeyItem(
            name: "Ghost Key",
            privateKey: kp.privateKey,
            publicKey: kp.publicKey,
            fingerprint: kp.keyFingerprint
        )
    }
    try? await session.logOut()
}

@Test func standardUploadAttemptTokenIsClearedOnSuccessAndFailure() async throws {
    let dir = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
    try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
    defer { try? FileManager.default.removeItem(at: dir) }

    let password = "correct-horse-battery-staple"
    let session = VaultSession(stateDirectory: dir.appendingPathComponent("state"))
    _ = try await session.createLocalVault(
        at: dir.appendingPathComponent("std-token-cleanup.clvg"),
        password: password,
        kdf: LocalVaultKDF(type: 0, iterations: 5000)
    )
    let created = try await session.createItem(name: "Token Cleanup Item", notes: "", details: nil)
    let itemID = try #require(created.items.first?.id)
    let uploadURL = dir.appendingPathComponent("cleanup.txt")
    try Data("cleanup-bytes".utf8).write(to: uploadURL)

    let basePayload = try #require(await session.currentSnapshotPayloadForTest())
    let transport = MockCommittedStandardUploadTransport(itemID: itemID, baseSyncPayload: basePayload)
    await session.setTestTransportOverride(transport)

    // 1. Failure path clears attempt token immediately.
    await #expect(throws: PilotError.network) {
        _ = try await session.changeAttachment(item: itemID, change: .upload(uploadURL), passwordProof: "")
    }
    #expect(await session.standardUploadAttemptTokenCountForTesting() == 0)

    // 2. Success path clears attempt token immediately.
    transport.syncMode = .snapshotWithAttachment
    let result = try await session.changeAttachment(item: itemID, change: .upload(uploadURL), passwordProof: "")
    #expect(!result.removed)
    #expect(await session.standardUploadAttemptTokenCountForTesting() == 0)
    try? await session.logOut()
}
#endif
