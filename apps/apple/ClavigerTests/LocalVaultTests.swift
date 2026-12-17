import CryptoKit
import Foundation
import Testing
@testable import ClavigerCore

#if CLAVIGER_WRITE_BUILD
@Test func localVaultEndToEndLifecycleAndZeroPlaintextOnDisk() async throws {
    let dir = FileManager.default.temporaryDirectory.appendingPathComponent("claviger-local-test-\(UUID().uuidString)")
    let stateDir = dir.appendingPathComponent("state")
    let vaultFile = dir.appendingPathComponent("Personal.claviger")
    try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
    defer { try? FileManager.default.removeItem(at: dir) }

    let masterPassword = "correct-horse-battery-staple!"
    let fastKDF = LocalVaultKDF(type: 0, iterations: 5000)

    let session = VaultSession(stateDirectory: stateDir)
    let created = try await session.createLocalVault(at: vaultFile, password: masterPassword, kdf: fastKDF)
    #expect(created.items.isEmpty)
    #expect(await session.isLocalVault())

    // Create a login item
    let afterCreate = try await session.createItem(
        name: "GitHub Secret Login",
        notes: "Top secret recovery note",
        details: .login(NewLogin(username: "caesar@rome.test", password: "initial-password-123", website: "https://github.com"))
    )
    #expect(afterCreate.items.count == 1)
    let item = try #require(afterCreate.items.first)
    let itemID = item.id
    let creationDate = try #require(item.creationDate)
    #expect(item.revisionDate == creationDate)

    #expect(afterCreate.itemCreation == .saved(itemID))
    let ready = try await session.acknowledgeCreate()
    #expect(ready.itemCreation == .available)

    // Verify zero plaintext or item UUID on disk
    let rawDisk = try Data(contentsOf: vaultFile)
    let diskText = String(decoding: rawDisk, as: UTF8.self)
    #expect(diskText.contains("CLAVIGER_VAULT"))
    #expect(!diskText.contains("GitHub Secret Login"))
    #expect(!diskText.contains("caesar@rome.test"))
    #expect(!diskText.contains("initial-password-123"))
    #expect(!diskText.contains(itemID.uuidString.lowercased()))

    // Edit password and verify passwordHistory
    let draft = try await session.prepareItemEdit(item: itemID, passwordProof: nil)
    let afterEdit = try await session.saveItemEdits(draft.id, changes: [.password("rotated-password-456")])
    #expect(afterEdit.items.count == 1)
    let detail = try await session.detail(for: itemID)
    let revisionDate = try #require(detail.revisionDate)
    #expect(detail.creationDate == creationDate)
    #expect(revisionDate >= creationDate)
    #expect(afterEdit.items.first?.revisionDate == revisionDate)
    #expect(detail.passwordHistory.count == 1)
    #expect(detail.passwordHistory.first?.password == "initial-password-123")

    // Folder CRUD
    let withFolder = try await session.createFolder(name: "Work")
    #expect(withFolder.folders.count == 1)
    let folderID = try #require(withFolder.folders.first?.id)
    let renamed = try await session.renameFolder(folderID, name: "Legion")
    #expect(renamed.folders.first?.name == "Legion")
    let deletedFolder = try await session.deleteFolder(folderID)
    #expect(deletedFolder.folders.isEmpty)

    // Archive -> Unarchive -> Trash -> Restore -> Permanent Delete
    let archived = try await session.changeItemLifecycle(itemID, action: .archive, password: masterPassword)
    #expect(archived.items.isEmpty && archived.inactive.first?.state == .archived)
    let unarchived = try await session.changeItemLifecycle(itemID, action: .unarchive, password: masterPassword)
    #expect(unarchived.items.count == 1)
    let trashed = try await session.changeItemLifecycle(itemID, action: .trash, password: masterPassword)
    #expect(trashed.inactive.first?.state == .trash)
    let restored = try await session.changeItemLifecycle(itemID, action: .restore, password: masterPassword)
    #expect(restored.items.count == 1)

    // Lock and reopen with a fresh session
    await session.lock()
    let reopened = try await session.openLocalVault(at: vaultFile, password: masterPassword)
    #expect(reopened.items.count == 1)
    #expect(reopened.items.first?.name == "GitHub Secret Login")

    // Permanent delete refuses non-trashed (restored) items, then succeeds after trashing.
    await #expect(throws: PilotError.editConflict) {
        _ = try await session.permanentDelete(itemID)
    }
    _ = try await session.changeItemLifecycle(itemID, action: .trash, password: masterPassword)
    let emptied = try await session.permanentDelete(itemID)
    #expect(emptied.items.isEmpty && emptied.inactive.isEmpty)

    // logOut() must NEVER delete the .claviger file
    try await session.logOut()
    #expect(FileManager.default.fileExists(atPath: vaultFile.path))
}
#endif

@Test func localVaultRejectsWrongPasswordAndTamperedEnvelope() async throws {
    let dir = FileManager.default.temporaryDirectory.appendingPathComponent("claviger-tamper-test-\(UUID().uuidString)")
    let stateDir = dir.appendingPathComponent("state")
    let vaultFile = dir.appendingPathComponent("Tamper.claviger")
    try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
    defer { try? FileManager.default.removeItem(at: dir) }

    let session = VaultSession(stateDirectory: stateDir)
    let fastKDF = LocalVaultKDF(type: 0, iterations: 5000)
    _ = try await session.createLocalVault(at: vaultFile, password: "right-password", kdf: fastKDF)
    await session.lock()

    // Wrong password rejected
    do {
        _ = try await session.openLocalVault(at: vaultFile, password: "wrong-password")
        Issue.record("Expected wrongPassword error")
    } catch PilotError.wrongPassword {
        // expected
    }

    // Tampered header (KDF iterations) rejected via AAD
    let raw = try Data(contentsOf: vaultFile)
    var json = try #require(try JSONSerialization.jsonObject(with: raw) as? [String: Any])
    var kdfObj = try #require(json["kdf"] as? [String: Any])
    kdfObj["iterations"] = 5001
    json["kdf"] = kdfObj
    let tampered = try JSONSerialization.data(withJSONObject: json)
    let tamperedFile = dir.appendingPathComponent("TamperedHeader.claviger")
    try tampered.write(to: tamperedFile)
    do {
        _ = try await session.openLocalVault(at: tamperedFile, password: "right-password")
        Issue.record("Expected tampered header rejection")
    } catch {
        // expected
    }
}

@Test func localVaultThreeWayMergeHandlesConcurrentDeviceEdits() throws {
    let baseObj: [String: Any] = [
        "ciphers": [
            ["id": "11111111-1111-1111-1111-111111111111", "name": "2.base", "revisionDate": "2026-11-30T10:00:00Z"],
        ],
        "folders": [],
        "localAttachments": ["removed": "old"],
        "profile": ["email": "base", "key": "original"],
    ]
    let localObj: [String: Any] = [
        "ciphers": [
            ["id": "11111111-1111-1111-1111-111111111111", "name": "2.localEdit", "revisionDate": "2026-11-30T10:05:00Z"],
            ["id": "22222222-2222-2222-2222-222222222222", "name": "2.localNew", "revisionDate": "2026-11-30T10:06:00Z"],
        ],
        "folders": [],
        "localAttachments": ["mine": "upload"],
        "profile": ["email": "local", "key": "original"],
    ]
    let remoteObj: [String: Any] = [
        "ciphers": [
            ["id": "11111111-1111-1111-1111-111111111111", "name": "2.remoteNewer", "revisionDate": "2026-11-30T09:05:00.250-01:00"],
            ["id": "33333333-3333-3333-3333-333333333333", "name": "2.remoteNew", "revisionDate": "2026-11-30T10:07:00Z"],
        ],
        "folders": [],
        "localAttachments": ["removed": "old", "theirs": "remote-upload"],
        "profile": ["email": "base", "key": "rotated"],
    ]
    let baseData = try JSONSerialization.data(withJSONObject: baseObj)
    let localData = try JSONSerialization.data(withJSONObject: localObj)
    let remoteData = try JSONSerialization.data(withJSONObject: remoteObj)

    let mergedData = try LocalVaultEnvelope.mergeSyncPayloads(base: baseData, local: localData, remote: remoteData)
    let mergedObj = try #require(try JSONSerialization.jsonObject(with: mergedData) as? [String: Any])
    let ciphers = try #require(mergedObj["ciphers"] as? [[String: Any]])
    #expect(mergedObj["localAttachments"] as? [String: String] == ["mine": "upload", "theirs": "remote-upload"])
    #expect(mergedObj["profile"] as? [String: String] == ["email": "local", "key": "rotated"])
    #expect(ciphers.count == 3)
    let item1 = try #require(ciphers.first { ($0["id"] as? String) == "11111111-1111-1111-1111-111111111111" })
    #expect(item1["name"] as? String == "2.remoteNewer")
}

#if CLAVIGER_WRITE_BUILD
@Test func localVaultKeyfileProtectionRejectsMissingOrWrongKeyfile() async throws {
    let dir = FileManager.default.temporaryDirectory.appendingPathComponent("claviger-keyfile-test-\(UUID().uuidString)")
    let stateDir = dir.appendingPathComponent("state")
    let vaultFile = dir.appendingPathComponent("KeyfileVault.claviger")
    let keyfileURL = dir.appendingPathComponent("Personal.clavigerkey")
    try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
    defer { try? FileManager.default.removeItem(at: dir) }

    let keyfileData = try LocalVaultEnvelope.generateKeyfile(at: keyfileURL)
    let wrongKeyfileData = Data(repeating: 0xAB, count: 32)
    let fastKDF = LocalVaultKDF(type: 0, iterations: 5000)

    let session = VaultSession(stateDirectory: stateDir)
    _ = try await session.createLocalVault(at: vaultFile, password: "master-password", keyfileData: keyfileData, kdf: fastKDF)

    // Envelope records hasKeyfile: true and zero keyfile bytes
    let raw = try Data(contentsOf: vaultFile)
    let header = try LocalVaultEnvelope.parseHeader(from: raw)
    #expect(header.hasKeyfile == true)
    #expect(raw.range(of: keyfileData) == nil)

    await session.lock()

    // Password alone must fail
    do {
        _ = try await session.unlock(password: "master-password", keyfileData: nil)
        Issue.record("Expected wrongPassword without keyfile")
    } catch PilotError.wrongPassword {
        // expected
    }

    // Wrong keyfile must fail
    do {
        _ = try await session.unlock(password: "master-password", keyfileData: wrongKeyfileData)
        Issue.record("Expected wrongPassword with wrong keyfile")
    } catch PilotError.wrongPassword {
        // expected
    }

    // Correct password + keyfile succeeds
    let reopened = try await session.unlock(password: "master-password", keyfileData: keyfileData)
    #expect(reopened.items.isEmpty)

    let result = try await session.createItem(name: "Protected", notes: "proof required")
    let id = try #require(result.items.first?.id)
    let draft = try await session.prepareItemEdit(item: id)
    _ = try await session.saveItemEdits(draft.id, changes: [.reprompt(true)])
    await #expect(throws: PilotError.wrongPassword) {
        _ = try await session.prepareItemEdit(item: id, passwordProof: "wrong")
    }
    _ = try await session.prepareItemEdit(item: id, passwordProof: "master-password")
    guard case .prompt(let prompt) = try await session.request(.copy(field: "notes"), item: id),
          case .value(let notes) = try await session.authorize(prompt, password: "master-password") else {
        Issue.record("Expected a password-protected disclosure")
        return
    }
    #expect(notes == "proof required")

    let attachment = dir.appendingPathComponent("sample.txt")
    let content = Data("attachment fixture".utf8)
    try content.write(to: attachment)
    #expect(await session.attachmentWriteState(item: id) == .available)
    let receipt = try await session.changeAttachment(item: id, change: .upload(attachment), passwordProof: "master-password")
    await #expect(throws: PilotError.wrongPassword) {
        _ = try await session.downloadAttachment(item: id, attachment: receipt.attachmentID, passwordProof: "wrong")
    }
    let bytes = try await session.downloadAttachment(item: id, attachment: receipt.attachmentID, passwordProof: "master-password")
    #expect(bytes == content)
    let removed = try await session.changeAttachment(item: id, change: .remove(receipt.attachmentID), passwordProof: "master-password")
    #expect(removed.removed)
}
#endif

@Test func coordinatedLocalWritersPreserveBothFolderCreations() async throws {
    let dir = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
    defer { try? FileManager.default.removeItem(at: dir) }
    let url = dir.appendingPathComponent("Shared.claviger")
    let payload = try LocalVaultTransport.emptySyncPayload(accountID: UUID(), email: "fixture", wrappedKey: "fixture")
    let key = SymmetricKey(size: .bits256)
    let salt = Data(repeating: 0, count: 32).base64EncodedString()
    let sealed = try LocalVaultEnvelope.seal(plaintext: payload, key: key, kdf: .defaultArgon2id, saltB64: salt)
    try LocalVaultEnvelope.coordinatedAtomicWrite(sealed, to: url)

    func writer() -> LocalVaultTransport {
        LocalVaultTransport(fileURL: url, envelopeKey: key, kdf: .defaultArgon2id, saltB64: salt,
                            payload: payload, diskHash: Data(SHA256.hash(data: sealed)))
    }
    let first = writer()
    let second = writer()
    async let a = first.send(.createFolder("first"), allowItemEdit: true)
    async let b = second.send(.createFolder("second"), allowItemEdit: true)
    let receipts = try await [a, b]
    #expect(receipts.allSatisfy { $0.1 == 200 })
    let disk = try LocalVaultEnvelope.coordinatedRead(at: url)
    let (_, clear) = try LocalVaultEnvelope.open(envelopeData: disk, key: key)
    let root = try #require(try JSONSerialization.jsonObject(with: clear) as? [String: Any])
    let folders = try #require(root["folders"] as? [[String: String]])
    #expect(Set(folders.compactMap { $0["name"] }) == ["first", "second"])
}

#if CLAVIGER_WRITE_BUILD
@Test func itemSelectionAndViewingLoadsDetailCleanly() async throws {
    let dir = FileManager.default.temporaryDirectory.appendingPathComponent("claviger-select-test-\(UUID().uuidString)")
    let stateDir = dir.appendingPathComponent("state")
    let vaultFile = dir.appendingPathComponent("Select.claviger")
    try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
    defer { try? FileManager.default.removeItem(at: dir) }

    let password = "correct-horse-battery-staple!"
    let session = VaultSession(stateDirectory: stateDir)
    _ = try await session.createLocalVault(at: vaultFile, password: password, kdf: LocalVaultKDF(type: 0, iterations: 5000))

    let first = try await session.createItem(
        name: "Plain Note",
        notes: "Note body",
        details: nil
    )
    let firstID = try #require(first.items.first?.id)
    _ = try await session.acknowledgeCreate()

    let second = try await session.createItem(
        name: "Full Login",
        notes: "Recovery hint",
        details: .login(NewLogin(username: "bob@claviger.pro", password: "s3cr3t-password", website: "https://claviger.pro"))
    )
    let secondID = try #require(second.items.first(where: { $0.id != firstID })?.id)
    _ = try await session.acknowledgeCreate()

    // Requesting a missing field throws .unavailable
    await #expect(throws: PilotError.unavailable) {
        _ = try await session.request(.copy(field: "password"), item: firstID)
    }

    // Viewing both items via detail(for:) succeeds cleanly
    let firstDetail = try await session.detail(for: firstID)
    #expect(firstDetail.summary.name == "Plain Note")
    #expect(firstDetail.fields.contains(where: { $0.id == "notes" }))

    let secondDetail = try await session.detail(for: secondID)
    #expect(secondDetail.summary.name == "Full Login")
    #expect(secondDetail.fields.contains(where: { $0.id == "password" }))
    #expect(secondDetail.fields.contains(where: { $0.id == "notes" }))
}

@Test func localVaultIsExtensionAgnostic() async throws {
    let dir = FileManager.default.temporaryDirectory.appendingPathComponent("claviger-ext-agnostic-\(UUID().uuidString)")
    try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
    defer { try? FileManager.default.removeItem(at: dir) }

    let password = "correct-horse-battery-staple!"
    let original = dir.appendingPathComponent("legacy.claviger")
    let creator = VaultSession(stateDirectory: dir.appendingPathComponent("state-create"))
    _ = try await creator.createLocalVault(at: original, password: password, kdf: LocalVaultKDF(type: 0, iterations: 5000))
    _ = try await creator.createItem(name: "Extension Test", notes: "agnostic", details: nil)
    _ = try await creator.acknowledgeCreate()

    for filename in ["legacy.claviger", "vault-backup.dat", "archive.bin", "notes.txt", "vault_no_ext"] {
        let target = dir.appendingPathComponent(filename)
        if target != original {
            try FileManager.default.copyItem(at: original, to: target)
        }
        let opener = VaultSession(stateDirectory: dir.appendingPathComponent("state-\(filename)"))
        let vault = try await opener.openLocalVault(at: target, password: password)
        #expect(vault.items.count == 1)
        #expect(vault.items.first?.name == "Extension Test")
    }
}
#endif

@Test func localVaultLogoutClearsOfflineSessionBookmarkAndDoesNotReuseOldSession() async throws {
    let dir = FileManager.default.temporaryDirectory.appendingPathComponent("claviger-logout-test-\(UUID().uuidString)")
    let stateDir = dir.appendingPathComponent("state")
    let vaultFile = dir.appendingPathComponent("Active.dat")
    try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
    defer { try? FileManager.default.removeItem(at: dir) }

    let password = "correct-horse-battery-staple!"
    let session = VaultSession(stateDirectory: stateDir)
    _ = try await session.createLocalVault(at: vaultFile, password: password, kdf: LocalVaultKDF(type: 0, iterations: 5000))
    #expect(await session.offlineAccount() != nil)
    #expect(await session.localVaultURL()?.standardizedFileURL.resolvingSymlinksInPath() == vaultFile.standardizedFileURL.resolvingSymlinksInPath())

    try await session.enrollPIN("123456", length: .six)
    let enrolledPIN = await session.pinState()
    #expect(enrolledPIN.enrolled)
    #expect(enrolledPIN.length == .six)

    try await session.logOut()
    #expect(await session.offlineAccount() == nil)
    #expect(await session.localVaultURL() == nil)
    let afterLogoutPIN = await session.pinState()
    #expect(!afterLogoutPIN.enrolled)

    _ = try await session.openLocalVault(at: vaultFile, password: password)
    #expect(await session.offlineAccount() != nil)
    let afterReopenPIN = await session.pinState()
    #expect(!afterReopenPIN.enrolled)
    try await session.logOut()
}

@Test func localVaultReunlockRecoversReadWriteAfterAtomicReplaceAndLock() async throws {
    let dir = FileManager.default.temporaryDirectory.appendingPathComponent("claviger-issue8-reunlock-\(UUID().uuidString)")
    let stateDir = dir.appendingPathComponent("state")
    let vaultFile = dir.appendingPathComponent("vault-backup.dat")
    try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
    defer { try? FileManager.default.removeItem(at: dir) }

    let password = "correct-horse-battery-staple!"
    let fastKDF = LocalVaultKDF(type: 0, iterations: 5000)

    var session: VaultSession? = VaultSession(stateDirectory: stateDir)
    let created = try await session!.createLocalVault(at: vaultFile, password: password, kdf: fastKDF)
    #expect(!created.stale)

    // First import (triggers coordinatedUpdate / replaceItemAt)
    let firstCSV = """
    Title,URL,Username,Password,Notes,OTPAuth
    1Password Login,https://example.com,alice@example.com,first-import-password,from 1pux,
    """
    let firstPlan = try VaultImporter.parse(
        data: Data(firstCSV.utf8),
        fileName: "first.csv",
        format: .applePasswordsCSV
    )
    let firstImport = try await session!.importPlan(firstPlan)
    #expect(firstImport.importedCount == 1)

    // Lock and re-unlock in the same session
    await session!.lock()
    let reunlocked = try await session!.unlock(password: password)
    #expect(!reunlocked.stale)
    #expect(reunlocked.items.count == 1)

    // Second import (e.g., Apple Passwords CSV) must succeed immediately without falling back to offline mode
    let secondCSV = """
    Title,URL,Username,Password,Notes,OTPAuth
    Apple Passwords Login,https://apple.example.org,bob@example.org,second-import-password,from csv,
    """
    let secondPlan = try VaultImporter.parse(
        data: Data(secondCSV.utf8),
        fileName: "passwords.csv",
        format: .applePasswordsCSV
    )
    let secondImport = try await session!.importPlan(secondPlan)
    #expect(secondImport.importedCount == 1)

    // Lock and release session (simulating app quit + relaunch + bookmark resolution)
    await session!.lock()
    session = nil
    let relaunched = VaultSession(stateDirectory: stateDir)
    _ = try await relaunched.restore()
    let relaunchedOpen = try await relaunched.unlock(password: password)
    #expect(!relaunchedOpen.stale)
    #expect(relaunchedOpen.items.count == 2)

    try await relaunched.logOut()
}

#if CLAVIGER_WRITE_BUILD
@Test func localVaultOfflineReadOnlyEmitsLocalVaultOfflineAndRecoversViaSyncAndReconnect() async throws {
    let dir = FileManager.default.temporaryDirectory.appendingPathComponent("claviger-issue8-offline-\(UUID().uuidString)")
    let stateDir = dir.appendingPathComponent("state")
    let vaultFile = dir.appendingPathComponent("vault-backup.dat")
    let parkedFile = dir.appendingPathComponent("vault-backup-parked.dat")
    let movedFile = dir.appendingPathComponent("vault-backup-moved.dat")
    try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
    defer { try? FileManager.default.removeItem(at: dir) }

    let password = "correct-horse-battery-staple!"
    let fastKDF = LocalVaultKDF(type: 0, iterations: 5000)

    let session = VaultSession(stateDirectory: stateDir)
    _ = try await session.createLocalVault(at: vaultFile, password: password, kdf: fastKDF)
    _ = try await session.createItem(
        name: "Existing Item",
        notes: "cached offline",
        details: .login(NewLogin(username: "user@example.com", password: "secret", website: "https://example.com"))
    )
    _ = try await session.acknowledgeCreate()
    await session.lock()

    // Simulate vault file temporarily unreachable (e.g., evicted/disconnected iCloud Drive file)
    try FileManager.default.moveItem(at: vaultFile, to: parkedFile)
    // Also remove bookmark so stale bookmark cannot follow the parked file across rename
    try? FileManager.default.removeItem(at: stateDir.appendingPathComponent("local-vault.bookmark"))

    let offlineOpen = try await session.unlock(password: password)
    #expect(offlineOpen.stale)
    #expect(offlineOpen.items.count == 1)

    let importCSV = """
    Title,URL,Username,Password,Notes,OTPAuth
    CSV Entry,https://csv.example.com,csv@example.com,csv-password,,
    """
    let importPlan = try VaultImporter.parse(
        data: Data(importCSV.utf8),
        fileName: "apple-passwords.csv",
        format: .applePasswordsCSV
    )

    // Import while offline must throw .localVaultOffline (NEVER misleading .locked)
    await #expect(throws: PilotError.localVaultOffline) {
        _ = try await session.importPlan(importPlan)
    }
    let description = try #require(PilotError.localVaultOffline.errorDescription)
    #expect(!description.contains("Unlock the vault"))
    #expect(description.lowercased().contains("read-only offline"))

    // Sync while still unreachable must also throw .localVaultOffline
    await #expect(throws: PilotError.localVaultOffline) {
        _ = try await session.sync()
    }

    // Restore file to original path: sync() must automatically reconnect and restore read-write access
    try FileManager.default.moveItem(at: parkedFile, to: vaultFile)
    let synced = try await session.sync()
    #expect(!synced.stale)
    let importedAfterSync = try await session.importPlan(importPlan)
    #expect(importedAfterSync.importedCount == 1)

    // Test explicit reconnectLocalVault(at:) when file has moved to a new path
    await session.lock()
    try FileManager.default.moveItem(at: vaultFile, to: movedFile)
    try? FileManager.default.removeItem(at: stateDir.appendingPathComponent("local-vault.bookmark"))

    let offlineAgain = try await session.unlock(password: password)
    #expect(offlineAgain.stale)
    await #expect(throws: PilotError.localVaultOffline) {
        _ = try await session.sync()
    }

    // Wrong vault file must be rejected
    let otherFile = dir.appendingPathComponent("other.dat")
    let otherSession = VaultSession(stateDirectory: dir.appendingPathComponent("other-state"))
    _ = try await otherSession.createLocalVault(at: otherFile, password: password, kdf: fastKDF)
    await otherSession.lock()
    await #expect(throws: Error.self) {
        _ = try await session.reconnectLocalVault(at: otherFile)
    }

    // Reconnecting to the moved vault file succeeds without signing out
    let reconnected = try await session.reconnectLocalVault(at: movedFile)
    #expect(!reconnected.stale)
    #expect(reconnected.items.count == 2)
    #expect(await session.localVaultURL()?.standardizedFileURL.resolvingSymlinksInPath() == movedFile.standardizedFileURL.resolvingSymlinksInPath())

    // Subsequent write/import persists to the reconnected file
    let postReconnectCSV = """
    Title,URL,Username,Password,Notes,OTPAuth
    Post-Reconnect Entry,https://after.example.com,after@example.com,after-password,,
    """
    let postReconnectPlan = try VaultImporter.parse(
        data: Data(postReconnectCSV.utf8),
        fileName: "after.csv",
        format: .applePasswordsCSV
    )
    let importedAfterReconnect = try await session.importPlan(postReconnectPlan)
    #expect(importedAfterReconnect.importedCount == 1)
    try await session.logOut()
}
#endif
