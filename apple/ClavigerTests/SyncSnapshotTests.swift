import Foundation
import Testing
@testable import ClavigerCore

@Test func touchIDEnrollmentIsScopedAndOlderSnapshotsRemainReadable() throws {
    let directory = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
    let store = VaultStorage(directory: directory)
    let other = VaultStorage(directory: directory.appendingPathComponent("other-account"))
    let account = Account(server: "https://localhost", id: UUID(), email: "fixture@claviger.invalid", device: UUID())
    let settings = PasswordSettings(type: 0, iterations: 600000)
    let original = Snapshot(account: account, settings: settings, wrappedKey: "wrapped", payload: Data())
    let changed = Snapshot(account: account, settings: settings, wrappedKey: "rotated", payload: Data())
    let enrollment = UUID()
    let binding = store.touchIDBinding(for: original, enrollment: enrollment)
    #expect(binding != store.touchIDBinding(for: changed, enrollment: enrollment))
    #expect(binding != other.touchIDBinding(for: original, enrollment: enrollment))
    #expect(binding != store.touchIDBinding(for: original, enrollment: UUID()))
    let data = try JSONEncoder().encode(StoredVault(snapshot: original, refresh: nil))
    #expect(try JSONDecoder().decode(StoredVault.self, from: data).touchIDEnrollment == nil)
    let enrolled = try JSONEncoder().encode(StoredVault(snapshot: original, refresh: nil, touchIDEnrollment: enrollment))
    #expect(try JSONDecoder().decode(StoredVault.self, from: enrolled).touchIDEnrollment == enrollment)
}

@Test func competingSessionCannotOwnTheSameStoreUntilLogout() async throws {
    let directory = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
    defer { try? FileManager.default.removeItem(at: directory) }
    let first = VaultSession(stateDirectory: directory)
    let second = VaultSession(stateDirectory: directory)
    _ = try await first.restore()
    await first.lock()
    await #expect(throws: PilotError.storeInUse) { try await second.restore() }
    try await first.logOut()
    let snapshot = try await second.restore()
    #expect(snapshot == nil)
}

@Test func revokedSnapshotIsNotEvenOpenedOnRestore() throws {
    let directory = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
    let storage = VaultStorage(directory: directory)
    let owner = try storage.acquireOwner()
    defer {
        withExtendedLifetime(owner) {}
        try? FileManager.default.removeItem(at: directory)
    }
    let priorSnapshot = directory.appendingPathComponent("snapshot.v1.sealed")
    try Data("unused fixture".utf8).write(to: priorSnapshot)
    try Data().write(to: directory.appendingPathComponent("snapshot.revoked"))
    #expect(try storage.read() == nil)
    #expect(FileManager.default.fileExists(atPath: priorSnapshot.path))
}

@Test func snapshotValidationRejectsAccountKeySwapDuplicateAndUnknownActivePolicy() throws {
    let account = Account(server: "https://localhost", id: UUID(), email: "fixture@example.test", device: UUID())
    let settings = PasswordSettings(type: 0, iterations: 600000)
    let id = UUID().uuidString
    let profile = ["Id": account.id.uuidString, "Email": account.email, "Key": "fixture-wrapper", "SecurityStamp": "fixture-stamp"]
    func snapshot(_ profile: [String: String], _ ciphers: [[String: String]], _ policies: [[String: Bool]]) throws -> Snapshot {
        Snapshot(account: account, settings: settings, wrappedKey: "fixture-wrapper",
                 payload: try JSONSerialization.data(withJSONObject: ["Profile": profile, "Ciphers": ciphers, "Policies": policies]))
    }
    let conflictingAliases = try JSONSerialization.data(withJSONObject:
        ["Profile": profile, "Ciphers": [["Id": id]], "ciphers": []] as [String: Any])
    #expect(throws: PilotError.invalidSnapshot) { try SyncMetadata.validated(conflictingAliases) }
    let valid = try snapshot(profile, [["Id": id]], [])
    try valid.validate()
    let duplicate = try snapshot(profile, [["Id": id], ["Id": id]], [])
    #expect(throws: PilotError.invalidSnapshot) { try duplicate.validate() }
    let policy = try snapshot(profile, [["Id": id]], [["Enabled": true]])
    #expect(throws: PilotError.unsupportedPolicy) { try policy.validate() }
    var altered = profile
    altered["Key"] = "a-different-wrapper"
    let swapped = try snapshot(altered, [["Id": id]], [])
    #expect(throws: PilotError.invalidSnapshot) { try swapped.validate() }
}


@Test func orphanedCiphertextIsRemovedWhenNoKeychainEntryExists() throws {
    let directory = FileManager.default.temporaryDirectory.appendingPathComponent("claviger-orphan-" + UUID().uuidString)
    try FileManager.default.createDirectory(at: directory, withIntermediateDirectories: false)
    defer { try? FileManager.default.removeItem(at: directory) }
    let path = directory.appendingPathComponent("snapshot.v1.sealed")
    try Data("synthetic orphan ciphertext".utf8).write(to: path)
    let storage = VaultStorage(directory: directory)
    #expect(try storage.read() == nil)
    #expect(!FileManager.default.fileExists(atPath: path.path))
}
