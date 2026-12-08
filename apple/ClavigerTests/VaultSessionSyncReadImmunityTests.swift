import Dispatch
import Foundation
import Testing
@testable import ClavigerCore

#if CLAVIGER_FIXTURE_BUILD && CLAVIGER_WRITE_BUILD
@Test func syncReadsSucceedUnder50msWhileVaultSessionActorIsBlockedAndClearOnLock() async throws {
    let dir = FileManager.default.temporaryDirectory.appendingPathComponent("claviger-sync-immunity-\(UUID().uuidString)")
    let stateDir = dir.appendingPathComponent("state")
    let vaultFile = dir.appendingPathComponent("Immunity.claviger")
    try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
    defer { try? FileManager.default.removeItem(at: dir) }

    let password = "sync-immunity-test-password-2026"
    let fastKDF = LocalVaultKDF(type: 0, iterations: 5000)
    let session = VaultSession(stateDirectory: stateDir)
    _ = try await session.createLocalVault(at: vaultFile, password: password, kdf: fastKDF)

    let created = try await session.createItem(
        name: "Actor Blocked Login",
        notes: "Immunity test note",
        details: .login(NewLogin(
            username: "blocked-user@claviger.invalid",
            password: "blocked-pass-secret-42",
            website: "https://blocked.claviger.invalid"
        ))
    )
    let itemID = try #require(created.items.first?.id)
    let draft = try await session.prepareItemEdit(item: itemID)
    _ = try await session.saveItemEdits(draft.id, changes: [.totp("JBSWY3DPEHPK3PXP")])

    // Deliberately wedge actor VaultSession synchronously on a background thread.
    let started = DispatchSemaphore(value: 0)
    let release = DispatchSemaphore(value: 0)
    let blocker = Task.detached(priority: .userInitiated) {
        await session.fixtureBlockActorSynchronously(started: started, release: release)
    }
    let entered: Bool = await withCheckedContinuation { cont in
        DispatchQueue.global(qos: .userInitiated).async {
            cont.resume(returning: started.wait(timeout: .now() + .seconds(5)) == .success)
        }
    }
    #expect(entered)

    // While actor VaultSession is 100% blocked, all nonisolated sync reads MUST succeed in < 50 ms!
    let start = ContinuousClock.now

    let detail = session.detailSync(for: itemID)
    #expect(detail?.summary.id == itemID)
    #expect(detail?.hasTOTP == true)
    #expect(detail?.fields.first(where: { $0.id == "username" })?.value == "blocked-user@claviger.invalid")

    let userDisclosure = try session.requestSync(.copy(field: "username"), item: itemID)
    guard case .value(let copiedUser) = userDisclosure else {
        Issue.record("Expected username value while actor blocked")
        release.signal()
        await blocker.value
        return
    }
    #expect(copiedUser == "blocked-user@claviger.invalid")

    let passDisclosure = try session.requestSync(.copy(field: "password"), item: itemID)
    guard case .value(let copiedPass) = passDisclosure else {
        Issue.record("Expected password value while actor blocked")
        release.signal()
        await blocker.value
        return
    }
    #expect(copiedPass == "blocked-pass-secret-42")

    let totpCopy = try session.requestSync(.copyTOTP, item: itemID)
    guard case .value(let totpDigits) = totpCopy else {
        Issue.record("Expected TOTP digits while actor blocked")
        release.signal()
        await blocker.value
        return
    }
    #expect(totpDigits.count == 6 && totpDigits.allSatisfy(\.isNumber))

    let totpShow = try session.requestSync(.showTOTP, item: itemID)
    guard case .rotating(let initialCode, let leaseID) = totpShow else {
        Issue.record("Expected rotating TOTP lease while actor blocked")
        release.signal()
        await blocker.value
        return
    }
    #expect(initialCode.code.count == 6)

    let refreshedCode = session.currentCodeSync(lease: leaseID)
    #expect(refreshedCode?.code.count == 6)

    session.cancelDisclosureSync()
    #expect(session.currentCodeSync(lease: leaseID) == nil)

    let elapsed = start.duration(to: .now)
    #expect(elapsed < .milliseconds(50), "All sync reads while actor blocked took \(elapsed), expected < 50ms")

    // Immediate off-actor invalidation works even while actor is still blocked.
    session.invalidateReadSnapshotSync()
    #expect(session.detailSync(for: itemID) == nil)
    #expect(throws: PilotError.locked) {
        _ = try session.requestSync(.copy(field: "password"), item: itemID)
    }

    // Release actor, reopen, then verify actor lock() clears the read snapshot too.
    release.signal()
    await blocker.value
    await session.lock()

    _ = try await session.openLocalVault(at: vaultFile, password: password)
    #expect(session.detailSync(for: itemID)?.summary.id == itemID)

    await session.lock()
    #expect(session.detailSync(for: itemID) == nil)
    #expect(throws: PilotError.locked) {
        _ = try session.requestSync(.copy(field: "username"), item: itemID)
    }
    #expect(session.currentCodeSync(lease: leaseID) == nil)
}

@Test func selectingTwentyItemsTriggersZeroSnapshotDecodesAndAtMostOneConfigProbePerGeneration() async throws {
    let dir = FileManager.default.temporaryDirectory.appendingPathComponent("claviger-attach-cache-\(UUID().uuidString)")
    let stateDir = dir.appendingPathComponent("state")
    let vaultFile = dir.appendingPathComponent("AttachCache.claviger")
    try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
    defer { try? FileManager.default.removeItem(at: dir) }

    let password = "attach-cache-test-password-2026"
    let fastKDF = LocalVaultKDF(type: 0, iterations: 5000)
    let session = VaultSession(stateDirectory: stateDir)
    _ = try await session.createLocalVault(at: vaultFile, password: password, kdf: fastKDF)

    var itemIDs: [UUID] = []
    for index in 1...22 {
        let pres = try await session.createItem(
            name: String(format: "Cache Item %02d", index),
            notes: "Note \(index)",
            details: .login(NewLogin(
                username: "user\(index)@claviger.invalid",
                password: "pass\(index)-secret",
                website: "https://item\(index).claviger.invalid"
            ))
        )
        if case .saved(let id) = pres.itemCreation {
            itemIDs.append(id)
        }
    }
    #expect(itemIDs.count == 22)

    // 1. Local vault: selecting 20 items -> 0 full-payload JSON decodes, 0 config probes.
    session.fixtureResetAttachmentCounters()
    for id in itemIDs.prefix(20) {
        #expect(session.detailSync(for: id)?.summary.id == id)
        let state = await session.attachmentWriteState(item: id)
        #expect(state == .available)
    }
    #expect(session.fixtureAttachmentSnapshotDecodeCount() == 0)
    #expect(session.fixtureAttachmentConfigProbeCount() == 0)

    // 2. Online vault: selecting 20 items (both concurrent burst + sequential) -> 0 snapshot decodes, <= 1 /api/config probe!
    session.fixtureSimulateOnlineAccountForAttachmentCache()
    session.fixtureSetAttachmentConfigProbe {
        try? await Task.sleep(for: .milliseconds(15))
        return true
    }
    session.fixtureResetAttachmentCounters()

    // Concurrent burst of 10 selections + sequential 10 selections = 20 items in one sync generation
    await withTaskGroup(of: AttachmentWriteState.self) { group in
        for id in itemIDs.prefix(10) {
            #expect(session.detailSync(for: id)?.summary.id == id)
            group.addTask {
                await session.attachmentWriteState(item: id)
            }
        }
        for await state in group {
            #expect(state == .available)
        }
    }
    for id in itemIDs[10..<20] {
        #expect(session.detailSync(for: id)?.summary.id == id)
        let state = await session.attachmentWriteState(item: id)
        #expect(state == .available)
    }

    #expect(session.fixtureAttachmentSnapshotDecodeCount() == 0)
    #expect(session.fixtureAttachmentConfigProbeCount() == 1)

    // 3. After a new sync generation, at most 1 fresh probe fires across 5 more selections, still 0 snapshot decodes.
    session.fixtureSimulateOnlineAccountForAttachmentCache()
    for id in itemIDs.prefix(5) {
        let state = await session.attachmentWriteState(item: id)
        #expect(state == .available)
    }
    #expect(session.fixtureAttachmentSnapshotDecodeCount() == 0)
    #expect(session.fixtureAttachmentConfigProbeCount() == 2)

    await session.lock()
}
#endif

@MainActor
@Test func synchronousSelectionCoordinatorNeverFlashesNilAndDeduplicates() {
    struct MiniDetail: Equatable, Sendable { let id: UUID }
    let id1 = UUID()
    let id2 = UUID()
    var history: [MiniDetail?] = []
    let coordinator = SelectionDetailCoordinator<MiniDetail> { history.append($0) }

    let d1 = coordinator.sync(
        to: id1,
        detailID: \.id,
        onClear: {},
        onStartLoad: { _ in },
        loadSync: { _ in .loaded(MiniDetail(id: id1)) }
    )
    #expect(d1 == .load(id1))
    #expect(coordinator.detail == MiniDetail(id: id1))

    let dup1 = coordinator.sync(
        to: id1,
        detailID: \.id,
        onClear: {},
        onStartLoad: { _ in Issue.record("Duplicate sync must be noop") },
        loadSync: { _ in .loaded(MiniDetail(id: id1)) }
    )
    #expect(dup1 == .noop)

    let d2 = coordinator.sync(
        to: id2,
        detailID: \.id,
        onClear: {},
        onStartLoad: { _ in },
        loadSync: { _ in .loaded(MiniDetail(id: id2)) }
    )
    #expect(d2 == .load(id2))
    #expect(history == [MiniDetail(id: id1), MiniDetail(id: id2)])

    let cleared = coordinator.sync(
        to: nil,
        detailID: \.id,
        onClear: {},
        onStartLoad: { _ in },
        loadSync: { _ in .missing }
    )
    #expect(cleared == .clear)
    #expect(history == [MiniDetail(id: id1), MiniDetail(id: id2), nil])
}
