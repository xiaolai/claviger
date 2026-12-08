import Foundation
import Testing
@testable import ClavigerCore

private struct FakeDetail: Equatable, Sendable {
    let id: UUID
    let label: String
}

@MainActor
@Test func switchingSelectionNeverFlashesNilDetail() async {
    let id1 = UUID()
    let id2 = UUID()
    let detail1 = FakeDetail(id: id1, label: "Item 1")
    let detail2 = FakeDetail(id: id2, label: "Item 2")

    var observed: [FakeDetail?] = []
    let coordinator = SelectionDetailCoordinator<FakeDetail> { observed.append($0) }

    // 1. Cold start -> id1
    let d1 = coordinator.sync(
        to: id1,
        detailID: \.id,
        onClear: {},
        onStartLoad: { _ in },
        load: { _ in .loaded(detail1) }
    )
    #expect(d1 == .load(id1))
    await coordinator.awaitCurrentTask()
    #expect(coordinator.detail == detail1)
    #expect(observed == [detail1])

    // 2. Switch id1 -> id2 with a suspended loader so we inspect mid-flight state!
    var resumeSecondLoad: CheckedContinuation<SelectionLoadOutcome<FakeDetail>, Never>?
    let d2 = coordinator.sync(
        to: id2,
        detailID: \.id,
        onClear: {},
        onStartLoad: { _ in },
        load: { _ in
            await withCheckedContinuation { cont in
                resumeSecondLoad = cont
            }
        }
    )
    #expect(d2 == .load(id2))
    #expect(coordinator.pendingSelectionID == id2)
    // Detail MUST remain detail1 synchronously and while id2 is in-flight — NEVER nil!
    #expect(coordinator.detail == detail1)

    await Task.yield()
    #expect(coordinator.detail == detail1)
    #expect(observed == [detail1])

    resumeSecondLoad?.resume(returning: .loaded(detail2))
    await coordinator.awaitCurrentTask()

    #expect(coordinator.detail == detail2)
    #expect(coordinator.loadedSelectionID == id2)
    #expect(coordinator.pendingSelectionID == nil)
    // Complete transition history: detail1 -> detail2 with ZERO nil flash!
    #expect(observed == [detail1, detail2])
}

@MainActor
@Test func duplicateSyncSelectionDuringInFlightLoadDoesNotCancelTask() async {
    let id1 = UUID()
    let id2 = UUID()
    let detail1 = FakeDetail(id: id1, label: "Item 1")
    let detail2 = FakeDetail(id: id2, label: "Item 2")

    let coordinator = SelectionDetailCoordinator<FakeDetail>()
    coordinator.sync(
        to: id1,
        detailID: \.id,
        onClear: {},
        onStartLoad: { _ in },
        load: { _ in .loaded(detail1) }
    )
    await coordinator.awaitCurrentTask()
    #expect(coordinator.detail == detail1)

    var loadStarts = 0
    var wasCancelled = false
    var resumeLoad: CheckedContinuation<Void, Never>?

    let firstDecision = coordinator.sync(
        to: id2,
        detailID: \.id,
        onClear: {},
        onStartLoad: { _ in },
        load: { _ in
            loadStarts += 1
            await withCheckedContinuation { (cont: CheckedContinuation<Void, Never>) in
                resumeLoad = cont
            }
            if Task.isCancelled {
                wasCancelled = true
                return .stale
            }
            return .loaded(detail2)
        }
    )
    #expect(firstDecision == .load(id2))
    await Task.yield()
    #expect(loadStarts == 1)

    // Duplicate syncSelection(id2) while id2 is still loading (e.g., VaultWindow .onChange mirror)
    let duplicateDecision = coordinator.sync(
        to: id2,
        detailID: \.id,
        onClear: {},
        onStartLoad: { _ in Issue.record("Duplicate sync must not restart load") },
        load: { _ in
            loadStarts += 1
            return .loaded(detail2)
        }
    )
    #expect(duplicateDecision == .noop)
    #expect(coordinator.detail == detail1)
    #expect(coordinator.pendingSelectionID == id2)
    #expect(coordinator.activeTask != nil)

    resumeLoad?.resume()
    await coordinator.awaitCurrentTask()

    #expect(!wasCancelled)
    #expect(loadStarts == 1)
    #expect(coordinator.detail == detail2)
    #expect(coordinator.loadedSelectionID == id2)

    // Duplicate syncSelection(id2) after load completed is also a no-op
    let postLoadDuplicate = coordinator.sync(
        to: id2,
        detailID: \.id,
        onClear: {},
        onStartLoad: { _ in Issue.record("Post-load duplicate sync must be noop") },
        load: { _ in
            loadStarts += 1
            return .loaded(detail2)
        }
    )
    #expect(postLoadDuplicate == .noop)
    #expect(loadStarts == 1)
}

@MainActor
@Test func clearingSelectionSetsDetailToNilAndCancelsInFlightLoad() async {
    let id1 = UUID()
    let detail1 = FakeDetail(id: id1, label: "Item 1")

    var observed: [FakeDetail?] = []
    var clearCount = 0
    let coordinator = SelectionDetailCoordinator<FakeDetail> { observed.append($0) }

    coordinator.sync(
        to: id1,
        detailID: \.id,
        onClear: { clearCount += 1 },
        onStartLoad: { _ in },
        load: { _ in .loaded(detail1) }
    )
    await coordinator.awaitCurrentTask()
    #expect(coordinator.detail == detail1)

    // Clear id1 -> nil
    let clearDecision = coordinator.sync(
        to: nil,
        detailID: \.id,
        onClear: { clearCount += 1 },
        onStartLoad: { _ in },
        load: { _ in .missing }
    )
    #expect(clearDecision == .clear)
    #expect(clearCount == 1)
    #expect(coordinator.detail == nil)
    #expect(coordinator.loadedSelectionID == nil)
    #expect(coordinator.pendingSelectionID == nil)
    #expect(observed == [detail1, nil])

    // Redundant nil -> nil is a no-op
    let secondNil = coordinator.sync(
        to: nil,
        detailID: \.id,
        onClear: { clearCount += 1 },
        onStartLoad: { _ in },
        load: { _ in .missing }
    )
    #expect(secondNil == .noop)
    #expect(clearCount == 1)
}

@MainActor
@Test func forceReloadRefreshesDetailInPlaceWithoutNilFlashAndMissingClearsDetail() async {
    let id1 = UUID()
    let v1 = FakeDetail(id: id1, label: "v1")
    let v2 = FakeDetail(id: id1, label: "v2")

    var observed: [FakeDetail?] = []
    let coordinator = SelectionDetailCoordinator<FakeDetail> { observed.append($0) }

    coordinator.sync(
        to: id1,
        detailID: \.id,
        onClear: {},
        onStartLoad: { _ in },
        load: { _ in .loaded(v1) }
    )
    await coordinator.awaitCurrentTask()
    #expect(observed == [v1])

    // Force reload after edit/sync: updates v1 -> v2 with ZERO nil flash!
    let reloadDecision = coordinator.sync(
        to: id1,
        forceReload: true,
        detailID: \.id,
        onClear: {},
        onStartLoad: { _ in },
        load: { _ in .loaded(v2) }
    )
    #expect(reloadDecision == .load(id1))
    #expect(coordinator.detail == v1)
    await coordinator.awaitCurrentTask()
    #expect(coordinator.detail == v2)
    #expect(observed == [v1, v2])

    // Genuine missing detail clears detail and allows retry
    coordinator.sync(
        to: id1,
        forceReload: true,
        detailID: \.id,
        onClear: {},
        onStartLoad: { _ in },
        load: { _ in .missing }
    )
    await coordinator.awaitCurrentTask()
    #expect(coordinator.detail == nil)
    #expect(coordinator.loadedSelectionID == nil)
    #expect(observed == [v1, v2, nil])
}
