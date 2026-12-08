import Foundation

public enum SelectionSyncDecision: Equatable, Sendable {
    case noop
    case clear
    case load(UUID)
}

public enum SelectionLoadOutcome<Detail: Sendable>: Sendable {
    case loaded(Detail)
    case missing
    case failed
    case stale
}

@MainActor
public final class SelectionDetailCoordinator<Detail: Sendable> {
    public private(set) var detail: Detail?
    public private(set) var pendingSelectionID: UUID?
    public private(set) var loadedSelectionID: UUID?
    public private(set) var activeTask: Task<Void, Never>?

    private var activeRequestToken: UInt64 = 0
    private let onDetailChanged: @MainActor (Detail?) -> Void

    public init(onDetailChanged: @escaping @MainActor (Detail?) -> Void = { _ in }) {
        self.onDetailChanged = onDetailChanged
    }

    public func decision(
        for id: UUID?,
        detailID: (Detail) -> UUID,
        forceReload: Bool = false
    ) -> SelectionSyncDecision {
        if !forceReload {
            if let id {
                if id == pendingSelectionID && activeTask != nil {
                    return .noop
                }
                if id == loadedSelectionID && detail.map(detailID) == id && activeTask == nil {
                    return .noop
                }
            } else {
                if pendingSelectionID == nil && loadedSelectionID == nil && detail == nil && activeTask == nil {
                    return .noop
                }
            }
        }
        return id.map(SelectionSyncDecision.load) ?? .clear
    }

    @discardableResult
    public func sync(
        to id: UUID?,
        forceReload: Bool = false,
        detailID: @escaping @MainActor (Detail) -> UUID,
        onClear: @MainActor () -> Void,
        onStartLoad: @MainActor (UUID) -> Void,
        load: @escaping @MainActor (UUID) async -> SelectionLoadOutcome<Detail>
    ) -> SelectionSyncDecision {
        let next = decision(for: id, detailID: detailID, forceReload: forceReload)
        switch next {
        case .noop:
            return .noop

        case .clear:
            activeRequestToken &+= 1
            activeTask?.cancel()
            activeTask = nil
            pendingSelectionID = nil
            loadedSelectionID = nil
            setDetail(nil)
            onClear()
            return .clear

        case .load(let targetID):
            activeRequestToken &+= 1
            let token = activeRequestToken
            activeTask?.cancel()
            activeTask = nil
            pendingSelectionID = targetID
            onStartLoad(targetID)
            activeTask = Task { @MainActor [weak self] in
                let outcome = await load(targetID)
                guard let self, !Task.isCancelled, self.activeRequestToken == token else { return }
                self.pendingSelectionID = nil
                self.activeTask = nil
                switch outcome {
                case .loaded(let loadedDetail):
                    self.loadedSelectionID = targetID
                    self.setDetail(loadedDetail)
                case .missing:
                    self.loadedSelectionID = nil
                    self.setDetail(nil)
                case .failed:
                    self.loadedSelectionID = nil
                    if let current = self.detail, detailID(current) != targetID {
                        self.setDetail(nil)
                    }
                case .stale:
                    break
                }
            }
            return .load(targetID)
        }
    }

    /// Synchronous off-actor path for in-memory decrypted snapshots (zero Task / zero await / zero nil flash).
    @discardableResult
    public func sync(
        to id: UUID?,
        forceReload: Bool = false,
        detailID: (Detail) -> UUID,
        onClear: () -> Void,
        onStartLoad: (UUID) -> Void,
        loadSync: (UUID) -> SelectionLoadOutcome<Detail>
    ) -> SelectionSyncDecision {
        let next = decision(for: id, detailID: detailID, forceReload: forceReload)
        switch next {
        case .noop:
            return .noop

        case .clear:
            activeRequestToken &+= 1
            activeTask?.cancel()
            activeTask = nil
            pendingSelectionID = nil
            loadedSelectionID = nil
            setDetail(nil)
            onClear()
            return .clear

        case .load(let targetID):
            activeRequestToken &+= 1
            activeTask?.cancel()
            activeTask = nil
            pendingSelectionID = nil
            onStartLoad(targetID)
            let outcome = loadSync(targetID)
            switch outcome {
            case .loaded(let loadedDetail):
                loadedSelectionID = targetID
                setDetail(loadedDetail)
            case .missing:
                loadedSelectionID = nil
                setDetail(nil)
            case .failed:
                loadedSelectionID = nil
                if let current = detail, detailID(current) != targetID {
                    setDetail(nil)
                }
            case .stale:
                break
            }
            return .load(targetID)
        }
    }

    public func applyExternalDetail(_ updated: Detail, id: UUID) {
        loadedSelectionID = id
        setDetail(updated)
    }

    public func awaitCurrentTask() async {
        await activeTask?.value
    }

    public func reset() {
        activeRequestToken &+= 1
        activeTask?.cancel()
        activeTask = nil
        pendingSelectionID = nil
        loadedSelectionID = nil
        setDetail(nil)
    }

    private func setDetail(_ newValue: Detail?) {
        detail = newValue
        onDetailChanged(newValue)
    }
}
