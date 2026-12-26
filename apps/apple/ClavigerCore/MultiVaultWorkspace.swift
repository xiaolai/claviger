import Foundation

public struct MountedVaultDescriptor: Identifiable, Hashable, Sendable {
    public let id: UUID
    public let name: String
    public let url: URL
    public let itemCount: Int

    public init(id: UUID = UUID(), name: String, url: URL, itemCount: Int) {
        self.id = id
        self.name = name
        self.url = url
        self.itemCount = itemCount
    }
}

public enum VaultWorkspaceScope: Hashable, Sendable {
    case allVaults
    case primary
    case mounted(UUID)
}

public struct WorkspaceItemRef: Hashable, Sendable {
    public let vaultID: UUID?
    public let itemID: UUID

    public init(vaultID: UUID? = nil, itemID: UUID) {
        self.vaultID = vaultID
        self.itemID = itemID
    }
}

public struct WorkspaceInactiveItem: Identifiable, Hashable, Sendable {
    public let vaultID: UUID?
    public let vaultName: String?
    public let item: InactiveVaultItem

    public var id: WorkspaceItemRef {
        WorkspaceItemRef(vaultID: vaultID, itemID: item.id)
    }

    public init(vaultID: UUID? = nil, vaultName: String? = nil, item: InactiveVaultItem) {
        self.vaultID = vaultID
        self.vaultName = vaultName
        self.item = item
    }
}

public struct EmptyTrashOutcome: Sendable {
    public let primaryResult: VaultPresentation?
    public let updatedMountedVaults: [UUID: VaultPresentation]

    public var mountedUpdated: Bool { !updatedMountedVaults.isEmpty }
}

public struct EmptyTrashPartialError: Error, @unchecked Sendable {
    public let outcome: EmptyTrashOutcome
    public let underlyingError: Error
    public let failedVaultID: UUID?
}

@MainActor
public final class MountedVaultStore {
    public struct Entry {
        public let descriptor: MountedVaultDescriptor
        public let session: VaultSession
        public let items: [ItemSummary]
        public let inactive: [InactiveVaultItem]
        public let folders: [VaultFolder]
        public let stale: Bool
        public let storageDir: URL
    }

    private struct InFlightMount {
        let cancel: () -> Void
        let wait: () async -> Void
    }

    public private(set) var descriptors: [MountedVaultDescriptor] = []
    private let mountDirectoryRoot: URL
    private var entries = [UUID: Entry]()
    private var pendingCleanupTasks = [UUID: Task<Void, Never>]()
    private var inFlightMounts = [UUID: InFlightMount]()
    private var preservedStandardUploadRecovery = [URL: [String: VaultSession.StandardUploadPending]]()
    private var mountGeneration: UInt64 = 0
    private var terminating = false

    #if DEBUG || CLAVIGER_FIXTURE_BUILD
    enum MountStageForTesting: Sendable {
        case beforeOpenVault
        case afterOpenBeforeCommit
    }
    var onMountStageForTesting: (@MainActor @Sendable (MountStageForTesting) async -> Void)?
    #endif

    public init(mountDirectoryRoot: URL = FileManager.default.temporaryDirectory) {
        self.mountDirectoryRoot = mountDirectoryRoot
    }

    public var isEmpty: Bool { entries.isEmpty }

    public func entry(for vaultID: UUID) -> Entry? {
        entries[vaultID]
    }

    public func session(forVaultID vaultID: UUID?, primary: VaultSession) -> VaultSession? {
        guard let vaultID else { return primary }
        return entries[vaultID]?.session
    }

    public func containsURL(_ url: URL) -> Bool {
        let canonical = url.standardizedFileURL.resolvingSymlinksInPath()
        return descriptors.contains { $0.url.standardizedFileURL.resolvingSymlinksInPath() == canonical }
    }

    public func containsMountedItem(_ itemID: UUID) -> Bool {
        entries.values.contains { entry in
            entry.items.contains(where: { $0.id == itemID }) ||
            entry.inactive.contains(where: { $0.id == itemID })
        }
    }

    public func mount(
        url: URL,
        password: String,
        keyfileURL: URL?,
        primaryVaultURL: URL?,
        isStillValid: @escaping () -> Bool
    ) async throws -> (descriptor: MountedVaultDescriptor, itemCount: Int) {
        guard !terminating else { throw PilotError.locked }
        let canonicalTarget = url.standardizedFileURL.resolvingSymlinksInPath()
        if let primaryURL = primaryVaultURL?.standardizedFileURL.resolvingSymlinksInPath(),
           primaryURL == canonicalTarget {
            throw PilotError.invalidInput
        }
        if descriptors.contains(where: { $0.url.standardizedFileURL.resolvingSymlinksInPath() == canonicalTarget }) {
            throw PilotError.invalidInput
        }

        let startGeneration = mountGeneration
        let mountToken = UUID()
        let storageDir = mountDirectoryRoot
            .appendingPathComponent("claviger-mount-\(UUID().uuidString)", isDirectory: true)
        let secondarySession = VaultSession(stateDirectory: storageDir)
        let workTask = Task<(descriptor: MountedVaultDescriptor, itemCount: Int), Error> { @MainActor in
            defer {
                self.inFlightMounts.removeValue(forKey: mountToken)
            }
            do {
                let keyfileData: Data? = try keyfileURL.map { try LocalVaultEnvelope.coordinatedRead(at: $0) }
                #if DEBUG || CLAVIGER_FIXTURE_BUILD
                if let hook = self.onMountStageForTesting {
                    await hook(.beforeOpenVault)
                }
                #endif
                try Task.checkCancellation()
                let presented = try await secondarySession.openLocalVault(at: url, password: password, keyfileData: keyfileData)
                #if DEBUG || CLAVIGER_FIXTURE_BUILD
                if let hook = self.onMountStageForTesting {
                    await hook(.afterOpenBeforeCommit)
                }
                #endif
                guard !self.terminating,
                      self.mountGeneration == startGeneration,
                      !Task.isCancelled,
                      isStillValid() else {
                    throw PilotError.locked
                }
                if self.descriptors.contains(where: { $0.url.standardizedFileURL.resolvingSymlinksInPath() == canonicalTarget }) {
                    throw PilotError.invalidInput
                }
                if let preserved = self.preservedStandardUploadRecovery.removeValue(forKey: canonicalTarget),
                   !preserved.isEmpty {
                    secondarySession.restoreStandardUploadRecovery(preserved)
                }
                let displayName = url.deletingPathExtension().lastPathComponent
                let descriptor = MountedVaultDescriptor(name: displayName, url: url, itemCount: presented.items.count)
                self.entries[descriptor.id] = Entry(
                    descriptor: descriptor,
                    session: secondarySession,
                    items: presented.items,
                    inactive: presented.inactive,
                    folders: presented.folders,
                    stale: presented.stale,
                    storageDir: storageDir
                )
                self.descriptors.append(descriptor)
                return (descriptor, presented.items.count)
            } catch {
                try? await secondarySession.logOut()
                try? FileManager.default.removeItem(at: storageDir)
                throw error
            }
        }
        inFlightMounts[mountToken] = InFlightMount(
            cancel: { workTask.cancel() },
            wait: { _ = try? await workTask.value }
        )
        return try await withTaskCancellationHandler {
            try await workTask.value
        } onCancel: {
            workTask.cancel()
        }
    }

    private func scheduleCleanup(for entry: Entry) -> Task<Void, Never> {
        let token = UUID()
        let session = entry.session
        let storageDir = entry.storageDir
        let task = Task { [weak self] in
            try? await session.logOut()
            try? FileManager.default.removeItem(at: storageDir)
            _ = self?.pendingCleanupTasks.removeValue(forKey: token)
        }
        pendingCleanupTasks[token] = task
        return task
    }

    private func preserveRecoverySnapshot(for entry: Entry) {
        let canonical = entry.descriptor.url.standardizedFileURL.resolvingSymlinksInPath()
        let snapshot = entry.session.snapshotStandardUploadRecovery()
        if !snapshot.isEmpty {
            preservedStandardUploadRecovery[canonical] = snapshot
        }
    }

    public func unmount(_ id: UUID) -> Entry? {
        guard let removed = entries.removeValue(forKey: id) else { return nil }
        descriptors.removeAll { $0.id == id }
        preserveRecoverySnapshot(for: removed)
        _ = scheduleCleanup(for: removed)
        return removed
    }

    @discardableResult
    public func unmountAll(clearPreservedRecovery: Bool = false) -> [VaultSession] {
        mountGeneration &+= 1
        for activeMount in inFlightMounts.values {
            activeMount.cancel()
        }
        let removed = Array(entries.values)
        entries.removeAll()
        descriptors.removeAll()
        if clearPreservedRecovery {
            preservedStandardUploadRecovery.removeAll()
        } else {
            for entry in removed {
                preserveRecoverySnapshot(for: entry)
            }
        }
        for entry in removed {
            _ = scheduleCleanup(for: entry)
        }
        return removed.map(\.session)
    }

    public func unmountAllAndAwaitCleanup() async {
        terminating = true
        defer { terminating = false }
        while !entries.isEmpty || !inFlightMounts.isEmpty || !pendingCleanupTasks.isEmpty {
            _ = unmountAll(clearPreservedRecovery: true)
            let activeMounts = Array(inFlightMounts.values)
            for activeMount in activeMounts {
                activeMount.cancel()
                await activeMount.wait()
            }
            _ = unmountAll(clearPreservedRecovery: true)
            let tasks = Array(pendingCleanupTasks.values)
            for task in tasks {
                await task.value
            }
        }
        preservedStandardUploadRecovery.removeAll()
    }

    public func updatePresentation(_ result: VaultPresentation, for vaultID: UUID) {
        guard let existing = entries[vaultID] else { return }
        let updatedDescriptor = MountedVaultDescriptor(
            id: existing.descriptor.id,
            name: existing.descriptor.name,
            url: existing.descriptor.url,
            itemCount: result.items.count
        )
        entries[vaultID] = Entry(
            descriptor: updatedDescriptor,
            session: existing.session,
            items: result.items,
            inactive: result.inactive,
            folders: result.folders,
            stale: result.stale,
            storageDir: existing.storageDir
        )
        if let idx = descriptors.firstIndex(where: { $0.id == vaultID }) {
            descriptors[idx] = updatedDescriptor
        }
    }

    public func mergedItems(
        primaryName: String,
        primaryItems: [ItemSummary],
        scope: VaultWorkspaceScope
    ) -> [ItemSummary] {
        let mounted = descriptors.compactMap { desc -> (descriptor: MountedVaultDescriptor, items: [ItemSummary])? in
            guard let entry = entries[desc.id] else { return nil }
            return (entry.descriptor, entry.items)
        }
        return MultiVaultWorkspace.mergedItems(
            primaryName: primaryName,
            primaryItems: primaryItems,
            mountedVaults: mounted,
            scope: scope
        )
    }

    public func mergedInactiveItems(
        primaryName: String,
        primaryItems: [InactiveVaultItem],
        scope: VaultWorkspaceScope
    ) -> [WorkspaceInactiveItem] {
        let mounted = descriptors.compactMap { desc -> (descriptor: MountedVaultDescriptor, inactive: [InactiveVaultItem])? in
            guard let entry = entries[desc.id] else { return nil }
            return (entry.descriptor, entry.inactive)
        }
        return MultiVaultWorkspace.mergedInactiveItems(
            primaryName: primaryName,
            primaryItems: primaryItems,
            mountedVaults: mounted,
            scope: scope
        )
    }

    public func folders(forVaultID vaultID: UUID?, primaryFolders: [VaultFolder]) -> [VaultFolder] {
        guard let vaultID else { return primaryFolders }
        return entries[vaultID]?.folders ?? []
    }

    public func isStale(forVaultID vaultID: UUID?, primaryStale: Bool) -> Bool {
        guard let vaultID else { return primaryStale }
        return entries[vaultID]?.stale ?? true
    }

    public func permanentDelete(
        itemID: UUID,
        vaultID: UUID?,
        primary: VaultSession
    ) async throws -> (presentation: VaultPresentation, mountedUpdated: Bool) {
        guard let targetSession = session(forVaultID: vaultID, primary: primary) else {
            throw PilotError.unavailable
        }
        let fresh = try await targetSession.sync()
        if let vaultID {
            updatePresentation(fresh, for: vaultID)
        }
        guard fresh.inactive.contains(where: { $0.id == itemID && $0.state == .trash }) else {
            throw PilotError.unavailable
        }
        do {
            let updated = try await targetSession.emptyTrash([itemID])
            if let vaultID {
                updatePresentation(updated, for: vaultID)
                return (updated, true)
            }
            return (updated, false)
        } catch {
            if let vaultID, let latest = try? await targetSession.presentation() {
                updatePresentation(latest, for: vaultID)
            }
            throw error
        }
    }

    public func emptyTrash(
        targets: [WorkspaceInactiveItem],
        primary: VaultSession
    ) async throws -> EmptyTrashOutcome {
        let trashedTargets = targets.filter { $0.item.state == .trash }
        guard !trashedTargets.isEmpty else {
            return EmptyTrashOutcome(primaryResult: nil, updatedMountedVaults: [:])
        }

        var primaryIDs = [UUID]()
        var mountedByVault = [UUID: [UUID]]()
        for target in trashedTargets {
            if let vaultID = target.vaultID {
                mountedByVault[vaultID, default: []].append(target.item.id)
            } else {
                primaryIDs.append(target.item.id)
            }
        }

        var primaryResult: VaultPresentation?
        var updatedMountedVaults = [UUID: VaultPresentation]()

        if !primaryIDs.isEmpty {
            do {
                let fresh = try await primary.sync()
                primaryResult = fresh
                let freshTrash = Set(fresh.inactive.filter { $0.state == .trash }.map(\.id))
                let verified = primaryIDs.filter { freshTrash.contains($0) }
                if !verified.isEmpty {
                    primaryResult = try await primary.emptyTrash(verified)
                }
            } catch {
                if let latest = try? await primary.presentation() {
                    primaryResult = latest
                }
                throw EmptyTrashPartialError(
                    outcome: EmptyTrashOutcome(primaryResult: primaryResult, updatedMountedVaults: updatedMountedVaults),
                    underlyingError: error,
                    failedVaultID: nil
                )
            }
        }

        for vaultID in descriptors.map(\.id) {
            guard let entry = entries[vaultID],
                  let requested = mountedByVault.removeValue(forKey: vaultID),
                  !requested.isEmpty else { continue }
            do {
                let fresh = try await entry.session.sync()
                updatePresentation(fresh, for: vaultID)
                updatedMountedVaults[vaultID] = fresh
                let freshTrash = Set(fresh.inactive.filter { $0.state == .trash }.map(\.id))
                let verified = requested.filter { freshTrash.contains($0) }
                if !verified.isEmpty {
                    let updated = try await entry.session.emptyTrash(verified)
                    updatePresentation(updated, for: vaultID)
                    updatedMountedVaults[vaultID] = updated
                }
            } catch {
                if let latest = try? await entry.session.presentation() {
                    updatePresentation(latest, for: vaultID)
                    updatedMountedVaults[vaultID] = latest
                }
                throw EmptyTrashPartialError(
                    outcome: EmptyTrashOutcome(primaryResult: primaryResult, updatedMountedVaults: updatedMountedVaults),
                    underlyingError: error,
                    failedVaultID: vaultID
                )
            }
        }

        if let orphanedVaultID = mountedByVault.keys.first {
            throw EmptyTrashPartialError(
                outcome: EmptyTrashOutcome(primaryResult: primaryResult, updatedMountedVaults: updatedMountedVaults),
                underlyingError: PilotError.unavailable,
                failedVaultID: orphanedVaultID
            )
        }
        return EmptyTrashOutcome(primaryResult: primaryResult, updatedMountedVaults: updatedMountedVaults)
    }

    public func changeItemLifecycle(
        itemID: UUID,
        vaultID: UUID?,
        action: ItemLifecycleAction,
        password: String,
        primary: VaultSession
    ) async throws -> (presentation: VaultPresentation, mountedUpdated: Bool) {
        guard let targetSession = session(forVaultID: vaultID, primary: primary) else {
            throw PilotError.unavailable
        }
        do {
            let result = try await targetSession.changeItemLifecycle(itemID, action: action, password: password)
            if let vaultID {
                updatePresentation(result, for: vaultID)
                return (result, true)
            }
            return (result, false)
        } catch {
            if let vaultID, let latest = try? await targetSession.presentation() {
                updatePresentation(latest, for: vaultID)
            }
            throw error
        }
    }
}

public enum VaultRouteTarget: Equatable, Sendable {
    case primary
    case mounted(UUID)
    case none
}

/// Pure coordinator for Multi-Vault Workspace (`All Vaults`) merging, scoping, and owning-vault resolution.
public enum MultiVaultWorkspace {
    public static func mergedItems(
        primaryName: String,
        primaryItems: [ItemSummary],
        mountedVaults: [(descriptor: MountedVaultDescriptor, items: [ItemSummary])],
        scope: VaultWorkspaceScope
    ) -> [ItemSummary] {
        var combined = [ItemSummary]()
        switch scope {
        case .allVaults:
            combined.append(contentsOf: primaryItems.map { $0.withVaultName(primaryName, vaultID: nil) })
            for mounted in mountedVaults {
                combined.append(contentsOf: mounted.items.map { $0.withVaultName(mounted.descriptor.name, vaultID: mounted.descriptor.id) })
            }
        case .primary:
            combined.append(contentsOf: primaryItems.map { $0.withVaultName(primaryName, vaultID: nil) })
        case .mounted(let targetID):
            if let mounted = mountedVaults.first(where: { $0.descriptor.id == targetID }) {
                combined.append(contentsOf: mounted.items.map { $0.withVaultName(mounted.descriptor.name, vaultID: mounted.descriptor.id) })
            }
        }
        return combined.sorted {
            let order = $0.name.localizedStandardCompare($1.name)
            return order == .orderedSame ? $0.id.uuidString < $1.id.uuidString : order == .orderedAscending
        }
    }

    public static func mergedInactiveItems(
        primaryName: String,
        primaryItems: [InactiveVaultItem],
        mountedVaults: [(descriptor: MountedVaultDescriptor, inactive: [InactiveVaultItem])],
        scope: VaultWorkspaceScope
    ) -> [WorkspaceInactiveItem] {
        var combined = [WorkspaceInactiveItem]()
        switch scope {
        case .allVaults:
            combined.append(contentsOf: primaryItems.map {
                WorkspaceInactiveItem(vaultID: nil, vaultName: primaryName, item: $0)
            })
            for mounted in mountedVaults {
                combined.append(contentsOf: mounted.inactive.map {
                    WorkspaceInactiveItem(vaultID: mounted.descriptor.id, vaultName: mounted.descriptor.name, item: $0)
                })
            }
        case .primary:
            combined.append(contentsOf: primaryItems.map {
                WorkspaceInactiveItem(vaultID: nil, vaultName: primaryName, item: $0)
            })
        case .mounted(let targetID):
            if let mounted = mountedVaults.first(where: { $0.descriptor.id == targetID }) {
                combined.append(contentsOf: mounted.inactive.map {
                    WorkspaceInactiveItem(vaultID: mounted.descriptor.id, vaultName: mounted.descriptor.name, item: $0)
                })
            }
        }
        return combined
    }

    public static func searchDocID(vaultID: UUID?, itemID: UUID) -> String {
        if let vaultID {
            return "\(vaultID.uuidString.lowercased()):\(itemID.uuidString.lowercased())"
        }
        return "primary:\(itemID.uuidString.lowercased())"
    }

    public static func parseSearchDocID(_ raw: String) -> WorkspaceItemRef? {
        if let colon = raw.firstIndex(of: ":") {
            let prefix = String(raw[..<colon])
            let suffix = String(raw[raw.index(after: colon)...])
            guard let itemID = UUID(uuidString: suffix) else { return nil }
            if prefix == "primary" {
                return WorkspaceItemRef(vaultID: nil, itemID: itemID)
            }
            guard let vaultID = UUID(uuidString: prefix) else { return nil }
            return WorkspaceItemRef(vaultID: vaultID, itemID: itemID)
        }
        guard let itemID = UUID(uuidString: raw) else { return nil }
        return WorkspaceItemRef(vaultID: nil, itemID: itemID)
    }

    public static func searchRawItems(
        summaries: [ItemSummary],
        inactive: [WorkspaceInactiveItem],
        weakRefs: Set<WorkspaceItemRef> = [],
        reusedRefs: Set<WorkspaceItemRef> = []
    ) -> [OmniSearchRawItem] {
        var raw = summaries.map { summary -> OmniSearchRawItem in
            let ref = summary.workspaceKey
            let base = OmniSearchRawItem.from(
                summary: summary,
                lifecycleState: "active",
                isWeak: weakRefs.contains(ref),
                isReused: reusedRefs.contains(ref)
            )
            return OmniSearchRawItem(
                id: searchDocID(vaultID: summary.vaultID, itemID: summary.id),
                name: base.name,
                kind: base.kind,
                folderName: base.folderName,
                collectionNames: base.collectionNames,
                vaultName: base.vaultName,
                tags: base.tags,
                favorite: base.favorite,
                reprompt: base.reprompt,
                lifecycleState: base.lifecycleState,
                username: base.username,
                hasTotp: base.hasTotp,
                uris: base.uris,
                notes: base.notes,
                customFields: base.customFields,
                attachmentNames: base.attachmentNames,
                cardBrand: base.cardBrand,
                cardHolder: base.cardHolder,
                cardLast4: base.cardLast4,
                identityEmail: base.identityEmail,
                identityCompany: base.identityCompany,
                identityFirstName: base.identityFirstName,
                isWeak: base.isWeak,
                isReused: base.isReused,
                lastUsedMs: base.lastUsedMs
            )
        }
        for entry in inactive {
            raw.append(
                OmniSearchRawItem(
                    id: searchDocID(vaultID: entry.vaultID, itemID: entry.item.id),
                    name: entry.item.name,
                    kind: OmniSearchRawItem.rustKind(for: entry.item.kind),
                    folderName: nil,
                    collectionNames: [],
                    vaultName: entry.vaultName,
                    tags: [],
                    favorite: false,
                    reprompt: entry.item.reprompt,
                    lifecycleState: entry.item.state == .archived ? "archived" : "trashed",
                    username: nil,
                    hasTotp: false,
                    uris: [],
                    notes: nil,
                    customFields: [],
                    attachmentNames: [],
                    cardBrand: nil,
                    cardHolder: nil,
                    cardLast4: nil,
                    identityEmail: nil,
                    identityCompany: nil,
                    identityFirstName: nil,
                    isWeak: false,
                    isReused: false,
                    lastUsedMs: 0
                )
            )
        }
        return raw
    }

    public static func resolveActiveVaultTarget(
        for itemID: UUID,
        scope: VaultWorkspaceScope,
        primaryActiveIDs: Set<UUID>,
        mounted: [(id: UUID, activeIDs: Set<UUID>)]
    ) -> VaultRouteTarget {
        switch scope {
        case .primary:
            return primaryActiveIDs.contains(itemID) ? .primary : .none
        case .mounted(let targetID):
            guard let entry = mounted.first(where: { $0.id == targetID }),
                  entry.activeIDs.contains(itemID) else {
                return .none
            }
            return .mounted(targetID)
        case .allVaults:
            if primaryActiveIDs.contains(itemID) {
                return .primary
            }
            for entry in mounted where entry.activeIDs.contains(itemID) {
                return .mounted(entry.id)
            }
            return .none
        }
    }

    public static func normalizedLoginCreationURIs(
        _ uris: [EditableURI],
        primaryWebsite: String
    ) -> (primaryWebsite: String, urisToSave: [EditableURI]?) {
        let nonEmpty = uris.compactMap { entry -> EditableURI? in
            let trimmed = entry.uri.trimmingCharacters(in: .whitespacesAndNewlines)
            return trimmed.isEmpty ? nil : EditableURI(id: entry.id, uri: trimmed, match: entry.match)
        }
        let trimmedPrimary = primaryWebsite.trimmingCharacters(in: .whitespacesAndNewlines)
        let resolvedPrimary = trimmedPrimary.isEmpty ? (nonEmpty.first?.uri ?? "") : trimmedPrimary
        guard let first = nonEmpty.first else {
            return (resolvedPrimary, nil)
        }
        if nonEmpty.count > 1 || first.match != 3 || first.uri != resolvedPrimary {
            return (resolvedPrimary, nonEmpty)
        }
        return (resolvedPrimary, nil)
    }

    public static func allTags(in items: [ItemSummary]) -> [(tag: String, count: Int)] {
        var counts = [String: (display: String, count: Int)]()
        for item in items where !item.reprompt {
            for tag in item.tags {
                let key = tag.lowercased()
                if var existing = counts[key] {
                    existing.count += 1
                    counts[key] = existing
                } else {
                    counts[key] = (tag, 1)
                }
            }
        }
        return counts.values
            .map { ($0.display, $0.count) }
            .sorted {
                if $0.1 != $1.1 { return $0.1 > $1.1 }
                return $0.0.localizedCaseInsensitiveCompare($1.0) == .orderedAscending
            }
    }

    public static func filterInactiveItems(
        _ items: [WorkspaceInactiveItem],
        state: ItemLifecycleState,
        query: String,
        scopeVault: String?,
        limit: Int,
        omniSearch: (OmniSearchRequest) -> OmniSearchResponse
    ) -> [WorkspaceInactiveItem] {
        let stateScoped = items.filter { $0.item.state == state }
        guard !stateScoped.isEmpty else { return [] }
        let stripped = ItemSummary.strippingLifecycleOperators(from: query)
        guard !stripped.isEmpty else { return stateScoped }
        let response = omniSearch(
            OmniSearchRequest(
                query: stripped,
                context: OmniSearchContext(),
                scope: OmniSearchScope(
                    lifecycle: state == .archived ? "archived" : "trashed",
                    folder: nil,
                    vault: scopeVault,
                    kind: nil,
                    favoritesOnly: false
                ),
                limit: max(limit, stateScoped.count, 200)
            )
        )
        let byRef = Dictionary(stateScoped.map { ($0.id, $0) }, uniquingKeysWith: { first, _ in first })
        return response.hits.compactMap { hit in
            hit.workspaceRef.flatMap { byRef[$0] }
        }
    }
}

public enum BulkMoveSelectionPolicy {
    public struct Evaluation: Equatable, Sendable {
        public let targetVaultID: UUID?
        public let isCrossVault: Bool
        public let movableItems: [ItemSummary]
        public let hasRepromptItems: Bool
        public let hasItemsInFolder: Bool
        public let canMoveToFolder: Bool
        public let canRemoveFromFolder: Bool
    }

    public static func evaluate(
        selectedItems: [ItemSummary],
        availableFolders: [VaultFolder],
        isVaultStale: Bool,
        dropTargetVaultID: UUID? = nil
    ) -> Evaluation {
        guard !selectedItems.isEmpty else {
            return Evaluation(
                targetVaultID: dropTargetVaultID,
                isCrossVault: false,
                movableItems: [],
                hasRepromptItems: false,
                hasItemsInFolder: false,
                canMoveToFolder: false,
                canRemoveFromFolder: false
            )
        }
        let distinctVaults = Set(selectedItems.map(\.vaultID))
        let isCrossVault = distinctVaults.count > 1 || (dropTargetVaultID != nil && !distinctVaults.contains(dropTargetVaultID))
        let singleVaultID: UUID? = distinctVaults.count == 1 ? distinctVaults.first ?? nil : nil
        let targetMismatch = isCrossVault || (dropTargetVaultID != nil && singleVaultID != dropTargetVaultID)
        let movable = selectedItems.filter { $0.collectionIDs.isEmpty }
        let hasReprompt = movable.contains(where: \.reprompt)
        let hasItemsInFolder = movable.contains { $0.folderID != nil }
        return Evaluation(
            targetVaultID: singleVaultID,
            isCrossVault: targetMismatch,
            movableItems: movable,
            hasRepromptItems: hasReprompt,
            hasItemsInFolder: hasItemsInFolder,
            canMoveToFolder: !targetMismatch && !isVaultStale && !movable.isEmpty && !availableFolders.isEmpty,
            canRemoveFromFolder: !targetMismatch && !isVaultStale && hasItemsInFolder
        )
    }

    public static func evaluateForPrimaryDrop(
        selectedItems: [ItemSummary],
        primaryFolders: [VaultFolder],
        isPrimaryStale: Bool
    ) -> Evaluation {
        guard !selectedItems.isEmpty else {
            return evaluate(selectedItems: [], availableFolders: primaryFolders, isVaultStale: isPrimaryStale)
        }
        let distinctVaults = Set(selectedItems.map(\.vaultID))
        let containsNonPrimary = distinctVaults.contains { $0 != nil }
        let isCrossVault = distinctVaults.count > 1 || containsNonPrimary
        let movable = selectedItems.filter { $0.collectionIDs.isEmpty }
        let hasReprompt = movable.contains(where: \.reprompt)
        let hasItemsInFolder = movable.contains { $0.folderID != nil }
        return Evaluation(
            targetVaultID: nil,
            isCrossVault: isCrossVault,
            movableItems: movable,
            hasRepromptItems: hasReprompt,
            hasItemsInFolder: hasItemsInFolder,
            canMoveToFolder: !isCrossVault && !isPrimaryStale && !movable.isEmpty && !primaryFolders.isEmpty,
            canRemoveFromFolder: !isCrossVault && !isPrimaryStale && hasItemsInFolder
        )
    }
}

public enum BulkMoveFeedback {
    public static func message(for result: BulkMoveResult) -> String {
        if result.skippedCount == 0 && result.failedCount == 0 {
            return L10n("bulk.moved_result_fmt", result.movedCount)
        }
        return L10n("bulk.moved_partial_fmt", result.movedCount, result.skippedCount, result.failedCount)
    }
}

/// In-memory nonce registry for intra-app drag-and-drop bound to the active unlocked session
/// so item identifiers never leak externally and stale tokens cannot resolve after lock or vault switch.
@MainActor
public final class BulkItemDragRegistry {
    public static let shared = BulkItemDragRegistry()
    private var activeSessionID = UUID()
    private var payloads = [UUID: (sessionID: UUID, refs: [WorkspaceItemRef])]()

    private init() {}

    public func register(_ refs: [WorkspaceItemRef]) -> String {
        if payloads.count > 32 {
            payloads.removeAll(keepingCapacity: true)
        }
        let token = UUID()
        payloads[token] = (sessionID: activeSessionID, refs: refs)
        return token.uuidString
    }

    public func consume(_ rawToken: String) -> [WorkspaceItemRef]? {
        guard let token = UUID(uuidString: rawToken.trimmingCharacters(in: .whitespacesAndNewlines)),
              let entry = payloads.removeValue(forKey: token),
              entry.sessionID == activeSessionID else {
            return nil
        }
        return entry.refs
    }

    public func invalidate() {
        payloads.removeAll(keepingCapacity: false)
        activeSessionID = UUID()
    }
}
