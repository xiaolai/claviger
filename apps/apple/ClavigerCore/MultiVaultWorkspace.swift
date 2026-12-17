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

@MainActor
public final class MountedVaultStore {
    public struct Entry {
        public let descriptor: MountedVaultDescriptor
        public let session: VaultSession
        public let items: [ItemSummary]
        public let inactive: [InactiveVaultItem]
        public let storageDir: URL
    }

    public private(set) var descriptors: [MountedVaultDescriptor] = []
    private var entries = [UUID: Entry]()

    public init() {}

    public var isEmpty: Bool { entries.isEmpty }

    public func entry(for vaultID: UUID) -> Entry? {
        entries[vaultID]
    }

    public func session(forVaultID vaultID: UUID?, primary: VaultSession) -> VaultSession? {
        guard let vaultID else { return primary }
        return entries[vaultID]?.session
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
        isStillValid: () -> Bool
    ) async throws -> (descriptor: MountedVaultDescriptor, itemCount: Int) {
        let canonicalTarget = url.standardizedFileURL.resolvingSymlinksInPath()
        if let primaryURL = primaryVaultURL?.standardizedFileURL.resolvingSymlinksInPath(),
           primaryURL == canonicalTarget {
            throw PilotError.invalidInput
        }
        if descriptors.contains(where: { $0.url.standardizedFileURL.resolvingSymlinksInPath() == canonicalTarget }) {
            throw PilotError.invalidInput
        }

        let storageDir = FileManager.default.temporaryDirectory
            .appendingPathComponent("claviger-mount-\(UUID().uuidString)", isDirectory: true)
        do {
            let keyfileData: Data? = try keyfileURL.map { try LocalVaultEnvelope.coordinatedRead(at: $0) }
            let secondarySession = VaultSession(stateDirectory: storageDir)
            let presented = try await secondarySession.openLocalVault(at: url, password: password, keyfileData: keyfileData)
            guard isStillValid() else {
                await secondarySession.lock()
                try? FileManager.default.removeItem(at: storageDir)
                throw PilotError.locked
            }
            if descriptors.contains(where: { $0.url.standardizedFileURL.resolvingSymlinksInPath() == canonicalTarget }) {
                await secondarySession.lock()
                try? FileManager.default.removeItem(at: storageDir)
                throw PilotError.invalidInput
            }
            let displayName = url.deletingPathExtension().lastPathComponent
            let descriptor = MountedVaultDescriptor(name: displayName, url: url, itemCount: presented.items.count)
            entries[descriptor.id] = Entry(
                descriptor: descriptor,
                session: secondarySession,
                items: presented.items,
                inactive: presented.inactive,
                storageDir: storageDir
            )
            descriptors.append(descriptor)
            return (descriptor, presented.items.count)
        } catch {
            try? FileManager.default.removeItem(at: storageDir)
            throw error
        }
    }

    public func unmount(_ id: UUID) -> Entry? {
        guard let removed = entries.removeValue(forKey: id) else { return nil }
        descriptors.removeAll { $0.id == id }
        Task {
            await removed.session.lock()
            try? FileManager.default.removeItem(at: removed.storageDir)
        }
        return removed
    }

    public func unmountAll() -> [VaultSession] {
        let removed = Array(entries.values)
        entries.removeAll()
        descriptors.removeAll()
        for entry in removed {
            Task {
                await entry.session.lock()
                try? FileManager.default.removeItem(at: entry.storageDir)
            }
        }
        return removed.map(\.session)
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
        let updated = try await targetSession.permanentDelete(itemID)
        if let vaultID {
            updatePresentation(updated, for: vaultID)
            return (updated, true)
        }
        return (updated, false)
    }

    public func emptyTrash(
        targets: [WorkspaceInactiveItem],
        primary: VaultSession
    ) async throws -> (primaryResult: VaultPresentation?, mountedUpdated: Bool) {
        let trashedTargets = targets.filter { $0.item.state == .trash }
        guard !trashedTargets.isEmpty else { return (nil, false) }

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
        var mountedUpdated = false
        if !primaryIDs.isEmpty {
            let fresh = try await primary.sync()
            let freshTrash = Set(fresh.inactive.filter { $0.state == .trash }.map(\.id))
            let verified = primaryIDs.filter { freshTrash.contains($0) }
            primaryResult = verified.isEmpty ? fresh : try await primary.emptyTrash(verified)
        }
        for vaultID in descriptors.map(\.id) {
            guard let requested = mountedByVault[vaultID], !requested.isEmpty,
                  let entry = entries[vaultID] else { continue }
            let fresh = try await entry.session.sync()
            let freshTrash = Set(fresh.inactive.filter { $0.state == .trash }.map(\.id))
            let verified = requested.filter { freshTrash.contains($0) }
            let updated = verified.isEmpty ? fresh : try await entry.session.emptyTrash(verified)
            updatePresentation(updated, for: vaultID)
            mountedUpdated = true
        }
        return (primaryResult, mountedUpdated)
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
        let result = try await targetSession.changeItemLifecycle(itemID, action: action, password: password)
        if let vaultID {
            updatePresentation(result, for: vaultID)
            return (result, true)
        }
        return (result, false)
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

    public static func resolveTrashDeleteTarget(
        for itemID: UUID,
        scope: VaultWorkspaceScope,
        primaryTrashedIDs: Set<UUID>,
        mounted: [(id: UUID, trashedIDs: Set<UUID>)]
    ) -> VaultRouteTarget {
        switch scope {
        case .primary:
            return primaryTrashedIDs.contains(itemID) ? .primary : .none
        case .mounted(let targetID):
            guard let entry = mounted.first(where: { $0.id == targetID }),
                  entry.trashedIDs.contains(itemID) else {
                return .none
            }
            return .mounted(targetID)
        case .allVaults:
            if primaryTrashedIDs.contains(itemID) {
                return .primary
            }
            for entry in mounted where entry.trashedIDs.contains(itemID) {
                return .mounted(entry.id)
            }
            return .none
        }
    }

    public static func resolveLifecycleTarget(
        for itemID: UUID,
        action: ItemLifecycleAction,
        scope: VaultWorkspaceScope,
        primaryActiveIDs: Set<UUID>,
        primaryArchivedIDs: Set<UUID>,
        primaryTrashedIDs: Set<UUID>,
        mounted: [(id: UUID, activeIDs: Set<UUID>, archivedIDs: Set<UUID>, trashedIDs: Set<UUID>)]
    ) -> VaultRouteTarget {
        func matchesPrimary() -> Bool {
            switch action {
            case .restore:
                return primaryTrashedIDs.contains(itemID)
            case .unarchive:
                return primaryArchivedIDs.contains(itemID)
            case .archive:
                return primaryActiveIDs.contains(itemID)
            case .trash:
                return primaryActiveIDs.contains(itemID) || primaryArchivedIDs.contains(itemID)
            }
        }
        func matchesMounted(_ entry: (id: UUID, activeIDs: Set<UUID>, archivedIDs: Set<UUID>, trashedIDs: Set<UUID>)) -> Bool {
            switch action {
            case .restore:
                return entry.trashedIDs.contains(itemID)
            case .unarchive:
                return entry.archivedIDs.contains(itemID)
            case .archive:
                return entry.activeIDs.contains(itemID)
            case .trash:
                return entry.activeIDs.contains(itemID) || entry.archivedIDs.contains(itemID)
            }
        }
        switch scope {
        case .primary:
            return matchesPrimary() ? .primary : .none
        case .mounted(let targetID):
            guard let entry = mounted.first(where: { $0.id == targetID }), matchesMounted(entry) else {
                return .none
            }
            return .mounted(targetID)
        case .allVaults:
            if matchesPrimary() {
                return .primary
            }
            for entry in mounted where matchesMounted(entry) {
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
        if nonEmpty.count > 1 || first.match != nil || first.uri != resolvedPrimary {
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
}
