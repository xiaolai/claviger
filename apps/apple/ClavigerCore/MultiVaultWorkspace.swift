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
            combined.append(contentsOf: primaryItems.map { $0.withVaultName(primaryName) })
            for mounted in mountedVaults {
                combined.append(contentsOf: mounted.items.map { $0.withVaultName(mounted.descriptor.name) })
            }
        case .primary:
            combined.append(contentsOf: primaryItems.map { $0.withVaultName(primaryName) })
        case .mounted(let targetID):
            if let mounted = mountedVaults.first(where: { $0.descriptor.id == targetID }) {
                combined.append(contentsOf: mounted.items.map { $0.withVaultName(mounted.descriptor.name) })
            }
        }
        return combined.sorted {
            let order = $0.name.localizedStandardCompare($1.name)
            return order == .orderedSame ? $0.id.uuidString < $1.id.uuidString : order == .orderedAscending
        }
    }

    public static func mergedInactiveItems(
        primaryItems: [InactiveVaultItem],
        mountedVaults: [(descriptor: MountedVaultDescriptor, inactive: [InactiveVaultItem])],
        scope: VaultWorkspaceScope
    ) -> [InactiveVaultItem] {
        var combined = [InactiveVaultItem]()
        var seen = Set<UUID>()
        func appendUnique(_ items: [InactiveVaultItem]) {
            for item in items where seen.insert(item.id).inserted {
                combined.append(item)
            }
        }
        switch scope {
        case .allVaults:
            appendUnique(primaryItems)
            for mounted in mountedVaults {
                appendUnique(mounted.inactive)
            }
        case .primary:
            appendUnique(primaryItems)
        case .mounted(let targetID):
            if let mounted = mountedVaults.first(where: { $0.descriptor.id == targetID }) {
                appendUnique(mounted.inactive)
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
