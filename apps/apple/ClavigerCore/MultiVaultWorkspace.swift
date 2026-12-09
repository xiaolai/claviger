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
