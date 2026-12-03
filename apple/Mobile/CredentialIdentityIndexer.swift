import AuthenticationServices
import Foundation

/// Secret-free login metadata used to populate `ASCredentialIdentityStore` for iOS QuickType AutoFill.
/// By construction this type never carries passwords, TOTP seeds, notes, or any other secret material.
public struct CredentialIdentityInput: Sendable, Hashable {
    public let cipherID: UUID
    public let username: String
    public let uris: [String]
    public let isFavorite: Bool
    public let reprompt: Bool
    public let isShared: Bool

    public init(
        cipherID: UUID,
        username: String,
        uris: [String],
        isFavorite: Bool = false,
        reprompt: Bool = false,
        isShared: Bool = false
    ) {
        self.cipherID = cipherID
        self.username = username
        self.uris = uris
        self.isFavorite = isFavorite
        self.reprompt = reprompt
        self.isShared = isShared
    }
}

/// Sendable representation of an `ASPasswordCredentialIdentity` entry.
public struct IndexedCredentialIdentity: Sendable, Hashable {
    public let domain: String
    public let user: String
    public let recordIdentifier: String
    public let rank: Int

    public init(domain: String, user: String, recordIdentifier: String, rank: Int) {
        self.domain = domain
        self.user = user
        self.recordIdentifier = recordIdentifier
        self.rank = rank
    }

    public func makePasswordIdentity() -> ASPasswordCredentialIdentity {
        let service = ASCredentialServiceIdentifier(identifier: domain, type: .domain)
        let identity = ASPasswordCredentialIdentity(
            serviceIdentifier: service,
            user: user,
            recordIdentifier: recordIdentifier
        )
        identity.rank = rank
        return identity
    }
}

/// Abstraction over `ASCredentialIdentityStore` so indexing and sign-out wipes can be unit-tested.
public protocol CredentialIdentityStoreClient: Sendable {
    func isStoreEnabled() async -> Bool
    func replaceIdentities(_ records: [IndexedCredentialIdentity]) async throws
    func removeAllIdentities() async throws
}

/// Production store client backed by `ASCredentialIdentityStore.shared`.
public struct SystemCredentialIdentityStoreClient: CredentialIdentityStoreClient {
    public init() {}

    public func isStoreEnabled() async -> Bool {
        await ASCredentialIdentityStore.shared.state().isEnabled
    }

    public func replaceIdentities(_ records: [IndexedCredentialIdentity]) async throws {
        let identities = records.map { $0.makePasswordIdentity() }
        if #available(iOS 17.0, macOS 14.0, *) {
            try await ASCredentialIdentityStore.shared.replaceCredentialIdentities(identities)
        } else {
            try await ASCredentialIdentityStore.shared.replaceCredentialIdentities(with: identities)
        }
    }

    public func removeAllIdentities() async throws {
        try await ASCredentialIdentityStore.shared.removeAllCredentialIdentities()
    }
}

/// Converts decrypted Login metadata (URIs, username, cipher UUID) into `ASPasswordCredentialIdentity`
/// records for the iOS QuickType bar and keeps `ASCredentialIdentityStore` synchronized.
public struct CredentialIdentityIndexer: Sendable {
    public static let standardRank = 1
    public static let favoriteRank = 2

    private let store: any CredentialIdentityStoreClient

    public init(store: any CredentialIdentityStoreClient = SystemCredentialIdentityStoreClient()) {
        self.store = store
    }

    /// Normalizes a login URI or host string into a lowercase DNS domain suitable for
    /// `ASCredentialServiceIdentifier(identifier:type:.domain)`.
    /// Rejects non-HTTP(S) schemes, embedded credentials (`user:pass@host`), whitespace, and invalid hostnames.
    public static func normalizeDomain(_ rawURI: String) -> String? {
        let trimmed = rawURI.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty,
              !trimmed.contains(where: { $0.isWhitespace || $0 == "\\" }) else {
            return nil
        }

        let candidate: String
        if let schemeRange = trimmed.range(of: "://") {
            let scheme = trimmed[..<schemeRange.lowerBound].lowercased()
            guard scheme == "https" || scheme == "http" else { return nil }
            candidate = trimmed
        } else {
            // Reject non-web schemes without "://" such as mailto:, javascript:, data:, tel:.
            let prefixBeforeSlash = trimmed.split(separator: "/", maxSplits: 1).first.map(String.init) ?? trimmed
            if let colonIndex = prefixBeforeSlash.firstIndex(of: ":") {
                let afterColon = prefixBeforeSlash[prefixBeforeSlash.index(after: colonIndex)...]
                let isNumericPort = !afterColon.isEmpty && afterColon.allSatisfy(\.isNumber)
                if !isNumericPort { return nil }
            }
            candidate = "https://\(trimmed)"
        }

        guard let components = URLComponents(string: candidate),
              components.user == nil,
              components.password == nil,
              var host = components.percentEncodedHost?.lowercased(),
              !host.isEmpty else {
            return nil
        }

        while host.hasSuffix(".") {
            host.removeLast()
        }
        guard isValidDomainHost(host) else { return nil }
        return host
    }

    /// Validates a lowercase DNS hostname (RFC 1035 / 1123 labels, max 253 bytes).
    public static func isValidDomainHost(_ host: String) -> Bool {
        guard !host.isEmpty, host.utf8.count <= 253 else { return false }
        let labels = host.split(separator: ".", omittingEmptySubsequences: false)
        return labels.allSatisfy { label in
            !label.isEmpty &&
                label.utf8.count <= 63 &&
                label.first != "-" &&
                label.last != "-" &&
                label.utf8.allSatisfy { byte in
                    (65...90).contains(byte) ||
                        (97...122).contains(byte) ||
                        (48...57).contains(byte) ||
                        byte == 45
                }
        }
    }

    /// Converts decrypted Login items into deduplicated, deterministically sorted `IndexedCredentialIdentity` records.
    /// Skips reprompt-protected items, shared items, items with empty usernames, and items without valid web domains.
    public static func buildRecords(from items: [CredentialIdentityInput]) -> [IndexedCredentialIdentity] {
        struct DedupKey: Hashable {
            let domain: String
            let user: String
            let recordIdentifier: String
        }

        var bestRankByKey: [DedupKey: Int] = [:]
        for item in items {
            guard !item.reprompt, !item.isShared else { continue }
            let username = item.username.trimmingCharacters(in: .whitespacesAndNewlines)
            guard !username.isEmpty else { continue }

            let recordID = item.cipherID.uuidString
            let rank = item.isFavorite ? favoriteRank : standardRank

            for rawURI in item.uris {
                guard let domain = normalizeDomain(rawURI) else { continue }
                let key = DedupKey(domain: domain, user: username, recordIdentifier: recordID)
                if let existing = bestRankByKey[key] {
                    if rank > existing { bestRankByKey[key] = rank }
                } else {
                    bestRankByKey[key] = rank
                }
            }
        }

        return bestRankByKey
            .map { key, rank in
                IndexedCredentialIdentity(
                    domain: key.domain,
                    user: key.user,
                    recordIdentifier: key.recordIdentifier,
                    rank: rank
                )
            }
            .sorted { lhs, rhs in
                if lhs.domain != rhs.domain { return lhs.domain < rhs.domain }
                if lhs.rank != rhs.rank { return lhs.rank > rhs.rank }
                if lhs.user != rhs.user { return lhs.user < rhs.user }
                return lhs.recordIdentifier < rhs.recordIdentifier
            }
    }

    /// Builds `ASPasswordCredentialIdentity` instances directly for inspection or store submission.
    public static func buildIdentities(from items: [CredentialIdentityInput]) -> [ASPasswordCredentialIdentity] {
        buildRecords(from: items).map { $0.makePasswordIdentity() }
    }

    /// Filters and prioritizes `ASCredentialServiceIdentifier` hints provided by iOS to `prepareCredentialList(for:)`.
    /// Valid HTTPS `.URL` identifiers are prioritized ahead of valid `.domain` identifiers; invalid entries are dropped.
    public static func prioritizedServiceIdentifiers(
        _ identifiers: [ASCredentialServiceIdentifier]
    ) -> [ASCredentialServiceIdentifier] {
        var urls: [ASCredentialServiceIdentifier] = []
        var domains: [ASCredentialServiceIdentifier] = []
        var seen: Set<String> = []

        for service in identifiers {
            if service.type == .URL {
                guard let components = URLComponents(string: service.identifier),
                      components.scheme?.lowercased() == "https",
                      components.user == nil,
                      components.password == nil,
                      let host = components.percentEncodedHost?.lowercased(),
                      isValidDomainHost(host) else { continue }
                let key = "url:\(service.identifier)"
                if seen.insert(key).inserted {
                    urls.append(service)
                }
            } else if service.type == .domain {
                guard let domain = normalizeDomain(service.identifier) else { continue }
                let key = "domain:\(domain)"
                if seen.insert(key).inserted {
                    domains.append(ASCredentialServiceIdentifier(identifier: domain, type: .domain))
                }
            }
        }

        return urls + domains
    }

    /// Replaces all indexed credential identities in `ASCredentialIdentityStore` when the store is enabled.
    @discardableResult
    public func sync(items: [CredentialIdentityInput]) async -> Int {
        guard !Task.isCancelled else { return 0 }
        guard await store.isStoreEnabled() else { return 0 }
        guard !Task.isCancelled else { return 0 }
        let records = Self.buildRecords(from: items)
        guard !Task.isCancelled else { return 0 }
        do {
            try await store.replaceIdentities(records)
            return records.count
        } catch {
            return 0
        }
    }

    /// Removes all indexed credential identities on sign-out.
    public func clearAll() async {
        do {
            try await store.removeAllIdentities()
        } catch {
            // Best-effort wipe when AutoFill is disabled or unavailable.
        }
    }
}
