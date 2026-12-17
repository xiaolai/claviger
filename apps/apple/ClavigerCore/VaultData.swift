import CClavigerSDK
import CryptoKit
import Foundation

public enum ItemKind: String, Codable, Sendable {
    case login, note, card, identity, sshKey

    public var label: String {
        switch self {
        case .login: L10n("item.kind.login")
        case .note: L10n("item.kind.note")
        case .card: L10n("item.kind.card")
        case .identity: L10n("item.kind.identity")
        case .sshKey: L10n("item.kind.ssh_key")
        }
    }
}

public struct SavedURIRule: Hashable, Sendable {
    public let uri: String
    public let match: Int?

    public init(uri: String, match: Int? = nil) {
        self.uri = uri
        self.match = match
    }
}

public struct ItemSummary: Identifiable, Hashable, Sendable {
    public let id: UUID
    public let name: String
    public let kind: ItemKind
    public let favorite: Bool
    public let folderID: UUID?
    public let reprompt: Bool
    public let collectionIDs: [UUID]
    public let subtitle: String?
    public let host: String?
    public let hasTOTP: Bool
    public let hasPassword: Bool
    public let uriRules: [SavedURIRule]
    public let folderName: String?
    public let collectionNames: [String]
    public let searchHosts: [String]
    public let searchMetadata: [String]
    public let searchNotes: String?
    public let tags: [String]
    public let vaultID: UUID?
    public let vaultName: String?
    public let creationDate: Date?
    public let revisionDate: Date?

    public var workspaceKey: WorkspaceItemRef {
        WorkspaceItemRef(vaultID: vaultID, itemID: id)
    }

    public init(id: UUID, name: String, kind: ItemKind, favorite: Bool, folderID: UUID?, reprompt: Bool,
                collectionIDs: [UUID], subtitle: String? = nil, host: String? = nil, hasTOTP: Bool = false,
                hasPassword: Bool = false,
                uriRules: [SavedURIRule] = [], folderName: String? = nil, collectionNames: [String] = [],
                searchHosts: [String] = [], searchMetadata: [String] = [], searchNotes: String? = nil,
                tags: [String] = [], vaultID: UUID? = nil, vaultName: String? = nil,
                creationDate: Date? = nil, revisionDate: Date? = nil) {
        self.id = id
        self.name = name
        self.kind = kind
        self.favorite = favorite
        self.folderID = folderID
        self.reprompt = reprompt
        self.collectionIDs = collectionIDs
        self.creationDate = creationDate
        self.revisionDate = revisionDate
        let cleanFolder = folderName?.trimmingCharacters(in: .whitespacesAndNewlines)
        self.folderName = (cleanFolder?.isEmpty == false) ? cleanFolder : nil
        self.collectionNames = collectionNames
            .map { $0.trimmingCharacters(in: .whitespacesAndNewlines) }
            .filter { !$0.isEmpty }
        self.subtitle = reprompt ? nil : subtitle
        self.host = reprompt ? nil : host
        self.hasTOTP = hasTOTP
        self.hasPassword = reprompt ? false : hasPassword
        self.uriRules = reprompt ? [] : uriRules
        if reprompt {
            self.searchHosts = []
            self.searchMetadata = []
            self.searchNotes = nil
            self.tags = []
        } else {
            var collectedHosts = [String]()
            var seenHosts = Set<String>()
            for candidate in searchHosts {
                let normalized = Self.extractNormalizedHost(from: candidate)
                    ?? candidate.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
                if !normalized.isEmpty, seenHosts.insert(normalized).inserted {
                    collectedHosts.append(normalized)
                }
            }
            if let host {
                let normalized = Self.extractNormalizedHost(from: host)
                    ?? host.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
                if !normalized.isEmpty, seenHosts.insert(normalized).inserted {
                    collectedHosts.append(normalized)
                }
            }
            for rule in uriRules where rule.match != 5 {
                if let extracted = Self.extractNormalizedHost(from: rule.uri),
                   seenHosts.insert(extracted).inserted {
                    collectedHosts.append(extracted)
                }
            }
            self.searchHosts = collectedHosts
            var collectedMeta = [String]()
            var seenMeta = Set<String>()
            for entry in searchMetadata {
                let trimmed = entry.trimmingCharacters(in: .whitespacesAndNewlines)
                if !trimmed.isEmpty, seenMeta.insert(trimmed.lowercased()).inserted {
                    collectedMeta.append(trimmed)
                }
            }
            self.searchMetadata = collectedMeta
            let cleanNotes = searchNotes?.trimmingCharacters(in: .whitespacesAndNewlines)
            self.searchNotes = (cleanNotes?.isEmpty == false) ? cleanNotes : nil
            var cleanTags = [String]()
            var seenTags = Set<String>()
            for rawTag in tags {
                if let normalized = VaultTagParser.normalizeTag(rawTag),
                   seenTags.insert(normalized.lowercased()).inserted {
                    cleanTags.append(normalized)
                }
            }
            self.tags = cleanTags
        }
        let cleanVault = vaultName?.trimmingCharacters(in: .whitespacesAndNewlines)
        self.vaultID = vaultID
        self.vaultName = (cleanVault?.isEmpty == false) ? cleanVault : nil
    }

    public func withVaultName(_ newVaultName: String?, vaultID newVaultID: UUID? = nil) -> ItemSummary {
        ItemSummary(
            id: id,
            name: name,
            kind: kind,
            favorite: favorite,
            folderID: folderID,
            reprompt: reprompt,
            collectionIDs: collectionIDs,
            subtitle: subtitle,
            host: host,
            hasTOTP: hasTOTP,
            hasPassword: hasPassword,
            uriRules: uriRules,
            folderName: folderName,
            collectionNames: collectionNames,
            searchHosts: searchHosts,
            searchMetadata: searchMetadata,
            searchNotes: searchNotes,
            tags: tags,
            vaultID: newVaultID,
            vaultName: newVaultName,
            creationDate: creationDate,
            revisionDate: revisionDate
        )
    }

    static func extractNormalizedHost(from raw: String) -> String? {
        let trimmed = raw.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty else { return nil }
        if trimmed.lowercased().hasPrefix("app://") {
            return trimmed.lowercased()
        }
        let parsed = URL(string: trimmed)?.host ?? URL(string: "https://\(trimmed)")?.host
        guard let host = parsed?.lowercased(), !host.isEmpty else { return nil }
        return host.hasPrefix("www.") ? String(host.dropFirst(4)) : host
    }

    public static func searchTokens(from query: String) -> [String] {
        query.trimmingCharacters(in: .whitespacesAndNewlines)
            .split(whereSeparator: \.isWhitespace)
            .map(String.init)
    }

    private enum ParsedLifecycleToken {
        case none
        case archivedOnly
        case trashOnly
        case all
    }

    private struct SearchLexeme {
        let text: String
        let raw: String
        let quoted: Bool
        let negated: Bool
        let isOrOperator: Bool
    }

    private static func splitLexemes(from query: String) -> [SearchLexeme] {
        let chars = Array(query)
        var out = [SearchLexeme]()
        var i = 0
        while i < chars.count {
            while i < chars.count && chars[i].isWhitespace { i += 1 }
            if i >= chars.count { break }
            if chars[i] == "|" {
                out.append(SearchLexeme(text: "|", raw: "|", quoted: false, negated: false, isOrOperator: true))
                i += 1
                continue
            }
            let start = i
            var negated = false
            if chars[i] == "-", i + 1 < chars.count, !chars[i + 1].isWhitespace, chars[i + 1] != "|" {
                negated = true
                i += 1
            }
            if chars[i] == "\"" {
                i += 1
                var buf = ""
                while i < chars.count && chars[i] != "\"" {
                    buf.append(chars[i])
                    i += 1
                }
                if i < chars.count && chars[i] == "\"" { i += 1 }
                let trimmed = buf.trimmingCharacters(in: .whitespacesAndNewlines)
                if !trimmed.isEmpty {
                    let rawSlice = String(chars[start..<i])
                    out.append(SearchLexeme(text: trimmed, raw: rawSlice, quoted: true, negated: negated, isOrOperator: false))
                }
                continue
            }
            var buf = ""
            while i < chars.count && !chars[i].isWhitespace && chars[i] != "|" {
                if chars[i] == "\"" {
                    i += 1
                    while i < chars.count && chars[i] != "\"" {
                        buf.append(chars[i])
                        i += 1
                    }
                    if i < chars.count && chars[i] == "\"" { i += 1 }
                } else {
                    buf.append(chars[i])
                    i += 1
                }
            }
            if !buf.isEmpty {
                let rawSlice = String(chars[start..<i])
                let isOr = !negated && buf == "OR"
                out.append(SearchLexeme(text: buf, raw: rawSlice, quoted: false, negated: negated, isOrOperator: isOr))
            }
        }
        return out
    }

    private static func lifecycleTokenKind(of token: String, quoted: Bool) -> ParsedLifecycleToken {
        guard !quoted, let colon = token.firstIndex(of: ":") else { return .none }
        let key = token[..<colon].lowercased()
        let value = token[token.index(after: colon)...].trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        guard key == "is" else { return .none }
        switch value {
        case "archived", "archive": return .archivedOnly
        case "trash", "trashed", "deleted": return .trashOnly
        case "all": return .all
        default: return .none
        }
    }

    /// True when the query's final unquoted positive `is:` lifecycle qualifier restricts hits to archived or trashed items.
    public static func explicitLifecycleTargetsInactive(in query: String) -> Bool {
        var resolved: ParsedLifecycleToken = .none
        for lex in splitLexemes(from: query) where !lex.negated && !lex.isOrOperator {
            let kind = lifecycleTokenKind(of: lex.text, quoted: lex.quoted)
            if kind != .none {
                resolved = kind
            }
        }
        return resolved == .archivedOnly || resolved == .trashOnly
    }

    /// Strips unquoted positive `is:archived|archive|trash|trashed|deleted|all` lifecycle operators while preserving boolean OR operators and quotes.
    public static func strippingLifecycleOperators(from query: String) -> String {
        var kept = [SearchLexeme]()
        var skipNextOr = false
        for lex in splitLexemes(from: query) {
            let isLifecycle = !lex.negated && lifecycleTokenKind(of: lex.text, quoted: lex.quoted) != .none
            if isLifecycle {
                if let last = kept.last, last.isOrOperator {
                    kept.removeLast()
                } else {
                    skipNextOr = true
                }
                continue
            }
            if lex.isOrOperator && skipNextOr {
                skipNextOr = false
                continue
            }
            skipNextOr = false
            if lex.isOrOperator && (kept.isEmpty || kept.last?.isOrOperator == true) {
                continue
            }
            kept.append(lex)
        }
        while kept.last?.isOrOperator == true {
            kept.removeLast()
        }
        return kept.map(\.raw).joined(separator: " ")
    }

    public static func searchScore(for item: ItemSummary, query: String) -> Int {
        let needle = query.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !needle.isEmpty else { return 0 }
        let tokens = searchTokens(from: needle)
        guard !tokens.isEmpty else { return 0 }
        return searchScore(for: item, tokens: tokens, fullQuery: needle)
    }

    public static func searchScore(for item: ItemSummary, tokens: [String], fullQuery: String) -> Int {
        guard !tokens.isEmpty else { return 0 }
        let nameLower = item.name.folding(options: [.caseInsensitive, .diacriticInsensitive], locale: .current)
        let kindLower = item.kind.label.folding(options: [.caseInsensitive, .diacriticInsensitive], locale: .current)
        let folderLower = item.folderName?.folding(options: [.caseInsensitive, .diacriticInsensitive], locale: .current)
        let collectionLowers = item.collectionNames.map {
            $0.folding(options: [.caseInsensitive, .diacriticInsensitive], locale: .current)
        }
        let fullLower = fullQuery.folding(options: [.caseInsensitive, .diacriticInsensitive], locale: .current)

        // Reprompt security invariant: search ONLY name, kind.label, folderName, collectionNames.
        let subtitleLower = item.reprompt ? nil : item.subtitle?.folding(options: [.caseInsensitive, .diacriticInsensitive], locale: .current)
        let hostLowers = item.reprompt ? [] : item.searchHosts.map {
            $0.folding(options: [.caseInsensitive, .diacriticInsensitive], locale: .current)
        }
        let metaLowers = item.reprompt ? [] : item.searchMetadata.map {
            $0.folding(options: [.caseInsensitive, .diacriticInsensitive], locale: .current)
        }
        let notesLower = item.reprompt ? nil : item.searchNotes?.folding(options: [.caseInsensitive, .diacriticInsensitive], locale: .current)

        var totalScore = 0
        var allInPrimary = true

        for rawToken in tokens {
            let token = rawToken.folding(options: [.caseInsensitive, .diacriticInsensitive], locale: .current)
            guard !token.isEmpty else { continue }
            var bestTokenScore = 0
            var matchedPrimary = false

            if nameLower == token {
                bestTokenScore = max(bestTokenScore, 1000)
                matchedPrimary = true
            } else if nameLower.hasPrefix(token) {
                bestTokenScore = max(bestTokenScore, 850)
                matchedPrimary = true
            } else if matchesWordPrefix(token, in: nameLower) {
                bestTokenScore = max(bestTokenScore, 600)
                matchedPrimary = true
            } else if nameLower.contains(token) {
                bestTokenScore = max(bestTokenScore, 520)
                matchedPrimary = true
            }

            if !hostLowers.isEmpty {
                for host in hostLowers {
                    if host == token {
                        bestTokenScore = max(bestTokenScore, 740)
                        matchedPrimary = true
                    } else if host.hasPrefix(token) || host.contains(".\(token)") {
                        bestTokenScore = max(bestTokenScore, 700)
                        matchedPrimary = true
                    } else if host.contains(token) {
                        bestTokenScore = max(bestTokenScore, 620)
                        matchedPrimary = true
                    }
                }
            }

            if let subtitleLower {
                if subtitleLower == token || subtitleLower.hasPrefix(token) {
                    bestTokenScore = max(bestTokenScore, 580)
                } else if subtitleLower.contains(token) {
                    bestTokenScore = max(bestTokenScore, 480)
                }
            }

            if let folderLower {
                if folderLower.hasPrefix(token) {
                    bestTokenScore = max(bestTokenScore, 440)
                } else if folderLower.contains(token) {
                    bestTokenScore = max(bestTokenScore, 400)
                }
            }

            for col in collectionLowers {
                if col.hasPrefix(token) {
                    bestTokenScore = max(bestTokenScore, 440)
                } else if col.contains(token) {
                    bestTokenScore = max(bestTokenScore, 400)
                }
            }

            if kindLower == token || kindLower.hasPrefix(token) {
                bestTokenScore = max(bestTokenScore, 360)
            } else if kindLower.contains(token) {
                bestTokenScore = max(bestTokenScore, 320)
            }

            if !metaLowers.isEmpty {
                for meta in metaLowers {
                    if meta.hasPrefix(token) || matchesWordPrefix(token, in: meta) {
                        bestTokenScore = max(bestTokenScore, 360)
                    } else if meta.contains(token) {
                        bestTokenScore = max(bestTokenScore, 300)
                    }
                }
            }

            if let notesLower, notesLower.contains(token) {
                bestTokenScore = max(bestTokenScore, 220)
            }

            guard bestTokenScore > 0 else { return 0 }
            totalScore += bestTokenScore
            if !matchedPrimary {
                allInPrimary = false
            }
        }

        if nameLower == fullLower {
            totalScore += 1000
        } else if nameLower.hasPrefix(fullLower) {
            totalScore += 400
        }
        if allInPrimary {
            totalScore += 200
        }
        if item.favorite {
            totalScore += 20
        }
        return totalScore
    }

    private static func matchesWordPrefix(_ token: String, in text: String) -> Bool {
        var isWordStart = true
        var index = text.startIndex
        while index < text.endIndex {
            let ch = text[index]
            let isAlnum = ch.isLetter || ch.isNumber
            if isWordStart && isAlnum {
                if text[index...].hasPrefix(token) {
                    return true
                }
                isWordStart = false
            } else if !isAlnum {
                isWordStart = true
            }
            index = text.index(after: index)
        }
        return false
    }

    public static func matching(_ query: String, in items: [ItemSummary]) -> [ItemSummary] {
        let needle = query.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !needle.isEmpty else { return items }
        let tokens = searchTokens(from: needle)
        guard !tokens.isEmpty else { return items }
        let scored = items.enumerated().compactMap { index, item -> (index: Int, score: Int, item: ItemSummary)? in
            let score = searchScore(for: item, tokens: tokens, fullQuery: needle)
            guard score > 0 else { return nil }
            return (index, score, item)
        }
        return scored.sorted { lhs, rhs in
            if lhs.score != rhs.score { return lhs.score > rhs.score }
            return lhs.index < rhs.index
        }.map(\.item)
    }
}

public struct VaultFolder: Identifiable, Hashable, Sendable {
    public let id: UUID
    public let name: String
}

public enum ItemLifecycleState: String, Codable, Sendable {
    case active, archived, trash
}

public enum ItemLifecycleAction: String, Codable, Sendable {
    case archive, unarchive, trash, restore

    public func applies(to state: ItemLifecycleState) -> Bool {
        switch self {
        case .archive: state == .active
        case .unarchive: state == .archived
        case .trash: state != .trash
        case .restore: state == .trash
        }
    }

    func confirms(_ state: ItemLifecycleState) -> Bool {
        switch self {
        case .archive: state == .archived
        case .unarchive: state == .active
        case .trash: state == .trash
        case .restore: state != .trash
        }
    }
}

struct ItemLifecycleRequest: Encodable, Sendable {
    let revision: String
    let userKeyId: String?
    let action: ItemLifecycleAction
    let operation: String?
}

struct ItemLifecycleReceipt: Decodable, Sendable {
    let id: UUID
    let revision: String
    let userKeyId: String?
    let state: ItemLifecycleState

    static func read(_ payload: Data, item: UUID, keyID: String?) throws -> Self {
        let receipt = try JSONDecoder().decode(Self.self, from: payload)
        guard receipt.id == item, receipt.userKeyId == keyID, receipt.revision.utf8.count == 64,
              receipt.revision.utf8.allSatisfy({ (48...57).contains($0) || (97...102).contains($0) }) else {
            throw PilotError.invalidSnapshot
        }
        return receipt
    }
}

public struct InactiveVaultItem: Identifiable, Hashable, Codable, Sendable {
    public let id: UUID
    public let name: String
    public let kind: ItemKind
    public let reprompt: Bool
    public let state: ItemLifecycleState
}

public struct ItemField: Identifiable, Hashable, Sendable {
    public let id: String
    public let label: String
    public let value: String?
    public let secret: Bool

    public init(id: String, label: String, value: String?, secret: Bool) {
        self.id = id
        self.label = label
        self.value = value
        self.secret = secret
    }

    /// Dynamically localizes standard vault field labels while preserving custom user-defined field names.
    public var localizedLabel: String {
        if id == "website" || id.hasPrefix("uri-") || id.hasPrefix("uri") {
            return L10n("item.section.website")
        }
        switch id {
        case "username": return L10n("item.field.username")
        case "password": return L10n("item.field.password")
        case "notes": return L10n("item.field.notes")
        case "cardholder", "cardholderName": return L10n("item.field.cardholder_name")
        case "brand": return L10n("item.field.card_brand")
        case "number": return L10n("item.field.card_number")
        case "expMonth": return L10n("item.field.exp_month")
        case "expYear": return L10n("item.field.exp_year")
        case "code": return L10n("item.field.security_code")
        case "title": return L10n("item.field.title")
        case "firstName": return L10n("item.field.first_name")
        case "middleName": return L10n("item.field.middle_name")
        case "lastName": return L10n("item.field.last_name")
        case "name", "fullName": return L10n("item.field.full_name")
        case "company": return L10n("item.field.company")
        case "email": return L10n("item.field.email")
        case "phone": return L10n("item.field.phone")
        case "ssn": return L10n("item.field.ssn")
        case "passportNumber": return L10n("item.field.passport_number")
        case "licenseNumber": return L10n("item.field.license_number")
        case "address1": return L10n("item.field.address_1")
        case "address2": return L10n("item.field.address_2")
        case "address3": return L10n("item.field.address_3")
        case "city": return L10n("item.field.city")
        case "state": return L10n("item.field.state")
        case "postalCode": return L10n("item.field.postal_code")
        case "country": return L10n("item.field.country")
        case "privateKey": return L10n("editor.template.private_key")
        case "publicKey": return L10n("editor.template.public_key")
        case "keyFingerprint": return L10n("editor.template.fingerprint")
        default: return label
        }
    }
}

public struct PasswordHistoryEntry: Identifiable, Hashable, Codable, Sendable {
    public let password: String
    public let lastUsedDate: String?

    public var id: String { "\(lastUsedDate ?? "")-\(password.hashValue)" }

    public init(password: String, lastUsedDate: String?) {
        self.password = password
        self.lastUsedDate = lastUsedDate
    }
}

public struct ItemDetail: Sendable {
    public let summary: ItemSummary
    public let fields: [ItemField]
    public let hasTOTP: Bool
    public let attachments: [VaultAttachment]
    public let passwordHistory: [PasswordHistoryEntry]
    public let passkeys: [PasskeySummary]
    public var creationDate: Date? { summary.creationDate }
    public var revisionDate: Date? { summary.revisionDate }

    public init(summary: ItemSummary, fields: [ItemField], hasTOTP: Bool, attachments: [VaultAttachment],
                passwordHistory: [PasswordHistoryEntry] = [], passkeys: [PasskeySummary] = []) {
        self.summary = summary
        self.fields = fields
        self.hasTOTP = hasTOTP
        self.attachments = attachments
        self.passwordHistory = passwordHistory
        self.passkeys = passkeys
    }

    public func withVault(id vaultID: UUID?, name vaultName: String?) -> ItemDetail {
        ItemDetail(
            summary: summary.withVaultName(vaultName, vaultID: vaultID),
            fields: fields,
            hasTOTP: hasTOTP,
            attachments: attachments,
            passwordHistory: passwordHistory,
            passkeys: passkeys
        )
    }
}

public struct EditableURI: Identifiable, Hashable, Sendable {
    public let id: UUID
    public var uri: String
    /// Bitwarden URI match detection: nil = Default, 0 = Base Domain, 1 = Host, 2 = Starts With, 3 = Exact, 4 = Regex, 5 = Never
    public var match: Int?

    public init(id: UUID = UUID(), uri: String, match: Int? = nil) {
        self.id = id
        self.uri = uri
        self.match = match
    }
}

public struct EditableCustomField: Identifiable, Hashable, Sendable {
    public let id: UUID
    public var name: String
    public var value: String
    /// Bitwarden custom field type: 0 = Text, 1 = Hidden, 2 = Boolean, 3 = Linked
    public var type: Int
    public var linkedId: Int?

    public init(id: UUID = UUID(), name: String, value: String, type: Int = 0, linkedId: Int? = nil) {
        self.id = id
        self.name = name
        self.value = value
        self.type = type
        self.linkedId = linkedId
    }

    public func matchesContent(of other: EditableCustomField) -> Bool {
        name.utf8.elementsEqual(other.name.utf8)
            && value.utf8.elementsEqual(other.value.utf8)
            && type == other.type
            && linkedId == other.linkedId
    }

    public static func contentMatches(_ lhs: [EditableCustomField], _ rhs: [EditableCustomField]) -> Bool {
        lhs.count == rhs.count && zip(lhs, rhs).allSatisfy { $0.matchesContent(of: $1) }
    }

    public static func linkedFieldOptions(for kind: ItemKind) -> [(id: Int, label: String)] {
        switch kind {
        case .login:
            return [(100, L10n("item.field.username")), (101, L10n("item.field.password"))]
        case .card:
            return [
                (300, L10n("item.field.cardholder_name")), (301, L10n("item.field.exp_month")), (302, L10n("item.field.exp_year")),
                (303, L10n("item.field.security_code")), (304, L10n("item.field.card_brand")), (305, L10n("item.field.card_number")),
            ]
        case .identity:
            return [
                (400, L10n("item.field.title")), (416, L10n("item.field.first_name")), (401, L10n("item.field.middle_name")), (417, L10n("item.field.last_name")),
                (418, L10n("item.field.full_name")), (413, L10n("item.field.username")), (409, L10n("item.field.company")), (410, L10n("item.field.email")),
                (411, L10n("item.field.phone")), (412, L10n("item.field.ssn")), (414, L10n("item.field.passport_number")), (415, L10n("item.field.license_number")),
                (402, L10n("item.field.address_1")), (403, L10n("item.field.address_2")), (404, L10n("item.field.address_3")), (405, L10n("item.field.city")),
                (406, L10n("item.field.state")), (407, L10n("item.field.postal_code")), (408, L10n("item.field.country")),
            ]
        case .note, .sshKey:
            return []
        }
    }
}

public struct ItemEditDraft: Sendable {
    public let id: UUID
    public let kind: ItemKind
    public let name: String
    public let notes: String?
    public let username: String?
    public let password: String?
    public let totp: String?
    public let uris: [EditableURI]
    public let cardFields: [String: String]
    public let identityFields: [String: String]
    public let sshFields: [String: String]
    public let customFields: [EditableCustomField]
    public let reprompt: Bool
    public let metadata: ItemEditMetadata?
    /// Nil when unavailable, or whether the save requires an additional proof.
    public let passwordChangeNeedsProof: Bool?

    public init(
        id: UUID,
        kind: ItemKind,
        name: String,
        notes: String?,
        username: String?,
        password: String?,
        totp: String?,
        uris: [EditableURI],
        cardFields: [String: String],
        identityFields: [String: String],
        sshFields: [String: String] = [:],
        customFields: [EditableCustomField],
        reprompt: Bool,
        metadata: ItemEditMetadata?,
        passwordChangeNeedsProof: Bool?
    ) {
        self.id = id
        self.kind = kind
        self.name = name
        self.notes = notes
        self.username = username
        self.password = password
        self.totp = totp
        self.uris = uris
        self.cardFields = cardFields
        self.identityFields = identityFields
        self.sshFields = sshFields
        self.customFields = customFields
        self.reprompt = reprompt
        self.metadata = metadata
        self.passwordChangeNeedsProof = passwordChangeNeedsProof
    }
}

public struct ItemEditMetadata: Sendable {
    public let folderID: UUID?
    public let folders: [VaultFolder]
    public let favorite: Bool
}

public enum ItemEdit: Sendable {
    case name(String)
    case notes(String)
    case username(String)
    case password(String)
    case clearPassword
    case totp(String)
    case clearTotp
    case website(String)
    case clearWebsite
    case uris([EditableURI])
    case cardField(String, String)
    case identityField(String, String)
    case sshField(String, String)
    case customFields([EditableCustomField])
    case reprompt(Bool)
    case clearNotes
    case folder(UUID?)
    case favorite(Bool)

    var encryptedInput: [String: String]? {
        switch self {
        case .name(let value): ["field": "name", "value": value]
        case .notes(let value): ["field": "notes", "value": value]
        case .username(let value): ["field": "username", "value": value]
        case .password(let value): ["field": "changePassword", "value": value]
        case .totp(let value): ["field": "totp", "value": value]
        case .clearTotp: ["field": "clearTotp"]
        case .website(let value): ["field": "website", "value": value]
        case .clearWebsite: ["field": "clearWebsite"]
        case .clearNotes: ["field": "clearNotes"]
        case .clearPassword, .uris, .cardField, .identityField, .sshField, .customFields, .reprompt, .folder, .favorite: nil
        }
    }
}

struct ConditionalItemEditChange: Codable, Sendable {
    private enum Value: Codable, Sendable {
        case text(String), flag(Bool)

        init(from decoder: Decoder) throws {
            let value = try decoder.singleValueContainer()
            if let flag = try? value.decode(Bool.self) { self = .flag(flag) }
            else { self = .text(try value.decode(String.self)) }
        }

        func encode(to encoder: Encoder) throws {
            var container = encoder.singleValueContainer()
            switch self {
            case .text(let text): try container.encode(text)
            case .flag(let flag): try container.encode(flag)
            }
        }
    }

    let field: String
    private let value: Value?

    init(field: String, value: String?) {
        self.field = field
        self.value = value.map(Value.text)
    }

    init(favorite: Bool) {
        field = "favorite"
        value = .flag(favorite)
    }

    func matches(_ cipher: [String: Any]) -> Bool {
        switch field {
        case "name", "notes":
            if case .text(let text) = value { cipher[field] as? String == text } else { false }
        case "changePassword":
            if case .text(let text) = value, let login = cipher["login"] as? [String: Any] {
                login["password"] as? String == text
            } else { false }
        case "clearNotes": cipher["notes"] == nil || cipher["notes"] is NSNull
        case "moveFolder":
            if case .text(let id) = value { (cipher["folderId"] as? String)?.lowercased() == id } else { false }
        case "removeFolder": cipher["folderId"] is NSNull
        case "favorite":
            if case .flag(let flag) = value, let result = cipher["favorite"] as? NSNumber,
               CFGetTypeID(result) == CFBooleanGetTypeID() { result.boolValue == flag } else { false }
        default: false
        }
    }

    func applying(to cipher: [String: Any]) -> [String: Any] {
        var updated = cipher
        switch field {
        case "name", "notes":
            if case .text(let text) = value { updated[field] = text }
        case "username":
            if case .text(let text) = value {
                var login = (updated["login"] as? [String: Any]) ?? [:]
                login["username"] = text
                updated["login"] = login
            }
        case "changePassword":
            if case .text(let text) = value {
                var login = (updated["login"] as? [String: Any]) ?? [:]
                login["password"] = text
                updated["login"] = login
            }
        case "totp":
            if case .text(let text) = value {
                var login = (updated["login"] as? [String: Any]) ?? [:]
                login["totp"] = text
                updated["login"] = login
            }
        case "clearTotp":
            var login = (updated["login"] as? [String: Any]) ?? [:]
            login["totp"] = NSNull()
            updated["login"] = login
        case "website":
            if case .text(let text) = value {
                var login = (updated["login"] as? [String: Any]) ?? [:]
                var uris = (login["uris"] as? [[String: Any]]) ?? []
                if uris.isEmpty {
                    uris = [["uri": text, "match": NSNull()]]
                } else {
                    uris[0]["uri"] = text
                }
                login["uris"] = uris
                updated["login"] = login
            }
        case "clearWebsite":
            var login = (updated["login"] as? [String: Any]) ?? [:]
            login["uris"] = []
            updated["login"] = login
        case "clearNotes":
            updated["notes"] = NSNull()
        case "moveFolder":
            if case .text(let id) = value { updated["folderId"] = id }
        case "removeFolder":
            updated["folderId"] = NSNull()
        case "favorite":
            if case .flag(let flag) = value { updated["favorite"] = flag }
        default:
            if field.hasPrefix("card.") {
                let key = String(field.dropFirst(5))
                var card = (updated["card"] as? [String: Any]) ?? [:]
                if case .text(let text) = value { card[key] = text } else { card[key] = NSNull() }
                updated["card"] = card
            } else if field.hasPrefix("identity.") {
                let key = String(field.dropFirst(9))
                var identity = (updated["identity"] as? [String: Any]) ?? [:]
                if case .text(let text) = value { identity[key] = text } else { identity[key] = NSNull() }
                updated["identity"] = identity
            }
        }
        return updated
    }
}

struct ConditionalItemEditRequest: Encodable, Sendable {
    let revision: String
    let encryptedByKeyId: String?
    let change: ConditionalItemEditChange
    let operation: String?

    init(revision: String, encryptedByKeyId: String?, change: ConditionalItemEditChange, operation: String? = nil) {
        self.revision = revision
        self.encryptedByKeyId = encryptedByKeyId
        self.change = change
        self.operation = operation
    }
}

struct ConditionalItemSnapshot: Sendable {
    let revision: String
    let keyID: String?
    let cipher: Data
    let supportsMetadata: Bool
    let supportsPasswordChange: Bool
    let isConditional: Bool

    init(_ data: Data, for item: UUID) throws {
        guard let response = try JSONSerialization.jsonObject(with: data) as? [String: Any],
              let revision = response["revision"] as? String, revision.utf8.count == 64,
              revision.utf8.allSatisfy({ (48...57).contains($0) || (97...102).contains($0) }),
              let cipher = response["cipher"] as? [String: Any],
              let id = (cipher["id"] as? String).flatMap(UUID.init(uuidString:)), id == item
        else { throw PilotError.invalidSnapshot }
        self.revision = revision
        self.keyID = response["userKeyId"] as? String
        self.cipher = try JSONSerialization.data(withJSONObject: cipher, options: .sortedKeys)
        self.supportsMetadata = (response["metadataEdit"] as? Bool) == true
        let login = cipher["login"] as? [String: Any]
        self.supportsPasswordChange = (response["editReceipt"] as? Bool) == true &&
            (cipher["type"] as? Int) == 1 && (cipher["edit"] as? Bool) == true &&
            (login?["password"] as? String)?.hasPrefix("2.") == true
        self.isConditional = true
    }

    init(standardCipher data: Data, for item: UUID, keyID: String?) throws {
        guard let raw = try JSONSerialization.jsonObject(with: data) as? [String: Any],
              let idRaw = (raw["id"] ?? raw["Id"]) as? String,
              let id = UUID(uuidString: idRaw), id == item
        else { throw PilotError.invalidSnapshot }
        var normalized = [String: Any]()
        for (key, value) in raw {
            let lowered = key.prefix(1).lowercased() + key.dropFirst()
            normalized[lowered] = value
        }
        self.revision = ""
        self.keyID = keyID
        self.cipher = try JSONSerialization.data(withJSONObject: normalized, options: .sortedKeys)
        self.supportsMetadata = true
        self.supportsPasswordChange = (normalized["type"] as? Int) == 1
        self.isConditional = false
    }

    func record() throws -> [String: Any] {
        guard let result = try JSONSerialization.jsonObject(with: cipher) as? [String: Any]
        else { throw PilotError.invalidSnapshot }
        return result
    }

    private static func invokeJSONObject(_ args: [String: Any], key: LocalVaultKey? = nil) throws -> [String: Any] {
        var request = try JSONSerialization.data(withJSONObject: args)
        defer { request.resetBytes(in: request.startIndex..<request.endIndex) }
        var count = 0
        let output = request.withUnsafeBytes { bytes in
            claviger_sdk_invoke(bytes.bindMemory(to: UInt8.self).baseAddress, bytes.count, &count, key?.reference)
        }
        guard let output else { throw PilotError.invalidSnapshot }
        defer { claviger_sdk_release(output, count) }
        let data = Data(bytesNoCopy: output, count: count, deallocator: .none)
        guard let envelope = try JSONSerialization.jsonObject(with: data) as? [String: Any] else {
            throw PilotError.invalidSnapshot
        }
        if let result = envelope["result"] as? [String: Any] {
            return result
        }
        switch envelope["error"] as? String {
        case "kdf": throw PilotError.unsupportedKey
        case "password": throw PilotError.wrongPassword
        case "totp", "permission", "excluded": throw PilotError.unavailable
        default: throw PilotError.invalidSnapshot
        }
    }
}

public struct ItemCode: Decodable, Equatable, Sendable {
    public let code: String
    public let period: UInt32
}

struct Account: Codable, Equatable, Sendable {
    let server: String
    let id: UUID
    let email: String
    let device: UUID
    var isLocal: Bool = false

    enum CodingKeys: String, CodingKey {
        case server, id, email, device, isLocal
    }

    init(server: String, id: UUID, email: String, device: UUID, isLocal: Bool = false) {
        self.server = server
        self.id = id
        self.email = email
        self.device = device
        self.isLocal = isLocal
    }

    init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        server = try c.decode(String.self, forKey: .server)
        id = try c.decode(UUID.self, forKey: .id)
        email = try c.decode(String.self, forKey: .email)
        device = try c.decode(UUID.self, forKey: .device)
        isLocal = try c.decodeIfPresent(Bool.self, forKey: .isLocal) ?? false
    }
}

struct PasswordSettings: Codable, Sendable {
    let type: UInt32
    let iterations: UInt32
    let memory: UInt32?
    let parallelism: UInt32?

    init(type: UInt32, iterations: UInt32, memory: UInt32? = nil, parallelism: UInt32? = nil) {
        self.type = type
        self.iterations = iterations
        self.memory = memory
        self.parallelism = parallelism
    }

    init(response: Data) throws {
        struct Wire: Decodable {
            let kdf: UInt32
            let kdfIterations: UInt32
            let kdfMemory: UInt32?
            let kdfParallelism: UInt32?
        }
        guard let wire = try? wireDecoder().decode(Wire.self, from: response) else {
            throw PilotError.unsupportedKey
        }
        self.init(type: wire.kdf, iterations: wire.kdfIterations, memory: wire.kdfMemory, parallelism: wire.kdfParallelism)
    }
}

struct SyncMetadata: Decodable {
    struct UserDecryption: Decodable { let userKeyId: String? }
    struct Profile: Decodable {
        let id: UUID
        let email: String
        let key: String?
        let securityStamp: String
    }
    struct Cipher: Decodable { let id: UUID }

    let profile: Profile
    let ciphers: [Cipher]
    let policies: [Policy]?
    let policiesNew: [Policy]?
    let userDecryption: UserDecryption?

    // The pilot supports personal-vault records. Unknown or enabled server policies
    // prevent projecting any records until their disclosure implications are known.
    struct Policy: Decodable { let enabled: Bool }

    static func validated(_ data: Data) throws -> SyncMetadata {
        guard let envelope = try? JSONSerialization.jsonObject(with: data) as? [String: Any],
              !["profile", "ciphers", "policies", "policiesNew"].contains(where: { key in
                  envelope[key] != nil && envelope[key.prefix(1).uppercased() + key.dropFirst()] != nil
              }),
              let metadata = try? wireDecoder().decode(Self.self, from: data),
              Set(metadata.ciphers.map(\.id)).count == metadata.ciphers.count else { throw PilotError.invalidSnapshot }
        if metadata.policies?.contains(where: \.enabled) == true || metadata.policiesNew?.contains(where: \.enabled) == true {
            throw PilotError.unsupportedPolicy
        }
        return metadata
    }
}

struct Snapshot: Codable, Sendable {
    let schema: UInt32
    let account: Account
    let settings: PasswordSettings
    let wrappedKey: String
    let lastSync: Date
    let payload: Data
    let localKDF: LocalVaultKDF?
    let localSalt: String?
    let localHasKeyfile: Bool?

    init(account: Account, settings: PasswordSettings, wrappedKey: String, lastSync: Date = .now, payload: Data,
         localKDF: LocalVaultKDF? = nil, localSalt: String? = nil, localHasKeyfile: Bool? = nil) {
        schema = 1
        self.account = account
        self.settings = settings
        self.wrappedKey = wrappedKey
        self.lastSync = lastSync
        self.payload = payload
        self.localKDF = localKDF
        self.localSalt = localSalt
        self.localHasKeyfile = localHasKeyfile
    }

    func validate() throws {
        guard schema == 1 else { throw PilotError.invalidSnapshot }
        if !account.isLocal {
            guard try VaultEndpoint(account.server).canonical == account.server else { throw PilotError.invalidSnapshot }
        }
        let sync = try SyncMetadata.validated(payload)
        guard sync.profile.id == account.id, sync.profile.email.lowercased() == account.email,
              sync.profile.key == wrappedKey else { throw PilotError.invalidSnapshot }
    }
}

struct DecryptedVault: Decodable, Sendable {
    struct Folder: Decodable, Sendable {
        let id: String
        let name: String
    }

    struct Item: Decodable, Sendable {
        struct Field: Decodable, Sendable {
            let id: String
            let label: String
            let value: String
            let secret: Bool
            var fieldType: Int? = nil
            var linkedId: Int? = nil
        }
        let id: UUID
        let name: String
        let kind: ItemKind
        let favorite: Bool
        let folderId: String?
        let reprompt: Bool
        let fields: [Field]
        let totp: String?
        let credentialURIs: [CredentialURI]?
        let organizationId: String?
        let collectionIds: [UUID]?
        let attachments: [VaultAttachment]?
        var passwordHistory: [PasswordHistoryEntry]? = nil
        var fido2Credentials: [PasskeySummary]? = nil
        var creationDate: String? = nil
        var revisionDate: String? = nil

        private static let neverIndexSecretFieldIDs: Set<String> = [
            "password", "totp", "code", "cvv", "number", "ssn", "passportnumber", "licensenumber", "privatekey",
        ]

        var summary: ItemSummary {
            summary(folderNames: [:], collectionNames: [:])
        }

        func summary(folderNames: [UUID: String], collectionNames: [UUID: String]) -> ItemSummary {
            let folderUUID = folderId.flatMap(UUID.init(uuidString:))
            let resolvedFolderName = folderUUID.flatMap { folderNames[$0] }
            let resolvedCollectionIDs = collectionIds ?? []
            let resolvedCollectionNames = resolvedCollectionIDs.compactMap { collectionNames[$0] }
            let rules = reprompt ? [] : (credentialURIs ?? []).map { SavedURIRule(uri: $0.uri, match: $0.match) }
            let hosts = reprompt ? [] : safeHosts
            return .init(
                id: id,
                name: name,
                kind: kind,
                favorite: favorite,
                folderID: folderUUID,
                reprompt: reprompt,
                collectionIDs: resolvedCollectionIDs,
                subtitle: reprompt ? nil : safeSubtitle,
                host: reprompt ? nil : hosts.first,
                hasTOTP: totp != nil,
                hasPassword: reprompt ? false : (nonEmptyField("password") != nil),
                uriRules: rules,
                folderName: resolvedFolderName,
                collectionNames: resolvedCollectionNames,
                searchHosts: hosts,
                searchMetadata: reprompt ? [] : safeSearchMetadata,
                searchNotes: reprompt ? nil : safeSearchNotes,
                tags: reprompt ? [] : safeTags,
                creationDate: parseVaultTimestamp(creationDate),
                revisionDate: parseVaultTimestamp(revisionDate)
            )
        }

        private var safeTags: [String] {
            guard !reprompt else { return [] }
            var out = [String]()
            var seen = Set<String>()
            for field in fields where (field.id.hasPrefix("field-") || field.id.hasPrefix("custom-"))
                && !field.secret
                && VaultTagParser.isTagsFieldName(field.label) {
                for tag in VaultTagParser.parse(field.value) {
                    if seen.insert(tag.lowercased()).inserted {
                        out.append(tag)
                    }
                }
            }
            return out
        }

        private var safeSubtitle: String? {
            guard !reprompt else { return nil }
            switch kind {
            case .login:
                return nonEmptyField("username")
            case .card:
                let brand = nonEmptyField("brand")
                if let number = nonEmptyField("number") {
                    let digits = number.filter(\.isNumber)
                    if digits.count >= 4 {
                        let masked = "•••• \(digits.suffix(4))"
                        if let brand {
                            return "\(brand) \(masked)"
                        }
                        return masked
                    }
                }
                return brand ?? nonEmptyField("cardholderName")
            case .identity:
                if let email = nonEmptyField("email") { return email }
                if let username = nonEmptyField("username") { return username }
                let fullName = [nonEmptyField("firstName"), nonEmptyField("lastName")]
                    .compactMap { $0 }
                    .joined(separator: " ")
                return fullName.isEmpty ? nonEmptyField("company") : fullName
            case .note:
                return nil
            case .sshKey:
                return nonEmptyField("keyFingerprint") ?? nonEmptyField("publicKey")
            }
        }

        private var safeHosts: [String] {
            guard !reprompt else { return [] }
            let rawURIs: [String]
            if let credentialURIs, !credentialURIs.isEmpty {
                rawURIs = credentialURIs.filter { $0.match != 5 }.map(\.uri)
            } else {
                rawURIs = fields.filter { $0.id.hasPrefix("uri-") }.map(\.value)
            }
            var hosts = [String]()
            var seen = Set<String>()
            for raw in rawURIs {
                if let host = ItemSummary.extractNormalizedHost(from: raw),
                   seen.insert(host).inserted {
                    hosts.append(host)
                }
            }
            return hosts
        }

        private var safeSearchMetadata: [String] {
            guard !reprompt else { return [] }
            var metadata = [String]()

            switch kind {
            case .card:
                for key in ["brand", "cardholderName", "cardholder", "expMonth", "expYear"] {
                    if let val = nonEmptyNonSecretField(key) {
                        metadata.append(val)
                    }
                }
                if let number = nonEmptyField("number") {
                    let digits = number.filter(\.isNumber)
                    if digits.count >= 4 {
                        metadata.append(String(digits.suffix(4)))
                    }
                }
            case .identity:
                for key in [
                    "title", "firstName", "middleName", "lastName", "username",
                    "company", "email", "phone", "address1", "address2", "address3",
                    "city", "state", "postalCode", "country",
                ] {
                    if let val = nonEmptyNonSecretField(key) {
                        metadata.append(val)
                    }
                }
            case .sshKey:
                for key in ["keyFingerprint", "publicKey"] {
                    if let val = nonEmptyNonSecretField(key) {
                        metadata.append(val)
                    }
                }
            case .login, .note:
                break
            }

            // Index custom fields (including Quick Templates):
            // - Always index non-empty field labels (even for hidden fields, never their values).
            // - Index values ONLY for non-hidden, non-secret fields.
            for field in fields {
                let loweredID = field.id.lowercased()
                if Self.neverIndexSecretFieldIDs.contains(loweredID) || loweredID == "notes" || loweredID.hasPrefix("uri-") {
                    continue
                }
                let isCustom = loweredID.hasPrefix("field-") || loweredID.hasPrefix("custom-")
                let isHidden = field.secret || field.fieldType == 1
                if isCustom {
                    let cleanLabel = field.label.trimmingCharacters(in: .whitespacesAndNewlines)
                    if !cleanLabel.isEmpty {
                        metadata.append(cleanLabel)
                    }
                    if !isHidden {
                        let cleanVal = field.value.trimmingCharacters(in: .whitespacesAndNewlines)
                        if !cleanVal.isEmpty {
                            metadata.append(cleanVal)
                        }
                    }
                } else if !isHidden && kind != .card && kind != .identity && loweredID != "username" {
                    let cleanVal = field.value.trimmingCharacters(in: .whitespacesAndNewlines)
                    if !cleanVal.isEmpty {
                        metadata.append(cleanVal)
                    }
                }
            }

            // Index sanitized non-Never URI paths (host + path only, never userinfo/query/fragment).
            let rawURIs: [String]
            if let credentialURIs, !credentialURIs.isEmpty {
                rawURIs = credentialURIs.filter { $0.match != 5 }.map(\.uri)
            } else {
                rawURIs = fields.filter { $0.id.hasPrefix("uri-") }.map(\.value)
            }
            for raw in rawURIs {
                let trimmed = raw.trimmingCharacters(in: .whitespacesAndNewlines)
                guard !trimmed.isEmpty else { continue }
                if let url = URL(string: trimmed) ?? URL(string: "https://\(trimmed)"),
                   let host = url.host?.lowercased(), !host.isEmpty {
                    let cleanPath = url.path.trimmingCharacters(in: CharacterSet(charactersIn: "/"))
                    if !cleanPath.isEmpty {
                        metadata.append("\(host)/\(cleanPath)")
                    }
                }
            }

            // Index attachment filenames (safeName only).
            for attachment in attachments ?? [] {
                let safe = attachment.safeName.trimmingCharacters(in: .whitespacesAndNewlines)
                if !safe.isEmpty {
                    metadata.append(safe)
                }
            }

            // Index passkeys (rpId, userName, userDisplayName).
            for passkey in fido2Credentials ?? [] {
                let rp = passkey.rpId.trimmingCharacters(in: .whitespacesAndNewlines)
                if !rp.isEmpty { metadata.append(rp) }
                if let user = passkey.userName?.trimmingCharacters(in: .whitespacesAndNewlines), !user.isEmpty {
                    metadata.append(user)
                }
                if let display = passkey.userDisplayName?.trimmingCharacters(in: .whitespacesAndNewlines), !display.isEmpty {
                    metadata.append(display)
                }
            }

            return metadata
        }

        private var safeSearchNotes: String? {
            guard !reprompt else { return nil }
            guard let field = fields.first(where: { $0.id == "notes" && !$0.secret }) else { return nil }
            let trimmed = field.value.trimmingCharacters(in: .whitespacesAndNewlines)
            return trimmed.isEmpty ? nil : trimmed
        }

        func omniSearchRawItem(
            folderNames: [UUID: String],
            collectionNames: [UUID: String],
            isWeak: Bool = false,
            isReused: Bool = false,
            lastUsedMs: UInt64 = 0
        ) -> OmniSearchRawItem {
            let folderUUID = folderId.flatMap(UUID.init(uuidString:))
            let resolvedFolderName = folderUUID.flatMap { folderNames[$0] }
            let resolvedCollectionNames = (collectionIds ?? []).compactMap { collectionNames[$0] }
            let rustKind = OmniSearchRawItem.rustKind(for: kind)

            if reprompt {
                return OmniSearchRawItem(
                    id: id.uuidString.lowercased(),
                    name: name,
                    kind: rustKind,
                    folderName: resolvedFolderName,
                    collectionNames: resolvedCollectionNames,
                    vaultName: nil,
                    tags: [],
                    favorite: favorite,
                    reprompt: true,
                    lifecycleState: "active",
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
                    lastUsedMs: lastUsedMs
                )
            }

            let rawURIs: [String] = {
                if let credentialURIs, !credentialURIs.isEmpty {
                    return credentialURIs.filter { $0.match != 5 }.map(\.uri)
                }
                return fields.filter { $0.id.hasPrefix("uri-") }.map(\.value)
            }()

            var customFields = [OmniSearchRawCustomField]()
            for field in fields {
                let loweredID = field.id.lowercased()
                if Self.neverIndexSecretFieldIDs.contains(loweredID) || loweredID == "notes" || loweredID.hasPrefix("uri-") {
                    continue
                }
                if loweredID.hasPrefix("field-") || loweredID.hasPrefix("custom-") {
                    let isHidden = field.secret || field.fieldType == 1
                    customFields.append(
                        OmniSearchRawCustomField(
                            label: field.label,
                            value: isHidden ? "" : field.value,
                            fieldType: isHidden ? 1 : UInt8(field.fieldType ?? 0)
                        )
                    )
                }
            }

            let cardLast4: String? = {
                guard let number = nonEmptyField("number") else { return nil }
                let digits = number.filter(\.isASCII).filter(\.isNumber)
                return digits.count >= 4 ? String(digits.suffix(4)) : nil
            }()

            let notesValue: String? = {
                guard let field = fields.first(where: { $0.id == "notes" }) else { return nil }
                let trimmed = field.value.trimmingCharacters(in: .whitespacesAndNewlines)
                return trimmed.isEmpty ? nil : trimmed
            }()

            let attachmentNames = (attachments ?? [])
                .map { $0.safeName.trimmingCharacters(in: .whitespacesAndNewlines) }
                .filter { !$0.isEmpty }

            return OmniSearchRawItem(
                id: id.uuidString.lowercased(),
                name: name,
                kind: rustKind,
                folderName: resolvedFolderName,
                collectionNames: resolvedCollectionNames,
                vaultName: nil,
                tags: safeTags,
                favorite: favorite,
                reprompt: false,
                lifecycleState: "active",
                username: nonEmptyField("username"),
                hasTotp: totp != nil,
                uris: rawURIs,
                notes: notesValue,
                customFields: customFields,
                attachmentNames: attachmentNames,
                cardBrand: nonEmptyNonSecretField("brand"),
                cardHolder: nonEmptyNonSecretField("cardholderName") ?? nonEmptyNonSecretField("cardholder"),
                cardLast4: cardLast4,
                identityEmail: nonEmptyNonSecretField("email"),
                identityCompany: nonEmptyNonSecretField("company"),
                identityFirstName: [nonEmptyNonSecretField("firstName"), nonEmptyNonSecretField("lastName")]
                    .compactMap { $0 }.joined(separator: " ").nilIfEmpty,
                isWeak: isWeak,
                isReused: isReused,
                lastUsedMs: lastUsedMs
            )
        }

        private func nonEmptyField(_ id: String) -> String? {
            guard let raw = fields.first(where: { $0.id == id })?.value
                .trimmingCharacters(in: .whitespacesAndNewlines), !raw.isEmpty else { return nil }
            return raw
        }

        private func nonEmptyNonSecretField(_ id: String) -> String? {
            guard let field = fields.first(where: { $0.id.caseInsensitiveCompare(id) == .orderedSame }),
                  !field.secret, field.fieldType != 1 else { return nil }
            let raw = field.value.trimmingCharacters(in: .whitespacesAndNewlines)
            return raw.isEmpty ? nil : raw
        }
        var detail: ItemDetail {
            ItemDetail(summary: summary, fields: fields.map { field in
                let protected = reprompt || field.secret
                return ItemField(id: field.id, label: field.label, value: protected ? nil : field.value, secret: protected)
            }, hasTOTP: totp != nil, attachments: (attachments ?? []).map { attachment in
                VaultAttachment(id: attachment.id, name: reprompt ? L10n("item.field.protected_attachment") : attachment.safeName,
                                encryptedSize: attachment.encryptedSize)
            }, passwordHistory: reprompt ? [] : (passwordHistory ?? []),
               passkeys: reprompt ? [] : (fido2Credentials ?? []))
        }
    }

    let items: [Item]
    let folders: [Folder]
    let collections: [Folder]?
    let inactive: [InactiveVaultItem]?
    let unavailable: Int

    func personalOnly() -> Self {
        let personal = items.filter { $0.organizationId == nil }
        return .init(items: personal, folders: folders, collections: nil, inactive: inactive,
                     unavailable: unavailable + items.count - personal.count)
    }
}

private func parseVaultTimestamp(_ value: String?) -> Date? {
    guard let value else { return nil }
    let fractional = Date.ISO8601FormatStyle(includingFractionalSeconds: true)
    let standard = Date.ISO8601FormatStyle()
    // Some Apple local vaults stored UTC timestamps without a zone suffix.
    return (try? fractional.parse(value))
        ?? (try? standard.parse(value))
        ?? (try? fractional.parse(value + "Z"))
        ?? (try? standard.parse(value + "Z"))
}

func wireDecoder() -> JSONDecoder {
    struct WireKey: CodingKey {
        let stringValue: String
        let intValue: Int? = nil
        init(stringValue: String) { self.stringValue = stringValue }
        init?(intValue: Int) { return nil }
    }
    let decoder = JSONDecoder()
    decoder.keyDecodingStrategy = .custom { path in
        let string = path.last?.stringValue ?? ""
        return WireKey(stringValue: string.prefix(1).lowercased() + string.dropFirst())
    }
    return decoder
}

final class LocalVaultKey: @unchecked Sendable {
    // Rust owns the key. Concurrent invocations borrow it read-only, and ARC keeps it alive.
    let reference: OpaquePointer

    init(masterKeyB64: String, wrappedKey: String) throws {
        var data = try JSONSerialization.data(withJSONObject: [
            "masterKey": masterKeyB64,
            "wrappedKey": wrappedKey,
        ])
        defer { data.resetBytes(in: data.startIndex..<data.endIndex) }
        let pointer = data.withUnsafeBytes { buffer in
            claviger_sdk_open(buffer.bindMemory(to: UInt8.self).baseAddress, buffer.count)
        }
        guard let pointer else { throw PilotError.wrongPassword }
        reference = pointer
    }

    init(password: String, snapshot: Snapshot) throws {
        guard !snapshot.account.isLocal else { throw PilotError.invalidSnapshot }
        try LocalVaultKDF.validateExtensionMemoryLimit(
            kdfType: snapshot.settings.type,
            memoryMiB: snapshot.settings.memory
        )
        var args = try NativeSDK.passwordInput(password, email: snapshot.account.email, settings: snapshot.settings)
        args["wrappedKey"] = snapshot.wrappedKey
        var data = try JSONSerialization.data(withJSONObject: args)
        defer { data.resetBytes(in: data.startIndex..<data.endIndex) }
        let pointer = data.withUnsafeBytes { buffer in
            claviger_sdk_open(buffer.bindMemory(to: UInt8.self).baseAddress, buffer.count)
        }
        guard let pointer else { throw PilotError.wrongPassword }
        reference = pointer
    }

    #if os(macOS) || os(iOS)
    init(protectedBytes: Data) throws {
        let pointer = protectedBytes.withUnsafeBytes { buffer in
            claviger_sdk_import_user_key(buffer.bindMemory(to: UInt8.self).baseAddress, buffer.count)
        }
        guard let pointer else { throw PilotError.storage }
        reference = pointer
    }

    func withProtectedBytes(_ save: (Data) throws -> Void) throws {
        var buffer = Data(count: 4096)
        defer { buffer.resetBytes(in: buffer.indices) }
        let count = buffer.withUnsafeMutableBytes { output in
            claviger_sdk_export_user_key(reference, output.bindMemory(to: UInt8.self).baseAddress, output.count)
        }
        guard count > 0 else { throw PilotError.storage }
        try save(buffer.prefix(count))
    }
    #endif

    deinit { claviger_sdk_close(reference) }
}

enum NativeSDK {
    struct LocalVaultCreated: Decodable, Sendable {
        let salt: String
        let kdf: LocalVaultKDF
        let envelopeKey: String
        let masterKey: String
        let wrappedKey: String
    }

    struct LocalVaultDerivedKeys: Decodable, Sendable {
        let envelopeKey: String
        let masterKey: String
    }

    struct LocalVaultRewrapped: Decodable, Sendable {
        let salt: String
        let wrappedKey: String
        let envelopeKey: String
        let masterKey: String
    }

    static func createLocalVault(password: String, saltB64: String? = nil, kdf: LocalVaultKDF = .defaultArgon2id) throws -> LocalVaultCreated {
        try kdf.validateExtensionMemoryLimit()
        var args: [String: Any] = [
            "op": "create-local-vault",
            "password": password,
            "kdf": kdf.dictionary,
        ]
        if let saltB64 { args["salt"] = saltB64 }
        return try invoke(args)
    }

    static func deriveLocalKeys(password: String, saltB64: String, kdf: LocalVaultKDF) throws -> LocalVaultDerivedKeys {
        try kdf.validateExtensionMemoryLimit()
        return try invoke([
            "op": "derive-local-keys",
            "password": password,
            "salt": saltB64,
            "kdf": kdf.dictionary,
        ])
    }

    static func rewrapLocalKey(
        password: String,
        oldSalt: String,
        oldKdf: LocalVaultKDF,
        wrappedKey: String,
        newSaltB64: String,
        newKdf: LocalVaultKDF
    ) throws -> LocalVaultRewrapped {
        try oldKdf.validateExtensionMemoryLimit()
        try newKdf.validateExtensionMemoryLimit()
        return try invoke([
            "op": "rewrap-local-key",
            "password": password,
            "oldSalt": oldSalt,
            "kdf": oldKdf.dictionary,
            "wrappedKey": wrappedKey,
            "newSalt": newSaltB64,
            "newKdf": newKdf.dictionary,
        ])
    }

    static func encryptItem(name: String, notes: String, details: NewItemDetails?, operation: UUID, key: LocalVaultKey) throws -> EncryptedItem {
        var input: [String: Any] = ["op": "encrypt-item", "name": name, "notes": notes, "operation": operation.uuidString]
        switch details {
        case .login(let login):
            var fields = ["username": login.username, "password": login.password]
            if !login.website.isEmpty {
                fields["website"] = login.website
                fields["checksum"] = Data(SHA256.hash(data: Data(login.website.utf8))).base64EncodedString()
            }
            input["login"] = fields
        case .personal(let value):
            input["personal"] = ["kind": value.kind.rawValue, "fields": value.fields]
        case nil: break
        }
        return try invoke(input, key: key)
    }

    static func decryptEdit(_ snapshot: ConditionalItemSnapshot, key: LocalVaultKey) throws -> DecryptedVault.Item {
        let result: DecryptedVault = try invoke(["op": "decrypt", "ciphers": [try snapshot.record()]], key: key)
        guard result.items.count == 1, let item = result.items.first else { throw PilotError.unavailable }
        return item
    }

    static func encryptItemString(_ value: String, field: String, snapshot: ConditionalItemSnapshot,
                                  key: LocalVaultKey) throws -> String {
        let result: ConditionalItemEditChange = try invoke(
            ["op": "encrypt-item-edit", "item": try snapshot.record(), "change": ["field": field, "value": value]],
            key: key
        )
        let data = try JSONEncoder().encode(result)
        guard let object = try JSONSerialization.jsonObject(with: data) as? [String: Any],
              let encrypted = object["value"] as? String else {
            throw PilotError.invalidSnapshot
        }
        return encrypted
    }

    static func encryptEdit(_ change: ItemEdit, snapshot: ConditionalItemSnapshot,
                            key: LocalVaultKey) throws -> ConditionalItemEditChange {
        if let input = change.encryptedInput {
            return try invoke(["op": "encrypt-item-edit", "item": try snapshot.record(), "change": input], key: key)
        }
        guard snapshot.supportsMetadata else { throw PilotError.editUnsupported }
        switch change {
        case .folder(let id):
            return ConditionalItemEditChange(field: id == nil ? "removeFolder" : "moveFolder",
                                             value: id?.uuidString.lowercased())
        case .favorite(let favorite):
            return ConditionalItemEditChange(favorite: favorite)
        default:
            throw PilotError.editUnsupported
        }
    }

    static func passphrase(words: Int) throws -> String {
        try invoke(["op": "passphrase", "words": words])
    }

    static func hash(password: String, email: String, settings: PasswordSettings) throws -> String {
        var args = try passwordInput(password, email: email, settings: settings)
        args["op"] = "hash"
        return try invoke(args)
    }

    static func passkeyChoices(_ request: WebsitePasskeyRequest, snapshot: Snapshot,
                               key: LocalVaultKey) throws -> [WebsitePasskeyChoice] {
        guard request.clientDataHash.count == 32 else { throw PilotError.unavailable }
        let records = try snapshotCiphers(snapshot)
        return try invoke([
            "op": "website-passkey-candidates", "rpId": request.relyingPartyID,
            "allowedCredentialIds": request.allowedCredentialIDs.map(WebsitePasskeyEncoding.encode),
            "ciphers": records,
        ], key: key)
    }

    static func assertPasskey(_ request: WebsitePasskeyRequest, item: UUID, credentialID: Data,
                              snapshot: Snapshot, key: LocalVaultKey) throws -> WebsitePasskeyAssertion {
        let records = try snapshotCiphers(snapshot)
        guard let record = records.first(where: {
            ($0["id"] ?? $0["Id"]).flatMap { $0 as? String }.flatMap(UUID.init(uuidString:)) == item
        }) else { throw PilotError.unavailable }
        struct Wire: Decodable {
            let credentialId: String
            let userHandle: String?
            let authenticatorData: String
            let signature: String
        }
        let wire: Wire = try invoke([
            "op": "website-passkey-assertion", "rpId": request.relyingPartyID,
            "allowedCredentialIds": request.allowedCredentialIDs.map(WebsitePasskeyEncoding.encode),
            "clientDataHash": WebsitePasskeyEncoding.encode(request.clientDataHash),
            "credentialId": WebsitePasskeyEncoding.encode(credentialID), "item": record,
        ], key: key)
        guard WebsitePasskeyEncoding.decode(wire.credentialId) == credentialID,
              let data = WebsitePasskeyEncoding.decode(wire.authenticatorData), data.count == 37,
              let signature = WebsitePasskeyEncoding.decode(wire.signature), signature.count <= 72 else {
            throw PilotError.invalidSnapshot
        }
        let handle = wire.userHandle.flatMap(WebsitePasskeyEncoding.decode)
        guard wire.userHandle == nil || handle != nil else { throw PilotError.invalidSnapshot }
        return WebsitePasskeyAssertion(credentialID: credentialID, userHandle: handle,
                                        authenticatorData: data, signature: signature)
    }

    static func preparePasskey(_ request: WebsitePasskeyRegistrationRequest, base: ConditionalItemSnapshot? = nil,
                               baseCipher: [String: Any]? = nil,
                               snapshot: Snapshot, key: LocalVaultKey) throws -> PasskeyPreparation {
        var input: [String: Any] = [
            "op": "website-passkey-registration", "rpId": request.relyingPartyID, "origin": request.origin,
            "clientDataHash": WebsitePasskeyEncoding.encode(request.clientDataHash),
            "userHandle": WebsitePasskeyEncoding.encode(request.userHandle), "userName": request.userName,
            "userDisplayName": request.userDisplayName,
            "excludedCredentialIds": request.excludedCredentialIDs.map(WebsitePasskeyEncoding.encode),
            "ciphers": try snapshotCiphers(snapshot),
        ]
        if let rpName = request.relyingPartyName, !rpName.isEmpty {
            input["rpName"] = rpName
        }
        if let base {
            input["item"] = try base.record()
        } else if let baseCipher {
            input["item"] = baseCipher
        }
        let object = try invokeJSONObject(input, key: key)
        return try PasskeyPreparation.parse(fromJSONObject: object)
    }

    static func passkeyRegistrationTargets(origin: String, relyingPartyID: String? = nil,
                                           snapshot: Snapshot, key: LocalVaultKey)
        throws -> [CredentialCandidate] {
        var input: [String: Any] = [
            "op": "website-passkey-registration-targets",
            "origin": origin,
            "ciphers": try snapshotCiphers(snapshot),
        ]
        if let relyingPartyID, !relyingPartyID.isEmpty {
            input["rpId"] = relyingPartyID
        }
        return try invoke(input, key: key)
    }

    static func listPasskeyIdentities(snapshot: Snapshot, key: LocalVaultKey) throws -> [PasskeyIdentityIndexEntry] {
        try invoke([
            "op": "list-passkey-identities",
            "ciphers": try snapshotCiphers(snapshot),
        ], key: key)
    }

    static func sealPasskeyRegistration(_ body: String, key: LocalVaultKey) throws -> String {
        try invoke(["op": "seal-passkey-registration", "body": body], key: key)
    }

    static func openPasskeyRegistration(_ body: String, key: LocalVaultKey) throws -> String {
        try invoke(["op": "open-passkey-registration", "body": body], key: key)
    }

    static func sealAttachmentRecovery(_ body: String, key: LocalVaultKey) throws -> String {
        try invoke(["op": "seal-attachment-recovery", "body": body], key: key)
    }

    static func openAttachmentRecovery(_ body: String, key: LocalVaultKey) throws -> String {
        try invoke(["op": "open-attachment-recovery", "body": body], key: key)
    }

    static func sealFrecency(_ body: String, key: LocalVaultKey) throws -> String {
        try invoke(["op": "seal-frecency", "body": body], key: key)
    }

    static func openFrecency(_ body: String, key: LocalVaultKey) throws -> String {
        try invoke(["op": "open-frecency", "body": body], key: key)
    }

    private static func snapshotCiphers(_ snapshot: Snapshot) throws -> [[String: Any]] {
        guard let wire = try JSONSerialization.jsonObject(with: snapshot.payload) as? [String: Any],
              let records = (wire["ciphers"] ?? wire["Ciphers"]) as? [[String: Any]] else {
            throw PilotError.invalidSnapshot
        }
        return records
    }

    static func decrypt(_ snapshot: Snapshot, key: LocalVaultKey, allowShared: Bool = false, includeInactivePayloads: Bool = false) throws -> DecryptedVault {
        guard let wire = try JSONSerialization.jsonObject(with: snapshot.payload) as? [String: Any],
              let ciphers = (wire["ciphers"] ?? wire["Ciphers"]) as? [[String: Any]] else {
            throw PilotError.invalidSnapshot
        }
        let folders = wire["folders"] != nil && wire["Folders"] != nil ? [] :
            (wire["folders"] ?? wire["Folders"]) as? [Any] ?? []
        var arguments: [String: Any] = ["op": "decrypt", "ciphers": ciphers, "folders": folders]
        if includeInactivePayloads {
            arguments["includeInactivePayloads"] = true
        }
        if allowShared, (wire["collections"] == nil || wire["Collections"] == nil),
           let profile = wire["profile"] ?? wire["Profile"],
           let collections = wire["collections"] ?? wire["Collections"] {
            arguments["sharedProfile"] = profile
            arguments["sharedCollections"] = collections
        }
        let result: DecryptedVault = try invoke(arguments, key: key)
        let ids = result.items.map(\.id) + (result.inactive ?? []).map(\.id)
        guard Set(ids).count == ids.count else { throw PilotError.invalidSnapshot }
        return result
    }

    static func totp(seed: String, at time: Date) throws -> ItemCode {
        let seconds = time.timeIntervalSince1970
        guard seconds.isFinite, (0..<253402300799).contains(seconds) else { throw PilotError.unavailable }
        return try invoke(["op": "totp", "seed": seed, "time": Int64(seconds)])
    }

    static func passwordInput(_ password: String, email: String, settings: PasswordSettings) throws -> [String: Any] {
        try LocalVaultKDF.validateExtensionMemoryLimit(kdfType: settings.type, memoryMiB: settings.memory)
        let kdf = try JSONSerialization.jsonObject(with: JSONEncoder().encode(settings))
        return ["password": password, "salt": email, "kdf": kdf]
    }

    private struct Response<Value: Decodable>: Decodable {
        let result: Value?
        let error: String?
    }

    private static func invoke<Value: Decodable>(_ args: [String: Any], key: LocalVaultKey? = nil) throws -> Value {
        var request = try JSONSerialization.data(withJSONObject: args)
        defer { request.resetBytes(in: request.startIndex..<request.endIndex) }
        var count = 0
        let output = request.withUnsafeBytes { bytes in
            claviger_sdk_invoke(bytes.bindMemory(to: UInt8.self).baseAddress, bytes.count, &count, key?.reference)
        }
        guard let output else { throw PilotError.invalidSnapshot }
        defer { claviger_sdk_release(output, count) }
        let response = try JSONDecoder().decode(Response<Value>.self, from:
            Data(bytesNoCopy: output, count: count, deallocator: .none))
        guard let result = response.result else {
            switch response.error {
            case "kdf": throw PilotError.unsupportedKey
            case "password": throw PilotError.wrongPassword
            case "totp", "permission", "excluded": throw PilotError.unavailable
            default: throw PilotError.invalidSnapshot
            }
        }
        return result
    }

    private static func invokeJSONObject(_ args: [String: Any], key: LocalVaultKey? = nil) throws -> [String: Any] {
        var request = try JSONSerialization.data(withJSONObject: args)
        defer { request.resetBytes(in: request.startIndex..<request.endIndex) }
        var count = 0
        let output = request.withUnsafeBytes { bytes in
            claviger_sdk_invoke(bytes.bindMemory(to: UInt8.self).baseAddress, bytes.count, &count, key?.reference)
        }
        guard let output else { throw PilotError.invalidSnapshot }
        defer { claviger_sdk_release(output, count) }
        let data = Data(bytesNoCopy: output, count: count, deallocator: .none)
        guard let envelope = try JSONSerialization.jsonObject(with: data) as? [String: Any] else {
            throw PilotError.invalidSnapshot
        }
        if let result = envelope["result"] as? [String: Any] {
            return result
        }
        switch envelope["error"] as? String {
        case "kdf": throw PilotError.unsupportedKey
        case "password": throw PilotError.wrongPassword
        case "totp", "permission", "excluded": throw PilotError.unavailable
        default: throw PilotError.invalidSnapshot
        }
    }
}

private extension String {
    var nilIfEmpty: String? {
        isEmpty ? nil : self
    }
}
