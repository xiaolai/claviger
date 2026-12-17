import CClavigerSDK
import Foundation

public struct OmniSearchHighlightRange: Codable, Hashable, Sendable {
    public let byteStart: Int
    public let byteEnd: Int
    public let utf16Start: Int
    public let utf16End: Int

    enum CodingKeys: String, CodingKey {
        case byteStart = "byte_start"
        case byteEnd = "byte_end"
        case utf16Start = "utf16_start"
        case utf16End = "utf16_end"
    }

    public init(byteStart: Int, byteEnd: Int, utf16Start: Int, utf16End: Int) {
        self.byteStart = byteStart
        self.byteEnd = byteEnd
        self.utf16Start = utf16Start
        self.utf16End = utf16End
    }
}

public struct OmniSearchMatchReason: Codable, Hashable, Sendable {
    public let field: String
    public let label: String?
    public let snippet: String
    public let ranges: [OmniSearchHighlightRange]
    public let redacted: Bool

    public init(
        field: String,
        label: String? = nil,
        snippet: String,
        ranges: [OmniSearchHighlightRange] = [],
        redacted: Bool = false
    ) {
        self.field = field
        self.label = label
        self.snippet = snippet
        self.ranges = ranges
        self.redacted = redacted
    }
}

public struct OmniSearchHit: Codable, Hashable, Sendable {
    public let id: String
    public let score: Int
    public let lastUsedMs: UInt64
    public let titleRanges: [OmniSearchHighlightRange]
    public let subtitleRanges: [OmniSearchHighlightRange]
    public let matchReason: OmniSearchMatchReason?

    public var uuid: UUID? {
        guard let ref = MultiVaultWorkspace.parseSearchDocID(id), ref.vaultID == nil else {
            return nil
        }
        return ref.itemID
    }
    public var workspaceRef: WorkspaceItemRef? { MultiVaultWorkspace.parseSearchDocID(id) }

    enum CodingKeys: String, CodingKey {
        case id
        case score
        case lastUsedMs = "last_used_ms"
        case titleRanges = "title_ranges"
        case subtitleRanges = "subtitle_ranges"
        case matchReason = "match_reason"
    }
}

public struct OmniSearchScopeBuckets: Codable, Hashable, Sendable {
    public let activeScopeCount: Int
    public let allVaultCount: Int
    public let archiveCount: Int
    public let trashCount: Int

    public static let empty = OmniSearchScopeBuckets(
        activeScopeCount: 0,
        allVaultCount: 0,
        archiveCount: 0,
        trashCount: 0
    )

    enum CodingKeys: String, CodingKey {
        case activeScopeCount = "active_scope_count"
        case allVaultCount = "all_vault_count"
        case archiveCount = "archive_count"
        case trashCount = "trash_count"
    }
}

public struct OmniSearchAutocompleteSuggestion: Codable, Hashable, Sendable, Identifiable {
    public var id: String { insertText }
    public let insertText: String
    public let label: String
    public let description: String
    public let replaceByteStart: Int
    public let replaceByteEnd: Int

    enum CodingKeys: String, CodingKey {
        case insertText = "insert_text"
        case label
        case description
        case replaceByteStart = "replace_byte_start"
        case replaceByteEnd = "replace_byte_end"
    }
}

public struct OmniSearchResponse: Codable, Hashable, Sendable {
    public let hits: [OmniSearchHit]
    public let buckets: OmniSearchScopeBuckets
    public let didYouMean: String?
    public let autocomplete: [OmniSearchAutocompleteSuggestion]

    public static let empty = OmniSearchResponse(
        hits: [],
        buckets: .empty,
        didYouMean: nil,
        autocomplete: []
    )

    enum CodingKeys: String, CodingKey {
        case hits
        case buckets
        case didYouMean = "did_you_mean"
        case autocomplete
    }
}

public struct OmniSearchContext: Codable, Hashable, Sendable {
    public let origin: String?
    public let bundleId: String?
    public let activeTabTitle: String?

    enum CodingKeys: String, CodingKey {
        case origin
        case bundleId = "bundle_id"
        case activeTabTitle = "active_tab_title"
    }

    public init(origin: String? = nil, bundleId: String? = nil, activeTabTitle: String? = nil) {
        self.origin = origin
        self.bundleId = bundleId
        self.activeTabTitle = activeTabTitle
    }
}

public struct OmniSearchScope: Codable, Hashable, Sendable {
    public let lifecycle: String?
    public let folder: String?
    public let vault: String?
    public let kind: String?
    public let favoritesOnly: Bool

    enum CodingKeys: String, CodingKey {
        case lifecycle
        case folder
        case vault
        case kind
        case favoritesOnly = "favorites_only"
    }

    public init(
        lifecycle: String? = nil,
        folder: String? = nil,
        vault: String? = nil,
        kind: String? = nil,
        favoritesOnly: Bool = false
    ) {
        self.lifecycle = lifecycle
        self.folder = folder
        self.vault = vault
        self.kind = kind
        self.favoritesOnly = favoritesOnly
    }
}

public struct OmniSearchRequest: Codable, Hashable, Sendable {
    public let query: String
    public let context: OmniSearchContext
    public let scope: OmniSearchScope
    public let limit: Int
    public let nowEpochSecs: UInt64

    enum CodingKeys: String, CodingKey {
        case query
        case context
        case scope
        case limit
        case nowEpochSecs = "now_epoch_secs"
    }

    public init(
        query: String,
        context: OmniSearchContext = OmniSearchContext(),
        scope: OmniSearchScope = OmniSearchScope(),
        limit: Int = 50,
        nowEpochSecs: UInt64 = UInt64(max(0, Int64(Date().timeIntervalSince1970)))
    ) {
        self.query = query
        self.context = context
        self.scope = scope
        self.limit = limit
        self.nowEpochSecs = nowEpochSecs
    }
}

public struct OmniSearchRawCustomField: Codable, Sendable {
    public let label: String
    public let value: String
    public let fieldType: UInt8

    enum CodingKeys: String, CodingKey {
        case label
        case value
        case fieldType = "field_type"
    }

    public init(label: String, value: String, fieldType: UInt8) {
        self.label = label
        self.value = value
        self.fieldType = fieldType
    }
}

public struct OmniSearchRawItem: Codable, Sendable {
    public let id: String
    public let name: String
    public let kind: String
    public let folderName: String?
    public let collectionNames: [String]
    public let vaultName: String?
    public let tags: [String]
    public let favorite: Bool
    public let reprompt: Bool
    public let lifecycleState: String
    public let username: String?
    public let hasTotp: Bool
    public let uris: [String]
    public let notes: String?
    public let customFields: [OmniSearchRawCustomField]
    public let attachmentNames: [String]
    public let cardBrand: String?
    public let cardHolder: String?
    public let cardLast4: String?
    public let identityEmail: String?
    public let identityCompany: String?
    public let identityFirstName: String?
    public let isWeak: Bool
    public let isReused: Bool
    public let lastUsedMs: UInt64

    public init(
        id: String,
        name: String,
        kind: String,
        folderName: String?,
        collectionNames: [String],
        vaultName: String? = nil,
        tags: [String] = [],
        favorite: Bool,
        reprompt: Bool,
        lifecycleState: String,
        username: String?,
        hasTotp: Bool,
        uris: [String],
        notes: String?,
        customFields: [OmniSearchRawCustomField],
        attachmentNames: [String],
        cardBrand: String?,
        cardHolder: String?,
        cardLast4: String?,
        identityEmail: String?,
        identityCompany: String?,
        identityFirstName: String?,
        isWeak: Bool,
        isReused: Bool,
        lastUsedMs: UInt64
    ) {
        self.id = id
        self.name = name
        self.kind = kind
        self.folderName = folderName
        self.collectionNames = collectionNames
        self.vaultName = vaultName
        self.tags = tags
        self.favorite = favorite
        self.reprompt = reprompt
        self.lifecycleState = lifecycleState
        self.username = username
        self.hasTotp = hasTotp
        self.uris = uris
        self.notes = notes
        self.customFields = customFields
        self.attachmentNames = attachmentNames
        self.cardBrand = cardBrand
        self.cardHolder = cardHolder
        self.cardLast4 = cardLast4
        self.identityEmail = identityEmail
        self.identityCompany = identityCompany
        self.identityFirstName = identityFirstName
        self.isWeak = isWeak
        self.isReused = isReused
        self.lastUsedMs = lastUsedMs
    }

    enum CodingKeys: String, CodingKey {
        case id
        case name
        case kind
        case folderName = "folder_name"
        case collectionNames = "collection_names"
        case vaultName = "vault_name"
        case tags
        case favorite
        case reprompt
        case lifecycleState = "lifecycle_state"
        case username
        case hasTotp = "has_totp"
        case uris
        case notes
        case customFields = "custom_fields"
        case attachmentNames = "attachment_names"
        case cardBrand = "card_brand"
        case cardHolder = "card_holder"
        case cardLast4 = "card_last4"
        case identityEmail = "identity_email"
        case identityCompany = "identity_company"
        case identityFirstName = "identity_first_name"
        case isWeak = "is_weak"
        case isReused = "is_reused"
        case lastUsedMs = "last_used_ms"
    }

    public static func rustKind(for kind: ItemKind) -> String {
        switch kind {
        case .login: "login"
        case .note: "secure_note"
        case .card: "card"
        case .identity: "identity"
        case .sshKey: "ssh_key"
        }
    }

    public static func from(
        summary: ItemSummary,
        lifecycleState: String = "active",
        isWeak: Bool = false,
        isReused: Bool = false,
        lastUsedMs: UInt64 = 0,
        attachmentNames: [String] = [],
        customFields: [OmniSearchRawCustomField] = []
    ) -> OmniSearchRawItem {
        let uris: [String] = {
            guard !summary.reprompt else { return [] }
            var out = [String]()
            for rule in summary.uriRules where rule.match != 5 {
                if !rule.uri.isEmpty, !out.contains(rule.uri) { out.append(rule.uri) }
            }
            if let host = summary.host, !host.isEmpty, !out.contains(host) {
                out.append(host)
            }
            for h in summary.searchHosts where !h.isEmpty && !out.contains(h) {
                out.append(h)
            }
            return out
        }()

        var derivedCustomFields = customFields
        var cardBrand: String?
        var cardHolder: String?
        var cardLast4: String?
        var identityEmail: String?
        var identityFirstName: String?

        if !summary.reprompt {
            if summary.kind == .card {
                for meta in summary.searchMetadata {
                    let digits = meta.filter(\.isASCII).filter(\.isNumber)
                    if digits.count == 4 && cardLast4 == nil {
                        cardLast4 = digits
                    } else if ["visa", "mastercard", "amex", "american express", "discover", "jcb", "unionpay"]
                        .contains(meta.lowercased()), cardBrand == nil {
                        cardBrand = meta
                    } else if cardHolder == nil {
                        cardHolder = meta
                    }
                }
                if cardLast4 == nil, let sub = summary.subtitle {
                    let digits = sub.filter(\.isASCII).filter(\.isNumber)
                    if digits.count >= 4 {
                        cardLast4 = String(digits.suffix(4))
                    }
                }
            } else if summary.kind == .identity {
                for meta in summary.searchMetadata {
                    if meta.contains("@"), identityEmail == nil {
                        identityEmail = meta
                    } else if identityFirstName == nil {
                        identityFirstName = meta
                    } else {
                        derivedCustomFields.append(
                            OmniSearchRawCustomField(label: "Info", value: meta, fieldType: 0)
                        )
                    }
                }
            } else if derivedCustomFields.isEmpty {
                for meta in summary.searchMetadata {
                    derivedCustomFields.append(
                        OmniSearchRawCustomField(label: "Detail", value: meta, fieldType: 0)
                    )
                }
            }
        }

        return OmniSearchRawItem(
            id: summary.id.uuidString.lowercased(),
            name: summary.name,
            kind: Self.rustKind(for: summary.kind),
            folderName: summary.folderName,
            collectionNames: summary.collectionNames,
            vaultName: summary.vaultName,
            tags: summary.reprompt ? [] : summary.tags,
            favorite: summary.favorite,
            reprompt: summary.reprompt,
            lifecycleState: lifecycleState,
            username: summary.reprompt ? nil : (summary.kind == .login ? summary.subtitle : nil),
            hasTotp: summary.reprompt ? false : summary.hasTOTP,
            uris: uris,
            notes: summary.reprompt ? nil : summary.searchNotes,
            customFields: summary.reprompt ? [] : derivedCustomFields,
            attachmentNames: summary.reprompt ? [] : attachmentNames,
            cardBrand: summary.reprompt ? nil : cardBrand,
            cardHolder: summary.reprompt ? nil : cardHolder,
            cardLast4: summary.reprompt ? nil : cardLast4,
            identityEmail: summary.reprompt ? nil : identityEmail,
            identityCompany: nil,
            identityFirstName: summary.reprompt ? nil : identityFirstName,
            isWeak: summary.reprompt ? false : isWeak,
            isReused: summary.reprompt ? false : isReused,
            lastUsedMs: lastUsedMs
        )
    }
}

/// Thread-safe, RAM-only, zeroizing bridge to the Rust `claviger-search` engine via C FFI.
///
/// Explicitly frees & zeroizes all native slabs when `lockAndZeroize()` is called or on `deinit`.
public final class OmniSearchEngine: @unchecked Sendable {
    private let lock = NSLock()
    private var handle: OpaquePointer?

    public init() {
        handle = claviger_search_create()
    }

    deinit {
        lockAndZeroize()
    }

    public var isLocked: Bool {
        lock.lock()
        defer { lock.unlock() }
        return handle == nil
    }

    /// Rebuilds the native RAM index from raw vault items (strictly redacted & zeroized in Rust).
    @discardableResult
    public func rebuild(items: [OmniSearchRawItem]) -> Bool {
        guard let encoded = try? JSONEncoder().encode(items) else { return false }
        lock.lock()
        defer { lock.unlock() }
        if handle == nil {
            handle = claviger_search_create()
        }
        guard let h = handle else { return false }
        return encoded.withUnsafeBytes { raw in
            claviger_search_rebuild(h, raw.bindMemory(to: UInt8.self).baseAddress, encoded.count)
        }
    }

    /// Convenience rebuild from `[ItemSummary]` (plus optional inactive items & health sets).
    @discardableResult
    public func rebuild(
        summaries: [ItemSummary],
        archived: [InactiveVaultItem] = [],
        trashed: [InactiveVaultItem] = [],
        weakIDs: Set<UUID> = [],
        reusedIDs: Set<UUID> = []
    ) -> Bool {
        var raw = summaries.map { summary in
            OmniSearchRawItem.from(
                summary: summary,
                lifecycleState: "active",
                isWeak: weakIDs.contains(summary.id),
                isReused: reusedIDs.contains(summary.id)
            )
        }
        for item in archived {
            raw.append(
                OmniSearchRawItem(
                    id: item.id.uuidString.lowercased(),
                    name: item.name,
                    kind: OmniSearchRawItem.rustKind(for: item.kind),
                    folderName: nil,
                    collectionNames: [],
                    vaultName: nil,
                    tags: [],
                    favorite: false,
                    reprompt: item.reprompt,
                    lifecycleState: "archived",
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
        for item in trashed {
            raw.append(
                OmniSearchRawItem(
                    id: item.id.uuidString.lowercased(),
                    name: item.name,
                    kind: OmniSearchRawItem.rustKind(for: item.kind),
                    folderName: nil,
                    collectionNames: [],
                    vaultName: nil,
                    tags: [],
                    favorite: false,
                    reprompt: item.reprompt,
                    lifecycleState: "trashed",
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
        return rebuild(items: raw)
    }

    /// Incrementally upserts a single item into the RAM index.
    @discardableResult
    public func upsert(item: OmniSearchRawItem) -> Bool {
        guard let encoded = try? JSONEncoder().encode(item) else { return false }
        lock.lock()
        defer { lock.unlock() }
        guard let h = handle else { return false }
        return encoded.withUnsafeBytes { raw in
            claviger_search_upsert(h, raw.bindMemory(to: UInt8.self).baseAddress, encoded.count)
        }
    }

    /// Incrementally removes an item by ID and zeroizes its RAM slot.
    @discardableResult
    public func remove(id: UUID) -> Bool {
        let str = id.uuidString.lowercased()
        lock.lock()
        defer { lock.unlock() }
        guard let h = handle else { return false }
        return str.utf8CString.withUnsafeBufferPointer { buf in
            let len = max(0, buf.count - 1)
            return buf.baseAddress.map { ptr in
                ptr.withMemoryRebound(to: UInt8.self, capacity: len) { u8 in
                    claviger_search_remove(h, u8, len)
                }
            } ?? false
        }
    }

    /// Runs a full OmniSearch v2 query via Rust C FFI.
    public func search(_ request: OmniSearchRequest) -> OmniSearchResponse {
        guard let encoded = try? JSONEncoder().encode(request) else { return .empty }
        lock.lock()
        defer { lock.unlock() }
        guard let h = handle else { return .empty }
        var outLen = 0
        let ptr = encoded.withUnsafeBytes { raw in
            claviger_search_query(h, raw.bindMemory(to: UInt8.self).baseAddress, encoded.count, &outLen)
        }
        guard let ptr else { return .empty }
        defer { claviger_sdk_release(ptr, outLen) }
        let data = Data(bytes: ptr, count: outLen)
        return (try? JSONDecoder().decode(OmniSearchResponse.self, from: data)) ?? .empty
    }

    /// Records an item selection / copy / autofill event for recency & query-affinity boosting.
    @discardableResult
    public func recordUse(
        itemID: UUID,
        query: String = "",
        nowEpochSecs: UInt64 = UInt64(max(0, Int64(Date().timeIntervalSince1970)))
    ) -> Bool {
        struct Payload: Encodable {
            let item_id: String
            let query: String
            let now_epoch_secs: UInt64
        }
        let payload = Payload(
            item_id: itemID.uuidString.lowercased(),
            query: query,
            now_epoch_secs: nowEpochSecs
        )
        guard let encoded = try? JSONEncoder().encode(payload) else { return false }
        lock.lock()
        defer { lock.unlock() }
        guard let h = handle else { return false }
        return encoded.withUnsafeBytes { raw in
            claviger_search_record_use(h, raw.bindMemory(to: UInt8.self).baseAddress, encoded.count)
        }
    }

    /// Exports the RAM frecency store as JSON for sealing inside encrypted `VaultStorage`.
    public func exportFrecencyJSON() -> String? {
        lock.lock()
        defer { lock.unlock() }
        guard let h = handle else { return nil }
        var outLen = 0
        guard let ptr = claviger_search_export_frecency(h, &outLen) else { return nil }
        defer { claviger_sdk_release(ptr, outLen) }
        return String(decoding: Data(bytes: ptr, count: outLen), as: UTF8.self)
    }

    /// Imports a decrypted frecency JSON payload on vault unlock.
    @discardableResult
    public func importFrecencyJSON(_ json: String) -> Bool {
        guard !json.isEmpty else { return false }
        let data = Data(json.utf8)
        lock.lock()
        defer { lock.unlock() }
        if handle == nil {
            handle = claviger_search_create()
        }
        guard let h = handle else { return false }
        return data.withUnsafeBytes { raw in
            claviger_search_import_frecency(h, raw.bindMemory(to: UInt8.self).baseAddress, data.count)
        }
    }

    /// Explicitly zeroizes all RAM search buffers and frees the native handle (called on `lock()` / `logOut()`).
    public func lockAndZeroize() {
        lock.lock()
        let h = handle
        handle = nil
        lock.unlock()
        if let h {
            claviger_search_free_and_zeroize(h)
        }
    }
}

/// Converts UTF-16 `OmniSearchHighlightRange` arrays into styled Swift `AttributedString` runs
/// (preserving exact Hanzi highlights for Pinyin queries like `zgyh` -> `中国银行`).
public enum OmniSearchHighlighter {
    public static func attributedString(
        _ text: String,
        ranges: [OmniSearchHighlightRange]
    ) -> AttributedString {
        var attributed = AttributedString(text)
        guard !ranges.isEmpty, !text.isEmpty else { return attributed }
        let utf16 = text.utf16
        let count = utf16.count
        for range in ranges {
            let startOffset = min(max(0, range.utf16Start), count)
            let endOffset = min(max(startOffset, range.utf16End), count)
            guard startOffset < endOffset else { continue }
            let startU16 = utf16.index(utf16.startIndex, offsetBy: startOffset)
            let endU16 = utf16.index(utf16.startIndex, offsetBy: endOffset)
            guard let sIdx = String.Index(startU16, within: text),
                  let eIdx = String.Index(endU16, within: text),
                  let attrStart = AttributedString.Index(sIdx, within: attributed),
                  let attrEnd = AttributedString.Index(eIdx, within: attributed),
                  attrStart < attrEnd else {
                continue
            }
            attributed[attrStart..<attrEnd].inlinePresentationIntent = .stronglyEmphasized
        }
        return attributed
    }
}
