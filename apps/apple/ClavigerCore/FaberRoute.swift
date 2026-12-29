#if CLAVIGER_FIXTURE_BUILD
import Foundation

public enum FaberRoute {
    public enum RouteID: String, CaseIterable, Sendable {
        case locked
        case vault
        case itemDetail = "item-detail"
        case generator
        case settings
        case syncConflict = "sync-conflict"
        case autofill
        case health
        case itemEdit = "item-edit"
        case itemCreate = "item-create"
        case importWizard = "import"
        case largeType = "large-type"
        case verification
        case touchIDSetup = "touch-id-setup"
        case attachmentProof = "attachment-proof"
        case bulkMove = "bulk-move"
        case itemLifecycle = "item-lifecycle"
        case qrscanner
        case confirm
        case security
    }

    public enum FixturePreset: String, CaseIterable, Sendable {
        case light
        case dark
        case locked
        case populated
        case empty
        case conflict
        case narrow
    }

    public struct ParsedRoute: Equatable, Sendable {
        public let route: RouteID
        public let itemID: String?
        public let fixture: FixturePreset?
        public let rawFixture: String?

        public init(route: RouteID, itemID: String? = nil, fixture: FixturePreset? = nil, rawFixture: String? = nil) {
            self.route = route
            self.itemID = itemID
            self.fixture = fixture
            self.rawFixture = rawFixture
        }

        public var prefersDarkScheme: Bool? {
            switch fixture {
            case .light: return false
            case .dark: return true
            default: return nil
            }
        }
    }

    public static func parse(_ url: URL) -> ParsedRoute? {
        guard let scheme = url.scheme?.lowercased(), scheme == "claviger",
              let host = url.host?.lowercased(), host == "route" else {
            return nil
        }
        let segments = url.pathComponents.filter { $0 != "/" && !$0.isEmpty }
        guard let first = segments.first?.lowercased(),
              let route = RouteID(rawValue: first) else {
            return nil
        }
        let itemID: String? = route == .itemDetail && segments.count >= 2 ? segments[1] : nil
        let rawFixture = URLComponents(url: url, resolvingAgainstBaseURL: false)?
            .queryItems?
            .first(where: { $0.name.lowercased() == "fixture" })?
            .value
        let preset = rawFixture.flatMap { FixturePreset(rawValue: $0.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()) }
        return ParsedRoute(route: route, itemID: itemID, fixture: preset, rawFixture: rawFixture)
    }

    public struct SyncConflictPayload: Identifiable, Equatable, Sendable {
        public let id: UUID
        public let itemName: String
        public let fieldLabel: String
        public let localRevision: String
        public let remoteRevision: String
        public let localValue: String
        public let remoteValue: String
        public let localSummary: String
        public let remoteSummary: String
    }

    public struct AutoFillCandidate: Identifiable, Equatable, Sendable {
        public let id: UUID
        public let title: String
        public let username: String
        public let domain: String
        public let hasPasskey: Bool
        public let hasTOTP: Bool
    }

    public enum SyntheticVault {
        public static let account = LockedVault(
            server: "https://fixture.claviger.invalid",
            email: "fixture@claviger.invalid"
        )

        public static let workFolderID = UUID(uuidString: "11111111-1111-4111-8111-000000000001")!
        public static let personalFolderID = UUID(uuidString: "11111111-1111-4111-8111-000000000002")!
        public static let githubID = UUID(uuidString: "11111111-1111-4111-8111-111111111001")!
        public static let fastmailID = UUID(uuidString: "11111111-1111-4111-8111-111111111002")!
        public static let recoveryNoteID = UUID(uuidString: "11111111-1111-4111-8111-111111111003")!
        public static let cardID = UUID(uuidString: "11111111-1111-4111-8111-111111111004")!

        private static let fixedDate = Date(timeIntervalSince1970: 1_766_600_000)

        public static let folders: [VaultFolder] = [
            VaultFolder(id: workFolderID, name: "Work"),
            VaultFolder(id: personalFolderID, name: "Personal"),
        ]

        public static let items: [ItemSummary] = [
            ItemSummary(
                id: githubID,
                name: "GitHub",
                kind: .login,
                favorite: true,
                folderID: workFolderID,
                reprompt: false,
                collectionIDs: [],
                subtitle: "dev@claviger.invalid",
                host: "github.com",
                hasTOTP: true,
                hasPassword: true,
                uriRules: [SavedURIRule(uri: "https://github.com/login")],
                folderName: "Work",
                tags: ["dev", "sso"],
                creationDate: fixedDate.addingTimeInterval(-86_400 * 30),
                revisionDate: fixedDate.addingTimeInterval(-3_600)
            ),
            ItemSummary(
                id: fastmailID,
                name: "Fastmail",
                kind: .login,
                favorite: true,
                folderID: personalFolderID,
                reprompt: false,
                collectionIDs: [],
                subtitle: "alex@claviger.invalid",
                host: "fastmail.com",
                hasTOTP: false,
                hasPassword: true,
                uriRules: [SavedURIRule(uri: "https://app.fastmail.com")],
                folderName: "Personal",
                tags: ["mail"],
                creationDate: fixedDate.addingTimeInterval(-86_400 * 20),
                revisionDate: fixedDate.addingTimeInterval(-86_400)
            ),
            ItemSummary(
                id: recoveryNoteID,
                name: "Emergency Recovery Kit",
                kind: .note,
                favorite: false,
                folderID: personalFolderID,
                reprompt: false,
                collectionIDs: [],
                subtitle: "Secure note",
                folderName: "Personal",
                searchNotes: "Synthetic recovery instructions stored for preview verification.",
                tags: ["backup"],
                creationDate: fixedDate.addingTimeInterval(-86_400 * 14),
                revisionDate: fixedDate.addingTimeInterval(-7_200)
            ),
            ItemSummary(
                id: cardID,
                name: "Studio Expense Card",
                kind: .card,
                favorite: false,
                folderID: workFolderID,
                reprompt: false,
                collectionIDs: [],
                subtitle: "Visa •••• 4242",
                folderName: "Work",
                tags: ["finance"],
                creationDate: fixedDate.addingTimeInterval(-86_400 * 10),
                revisionDate: fixedDate.addingTimeInterval(-14_400)
            ),
        ]

        public static let detailsByID: [UUID: ItemDetail] = [
            githubID: ItemDetail(
                summary: items[0],
                fields: [
                    ItemField(id: "username", label: "Username", value: "dev@claviger.invalid", secret: false),
                    ItemField(id: "password", label: "Password", value: "synthetic-demo-value-only", secret: true),
                    ItemField(id: "website", label: "Website", value: "https://github.com/login", secret: false),
                    ItemField(id: "notes", label: "Notes", value: "Synthetic login item for route and layout verification.", secret: false),
                ],
                hasTOTP: true,
                attachments: [],
                passwordHistory: [
                    PasswordHistoryEntry(password: "previous-synthetic-demo-value", lastUsedDate: "2026-11-12T08:00:00Z"),
                ],
                passkeys: []
            ),
            fastmailID: ItemDetail(
                summary: items[1],
                fields: [
                    ItemField(id: "username", label: "Username", value: "alex@claviger.invalid", secret: false),
                    ItemField(id: "password", label: "Password", value: "synthetic-mail-demo-only", secret: true),
                    ItemField(id: "website", label: "Website", value: "https://app.fastmail.com", secret: false),
                ],
                hasTOTP: false,
                attachments: []
            ),
            recoveryNoteID: ItemDetail(
                summary: items[2],
                fields: [
                    ItemField(id: "notes", label: "Notes", value: "Synthetic recovery kit note for visual inspection.\nZero real vault data is loaded.", secret: false),
                ],
                hasTOTP: false,
                attachments: []
            ),
            cardID: ItemDetail(
                summary: items[3],
                fields: [
                    ItemField(id: "cardholderName", label: "Cardholder name", value: "Alex Rivera", secret: false),
                    ItemField(id: "brand", label: "Brand", value: "Visa", secret: false),
                    ItemField(id: "number", label: "Card number", value: "4242424242424242", secret: true),
                    ItemField(id: "expMonth", label: "Expiration month", value: "12", secret: false),
                    ItemField(id: "expYear", label: "Expiration year", value: "2030", secret: false),
                    ItemField(id: "code", label: "Security code", value: "424", secret: true),
                ],
                hasTOTP: false,
                attachments: []
            ),
        ]

        public static let totpCode = ItemCode(code: "482910", period: 30)

        public static let conflict = SyncConflictPayload(
            id: githubID,
            itemName: "GitHub",
            fieldLabel: "Password & Notes",
            localRevision: "Rev 42 · Local · Today 09:14",
            remoteRevision: "Rev 43 · Remote · Today 09:17",
            localValue: "Updated security key note on this device.",
            remoteValue: "Rotated recovery note on another device.",
            localSummary: "Edited locally while offline",
            remoteSummary: "Synced from another device"
        )

        public static let autofillCandidates: [AutoFillCandidate] = [
            AutoFillCandidate(
                id: githubID,
                title: "GitHub",
                username: "dev@claviger.invalid",
                domain: "github.com",
                hasPasskey: true,
                hasTOTP: true
            ),
            AutoFillCandidate(
                id: fastmailID,
                title: "Fastmail",
                username: "alex@claviger.invalid",
                domain: "fastmail.com",
                hasPasskey: false,
                hasTOTP: false
            ),
        ]

        public static func presentation(empty: Bool) -> VaultPresentation {
            let inactiveItems: [InactiveVaultItem] = empty ? [] : [
                InactiveVaultItem(
                    id: UUID(uuidString: "11111111-1111-4111-8111-111111111005")!,
                    name: "Archived Staging Token",
                    kind: .login,
                    reprompt: false,
                    state: .archived
                ),
            ]
            return VaultPresentation(
                items: empty ? [] : items,
                folders: empty ? [] : folders,
                collections: [],
                inactive: inactiveItems,
                unavailable: 0,
                lastSync: fixedDate,
                stale: false,
                itemCreation: .available
            )
        }

        public static func resolveDetail(itemID: String?) -> ItemDetail {
            if let itemID, let uuid = UUID(uuidString: itemID), let match = detailsByID[uuid] {
                return match
            }
            if let itemID {
                let lower = itemID.lowercased()
                if let match = items.first(where: { $0.name.lowercased().contains(lower) }),
                   let detail = detailsByID[match.id] {
                    return detail
                }
            }
            return detailsByID[githubID]!
        }

        public static func healthReport(empty: Bool = false) -> VaultHealthReport {
            if empty {
                return VaultHealthReport(items: [])
            }
            return VaultHealthReport(
                passwordsChecked: 2,
                reused: [],
                short: [],
                weak: [],
                insecureHTTP: [],
                expiringCards: [],
                twoFactorEligible: [
                    WatchtowerTwoFactorFinding(item: items[1], domain: "fastmail.com"),
                ],
                score: 92
            )
        }

        public static func importPlan(empty: Bool = false) -> VaultImportPlan {
            if empty {
                return VaultImportPlan(
                    format: .bitwardenJSON,
                    fileName: "empty-export.json",
                    folders: [],
                    items: [],
                    duplicateItemIDs: [],
                    warnings: []
                )
            }
            return VaultImportPlan(
                format: .bitwardenJSON,
                fileName: "claviger-export.json",
                folders: ["Work", "Personal"],
                items: [
                    ImportedCipher(
                        id: githubID,
                        name: "GitHub",
                        kind: .login,
                        folderName: "Work",
                        username: "dev@claviger.invalid",
                        password: "synthetic-demo-value-only",
                        uris: ["https://github.com/login"]
                    ),
                ],
                duplicateItemIDs: [],
                warnings: []
            )
        }

        public static func editDraft(itemID: UUID, empty: Bool) -> ItemEditDraft {
            if empty {
                return ItemEditDraft(
                    id: itemID,
                    kind: .login,
                    name: "",
                    notes: nil,
                    username: nil,
                    password: nil,
                    totp: nil,
                    uris: [],
                    cardFields: [:],
                    identityFields: [:],
                    sshFields: [:],
                    customFields: [],
                    reprompt: false,
                    metadata: ItemEditMetadata(folderID: nil, folders: [], favorite: false),
                    passwordChangeNeedsProof: false
                )
            }
            let detail = detailsByID[itemID] ?? detailsByID[githubID]!
            return ItemEditDraft(
                id: detail.summary.id,
                kind: detail.summary.kind,
                name: detail.summary.name,
                notes: detail.fields.first(where: { $0.id == "notes" })?.value,
                username: detail.fields.first(where: { $0.id == "username" })?.value,
                password: detail.fields.first(where: { $0.id == "password" })?.value,
                totp: detail.hasTOTP ? "JBSWY3DPEHPK3PXP" : nil,
                uris: detail.summary.uriRules.map { EditableURI(uri: $0.uri, match: $0.match) },
                cardFields: [:],
                identityFields: [:],
                sshFields: [:],
                customFields: [],
                reprompt: detail.summary.reprompt,
                metadata: ItemEditMetadata(
                    folderID: detail.summary.folderID,
                    folders: folders,
                    favorite: detail.summary.favorite
                ),
                passwordChangeNeedsProof: false
            )
        }

        public static func search(items: [ItemSummary], query: String) -> OmniSearchResponse {
            let trimmed = query.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
            let matching = trimmed.isEmpty ? items : items.filter {
                $0.name.lowercased().contains(trimmed)
                    || ($0.subtitle?.lowercased().contains(trimmed) ?? false)
                    || ($0.host?.lowercased().contains(trimmed) ?? false)
            }
            let hits = matching.map {
                OmniSearchHit(id: $0.id.uuidString, score: 100, lastUsedMs: 0, titleRanges: [], subtitleRanges: [], matchReason: nil)
            }
            return OmniSearchResponse(
                hits: hits,
                buckets: OmniSearchScopeBuckets(
                    activeScopeCount: matching.count,
                    allVaultCount: items.count,
                    archiveCount: 0,
                    trashCount: 0
                ),
                didYouMean: nil,
                autocomplete: []
            )
        }
    }
}
#endif
