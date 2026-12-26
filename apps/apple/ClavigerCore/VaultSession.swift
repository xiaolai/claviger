import CryptoKit
import Foundation
import os

public struct LockedVault: Sendable {
    public let server: String
    public let email: String
}

public struct VaultPresentation: Sendable {
    public let items: [ItemSummary]
    public let folders: [VaultFolder]
    public let collections: [VaultFolder]
    public let inactive: [InactiveVaultItem]
    public let unavailable: Int
    public let lastSync: Date
    public let stale: Bool
    public internal(set) var itemCreation: ItemCreation
    public let favoritesCount: Int
    public let archivedCount: Int
    public let trashCount: Int

    public init(items: [ItemSummary], folders: [VaultFolder], collections: [VaultFolder],
                inactive: [InactiveVaultItem], unavailable: Int, lastSync: Date, stale: Bool,
                itemCreation: ItemCreation) {
        self.items = items
        self.folders = folders
        self.collections = collections
        self.inactive = inactive
        self.unavailable = unavailable
        self.lastSync = lastSync
        self.stale = stale
        self.itemCreation = itemCreation
        self.favoritesCount = items.reduce(into: 0) { if $1.favorite { $0 += 1 } }
        var archived = 0
        var trash = 0
        for item in inactive {
            switch item.state {
            case .archived: archived += 1
            case .trash: trash += 1
            case .active: break
            }
        }
        self.archivedCount = archived
        self.trashCount = trash
    }
}

public struct BulkMoveFailure: Codable, Equatable, Sendable {
    public let id: String
    public let code: String

    public init(id: String, code: String) {
        self.id = id
        self.code = code
    }
}

public struct BulkMoveResult: Codable, Equatable, Sendable {
    public let ok: Bool
    public let movedCount: Int
    public let skippedCount: Int
    public let failedCount: Int
    public let movedIDs: [String]
    public let skippedIDs: [String]
    public let failed: [BulkMoveFailure]

    enum CodingKeys: String, CodingKey {
        case ok
        case movedCount = "moved_count"
        case skippedCount = "skipped_count"
        case failedCount = "failed_count"
        case movedIDs = "moved_ids"
        case skippedIDs = "skipped_ids"
        case failed
    }

    public init(
        ok: Bool,
        movedCount: Int,
        skippedCount: Int,
        failedCount: Int,
        movedIDs: [String],
        skippedIDs: [String],
        failed: [BulkMoveFailure]
    ) {
        self.ok = ok
        self.movedCount = movedCount
        self.skippedCount = skippedCount
        self.failedCount = failedCount
        self.movedIDs = movedIDs
        self.skippedIDs = skippedIDs
        self.failed = failed
    }
}

public struct BulkMoveOutcome: Sendable {
    public let result: BulkMoveResult
    public let presentation: VaultPresentation
    public let needsSync: Bool

    public init(result: BulkMoveResult, presentation: VaultPresentation, needsSync: Bool = false) {
        self.result = result
        self.presentation = presentation
        self.needsSync = needsSync
    }
}

public enum ItemOperation: Equatable, Sendable {
    case reveal(field: String)
    case copy(field: String)
    case showTOTP
    case copyTOTP
}

public enum ItemDisclosure: Sendable {
    case prompt(UUID)
    case value(String)
    case rotating(ItemCode, lease: UUID)
}

struct TokenResponse: Decodable, Sendable {
    let accessToken: String
    let refreshToken: String?
    let expiresIn: Int
    let key: String?

    enum CodingKeys: String, CodingKey {
        case accessToken = "access_token", refreshToken = "refresh_token", expiresIn = "expires_in", key
    }

    static func authenticationFailure(_ data: Data) -> PilotError {
        guard let body = try? JSONSerialization.jsonObject(with: data) as? [String: Any],
              let providers = (body["TwoFactorProviders"] ?? body["twoFactorProviders"]) as? [Any],
              !providers.isEmpty else { return .invalidCredentials }
        let codes = providers.compactMap { provider in
            (provider as? String).flatMap(Int.init) ?? (provider as? Int)
        }
        return codes.contains(0) ? .authenticationCode : .unsupportedMFA
    }

    static func refreshFailure(status: Int, payload: Data) -> PilotError {
        guard status == 400,
              let body = try? JSONSerialization.jsonObject(with: payload) as? [String: Any],
              body["error"] as? String == "invalid_grant" else { return .network }
        return .reauthenticate
    }

    static func decode(_ bytes: Data) throws -> TokenResponse {
        guard let token = try? wireDecoder().decode(Self.self, from: bytes),
              !token.accessToken.isEmpty, token.expiresIn > 0 else { throw PilotError.network }
        return token
    }
}

public actor VaultSession {
    private struct OpenVault {
        var vault: DecryptedVault
        let key: LocalVaultKey
        var access: String?
        var expires: Date
        var stale: Bool
    }
    private struct Prompt: Equatable {
        let id: UUID
        let item: UUID
        let operation: ItemOperation
    }

    private struct PendingRenewal {
        let id: UUID
        let account: Account
        let lastSync: Date
        let original: String
        let task: Task<TokenResponse, Error>
    }

    private struct PendingRotatedToken {
        let account: Account
        let wrappedKey: String
        let enrollment: UUID?
        let replacing: String?
        let refresh: String
    }

    private struct PendingItemEdit {
        let ticket: UUID
        let item: UUID
        let base: ConditionalItemSnapshot
        let allowsPasswordChange: Bool
        let proofExpires: ContinuousClock.Instant?
    }

    private struct PendingPasskeyOffer {
        let offer: WebsitePasskeyOffer
        let request: WebsitePasskeyRequest
        let snapshot: Snapshot
    }

    private struct CodeLease {
        let id: UUID
        let item: UUID
        let expiresAt: ContinuousClock.Instant
    }

    private static let logger = Logger(subsystem: "pro.claviger.macos", category: "VaultSession")

    private nonisolated static func elapsedMilliseconds(since start: ContinuousClock.Instant) -> Int {
        let d = start.duration(to: .now)
        return Int(d.components.seconds * 1000) + Int(d.components.attoseconds / 1_000_000_000_000_000)
    }

    private nonisolated static func logEnter(_ method: String) -> ContinuousClock.Instant {
        logger.notice("session.enter method=\(method, privacy: .public)")
        return ContinuousClock.now
    }

    private nonisolated static func logExit(_ method: String, since start: ContinuousClock.Instant, ok: Bool = true) {
        let ms = elapsedMilliseconds(since: start)
        let slow = ms >= 500
        logger.notice("session.exit method=\(method, privacy: .public) elapsed_ms=\(ms, privacy: .public) ok=\(ok, privacy: .public) slow=\(slow, privacy: .public)")
    }

    private struct SyncReadState: Sendable {
        var itemsByID: [UUID: DecryptedVault.Item] = [:]
        var weakIDs: Set<UUID> = []
        var reusedIDs: Set<UUID> = []
        var isOpen = false
        var isBusy = false
        var isStale = true
        var hasAccess = false
        var isLocal = false
        var account: Account?
        var syncGeneration: UInt64 = 0
        var revision: UInt64 = 0
        var prompt: Prompt?
        var lease: CodeLease?
        var pendingAttachmentItemID: UUID?
        var pendingAttachmentOwnerEligible = false
        var cachedAttachmentWriteSupport: (generation: UInt64, accountID: UUID, supported: Bool)?
        var inFlightAttachmentProbe: (generation: UInt64, accountID: UUID, task: Task<Bool, Never>)?
        var standardUploadRecovery: [String: StandardUploadPending] = [:]
        #if CLAVIGER_FIXTURE_BUILD
        var attachmentConfigProbeOverride: (@Sendable () async -> Bool)?
        var attachmentConfigProbeCount = 0
        var attachmentSnapshotDecodeCount = 0
        #endif
    }

    struct StandardUploadPending: Sendable {
        let accountID: UUID?
        let itemID: UUID
        let attachmentID: String
        let contentDigest: String
        let expectedEncryptedSize: Int
        let expectedEncryptedDigest: String
        let committedOnServer: Bool

        init(
            accountID: UUID? = nil,
            itemID: UUID,
            attachmentID: String,
            contentDigest: String,
            expectedEncryptedSize: Int,
            expectedEncryptedDigest: String,
            committedOnServer: Bool
        ) {
            self.accountID = accountID
            self.itemID = itemID
            self.attachmentID = attachmentID
            self.contentDigest = contentDigest
            self.expectedEncryptedSize = expectedEncryptedSize
            self.expectedEncryptedDigest = expectedEncryptedDigest
            self.committedOnServer = committedOnServer
        }
    }

    private let storage: VaultStorage
    private let storageDirectory: URL
    private let fixtureCA: Data?
    private let syncReadLock = OSAllocatedUnfairLock(initialState: SyncReadState())
    private nonisolated let omniSearchEngine = OmniSearchEngine()
    private var frecencyLoadedForCurrentUnlock = false
    private var standardUploadRecovery: [String: StandardUploadPending] {
        get { syncReadLock.withLock { $0.standardUploadRecovery } }
        set { syncReadLock.withLock { $0.standardUploadRecovery = newValue } }
    }
    private var standardUploadAttemptToken: [String: UInt64] = [:]
    private var nextStandardUploadAttemptToken: UInt64 = 0
    private var pendingLocalCreatedItem: (accountID: UUID, itemID: UUID, draftTag: String)?
    private var retiredLocalCreatedDrafts: [UUID: Set<String>] = [:]
    #if DEBUG || CLAVIGER_FIXTURE_BUILD
    private var failNextLocalCreatePostSync = false
    #endif
    private var storeOwner: VaultStoreOwner?
    private var storeOwnerToken: UUID?
    private var stored: StoredVault? {
        didSet {
            let currentAccount = stored?.snapshot.account
            if let currentAccount {
                standardUploadRecovery = standardUploadRecovery.filter {
                    $0.value.accountID == nil || $0.value.accountID == currentAccount.id
                }
                if pendingLocalCreatedItem?.accountID != currentAccount.id {
                    pendingLocalCreatedItem = nil
                }
                retiredLocalCreatedDrafts = retiredLocalCreatedDrafts.filter { $0.key == currentAccount.id }
            }
            let hasStored = stored != nil
            syncReadLock.withLock { state in
                if state.isOpen, let account = currentAccount {
                    state.account = account
                    state.isLocal = account.isLocal
                } else if !hasStored && !state.isOpen {
                    state.account = nil
                    state.isLocal = false
                }
            }
        }
    }
    private var opened: OpenVault? {
        didSet {
            publishSyncReadState()
        }
    }
    private var enrolled = false
    private var revision: UInt64 = 0 {
        didSet {
            let current = revision
            syncReadLock.withLock { $0.revision = current }
        }
    }
    private var syncing = false
    private var syncWaiters: [CheckedContinuation<Void, Never>] = []
    private var busy = false {
        didSet {
            let currentBusy = busy
            syncReadLock.withLock { $0.isBusy = currentBusy }
            #if os(iOS)
            if !busy && !syncing && pendingBackgroundStoreRelease {
                pendingBackgroundStoreRelease = false
                storeOwner = nil
                storeOwnerToken = nil
            }
            #endif
        }
    }
    #if os(iOS)
    private var pendingBackgroundStoreRelease = false
    #endif
    private var pendingRenewal: PendingRenewal?
    private var pendingRotatedTokens: [PendingRotatedToken] = []
    private var pendingItemEdit: PendingItemEdit?
    private var pendingPasskeyOffer: PendingPasskeyOffer?
    private var notification: (id: UUID, task: Task<Void, Error>)?
    private var localTransport: LocalVaultTransport?
    private var offlineLocalEnvelopeKey: SymmetricKey?
    private var localVaultPath: URL?
    private var activeKeyfileData: Data?
    private var cachedKeyfileData: Data?
    #if os(macOS) || os(iOS)
    private var touchIDPrompt: VaultTouchIDPrompt?
    #endif

    public init(stateDirectory: URL, fixtureCA: Data? = nil) {
        storage = VaultStorage(directory: stateDirectory)
        storageDirectory = stateDirectory
        self.fixtureCA = fixtureCA
    }

    private func publishSyncReadState() {
        let active = opened
        let account = stored?.snapshot.account
        let isLocal = account?.isLocal ?? (localTransport != nil)
        let currentBusy = busy
        let currentRevision = revision
        let itemsMap: [UUID: DecryptedVault.Item]
        let healthIDs: (weak: Set<UUID>, reused: Set<UUID>)
        let pendingAttachmentItemID: UUID?
        let pendingAttachmentOwnerEligible: Bool
        if let active {
            itemsMap = Dictionary(active.vault.items.map { ($0.id, $0) }, uniquingKeysWith: { first, _ in first })
            healthIDs = Self.passwordHealthIDs(in: active.vault.items)
            if let account {
                let journal = AttachmentRecoveryJournal(directory: storageDirectory, account: account)
                if journal.retained {
                    let keyID = (stored?.snapshot.payload).flatMap { try? SyncMetadata.validated($0).userDecryption?.userKeyId }
                    pendingAttachmentItemID = (try? journal.read(key: active.key, keyID: keyID))?.plan.item
                    pendingAttachmentOwnerEligible = pendingAttachmentItemID.flatMap { itemsMap[$0] }.map { $0.organizationId == nil } ?? false
                } else {
                    pendingAttachmentItemID = nil
                    pendingAttachmentOwnerEligible = false
                }
            } else {
                pendingAttachmentItemID = nil
                pendingAttachmentOwnerEligible = false
            }
        } else {
            itemsMap = [:]
            healthIDs = ([], [])
            pendingAttachmentItemID = nil
            pendingAttachmentOwnerEligible = false
        }
        let cancelledTask: Task<Bool, Never>? = syncReadLock.withLock { state in
            state.isBusy = currentBusy
            state.revision = currentRevision
            state.syncGeneration &+= 1
            let priorProbe = state.inFlightAttachmentProbe?.task
            state.inFlightAttachmentProbe = nil
            if let active {
                state.itemsByID = itemsMap
                state.weakIDs = healthIDs.weak
                state.reusedIDs = healthIDs.reused
                state.isOpen = true
                state.isStale = active.stale
                state.hasAccess = active.access != nil
                state.isLocal = isLocal
                state.account = account
                state.pendingAttachmentItemID = pendingAttachmentItemID
                state.pendingAttachmentOwnerEligible = pendingAttachmentOwnerEligible
                state.cachedAttachmentWriteSupport = nil
            } else {
                state.itemsByID.removeAll(keepingCapacity: false)
                state.weakIDs.removeAll(keepingCapacity: false)
                state.reusedIDs.removeAll(keepingCapacity: false)
                state.isOpen = false
                state.isStale = true
                state.hasAccess = false
                state.isLocal = false
                state.account = nil
                state.prompt = nil
                state.lease = nil
                state.pendingAttachmentItemID = nil
                state.pendingAttachmentOwnerEligible = false
                state.cachedAttachmentWriteSupport = nil
            }
            return priorProbe
        }
        cancelledTask?.cancel()

        if let active {
            rebuildOmniSearchIndex(for: active, healthIDs: healthIDs)
        } else {
            frecencyLoadedForCurrentUnlock = false
            omniSearchEngine.lockAndZeroize()
        }
    }

    private nonisolated static func passwordHealthIDs(in items: [DecryptedVault.Item]) -> (weak: Set<UUID>, reused: Set<UUID>) {
        var passwordBuckets = [String: [UUID]]()
        var weakIDs = Set<UUID>()
        for item in items where item.kind == .login && !item.reprompt && item.organizationId == nil {
            if let pw = item.fields.first(where: { $0.id == "password" })?.value, !pw.isEmpty {
                if pw.count < 15 {
                    weakIDs.insert(item.id)
                }
                passwordBuckets[pw, default: []].append(item.id)
            }
        }
        var reusedIDs = Set<UUID>()
        for ids in passwordBuckets.values where ids.count > 1 {
            reusedIDs.formUnion(ids)
        }
        return (weakIDs, reusedIDs)
    }

    public nonisolated func passwordHealthIDs() -> (weak: Set<UUID>, reused: Set<UUID>) {
        syncReadLock.withLock { state in
            guard state.isOpen else { return ([], []) }
            return (state.weakIDs, state.reusedIDs)
        }
    }

    private func rebuildOmniSearchIndex(
        for active: OpenVault,
        healthIDs: (weak: Set<UUID>, reused: Set<UUID>)
    ) {
        let folderNames: [UUID: String] = Dictionary(
            active.vault.folders.compactMap { folder -> (UUID, String)? in
                guard let id = UUID(uuidString: folder.id) else { return nil }
                return (id, folder.name)
            },
            uniquingKeysWith: { first, _ in first }
        )
        let collectionNames: [UUID: String] = Dictionary(
            (active.vault.collections ?? []).compactMap { col -> (UUID, String)? in
                guard let id = UUID(uuidString: col.id) else { return nil }
                return (id, col.name)
            },
            uniquingKeysWith: { first, _ in first }
        )
        let weakIDs = healthIDs.weak
        let reusedIDs = healthIDs.reused

        var rawItems = active.vault.items.map { item in
            item.omniSearchRawItem(
                folderNames: folderNames,
                collectionNames: collectionNames,
                isWeak: weakIDs.contains(item.id),
                isReused: reusedIDs.contains(item.id)
            )
        }
        for inactive in active.vault.inactive ?? [] {
            let stateStr = inactive.state == .archived ? "archived" : "trashed"
            rawItems.append(
                OmniSearchRawItem(
                    id: inactive.id.uuidString.lowercased(),
                    name: inactive.name,
                    kind: OmniSearchRawItem.rustKind(for: inactive.kind),
                    folderName: nil,
                    collectionNames: [],
                    vaultName: nil,
                    tags: [],
                    favorite: false,
                    reprompt: inactive.reprompt,
                    lifecycleState: stateStr,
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
        omniSearchEngine.rebuild(items: rawItems)

        if !frecencyLoadedForCurrentUnlock {
            frecencyLoadedForCurrentUnlock = true
            if let sealed = storage.loadEncryptedFrecency(),
               let plain = try? NativeSDK.openFrecency(sealed, key: active.key) {
                omniSearchEngine.importFrecencyJSON(plain)
            }
        }
    }

    /// Synchronous, actor-free OmniSearch v2 query powered by the RAM-only Rust `claviger-search` index.
    public nonisolated func omniSearch(_ request: OmniSearchRequest) -> OmniSearchResponse {
        let isOpen = syncReadLock.withLock { $0.isOpen }
        guard isOpen else { return .empty }
        return omniSearchEngine.search(request)
    }

    /// True if the native RAM search handle has been freed and zeroized (locked/signed out).
    public nonisolated var isOmniSearchZeroized: Bool {
        omniSearchEngine.isLocked
    }

    /// Records a copy / autofill / open action in RAM frecency and persists it encrypted via `VaultStorage`.
    public func recordSearchUse(itemID: UUID, query: String = "") {
        guard let active = opened else { return }
        omniSearchEngine.recordUse(itemID: itemID, query: query)
        if let json = omniSearchEngine.exportFrecencyJSON(),
           let sealed = try? NativeSDK.sealFrecency(json, key: active.key) {
            storage.saveEncryptedFrecency(sealed)
        }
    }

    public func isLocalVault() -> Bool {
        stored?.snapshot.account.isLocal == true || localVaultPath != nil
    }

    public func localVaultURL() -> URL? {
        if let path = localVaultPath ?? storage.resolveLocalVaultBookmark() {
            return path
        }
        if let server = stored?.snapshot.account.server, server.hasPrefix("local://") {
            let rawPath = String(server.dropFirst("local://".count))
            if !rawPath.isEmpty {
                return URL(fileURLWithPath: rawPath)
            }
        }
        return nil
    }

    private func candidateLocalVaultURLs(snapshot: Snapshot? = nil) -> [URL] {
        var candidates: [URL] = []
        if let bookmarked = storage.resolveLocalVaultBookmark() {
            candidates.append(bookmarked)
        }
        if let cached = localVaultPath {
            candidates.append(cached)
        }
        if let server = (snapshot ?? stored?.snapshot)?.account.server,
           server.hasPrefix("local://") {
            let rawPath = String(server.dropFirst("local://".count))
            if !rawPath.isEmpty {
                let fallbackURL = URL(fileURLWithPath: rawPath)
                if !candidates.contains(where: { $0.standardizedFileURL == fallbackURL.standardizedFileURL }) {
                    candidates.append(fallbackURL)
                }
            }
        }
        return candidates
    }

    private nonisolated static func readFirstAvailableLocalVault(candidates: [URL]) -> (url: URL, diskBytes: Data)? {
        for candidate in candidates {
            do {
                let diskBytes = try LocalVaultEnvelope.coordinatedRead(at: candidate)
                return (candidate, diskBytes)
            } catch {
                logger.warning("localVault.readFailed file=\(candidate.lastPathComponent, privacy: .public) error=\(String(describing: error), privacy: .public)")
            }
        }
        return nil
    }

    private var testTransportOverride: (any VaultTransport)?

    func setTestTransportOverride(_ transport: (any VaultTransport)?) {
        testTransportOverride = transport
    }

    func currentSnapshotPayloadForTest() -> Data? {
        stored?.snapshot.payload
    }

    nonisolated func snapshotStandardUploadRecovery() -> [String: StandardUploadPending] {
        syncReadLock.withLock { $0.standardUploadRecovery }
    }

    nonisolated func restoreStandardUploadRecovery(_ recovered: [String: StandardUploadPending]) {
        syncReadLock.withLock { state in
            guard let currentAccountID = state.account?.id else { return }
            for (key, pending) in recovered where pending.accountID == nil || pending.accountID == currentAccountID {
                if state.standardUploadRecovery[key] == nil {
                    state.standardUploadRecovery[key] = pending
                }
            }
        }
    }

    private func makeTransport(for snapshot: Snapshot) throws -> any VaultTransport {
        if let testTransportOverride {
            return testTransportOverride
        }
        if snapshot.account.isLocal {
            guard let localTransport else {
                throw opened != nil ? PilotError.localVaultOffline : PilotError.locked
            }
            return localTransport
        }
        return try ReadOnlyTransport(endpoint: VaultEndpoint(snapshot.account.server), fixtureCA: fixtureCA)
    }

    private func verifyMasterPassword(_ password: String, snapshot: Snapshot) async throws -> LocalVaultKey {
        if snapshot.account.isLocal {
            let kdf: LocalVaultKDF
            let saltB64: String
            if let localTransport {
                kdf = localTransport.kdf
                saltB64 = localTransport.saltB64
            } else if let cachedKDF = snapshot.localKDF, let cachedSalt = snapshot.localSalt {
                kdf = cachedKDF
                saltB64 = cachedSalt
            } else {
                throw PilotError.locked
            }
            if snapshot.localHasKeyfile == true && activeKeyfileData == nil {
                throw PilotError.reauthenticate
            }
            try kdf.validateExtensionMemoryLimit()
            let salt = try LocalVaultEnvelope.effectiveSaltB64(saltB64: saltB64, keyfileData: activeKeyfileData)
            return try await Task.detached(priority: .userInitiated) {
                let derived = try NativeSDK.deriveLocalKeys(password: password, saltB64: salt, kdf: kdf)
                return try LocalVaultKey(masterKeyB64: derived.masterKey, wrappedKey: snapshot.wrappedKey)
            }.value
        }
        try LocalVaultKDF.validateExtensionMemoryLimit(
            kdfType: snapshot.settings.type,
            memoryMiB: snapshot.settings.memory
        )
        return try await Task.detached(priority: .userInitiated) {
            try LocalVaultKey(password: password, snapshot: snapshot)
        }.value
    }

    public struct OfflineAccountProbe: Sendable {
        public let account: LockedVault?
        public let pinEnrolled: Bool
        public let pinLength: PINLength?
    }

    public func probeOfflineMetadata() async throws -> OfflineAccountProbe {
        guard !busy, opened == nil else { throw PilotError.locked }
        let ownerToken = try ownStore()
        #if os(iOS)
        defer { if opened == nil { releaseStoreOwnerIfIOS(token: ownerToken) } }
        #endif
        let storageCopy = storage
        let meta = try await Task.detached(priority: .userInitiated) {
            try storageCopy.readMetadata()
        }.value
        guard !busy, opened == nil else { throw PilotError.locked }
        if let meta {
            let raw = [meta.account.server, meta.account.id.uuidString, meta.wrappedKey].joined(separator: "\n")
            let pinKey = SHA256.hash(data: Data(raw.utf8)).map { String(format: "%02x", $0) }.joined()
            let pin = await Task.detached(priority: .utility) {
                (PINUnlockStore.shared.isEnrolled(for: pinKey), PINUnlockStore.shared.pinLength(for: pinKey))
            }.value
            return OfflineAccountProbe(
                account: LockedVault(server: meta.account.server, email: meta.account.email),
                pinEnrolled: pin.0,
                pinLength: pin.1
            )
        }
        if let bookmarkURL = storage.resolveLocalVaultBookmark() {
            return OfflineAccountProbe(
                account: LockedVault(server: "local://\(bookmarkURL.path)", email: bookmarkURL.lastPathComponent),
                pinEnrolled: false,
                pinLength: nil
            )
        }
        return OfflineAccountProbe(account: nil, pinEnrolled: false, pinLength: nil)
    }

    public func restore() async throws -> LockedVault? {
        guard !busy, opened == nil else { throw PilotError.locked }
        let ownerToken = try ownStore()
        #if os(iOS)
        defer { if opened == nil { releaseStoreOwnerIfIOS(token: ownerToken) } }
        #endif
        let storageCopy = storage
        let cached = try await Task.detached(priority: .userInitiated) {
            try storageCopy.read()
        }.value
        guard !busy, opened == nil else { throw PilotError.locked }
        if let cached {
            stored = cached
            enrolled = true
            try commitPendingRotatedTokens()
            if cached.snapshot.account.isLocal {
                localVaultPath = storage.resolveLocalVaultBookmark()
            } else {
                localVaultPath = nil
            }
        } else if let bookmarkURL = storage.resolveLocalVaultBookmark() {
            stored = nil
            enrolled = false
            localVaultPath = bookmarkURL
            return LockedVault(server: "local://\(bookmarkURL.path)", email: bookmarkURL.lastPathComponent)
        } else {
            stored = nil
            enrolled = false
            localVaultPath = nil
        }
        return lockedAccount()
    }

    public func lockedAccount() -> LockedVault? {
        stored.map { .init(server: $0.snapshot.account.server, email: $0.snapshot.account.email) }
    }

    public func offlineAccount() -> LockedVault? {
        enrolled ? lockedAccount() : nil
    }

    public func signIn(server: String, email: String, password: String, code: String, offline: Bool) async throws -> VaultPresentation {
        guard opened == nil else { throw PilotError.locked }
        let ownerToken = try ownStore()
        defer { if opened == nil { releaseStoreOwnerIfIOS(token: ownerToken) } }
        let operation = try begin()
        defer { finish(operation) }
        let endpoint = try VaultEndpoint(server)
        let login = email.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        guard login.contains("@"), !login.contains(where: \.isWhitespace), !password.isEmpty else { throw PilotError.invalidCredentials }
        guard code.isEmpty || (code.utf8.count == 6 && code.utf8.allSatisfy({ (48...57).contains($0) })) else {
            throw PilotError.authenticationCode
        }
        if let account = stored?.snapshot.account, account.server != endpoint.canonical || account.email != login {
            throw PilotError.reauthenticate
        }
        let transport = try ReadOnlyTransport(endpoint: endpoint, fixtureCA: fixtureCA)
        let (prelogin, preloginStatus) = try await transport.send(.prelogin(email: login))
        try checked(operation)
        guard preloginStatus == 200 else { throw PilotError.network }
        let settings = try PasswordSettings(response: prelogin)
        try LocalVaultKDF.validateExtensionMemoryLimit(kdfType: settings.type, memoryMiB: settings.memory)
        let hash = try await Task.detached(priority: .userInitiated) {
            try NativeSDK.hash(password: password, email: login, settings: settings)
        }.value
        try checked(operation)
        let device = try stored?.snapshot.account.device ?? storage.deviceIdentifier()
        let (tokenPayload, tokenStatus) = try await transport.send(.login(email: login, hash: hash, otp: code, device: device))
        try checked(operation)
        guard tokenStatus == 200 else { throw authenticationError(tokenPayload, status: tokenStatus) }
        let token = try TokenResponse.decode(tokenPayload)
        let (sync, syncStatus) = try await transport.send(.sync, token: token.accessToken)
        try checked(operation)
        guard syncStatus == 200 else { throw PilotError.network }
        let profile = try SyncMetadata.validated(sync).profile
        guard profile.email.lowercased() == login, let wrapped = profile.key,
              token.key.map({ $0 == wrapped }) ?? true,
              stored.map({ $0.snapshot.account.id == profile.id }) ?? true else { throw PilotError.invalidSnapshot }
        let account = Account(server: endpoint.canonical, id: profile.id, email: login, device: device)
        let snapshot = Snapshot(account: account, settings: settings, wrappedKey: wrapped, payload: sync)
        let openedData = try await open(snapshot, password: password, allowShared: true)
        try checked(operation)
        let replacement = StoredVault(snapshot: snapshot, refresh: token.refreshToken)
        if offline { try storage.save(replacement) }
        else { try storage.remove() }
        #if os(macOS) || os(iOS)
        storage.removeTouchID(from: stored)
        #endif
        enrolled = offline
        stored = replacement
        opened = OpenVault(vault: openedData.vault, key: openedData.key, access: token.accessToken,
                           expires: .now.addingTimeInterval(TimeInterval(token.expiresIn)), stale: false)
        return try presentation()
    }

    public func createLocalVault(at url: URL, password: String, keyfileData: Data? = nil, kdf: LocalVaultKDF = .defaultArgon2id) async throws -> VaultPresentation {
        guard opened == nil, !password.isEmpty else { throw PilotError.wrongPassword }
        try kdf.validateExtensionMemoryLimit()
        let ownerToken = try ownStore()
        defer { if opened == nil { releaseStoreOwnerIfIOS(token: ownerToken) } }
        let operation = try begin()
        defer { finish(operation) }

        var rawSaltBytes = Data(count: 32)
        let rndStatus = rawSaltBytes.withUnsafeMutableBytes { buf in
            SecRandomCopyBytes(kSecRandomDefault, 32, buf.baseAddress!)
        }
        guard rndStatus == errSecSuccess else { throw PilotError.storage }
        let rawSaltB64 = rawSaltBytes.base64EncodedString()
        let effectiveSalt = try LocalVaultEnvelope.effectiveSaltB64(saltB64: rawSaltB64, keyfileData: keyfileData)

        let created = try await Task.detached(priority: .userInitiated) {
            try NativeSDK.createLocalVault(password: password, saltB64: effectiveSalt, kdf: kdf)
        }.value
        try checked(operation)

        guard let envKeyData = Data(base64Encoded: created.envelopeKey), envKeyData.count == 32 else {
            throw PilotError.invalidSnapshot
        }
        let envelopeKey = SymmetricKey(data: envKeyData)
        let accountID = UUID()
        let email = url.lastPathComponent.lowercased()
        let payload = try LocalVaultTransport.emptySyncPayload(accountID: accountID, email: email, wrappedKey: created.wrappedKey)
        let hasKeyfile = (keyfileData != nil)
        let sealed = try LocalVaultEnvelope.seal(plaintext: payload, key: envelopeKey, kdf: created.kdf, saltB64: rawSaltB64, hasKeyfile: hasKeyfile)
        try LocalVaultEnvelope.coordinatedAtomicCreate(sealed, at: url)

        let diskHash = Data(SHA256.hash(data: sealed))
        let transport = LocalVaultTransport(
            fileURL: url, envelopeKey: envelopeKey, kdf: created.kdf, saltB64: rawSaltB64,
            hasKeyfile: hasKeyfile, payload: payload, diskHash: diskHash
        )
        let key = try LocalVaultKey(masterKeyB64: created.masterKey, wrappedKey: created.wrappedKey)
        let device = try storage.deviceIdentifier()
        let account = Account(server: "local://\(url.path)", id: accountID, email: email, device: device, isLocal: true)
        let snapshot = Snapshot(account: account, settings: created.kdf.passwordSettings,
                                wrappedKey: created.wrappedKey, payload: payload,
                                localKDF: created.kdf, localSalt: rawSaltB64, localHasKeyfile: hasKeyfile)
        try snapshot.validate()
        let vault = try NativeSDK.decrypt(snapshot, key: key, allowShared: true)
        let sameLocalAccount = stored?.snapshot.account == account && stored?.snapshot.wrappedKey == snapshot.wrappedKey
        let existingEnrollment = sameLocalAccount ? stored?.touchIDEnrollment : nil
        let cached = StoredVault(snapshot: snapshot, refresh: "", touchIDEnrollment: existingEnrollment)
        let previousStored = stored
        #if os(macOS) || os(iOS)
        if !sameLocalAccount {
            guard storage.removeTouchID(from: stored) else { throw PilotError.storage }
        }
        #endif
        if !sameLocalAccount {
            PINUnlockStore.shared.remove(for: pinAccountKey(for: snapshot))
        }
        try storage.save(cached)
        do {
            try storage.saveLocalVaultBookmark(for: url)
        } catch {
            if let previousStored {
                try? storage.save(previousStored)
            } else {
                try? storage.remove()
            }
            throw error
        }
        stored = cached
        enrolled = true
        localTransport = transport
        offlineLocalEnvelopeKey = nil
        localVaultPath = url
        activeKeyfileData = keyfileData
        cachedKeyfileData = keyfileData
        opened = OpenVault(vault: vault, key: key, access: "local", expires: .distantFuture, stale: false)
        return try presentation()
    }

    public func openLocalVault(at url: URL, password: String, keyfileData: Data? = nil) async throws -> VaultPresentation {
        guard opened == nil, !password.isEmpty else { throw PilotError.wrongPassword }
        let ownerToken = try ownStore()
        defer { if opened == nil { releaseStoreOwnerIfIOS(token: ownerToken) } }
        let operation = try begin()
        defer { finish(operation) }

        let diskBytes = try LocalVaultEnvelope.coordinatedRead(at: url)
        let header = try LocalVaultEnvelope.parseHeader(from: diskBytes)
        try header.kdf.validateExtensionMemoryLimit()
        if header.hasKeyfile == true && keyfileData == nil {
            throw PilotError.wrongPassword
        }
        let effectiveSalt = try LocalVaultEnvelope.effectiveSaltB64(saltB64: header.salt, keyfileData: keyfileData)
        let derived = try await Task.detached(priority: .userInitiated) {
            try NativeSDK.deriveLocalKeys(password: password, saltB64: effectiveSalt, kdf: header.kdf)
        }.value
        try checked(operation)

        guard let envKeyData = Data(base64Encoded: derived.envelopeKey), envKeyData.count == 32 else {
            throw PilotError.invalidSnapshot
        }
        let envelopeKey = SymmetricKey(data: envKeyData)
        let (_, openedPlaintext) = try LocalVaultEnvelope.open(envelopeData: diskBytes, key: envelopeKey)
        let plaintext: Data
        let meta: SyncMetadata
        let wrappedKey: String
        let key: LocalVaultKey
        if let existingMeta = try? SyncMetadata.validated(openedPlaintext),
           let existingWrappedKey = existingMeta.profile.key, !existingWrappedKey.isEmpty {
            plaintext = openedPlaintext
            meta = existingMeta
            wrappedKey = existingWrappedKey
            key = try LocalVaultKey(masterKeyB64: derived.masterKey, wrappedKey: wrappedKey)
        } else {
            // Interop (B-06): Adopt HarmonyOS / portable plaintext-inner CLAVIGER_VAULT payloads
            // lacking Bitwarden `profile.key` by wrapping them under a fresh Bitwarden user key
            // derived from the exact same master password + KDF + salt.
            let adopted = try Self.adoptPlaintextLocalVaultPayload(
                openedPlaintext,
                password: password,
                effectiveSaltB64: effectiveSalt,
                kdf: header.kdf
            )
            plaintext = adopted.payload
            meta = adopted.meta
            wrappedKey = adopted.wrappedKey
            key = adopted.key
        }

        let diskHash = Data(SHA256.hash(data: diskBytes))
        let transport = LocalVaultTransport(
            fileURL: url, envelopeKey: envelopeKey, kdf: header.kdf, saltB64: header.salt,
            hasKeyfile: header.hasKeyfile == true, payload: plaintext, diskHash: diskHash
        )
        let device = try storage.deviceIdentifier()
        let account = Account(server: "local://\(url.path)", id: meta.profile.id,
                              email: meta.profile.email.lowercased(), device: device, isLocal: true)
        let snapshot = Snapshot(account: account, settings: header.kdf.passwordSettings,
                                wrappedKey: wrappedKey, payload: plaintext,
                                localKDF: header.kdf, localSalt: header.salt, localHasKeyfile: header.hasKeyfile == true)
        try snapshot.validate()
        let vault = try NativeSDK.decrypt(snapshot, key: key, allowShared: true)
        let sameLocalAccount = stored?.snapshot.account == account && stored?.snapshot.wrappedKey == snapshot.wrappedKey
        let existingEnrollment = sameLocalAccount ? stored?.touchIDEnrollment : nil
        let cached = StoredVault(snapshot: snapshot, refresh: "", touchIDEnrollment: existingEnrollment)
        let previousStored = stored
        #if os(macOS) || os(iOS)
        if !sameLocalAccount {
            guard storage.removeTouchID(from: stored) else { throw PilotError.storage }
        }
        #endif
        if !sameLocalAccount {
            PINUnlockStore.shared.remove(for: pinAccountKey(for: snapshot))
        }
        try storage.save(cached)
        do {
            try storage.saveLocalVaultBookmark(for: url)
        } catch {
            if let previousStored {
                try? storage.save(previousStored)
            } else {
                try? storage.remove()
            }
            throw error
        }
        stored = cached
        enrolled = true
        localTransport = transport
        offlineLocalEnvelopeKey = nil
        localVaultPath = url
        activeKeyfileData = keyfileData
        cachedKeyfileData = keyfileData
        opened = OpenVault(vault: vault, key: key, access: "local", expires: .distantFuture, stale: false)
        return try presentation()
    }

    /// Reconnects an already-unlocked local vault (typically after falling back to read-only offline mode)
    /// to a user-selected file URL, verifying the vault matches the active account and restoring full read-write access.
    public func reconnectLocalVault(at url: URL) async throws -> VaultPresentation {
        guard let stored, let current = opened, stored.snapshot.account.isLocal else {
            throw PilotError.locked
        }
        guard let envKey = offlineLocalEnvelopeKey ?? localTransport?.envelopeKey else {
            throw PilotError.reauthenticate
        }
        let operation = try begin()
        defer { finish(operation) }

        let snapshot = stored.snapshot
        let key = current.key
        let reconnected = try await Task.detached(priority: .userInitiated) { () -> (LocalVaultTransport, Snapshot, DecryptedVault) in
            let diskBytes = try LocalVaultEnvelope.coordinatedRead(at: url)
            let (header, plaintext) = try LocalVaultEnvelope.open(envelopeData: diskBytes, key: envKey)
            let meta = try SyncMetadata.validated(plaintext)
            guard meta.profile.id == snapshot.account.id else {
                throw PilotError.invalidSnapshot
            }
            let diskHash = Data(SHA256.hash(data: diskBytes))
            let transport = LocalVaultTransport(
                fileURL: url, envelopeKey: envKey, kdf: header.kdf, saltB64: header.salt,
                hasKeyfile: header.hasKeyfile == true, payload: plaintext, diskHash: diskHash
            )
            let updatedAccount = Account(
                server: "local://\(url.path)",
                id: snapshot.account.id,
                email: snapshot.account.email,
                device: snapshot.account.device,
                isLocal: true
            )
            let fresh = Snapshot(
                account: updatedAccount,
                settings: header.kdf.passwordSettings,
                wrappedKey: snapshot.wrappedKey,
                payload: plaintext,
                localKDF: header.kdf,
                localSalt: header.salt,
                localHasKeyfile: header.hasKeyfile == true
            )
            try fresh.validate()
            let vault = try NativeSDK.decrypt(fresh, key: key, allowShared: true)
            return (transport, fresh, vault)
        }.value
        try checked(operation)

        let replacement = StoredVault(snapshot: reconnected.1, refresh: "", touchIDEnrollment: stored.touchIDEnrollment)
        try storage.saveLocalVaultBookmark(for: url)
        try? storage.save(replacement)
        self.stored = replacement
        localTransport = reconnected.0
        offlineLocalEnvelopeKey = nil
        localVaultPath = url
        opened = OpenVault(vault: reconnected.2, key: key, access: "local", expires: .distantFuture, stale: false)
        return try presentation()
    }

    public struct VaultExportReport: Equatable, Sendable {
        public let activeCount: Int
        public let inactiveCount: Int
        public let folderCount: Int
        public let collectionCount: Int
        public let encrypted: Bool
    }

    /// Exports the complete unlocked vault (all active + archived + trashed items, secrets, URIs,
    /// TOTP seeds, notes, custom fields, cards, identities, passkeys, SSH keys, history, attachments,
    /// folders, and collections) as an authenticated AES-256-GCM `.claviger` (`CLAVIGER_VAULT` v1)
    /// file with POSIX `0600` permissions after verifying a fresh master-password proof (B-01).
    public func exportEncryptedLocalVault(
        to url: URL,
        masterPasswordProof: String,
        keyfileData: Data? = nil,
        kdf: LocalVaultKDF = .defaultArgon2id
    ) async throws -> VaultExportReport {
        guard let initialOpened = opened, let initialStored = stored else { throw PilotError.locked }
        let startRevision = revision
        guard !masterPasswordProof.isEmpty else { throw PilotError.wrongPassword }
        _ = try await verifyMasterPassword(masterPasswordProof, snapshot: initialStored.snapshot)
        guard revision == startRevision, let opened, let stored else { throw PilotError.locked }

        let exportSaltB64: String
        let exportKDF: LocalVaultKDF
        let exportHasKeyfile: Bool
        let exportKeyfile: Data?
        var exportPayload: Data
        let envKeyB64: String

        if stored.snapshot.account.isLocal,
           let localKDF = stored.snapshot.localKDF,
           let localSalt = stored.snapshot.localSalt,
           keyfileData == nil {
            exportSaltB64 = localSalt
            exportKDF = localKDF
            exportHasKeyfile = stored.snapshot.localHasKeyfile == true
            exportKeyfile = activeKeyfileData
            exportPayload = stored.snapshot.payload
            let effectiveSalt = try LocalVaultEnvelope.effectiveSaltB64(saltB64: exportSaltB64, keyfileData: exportKeyfile)
            let derived = try await Task.detached(priority: .userInitiated) {
                try NativeSDK.deriveLocalKeys(password: masterPasswordProof, saltB64: effectiveSalt, kdf: exportKDF)
            }.value
            guard revision == startRevision, self.opened != nil else { throw PilotError.locked }
            envKeyB64 = derived.envelopeKey
        } else {
            // Re-seal remote or keyfile-protected vault snapshot into portable CLAVIGER_VAULT v1
            // preserving 100% of sync ciphers/folders/collections/attachments AND rewrapping
            // profile.key under the new local master key so the backup reopens cleanly.
            var saltBytes = Data(count: 32)
            let status = saltBytes.withUnsafeMutableBytes { buf in
                SecRandomCopyBytes(kSecRandomDefault, 32, buf.baseAddress!)
            }
            guard status == errSecSuccess else { throw PilotError.storage }
            exportSaltB64 = saltBytes.base64EncodedString()
            exportKDF = kdf
            exportHasKeyfile = keyfileData != nil
            exportKeyfile = keyfileData
            let effectiveSalt = try LocalVaultEnvelope.effectiveSaltB64(saltB64: exportSaltB64, keyfileData: exportKeyfile)

            let oldSalt: String
            let oldKdf: LocalVaultKDF
            if stored.snapshot.account.isLocal,
               let localKDF = stored.snapshot.localKDF,
               let localSalt = stored.snapshot.localSalt {
                let prevEff = try LocalVaultEnvelope.effectiveSaltB64(saltB64: localSalt, keyfileData: activeKeyfileData)
                guard let prevRaw = Data(base64Encoded: prevEff), prevRaw.count == 32 else {
                    throw PilotError.invalidSnapshot
                }
                oldSalt = prevRaw.map { String(format: "%02x", $0) }.joined()
                oldKdf = localKDF
            } else {
                oldSalt = stored.snapshot.account.email.lowercased()
                oldKdf = LocalVaultKDF(
                    type: stored.snapshot.settings.type,
                    iterations: stored.snapshot.settings.iterations,
                    memory: stored.snapshot.settings.memory,
                    parallelism: stored.snapshot.settings.parallelism
                )
            }
            let currentWrappedKey = stored.snapshot.wrappedKey
            let rewrapped = try await Task.detached(priority: .userInitiated) {
                try NativeSDK.rewrapLocalKey(
                    password: masterPasswordProof,
                    oldSalt: oldSalt,
                    oldKdf: oldKdf,
                    wrappedKey: currentWrappedKey,
                    newSaltB64: effectiveSalt,
                    newKdf: exportKDF
                )
            }.value
            guard revision == startRevision, self.opened != nil else { throw PilotError.locked }
            guard var rootObj = try JSONSerialization.jsonObject(with: stored.snapshot.payload) as? [String: Any] else {
                throw PilotError.invalidSnapshot
            }
            // Fail closed if a remote vault snapshot contains uncached attachment pointers
            // that lack binary contents in localAttachments, so exported backups never reopen
            // with broken/unreadable attachment entries.
            if !stored.snapshot.account.isLocal {
                let localAttachments = (rootObj["localAttachments"] as? [String: Any]) ?? [:]
                let rawCiphers = (rootObj["ciphers"] as? [[String: Any]]) ?? (rootObj["Ciphers"] as? [[String: Any]]) ?? []
                for cipher in rawCiphers {
                    let atts = (cipher["attachments"] as? [[String: Any]]) ?? (cipher["Attachments"] as? [[String: Any]]) ?? []
                    for att in atts {
                        let attID = (att["id"] as? String) ?? (att["Id"] as? String) ?? ""
                        if !attID.isEmpty && localAttachments[attID] == nil {
                            throw PilotError.invalidSnapshot
                        }
                    }
                }
            }
            if var profileObj = rootObj["profile"] as? [String: Any] {
                profileObj["key"] = rewrapped.wrappedKey
                if profileObj["Key"] != nil { profileObj["Key"] = rewrapped.wrappedKey }
                rootObj["profile"] = profileObj
            } else if var profileObj = rootObj["Profile"] as? [String: Any] {
                profileObj["Key"] = rewrapped.wrappedKey
                if profileObj["key"] != nil { profileObj["key"] = rewrapped.wrappedKey }
                rootObj["Profile"] = profileObj
            } else {
                throw PilotError.invalidSnapshot
            }
            exportPayload = try JSONSerialization.data(withJSONObject: rootObj, options: [.sortedKeys])
            envKeyB64 = rewrapped.envelopeKey
        }

        guard let envKeyData = Data(base64Encoded: envKeyB64), envKeyData.count == 32 else {
            throw PilotError.invalidSnapshot
        }
        let envelopeKey = SymmetricKey(data: envKeyData)
        let sealed = try LocalVaultEnvelope.seal(
            plaintext: exportPayload,
            key: envelopeKey,
            kdf: exportKDF,
            saltB64: exportSaltB64,
            hasKeyfile: exportHasKeyfile
        )
        // Verify the sealed envelope opens cleanly before publishing to disk.
        _ = try LocalVaultEnvelope.open(envelopeData: sealed, key: envelopeKey)
        guard revision == startRevision, self.opened != nil else { throw PilotError.locked }
        try LocalVaultEnvelope.coordinatedAtomicWrite(sealed, to: url)
        let decryptedFull = try NativeSDK.decrypt(
            stored.snapshot,
            key: opened.key,
            allowShared: true,
            includeInactivePayloads: true
        )
        _ = initialOpened
        return VaultExportReport(
            activeCount: decryptedFull.items.count,
            inactiveCount: decryptedFull.inactive?.count ?? 0,
            folderCount: decryptedFull.folders.count,
            collectionCount: decryptedFull.collections?.count ?? 0,
            encrypted: true
        )
    }

    /// Exports the full decrypted vault JSON (including active + archived + trashed payloads,
    /// SSH keys, passkeys, timestamps, TOTP, custom fields, and history) after verifying a fresh
    /// master-password proof (B-01 / B-04).
    public func exportFullDecryptedVaultJSON(masterPasswordProof: String) async throws -> (Data, VaultExportReport) {
        guard let initialStored = stored, opened != nil else { throw PilotError.locked }
        let startRevision = revision
        guard !masterPasswordProof.isEmpty else { throw PilotError.wrongPassword }
        _ = try await verifyMasterPassword(masterPasswordProof, snapshot: initialStored.snapshot)
        guard revision == startRevision, let opened, let stored else { throw PilotError.locked }
        let decryptedFull = try NativeSDK.decrypt(
            stored.snapshot,
            key: opened.key,
            allowShared: true,
            includeInactivePayloads: true
        )
        let activeItems: [[String: Any]] = decryptedFull.items.map { item in
            var dict: [String: Any] = [
                "id": item.id.uuidString.lowercased(),
                "name": item.name,
                "kind": item.kind.rawValue,
                "favorite": item.favorite,
                "reprompt": item.reprompt,
                "fields": item.fields.map { f -> [String: Any] in
                    var fd: [String: Any] = ["id": f.id, "label": f.label, "value": f.value, "secret": f.secret]
                    if let ft = f.fieldType { fd["fieldType"] = ft }
                    if let lid = f.linkedId { fd["linkedId"] = lid }
                    return fd
                },
            ]
            if let fid = item.folderId { dict["folderId"] = fid }
            if let totp = item.totp { dict["totp"] = totp }
            if let uris = item.credentialURIs {
                dict["credentialURIs"] = uris.map { u -> [String: Any] in
                    var ud: [String: Any] = ["uri": u.uri]
                    if let m = u.match { ud["match"] = m }
                    return ud
                }
            }
            if let hist = item.passwordHistory, !hist.isEmpty {
                dict["passwordHistory"] = hist.map { ["password": $0.password, "lastUsedDate": $0.lastUsedDate as Any] }
            }
            if let pks = item.fido2Credentials, !pks.isEmpty {
                dict["fido2Credentials"] = pks.map { pk -> [String: Any] in
                    var pd: [String: Any] = ["credentialId": pk.credentialId, "rpId": pk.rpId]
                    if let un = pk.userName { pd["userName"] = un }
                    if let dn = pk.userDisplayName { pd["userDisplayName"] = dn }
                    return pd
                }
            }
            if let cd = item.creationDate { dict["creationDate"] = cd }
            if let rd = item.revisionDate { dict["revisionDate"] = rd }
            if let cols = item.collectionIds, !cols.isEmpty {
                dict["collectionIds"] = cols.map { $0.uuidString.lowercased() }
            }
            return dict
        }
        let inactiveItems: [[String: Any]] = (decryptedFull.inactive ?? []).map { item in
            [
                "id": item.id.uuidString.lowercased(),
                "name": item.name,
                "kind": item.kind.rawValue,
                "reprompt": item.reprompt,
                "state": item.state.rawValue,
            ]
        }
        let payload: [String: Any] = [
            "format": "claviger-full-export-v1",
            "encrypted": false,
            "exportedAt": ISO8601DateFormatter().string(from: .now),
            "folders": decryptedFull.folders.map { ["id": $0.id, "name": $0.name] },
            "collections": (decryptedFull.collections ?? []).map { ["id": $0.id, "name": $0.name] },
            "items": activeItems,
            "inactive": inactiveItems,
        ]
        let data = try JSONSerialization.data(withJSONObject: payload, options: [.prettyPrinted, .sortedKeys, .withoutEscapingSlashes])
        let report = VaultExportReport(
            activeCount: activeItems.count,
            inactiveCount: inactiveItems.count,
            folderCount: decryptedFull.folders.count,
            collectionCount: decryptedFull.collections?.count ?? 0,
            encrypted: false
        )
        return (data, report)
    }

    /// Sends a bulk encrypted Bitwarden/Vaultwarden `/api/ciphers/import` request (B-13).
    public func importCiphers(payloadData: Data) async throws -> VaultPresentation {
        guard let current = opened, let stored, let token = current.access else { throw PilotError.locked }
        guard !payloadData.isEmpty else { throw PilotError.invalidInput }
        let operation = try begin()
        defer { finish(operation) }
        let transport = try makeTransport(for: stored.snapshot)
        let (_, status) = try await transport.send(.importCiphers(payloadData), token: token, allowItemCreate: true)
        try checked(operation)
        switch status {
        case 200, 201, 204:
            return try await sync()
        case 401:
            throw PilotError.reauthenticate
        case 400, 422:
            throw PilotError.createRejected
        default:
            throw PilotError.network
        }
    }

    /// Encrypts and imports a dry-run `VaultImportPlan` into either stock Vaultwarden (`/api/ciphers/import`)
    /// or a local `.claviger` offline vault, preserving folders, Logins, Notes, Cards, Identities, SSH Keys,
    /// custom fields, TOTP, URLs, tags, and favorites.
    public func importPlan(
        _ plan: VaultImportPlan,
        duplicateStrategy: VaultImportDuplicateStrategy = .skip
    ) async throws -> VaultImportResult {
        guard let current = opened, let stored, let token = current.access else { throw PilotError.locked }
        let selectedItems = plan.itemsToImport(strategy: duplicateStrategy)
        let skipped = plan.skippedCount(strategy: duplicateStrategy)
        guard !selectedItems.isEmpty else {
            return VaultImportResult(
                importedCount: 0,
                createdFolderCount: 0,
                skippedDuplicateCount: skipped,
                warningCount: plan.warnings.count
            )
        }

        let encryptValue: (String) throws -> String = { plain in
            if plain.utf8.count <= 2048 {
                return try NativeSDK.encryptItem(name: plain, notes: "", details: nil, operation: UUID(), key: current.key).name
            }
            let bounded = String(plain.prefix(131_000))
            return try NativeSDK.encryptItem(name: "_", notes: bounded, details: nil, operation: UUID(), key: current.key).notes
        }

        // Reuse existing folders by case-insensitive name match; only create missing folders
        var existingFolderIDByLower = [String: String]()
        for folder in current.vault.folders {
            let key = folder.name.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
            if !key.isEmpty, existingFolderIDByLower[key] == nil {
                existingFolderIDByLower[key] = folder.id
            }
        }

        var newFolderIndexByLower = [String: Int]()
        var newFolderPayloads = [[String: Any]]()
        for folderName in plan.folders {
            let clean = folderName.trimmingCharacters(in: .whitespacesAndNewlines)
            let key = clean.lowercased()
            guard !clean.isEmpty,
                  existingFolderIDByLower[key] == nil,
                  newFolderIndexByLower[key] == nil else { continue }
            newFolderIndexByLower[key] = newFolderPayloads.count
            newFolderPayloads.append(["name": try encryptValue(clean)])
        }

        var cipherPayloads = [[String: Any]]()
        var folderRelationships = [[String: Any]]()
        cipherPayloads.reserveCapacity(selectedItems.count)

        for (index, item) in selectedItems.enumerated() {
            let cleanName = item.name.trimmingCharacters(in: .whitespacesAndNewlines)
            let encName = try encryptValue(cleanName.isEmpty ? "Untitled" : cleanName)
            let encNotes: Any = item.notes.isEmpty ? NSNull() : try encryptValue(item.notes)

            let wireType: Int
            switch item.kind {
            case .login: wireType = 1
            case .note: wireType = 2
            case .card: wireType = 3
            case .identity: wireType = 4
            case .sshKey: wireType = 5
            }

            var cipher: [String: Any] = [
                "type": wireType,
                "name": encName,
                "notes": encNotes,
                "favorite": item.favorite,
                "reprompt": item.reprompt ? 1 : 0,
            ]

            if let folderName = item.folderName?.trimmingCharacters(in: .whitespacesAndNewlines), !folderName.isEmpty {
                let key = folderName.lowercased()
                if let existingID = existingFolderIDByLower[key] {
                    cipher["folderId"] = existingID
                } else if let newIdx = newFolderIndexByLower[key] {
                    folderRelationships.append(["key": index, "value": newIdx])
                }
            }

            switch item.kind {
            case .login:
                var login: [String: Any] = [:]
                if !item.username.isEmpty { login["username"] = try encryptValue(item.username) }
                if !item.password.isEmpty { login["password"] = try encryptValue(item.password) }
                if let totp = item.totp, !totp.isEmpty { login["totp"] = try encryptValue(totp) }
                var uriList = [[String: Any]]()
                for rawURI in item.uris {
                    let trimmed = rawURI.trimmingCharacters(in: .whitespacesAndNewlines)
                    guard !trimmed.isEmpty else { continue }
                    let encURI = try encryptValue(trimmed)
                    let checksum = Data(SHA256.hash(data: Data(trimmed.utf8))).base64EncodedString()
                    uriList.append(["uri": encURI, "uriChecksum": checksum])
                }
                login["uris"] = uriList
                cipher["login"] = login

            case .note:
                cipher["secureNote"] = ["type": 0]

            case .card:
                var card = [String: Any]()
                for (k, v) in item.cardFields where !v.isEmpty {
                    card[k] = try encryptValue(v)
                }
                cipher["card"] = card

            case .identity:
                var identity = [String: Any]()
                for (k, v) in item.identityFields where !v.isEmpty {
                    identity[k] = try encryptValue(v)
                }
                cipher["identity"] = identity

            case .sshKey:
                var ssh = [String: Any]()
                for (k, v) in item.sshKeyFields where !v.isEmpty {
                    ssh[k] = try encryptValue(v)
                }
                cipher["sshKey"] = ssh
            }

            var fieldsPayload = [[String: Any]]()
            for field in item.customFields {
                guard !field.name.isEmpty || !field.value.isEmpty else { continue }
                fieldsPayload.append([
                    "type": field.hidden ? 1 : 0,
                    "name": try encryptValue(field.name.isEmpty ? "Field" : field.name),
                    "value": try encryptValue(field.value),
                ])
            }
            if !item.tags.isEmpty {
                let tagString = item.tags.joined(separator: ", ")
                fieldsPayload.append([
                    "type": 0,
                    "name": try encryptValue("Tags"),
                    "value": try encryptValue(tagString),
                ])
            }
            if !fieldsPayload.isEmpty {
                cipher["fields"] = fieldsPayload
            }

            cipherPayloads.append(cipher)
        }

        var currentOp = try begin()
        defer { finish(currentOp) }
        let transport = try makeTransport(for: stored.snapshot)

        // Send in safe batches (max 200 ciphers/batch); batch 1 creates any new folders
        let batchSize = 200
        var resolvedFolderIDsByLower = existingFolderIDByLower
        var offset = 0
        while offset < cipherPayloads.count {
            let end = min(offset + batchSize, cipherPayloads.count)
            var batchCiphers = Array(cipherPayloads[offset..<end])
            let isFirstBatch = (offset == 0)

            let batchFolders: [[String: Any]] = isFirstBatch ? newFolderPayloads : []
            var batchRels = [[String: Any]]()
            if isFirstBatch {
                batchRels = folderRelationships.filter { ($0["key"] as? Int ?? -1) < end }
            } else {
                for localIdx in 0..<batchCiphers.count {
                    let origItem = selectedItems[offset + localIdx]
                    if let folderName = origItem.folderName?.trimmingCharacters(in: .whitespacesAndNewlines),
                       !folderName.isEmpty,
                       let fid = resolvedFolderIDsByLower[folderName.lowercased()] {
                        batchCiphers[localIdx]["folderId"] = fid
                    }
                }
            }

            let bodyObj: [String: Any] = [
                "folders": batchFolders,
                "ciphers": batchCiphers,
                "folderRelationships": batchRels,
            ]
            let payloadData = try JSONSerialization.data(withJSONObject: bodyObj)
            let (_, status) = try await transport.send(.importCiphers(payloadData), token: token, allowItemCreate: true)
            try checked(currentOp)
            switch status {
            case 200, 201, 204:
                break
            case 401:
                throw PilotError.reauthenticate
            case 400, 422:
                throw PilotError.createRejected
            default:
                throw PilotError.network
            }
            offset = end
            if isFirstBatch && offset < cipherPayloads.count && !newFolderPayloads.isEmpty {
                finish(currentOp)
                let refreshed = try await sync()
                for folder in refreshed.folders {
                    resolvedFolderIDsByLower[folder.name.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()] = folder.id.uuidString.lowercased()
                }
                currentOp = try begin()
            }
        }

        finish(currentOp)
        _ = try await sync()
        return VaultImportResult(
            importedCount: selectedItems.count,
            createdFolderCount: newFolderPayloads.count,
            skippedDuplicateCount: skipped,
            warningCount: plan.warnings.count
        )
    }

    private static func adoptPlaintextLocalVaultPayload(
        _ rawPayload: Data,
        password: String,
        effectiveSaltB64: String,
        kdf: LocalVaultKDF
    ) throws -> (payload: Data, meta: SyncMetadata, wrappedKey: String, key: LocalVaultKey) {
        guard let root = try JSONSerialization.jsonObject(with: rawPayload) as? [String: Any],
              let rawCiphers = root["ciphers"] as? [[String: Any]] else {
            throw PilotError.invalidSnapshot
        }
        // Fail closed rather than silently dropping folders, non-login/non-note items (cards,
        // identities, SSH keys), TOTP seeds, extra URIs, passkeys, or custom fields during
        // plaintext-inner adoption (which would otherwise overwrite the source file on first edit).
        if let rawFolders = root["folders"] as? [[String: Any]], !rawFolders.isEmpty {
            throw PilotError.invalidSnapshot
        }
        for raw in rawCiphers {
            let typeInt = (raw["type"] as? Int) ?? 1
            guard typeInt == 1 || typeInt == 2 else {
                throw PilotError.invalidSnapshot
            }
            if let deleted = raw["deletedDate"] as? String, !deleted.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty {
                throw PilotError.invalidSnapshot
            }
            if let archived = raw["archivedDate"] as? String, !archived.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty {
                throw PilotError.invalidSnapshot
            }
            if let fields = raw["fields"] as? [[String: Any]], !fields.isEmpty {
                throw PilotError.invalidSnapshot
            }
            if typeInt == 1 {
                let loginObj = raw["login"] as? [String: Any]
                let totp = (raw["totp"] as? String) ?? (raw["totpUri"] as? String) ?? (loginObj?["totp"] as? String) ?? ""
                if !totp.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty {
                    throw PilotError.invalidSnapshot
                }
                if let uris = raw["uris"] as? [Any], uris.count > 1 || uris.contains(where: { !($0 is String) }) {
                    throw PilotError.invalidSnapshot
                }
                if let uriRules = raw["uriRules"] as? [[String: Any]] {
                    if uriRules.count > 1 || uriRules.contains(where: { $0["match"] != nil && !($0["match"] is NSNull) }) {
                        throw PilotError.invalidSnapshot
                    }
                }
                if let loginUris = loginObj?["uris"] as? [[String: Any]] {
                    if loginUris.count > 1 || loginUris.contains(where: { $0["match"] != nil && !($0["match"] is NSNull) }) {
                        throw PilotError.invalidSnapshot
                    }
                }
                if let fido2 = (raw["fido2Credentials"] as? [Any]) ?? (loginObj?["fido2Credentials"] as? [Any]), !fido2.isEmpty {
                    throw PilotError.invalidSnapshot
                }
            }
        }
        let created = try NativeSDK.createLocalVault(password: password, saltB64: effectiveSaltB64, kdf: kdf)
        let key = try LocalVaultKey(masterKeyB64: created.masterKey, wrappedKey: created.wrappedKey)
        let accountID = UUID()
        let email = "local@claviger"
        let now = Date.now.ISO8601Format(.iso8601(timeZone: .gmt, includingFractionalSeconds: true))

        var encryptedCiphers = [[String: Any]]()
        for raw in rawCiphers {
            let id = (raw["id"] as? String).flatMap(UUID.init(uuidString:))?.uuidString.lowercased()
                ?? UUID().uuidString.lowercased()
            let name = (raw["name"] as? String) ?? "Untitled"
            let notes = (raw["notes"] as? String) ?? ""
            let typeInt = (raw["type"] as? Int) ?? 1
            let favorite = (raw["favorite"] as? Bool) ?? false
            let repromptBool = (raw["reprompt"] as? Bool) ?? ((raw["reprompt"] as? Int ?? 0) != 0)

            let details: NewItemDetails?
            if typeInt == 1 {
                let loginObj = raw["login"] as? [String: Any]
                let user = (raw["username"] as? String) ?? (loginObj?["username"] as? String) ?? ""
                let pass = (raw["password"] as? String) ?? (loginObj?["password"] as? String) ?? ""
                let uris = (raw["uris"] as? [String]) ?? []
                let firstUri = uris.first ?? ""
                details = .login(NewLogin(username: user, password: pass, website: firstUri))
            } else {
                details = nil
            }
            let encrypted = try NativeSDK.encryptItem(
                name: name,
                notes: notes,
                details: details,
                operation: UUID(),
                key: key
            )
            let reqData = try encrypted.requestBody(account: accountID, keyID: nil)
            if var wire = try JSONSerialization.jsonObject(with: reqData) as? [String: Any] {
                wire["id"] = id
                wire["favorite"] = favorite
                wire["reprompt"] = repromptBool ? 1 : 0
                wire["revisionDate"] = now
                wire["creationDate"] = now
                wire["deletedDate"] = NSNull()
                wire["archivedDate"] = NSNull()
                wire["organizationId"] = NSNull()
                wire["edit"] = true
                wire["viewPassword"] = true
                wire["permissions"] = ["delete": true, "restore": true]
                encryptedCiphers.append(wire)
            }
        }

        let syncPayload: [String: Any] = [
            "profile": [
                "id": accountID.uuidString.lowercased(),
                "email": email,
                "key": created.wrappedKey,
                "securityStamp": UUID().uuidString.lowercased(),
                "organizations": [] as [[String: Any]],
            ],
            "folders": [] as [[String: Any]],
            "collections": [] as [[String: Any]],
            "ciphers": encryptedCiphers,
            "policies": [] as [[String: Any]],
        ]
        let payloadData = try JSONSerialization.data(withJSONObject: syncPayload, options: [.sortedKeys])
        let meta = try SyncMetadata.validated(payloadData)
        return (payloadData, meta, created.wrappedKey, key)
    }

    public func unlock(password: String, keyfileData: Data? = nil) async throws -> VaultPresentation {
        let _t = Self.logEnter("unlock")
        var _ok = false
        defer { Self.logExit("unlock", since: _t, ok: _ok) }
        guard opened == nil else { throw PilotError.locked }
        let ownerToken = try ownStore(refreshIfReacquired: true)
        defer { if opened == nil { releaseStoreOwnerIfIOS(token: ownerToken) } }
        if stored?.snapshot.account.isLocal == true || (stored == nil && localVaultPath != nil) {
            let candidates = candidateLocalVaultURLs()
            if let readable = Self.readFirstAvailableLocalVault(candidates: candidates) {
                return try await openLocalVault(at: readable.url, password: password, keyfileData: keyfileData)
            }
            guard let stored, stored.snapshot.account.isLocal else { throw PilotError.reauthenticate }
            guard let kdf = stored.snapshot.localKDF, let salt = stored.snapshot.localSalt else {
                throw PilotError.reauthenticate
            }
            try kdf.validateExtensionMemoryLimit()
            if stored.snapshot.localHasKeyfile == true && keyfileData == nil {
                throw PilotError.wrongPassword
            }
            let operation = try begin()
            defer { finish(operation) }
            let effectiveSalt = try LocalVaultEnvelope.effectiveSaltB64(saltB64: salt, keyfileData: keyfileData)
            let snapshot = stored.snapshot
            let openedData = try await Task.detached(priority: .userInitiated) {
                let derived = try NativeSDK.deriveLocalKeys(password: password, saltB64: effectiveSalt, kdf: kdf)
                let envKey = Data(base64Encoded: derived.envelopeKey).flatMap { $0.count == 32 ? SymmetricKey(data: $0) : nil }
                let key = try LocalVaultKey(masterKeyB64: derived.masterKey, wrappedKey: snapshot.wrappedKey)
                let vault = try NativeSDK.decrypt(snapshot, key: key, allowShared: true)
                return (key: key, vault: vault, envelopeKey: envKey)
            }.value
            try checked(operation)
            localTransport = nil
            offlineLocalEnvelopeKey = openedData.envelopeKey
            activeKeyfileData = keyfileData
            cachedKeyfileData = keyfileData
            opened = OpenVault(vault: openedData.vault, key: openedData.key, access: "local", expires: .distantFuture, stale: true)
            _ok = true
            return try presentation()
        }
        guard let stored else { throw PilotError.reauthenticate }
        let operation = try begin()
        defer { finish(operation) }
        let openedData = try await open(stored.snapshot, password: password)
        try checked(operation)
        opened = OpenVault(vault: openedData.vault, key: openedData.key, access: nil, expires: .distantPast, stale: true)
        _ok = true
        return try presentation()
    }

    private struct PINPayload: Codable {
        let keyBytes: Data
        let envelopeKeyBytes: Data?
        let keyfileData: Data?
    }

    private func pinAccountKey(for snapshot: Snapshot) -> String {
        let raw = [snapshot.account.server, snapshot.account.id.uuidString, snapshot.wrappedKey].joined(separator: "\n")
        return SHA256.hash(data: Data(raw.utf8)).map { String(format: "%02x", $0) }.joined()
    }

    public func pinState() async -> (enrolled: Bool, length: PINLength?) {
        guard enrolled, let snapshot = stored?.snapshot else { return (false, nil) }
        let key = pinAccountKey(for: snapshot)
        return await Task.detached(priority: .utility) {
            (PINUnlockStore.shared.isEnrolled(for: key), PINUnlockStore.shared.pinLength(for: key))
        }.value
    }

    public func enrollPIN(_ pin: String, length: PINLength, keyfileData: Data? = nil) async throws {
        guard let current = opened, enrolled, let snapshot = stored?.snapshot else { throw PilotError.locked }
        var keyBytes = Data()
        try current.key.withProtectedBytes { bytes in
            keyBytes = bytes
        }
        defer { keyBytes.resetBytes(in: keyBytes.indices) }
        var envBytes: Data? = (localTransport?.envelopeKey ?? offlineLocalEnvelopeKey)?.withUnsafeBytes { Data($0) }
        defer {
            if var bytes = envBytes {
                bytes.resetBytes(in: bytes.indices)
                envBytes = nil
            }
        }
        let enrolledKeyfile: Data?
        if snapshot.account.isLocal && snapshot.localHasKeyfile == true {
            guard let verifiedKeyfile = activeKeyfileData else { throw PilotError.reauthenticate }
            if let provided = keyfileData, provided != verifiedKeyfile {
                throw PilotError.wrongPassword
            }
            enrolledKeyfile = verifiedKeyfile
        } else {
            if keyfileData != nil {
                throw PilotError.wrongPassword
            }
            enrolledKeyfile = nil
        }
        let payload = PINPayload(
            keyBytes: keyBytes,
            envelopeKeyBytes: envBytes,
            keyfileData: enrolledKeyfile
        )
        let encoded = try JSONEncoder().encode(payload)
        let accountKey = pinAccountKey(for: snapshot)
        try await Task.detached(priority: .userInitiated) {
            var secret = encoded
            defer { secret.resetBytes(in: secret.indices) }
            try PINUnlockStore.shared.enroll(secret: secret, pin: pin, length: length, accountKey: accountKey)
        }.value
    }

    public func disablePIN() {
        guard let snapshot = stored?.snapshot else { return }
        PINUnlockStore.shared.remove(for: pinAccountKey(for: snapshot))
    }

    public func unlockWithPIN(_ pin: String) async throws -> VaultPresentation {
        guard opened == nil else { throw PilotError.locked }
        let ownerToken = try ownStore(refreshIfReacquired: true)
        defer { if opened == nil { releaseStoreOwnerIfIOS(token: ownerToken) } }
        guard enrolled, let stored else { throw PilotError.locked }
        let operation = try begin()
        defer { finish(operation) }
        let snapshot = stored.snapshot
        let accountKey = pinAccountKey(for: snapshot)
        let localCandidates = snapshot.account.isLocal ? candidateLocalVaultURLs(snapshot: snapshot) : []
        let result = try await Task.detached(priority: .userInitiated) { () -> (LocalVaultKey, DecryptedVault, LocalVaultTransport?, Snapshot, Data?, SymmetricKey?) in
            var raw = try PINUnlockStore.shared.unlock(pin: pin, accountKey: accountKey)
            defer { raw.resetBytes(in: raw.indices) }
            let payload = try JSONDecoder().decode(PINPayload.self, from: raw)
            let key = try LocalVaultKey(protectedBytes: payload.keyBytes)
            let envKey = payload.envelopeKeyBytes.flatMap { $0.count == 32 ? SymmetricKey(data: $0) : nil }
            if snapshot.account.isLocal,
               let envKey,
               let readable = Self.readFirstAvailableLocalVault(candidates: localCandidates),
               let (header, plaintext) = try? LocalVaultEnvelope.open(envelopeData: readable.diskBytes, key: envKey) {
                let diskHash = Data(SHA256.hash(data: readable.diskBytes))
                let transport = LocalVaultTransport(
                    fileURL: readable.url, envelopeKey: envKey, kdf: header.kdf, saltB64: header.salt,
                    hasKeyfile: header.hasKeyfile == true, payload: plaintext, diskHash: diskHash
                )
                let fresh = Snapshot(account: snapshot.account, settings: header.kdf.passwordSettings,
                                     wrappedKey: snapshot.wrappedKey, payload: plaintext,
                                     localKDF: header.kdf, localSalt: header.salt, localHasKeyfile: header.hasKeyfile == true)
                let vault = try NativeSDK.decrypt(fresh, key: key, allowShared: true)
                return (key, vault, transport, fresh, payload.keyfileData, nil)
            }
            let vault = try NativeSDK.decrypt(snapshot, key: key, allowShared: snapshot.account.isLocal)
            return (key, vault, nil, snapshot, payload.keyfileData, envKey)
        }.value
        try checked(operation)
        if snapshot.account.isLocal {
            let restoredKeyfile = (result.3.localHasKeyfile == true) ? result.4 : nil
            if result.3.localHasKeyfile == true && restoredKeyfile == nil {
                throw PilotError.reauthenticate
            }
            localTransport = result.2
            offlineLocalEnvelopeKey = result.2 == nil ? result.5 : nil
            activeKeyfileData = restoredKeyfile
            cachedKeyfileData = restoredKeyfile
            if let transport = result.2 {
                localVaultPath = transport.fileURL
                try? storage.saveLocalVaultBookmark(for: transport.fileURL)
                let refreshed = StoredVault(snapshot: result.3, refresh: "", touchIDEnrollment: stored.touchIDEnrollment)
                try? storage.save(refreshed)
                self.stored = refreshed
            }
            opened = OpenVault(vault: result.1, key: result.0, access: "local", expires: .distantFuture, stale: result.2 == nil)
        } else {
            opened = OpenVault(vault: result.1, key: result.0, access: nil, expires: .distantPast, stale: true)
        }
        return try presentation()
    }

    #if os(macOS) || os(iOS)
    public func hasBiometricHardware() async -> Bool {
        await Task.detached(priority: .utility) {
            VaultStorage.hasBiometricHardware()
        }.value
    }

    public func touchIDState() async -> (canEnroll: Bool, enrolled: Bool) {
        let isEnrolledLocally = enrolled
        let hasTouchID = stored?.touchIDEnrollment != nil
        guard isEnrolledLocally else { return (false, hasTouchID) }
        let supported = await Task.detached(priority: .utility) {
            VaultStorage.supportsTouchID()
        }.value
        return (supported, hasTouchID)
    }

    public func enrollTouchID(password: String) async throws {
        guard opened != nil, enrolled, var replacement = stored else { throw PilotError.locked }
        let operation = try begin()
        defer { finish(operation) }
        let snapshot = replacement.snapshot
        let key = try await verifyMasterPassword(password, snapshot: snapshot)
        try checked(operation)
        let enrollment = UUID()
        let enrolledKeyfile: Data?
        if snapshot.account.isLocal && snapshot.localHasKeyfile == true {
            guard let verifiedKeyfile = activeKeyfileData else { throw PilotError.reauthenticate }
            enrolledKeyfile = verifiedKeyfile
        } else {
            enrolledKeyfile = nil
        }
        try storage.enrollTouchID(
            key,
            envelopeKey: localTransport?.envelopeKey ?? offlineLocalEnvelopeKey,
            keyfileData: enrolledKeyfile,
            snapshot: snapshot,
            enrollment: enrollment
        )
        replacement.touchIDEnrollment = enrollment
        do { try storage.save(replacement) }
        catch {
            storage.removeTouchID(from: replacement)
            throw error
        }
        storage.removeTouchID(from: stored)
        stored = replacement
    }

    public func disableTouchID() throws {
        guard opened != nil, enrolled, var replacement = stored else { throw PilotError.locked }
        let operation = try begin()
        defer { finish(operation) }
        replacement.touchIDEnrollment = nil
        try storage.save(replacement)
        let deleted = storage.removeTouchID(from: stored)
        stored = replacement
        guard deleted else { throw PilotError.storage }
    }

    public func unlockWithTouchID() async throws -> VaultPresentation {
        try await unlockWithTouchID(allowInteraction: true)
    }

    #if CLAVIGER_FIXTURE_BUILD
    public func fixtureUnlockWithTouchIDWithoutInteraction() async throws -> VaultPresentation {
        try await unlockWithTouchID(allowInteraction: false)
    }
    #endif

    private func unlockWithTouchID(allowInteraction: Bool) async throws -> VaultPresentation {
        let _t = Self.logEnter("unlockWithTouchID")
        var _ok = false
        defer { Self.logExit("unlockWithTouchID", since: _t, ok: _ok) }
        guard opened == nil else { throw PilotError.touchIDUnavailable }
        let ownerToken = try ownStore(refreshIfReacquired: true)
        defer { if opened == nil { releaseStoreOwnerIfIOS(token: ownerToken) } }
        guard enrolled, let stored, let enrollment = stored.touchIDEnrollment,
              VaultStorage.supportsTouchID() else { throw PilotError.touchIDUnavailable }
        let operation = try begin()
        let prompt = VaultTouchIDPrompt()
        prompt.context.interactionNotAllowed = !allowInteraction
        touchIDPrompt = prompt
        defer {
            prompt.cancel()
            if touchIDPrompt === prompt { touchIDPrompt = nil }
            finish(operation)
        }
        let storage = storage
        let snapshot = stored.snapshot
        let localCandidates = snapshot.account.isLocal ? candidateLocalVaultURLs(snapshot: snapshot) : []
        let result = try await Task.detached(priority: .userInitiated) { () -> (LocalVaultKey, DecryptedVault, LocalVaultTransport?, Snapshot, Data?, SymmetricKey?) in
            let key = try await storage.unlockTouchID(snapshot: snapshot, enrollment: enrollment, prompt: prompt)
            let keyfileData = snapshot.account.isLocal
                ? storage.unlockTouchIDKeyfile(snapshot: snapshot, enrollment: enrollment, prompt: prompt)
                : nil
            let envKey = snapshot.account.isLocal
                ? storage.unlockTouchIDEnvelope(snapshot: snapshot, enrollment: enrollment, prompt: prompt)
                : nil
            if snapshot.account.isLocal,
               let envKey,
               let readable = Self.readFirstAvailableLocalVault(candidates: localCandidates),
               let (header, plaintext) = try? LocalVaultEnvelope.open(envelopeData: readable.diskBytes, key: envKey) {
                let diskHash = Data(SHA256.hash(data: readable.diskBytes))
                let transport = LocalVaultTransport(
                    fileURL: readable.url, envelopeKey: envKey, kdf: header.kdf, saltB64: header.salt,
                    hasKeyfile: header.hasKeyfile == true, payload: plaintext, diskHash: diskHash
                )
                let fresh = Snapshot(account: snapshot.account, settings: header.kdf.passwordSettings,
                                     wrappedKey: snapshot.wrappedKey, payload: plaintext,
                                     localKDF: header.kdf, localSalt: header.salt, localHasKeyfile: header.hasKeyfile == true)
                let vault = try NativeSDK.decrypt(fresh, key: key, allowShared: true)
                return (key, vault, transport, fresh, keyfileData, nil)
            }
            let vault = try NativeSDK.decrypt(snapshot, key: key, allowShared: snapshot.account.isLocal)
            return (key, vault, nil, snapshot, keyfileData, envKey)
        }.value
        try checked(operation)
        if snapshot.account.isLocal {
            let restoredKeyfile = (result.3.localHasKeyfile == true) ? result.4 : nil
            if result.3.localHasKeyfile == true && restoredKeyfile == nil {
                throw PilotError.reauthenticate
            }
            localTransport = result.2
            offlineLocalEnvelopeKey = result.2 == nil ? result.5 : nil
            activeKeyfileData = restoredKeyfile
            cachedKeyfileData = restoredKeyfile
            if let transport = result.2 {
                localVaultPath = transport.fileURL
                try? storage.saveLocalVaultBookmark(for: transport.fileURL)
                let refreshed = StoredVault(snapshot: result.3, refresh: "", touchIDEnrollment: enrollment)
                try? storage.save(refreshed)
                self.stored = refreshed
            }
            opened = OpenVault(vault: result.1, key: result.0, access: "local", expires: .distantFuture, stale: result.2 == nil)
        } else {
            opened = OpenVault(vault: result.1, key: result.0, access: nil, expires: .distantPast, stale: true)
        }
        _ok = true
        return try presentation()
    }
    #endif

    public func sync() async throws -> VaultPresentation {
        let _t = Self.logEnter("sync")
        var _ok = false
        defer { Self.logExit("sync", since: _t, ok: _ok) }
        guard !syncing, !busy else { throw PilotError.unavailable }
        #if os(iOS)
        if opened != nil {
            _ = try ownStore(refreshIfReacquired: true)
        }
        #endif
        syncing = true
        let operation = revision
        defer { finishSync(operation) }
        guard let stored, var current = opened else { throw PilotError.locked }
        cancelDisclosureSync()
        do {
            if stored.snapshot.account.isLocal {
                if localTransport == nil, let envKey = offlineLocalEnvelopeKey {
                    let candidates = candidateLocalVaultURLs(snapshot: stored.snapshot)
                    let snapshot = stored.snapshot
                    let key = current.key
                    let reconnected = try await Task.detached(priority: .userInitiated) { () -> (LocalVaultTransport, Snapshot, DecryptedVault)? in
                        guard let readable = Self.readFirstAvailableLocalVault(candidates: candidates) else {
                            return nil
                        }
                        let (header, plaintext) = try LocalVaultEnvelope.open(envelopeData: readable.diskBytes, key: envKey)
                        let meta = try SyncMetadata.validated(plaintext)
                        guard meta.profile.id == snapshot.account.id else {
                            throw PilotError.invalidSnapshot
                        }
                        let diskHash = Data(SHA256.hash(data: readable.diskBytes))
                        let transport = LocalVaultTransport(
                            fileURL: readable.url, envelopeKey: envKey, kdf: header.kdf, saltB64: header.salt,
                            hasKeyfile: header.hasKeyfile == true, payload: plaintext, diskHash: diskHash
                        )
                        let fresh = Snapshot(account: snapshot.account, settings: header.kdf.passwordSettings,
                                             wrappedKey: snapshot.wrappedKey, payload: plaintext,
                                             localKDF: header.kdf, localSalt: header.salt, localHasKeyfile: header.hasKeyfile == true)
                        let vault = try NativeSDK.decrypt(fresh, key: key, allowShared: true)
                        return (transport, fresh, vault)
                    }.value
                    try checked(operation)
                    if let (transport, fresh, vault) = reconnected {
                        localTransport = transport
                        offlineLocalEnvelopeKey = nil
                        localVaultPath = transport.fileURL
                        try? storage.saveLocalVaultBookmark(for: transport.fileURL)
                        let replacement = StoredVault(snapshot: fresh, refresh: "", touchIDEnrollment: stored.touchIDEnrollment)
                        try? storage.save(replacement)
                        self.stored = replacement
                        opened = OpenVault(vault: vault, key: key, access: "local", expires: .distantFuture, stale: false)
                        _ok = true
                        return try presentation()
                    }
                }
                let transport = try makeTransport(for: stored.snapshot)
                let (data, status) = try await transport.send(.sync, token: "local")
                try checked(operation)
                guard status == 200 else { throw PilotError.storage }
                let fresh = Snapshot(account: stored.snapshot.account, settings: stored.snapshot.settings,
                                     wrappedKey: stored.snapshot.wrappedKey, payload: data,
                                     localKDF: stored.snapshot.localKDF ?? localTransport?.kdf,
                                     localSalt: stored.snapshot.localSalt ?? localTransport?.saltB64,
                                     localHasKeyfile: stored.snapshot.localHasKeyfile ?? (activeKeyfileData != nil))
                let key = current.key
                let vault = try await Task.detached(priority: .userInitiated) { try NativeSDK.decrypt(fresh, key: key, allowShared: true) }.value
                try checked(operation)
                let replacement = StoredVault(snapshot: fresh, refresh: "", touchIDEnrollment: stored.touchIDEnrollment)
                try? storage.save(replacement)
                self.stored = replacement
                opened = OpenVault(vault: vault, key: key, access: "local", expires: .distantFuture, stale: false)
                _ok = true
                return try presentation()
            }
            let endpoint = try VaultEndpoint(stored.snapshot.account.server)
            let transport = try ReadOnlyTransport(endpoint: endpoint, fixtureCA: fixtureCA)
            var refresh = stored.refresh
            var renewed = false
            if current.access == nil || current.expires <= .now.addingTimeInterval(30) {
                let renewedToken = try await renew(refresh: refresh, snapshot: stored.snapshot, transport: transport)
                try checked(operation)
                apply(renewedToken.response, to: &current)
                opened = current
                refresh = renewedToken.refresh
                renewed = true
            }
            var result = try await transport.send(.sync, token: current.access)
            try checked(operation)
            if result.1 == 401 && !renewed {
                let renewedToken = try await renew(refresh: refresh, snapshot: stored.snapshot, transport: transport)
                try checked(operation)
                apply(renewedToken.response, to: &current)
                opened = current
                refresh = renewedToken.refresh
                renewed = true
                result = try await transport.send(.sync, token: current.access)
                try checked(operation)
            }
            if result.1 == 401 && renewed { throw PilotError.reauthenticate }
            guard result.1 == 200 else { throw PilotError.network }
            let incoming = try SyncMetadata.validated(result.0).profile
            let previous = try SyncMetadata.validated(stored.snapshot.payload).profile
            guard incoming.id == previous.id, incoming.email.lowercased() == previous.email.lowercased(),
                  incoming.key == previous.key, incoming.securityStamp == previous.securityStamp else {
                throw PilotError.reauthenticate
            }
            let fresh = Snapshot(account: stored.snapshot.account, settings: stored.snapshot.settings,
                                 wrappedKey: stored.snapshot.wrappedKey, payload: result.0)
            let key = current.key
            let vault = try await Task.detached(priority: .userInitiated) { try NativeSDK.decrypt(fresh, key: key, allowShared: true) }.value
            try checked(operation)
            current.vault = vault
            current.stale = false
            try updateTokens(current, snapshot: fresh, refresh: refresh)
            _ok = true
            return try presentation()
        } catch {
            if revision == operation {
                if let failure = error as? PilotError, [.reauthenticate, .unsupportedPolicy].contains(failure) {
                    try logOut()
                } else {
                    opened?.stale = true
                    if let vault = opened?.vault { opened?.vault = vault.personalOnly() }
                }
            }
            throw error
        }
    }

    public func waitForVaultChange() async throws {
        guard let current = opened, let snapshot = stored?.snapshot else { throw PilotError.locked }
        guard let token = current.access, current.expires > .now else { throw PilotError.reauthenticate }
        guard notification == nil else { throw PilotError.unavailable }
        let operation = revision
        let endpoint = try VaultEndpoint(snapshot.account.server)
        let transport = try ReadOnlyTransport(endpoint: endpoint, fixtureCA: fixtureCA)
        let id = UUID()
        let task = Task { try await transport.waitForVaultChange(token: token) }
        notification = (id, task)
        defer { if notification?.id == id { notification = nil } }
        try await withTaskCancellationHandler { try await task.value } onCancel: { task.cancel() }
        try checked(operation)
    }

    public func presentation() throws -> VaultPresentation {
        guard let opened, let stored else { throw PilotError.locked }
        let items = sorted(opened.vault)
        let folders = opened.vault.folders.compactMap { folder -> VaultFolder? in
            guard let id = UUID(uuidString: folder.id), !folder.name.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty else { return nil }
            return VaultFolder(id: id, name: folder.name)
        }
        let unique = Dictionary(grouping: folders, by: \.id).values.compactMap { $0.count == 1 ? $0.first : nil }
        let ordered = unique.sorted {
            let ordering = $0.name.localizedStandardCompare($1.name)
            return ordering == .orderedSame ? $0.id.uuidString < $1.id.uuidString : ordering == .orderedAscending
        }
        let collections = (opened.vault.collections ?? []).compactMap { collection -> VaultFolder? in
            guard let id = UUID(uuidString: collection.id), !collection.name.isEmpty else { return nil }
            return VaultFolder(id: id, name: collection.name)
        }.sorted { $0.name.localizedStandardCompare($1.name) == .orderedAscending }
        let inactive = (opened.vault.inactive ?? []).sorted { $0.name.localizedStandardCompare($1.name) == .orderedAscending }
        return .init(items: items, folders: ordered, collections: collections, inactive: inactive,
                     unavailable: opened.vault.unavailable, lastSync: stored.snapshot.lastSync,
                     stale: opened.stale, itemCreation: creationState(stored.snapshot, canReconcile: !opened.stale))
    }

    private func creationState(_ snapshot: Snapshot, canReconcile: Bool) -> ItemCreation {
        #if CLAVIGER_WRITE_BUILD
        if snapshot.account.isLocal {
            if let pending = pendingLocalCreatedItem, pending.accountID == snapshot.account.id {
                if opened?.vault.items.contains(where: { $0.id == pending.itemID }) == true {
                    return .saved(pending.itemID)
                }
                return .uncertain
            }
            return .available
        }
        let journal = CreateJournal(directory: storage.directory, account: snapshot.account)
        var hasPending = false
        do {
            guard var entry = try journal.entry() else {
                if try journal.needsKeyValidation() {
                    try journal.validateKey(storage.createJournalKey(account: snapshot.account, existingRequired: true))
                }
                return canReconcile ? .available : .unavailable
            }
            if let id = entry.saved { return .saved(id) }
            hasPending = true
            guard canReconcile else { return .uncertain }
            let matches = try EncryptedItem.matchingRecords(snapshot.payload, fingerprint: entry.fingerprint)
            guard matches.count == 1 else { return .uncertain }
            entry.saved = matches[0]
            try journal.write(entry)
            return .saved(matches[0])
        } catch PilotError.createHistoryUnavailable {
            return .historyUnavailable
        } catch {
            return hasPending ? .uncertain : .unavailable
        }
        #else
        return .unavailable
        #endif
    }

    public struct NewItemSubmissionOutcome: Sendable {
        public let presentation: VaultPresentation
        public let confirmedDraftID: UUID?
        public let reconciledOtherDraft: Bool
        public let submittedCurrentDraft: Bool

        public init(
            presentation: VaultPresentation,
            confirmedDraftID: UUID?,
            reconciledOtherDraft: Bool,
            submittedCurrentDraft: Bool = false
        ) {
            self.presentation = presentation
            self.confirmedDraftID = confirmedDraftID
            self.reconciledOtherDraft = reconciledOtherDraft
            self.submittedCurrentDraft = submittedCurrentDraft
        }
    }

    public func confirmSavedDraft(
        name: String,
        notes: String,
        details: NewItemDetails?,
        additionalDraftFields: [String] = []
    ) throws -> UUID? {
        #if CLAVIGER_WRITE_BUILD
        let current = try presentation()
        let result = try draftConfirmationOutcome(
            for: current,
            name: name.trimmingCharacters(in: .whitespacesAndNewlines),
            notes: notes,
            details: details,
            additionalDraftFields: additionalDraftFields,
            submittedCurrentDraft: false
        )
        return result.confirmedDraftID
        #else
        throw PilotError.editUnsupported
        #endif
    }

    private func draftConfirmationOutcome(
        for presentation: VaultPresentation,
        name title: String,
        notes: String,
        details: NewItemDetails?,
        additionalDraftFields: [String],
        submittedCurrentDraft: Bool
    ) throws -> NewItemSubmissionOutcome {
        #if CLAVIGER_WRITE_BUILD
        guard let stored, opened != nil else {
            return NewItemSubmissionOutcome(
                presentation: presentation,
                confirmedDraftID: nil,
                reconciledOtherDraft: false,
                submittedCurrentDraft: submittedCurrentDraft
            )
        }
        switch presentation.itemCreation {
        case .saved(let savedID):
            let isSavedItemVisible = presentation.items.contains(where: { $0.id == savedID })
            if stored.snapshot.account.isLocal {
                guard isSavedItemVisible else {
                    return NewItemSubmissionOutcome(
                        presentation: presentation,
                        confirmedDraftID: nil,
                        reconciledOtherDraft: true,
                        submittedCurrentDraft: false
                    )
                }
                if let pending = pendingLocalCreatedItem, pending.accountID == stored.snapshot.account.id {
                    let currentDigest = try CreateJournal.localDraftDigest(
                        name: title,
                        notes: notes,
                        details: details,
                        additionalFields: additionalDraftFields
                    )
                    if pending.draftTag == currentDigest {
                        return NewItemSubmissionOutcome(
                            presentation: presentation,
                            confirmedDraftID: savedID,
                            reconciledOtherDraft: false,
                            submittedCurrentDraft: true
                        )
                    }
                    return NewItemSubmissionOutcome(
                        presentation: presentation,
                        confirmedDraftID: nil,
                        reconciledOtherDraft: true,
                        submittedCurrentDraft: false
                    )
                }
                return NewItemSubmissionOutcome(
                    presentation: presentation,
                    confirmedDraftID: savedID,
                    reconciledOtherDraft: false,
                    submittedCurrentDraft: true
                )
            }
            let journal = CreateJournal(directory: storage.directory, account: stored.snapshot.account)
            if let entry = try journal.entry() {
                let journalKey = try storage.createJournalKey(account: stored.snapshot.account,
                                                               existingRequired: journal.needsKeyValidation())
                let currentTag = try CreateJournal.draftTag(
                    name: title,
                    notes: notes,
                    details: details,
                    additionalFields: additionalDraftFields,
                    key: journalKey
                )
                if entry.draftTag == currentTag {
                    guard isSavedItemVisible else {
                        return NewItemSubmissionOutcome(
                            presentation: presentation,
                            confirmedDraftID: nil,
                            reconciledOtherDraft: true,
                            submittedCurrentDraft: false
                        )
                    }
                    return NewItemSubmissionOutcome(
                        presentation: presentation,
                        confirmedDraftID: savedID,
                        reconciledOtherDraft: false,
                        submittedCurrentDraft: true
                    )
                }
            }
            return NewItemSubmissionOutcome(
                presentation: presentation,
                confirmedDraftID: nil,
                reconciledOtherDraft: true,
                submittedCurrentDraft: false
            )
        case .uncertain, .historyUnavailable:
            if submittedCurrentDraft {
                return NewItemSubmissionOutcome(
                    presentation: presentation,
                    confirmedDraftID: nil,
                    reconciledOtherDraft: false,
                    submittedCurrentDraft: true
                )
            }
            return NewItemSubmissionOutcome(
                presentation: presentation,
                confirmedDraftID: nil,
                reconciledOtherDraft: true,
                submittedCurrentDraft: false
            )
        case .available, .unavailable:
            return NewItemSubmissionOutcome(
                presentation: presentation,
                confirmedDraftID: nil,
                reconciledOtherDraft: false,
                submittedCurrentDraft: submittedCurrentDraft
            )
        }
        #else
        throw PilotError.editUnsupported
        #endif
    }

    public func submitNewItem(
        name: String,
        notes: String,
        details: NewItemDetails?,
        additionalDraftFields: [String] = []
    ) async throws -> NewItemSubmissionOutcome {
        #if CLAVIGER_WRITE_BUILD
        let title = name.trimmingCharacters(in: .whitespacesAndNewlines)
        let preflight = try await createItemWithSubmissionState(
            name: title,
            notes: notes,
            details: details,
            additionalDraftFields: additionalDraftFields
        )
        return try draftConfirmationOutcome(
            for: preflight.presentation,
            name: title,
            notes: notes,
            details: details,
            additionalDraftFields: additionalDraftFields,
            submittedCurrentDraft: preflight.submittedCurrentDraft
        )
        #else
        throw PilotError.editUnsupported
        #endif
    }

    public func createItem(name: String, notes: String, login: NewLogin? = nil) async throws -> VaultPresentation {
        try await createItem(name: name, notes: notes, details: login.map(NewItemDetails.login))
    }

    public func createItem(
        name: String,
        notes: String,
        details: NewItemDetails?,
        additionalDraftFields: [String] = []
    ) async throws -> VaultPresentation {
        try await createItemWithSubmissionState(
            name: name,
            notes: notes,
            details: details,
            additionalDraftFields: additionalDraftFields
        ).presentation
    }

    private func createItemWithSubmissionState(
        name: String,
        notes: String,
        details: NewItemDetails?,
        additionalDraftFields: [String] = []
    ) async throws -> (presentation: VaultPresentation, submittedCurrentDraft: Bool) {
        #if CLAVIGER_WRITE_BUILD
        let _t = Self.logEnter("createItem")
        var _ok = false
        defer { Self.logExit("createItem", since: _t, ok: _ok) }
        let title = name.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !title.isEmpty, title.utf8.count <= 2048, notes.utf8.count <= 131_072,
              details?.isValid != false else { throw PilotError.unavailable }
        let initialRevision = revision
        let fresh = try await sync()
        try checked(initialRevision)
        guard case .available = fresh.itemCreation, let current = opened, let stored, let token = current.access else {
            return (fresh, false)
        }
        let operation = try begin()
        defer { finish(operation) }
        if stored.snapshot.account.isLocal {
            let localAccountID = stored.snapshot.account.id
            let localDigest = try CreateJournal.localDraftDigest(
                name: title,
                notes: notes,
                details: details,
                additionalFields: additionalDraftFields
            )
            let legacyLocalDigest: String? = additionalDraftFields.isEmpty ? nil : try CreateJournal.localDraftDigest(
                name: title,
                notes: notes,
                details: details,
                additionalFields: []
            )
            let retiredLocal = retiredLocalCreatedDrafts[localAccountID] ?? []
            guard !retiredLocal.contains(localDigest),
                  legacyLocalDigest.map({ !retiredLocal.contains($0) }) != false else {
                throw PilotError.duplicateCreate
            }
            let transport = try makeTransport(for: stored.snapshot)
            let encrypted = try NativeSDK.encryptItem(name: title, notes: notes, details: details, operation: UUID(), key: current.key)
            let (receipt, status) = try await transport.send(.createItem(encrypted, account: localAccountID, keyID: nil),
                                                       token: token, allowItemCreate: true)
            guard status == 200 else {
                try checked(operation)
                throw PilotError.createRejected
            }
            struct Created: Decodable { let id: UUID }
            let created = try JSONDecoder().decode(Created.self, from: receipt)
            // Persist the receipt before checking session validity so an auto-lock during transport keeps reconcile state intact.
            if self.stored?.snapshot.account.id == localAccountID {
                pendingLocalCreatedItem = (
                    accountID: localAccountID,
                    itemID: created.id,
                    draftTag: localDigest
                )
            }
            try checked(operation)
            finish(operation)
            do {
                #if DEBUG || CLAVIGER_FIXTURE_BUILD
                if failNextLocalCreatePostSync {
                    failNextLocalCreatePostSync = false
                    throw PilotError.network
                }
                #endif
                var result = try await sync()
                guard result.items.contains(where: { $0.id == created.id }) else {
                    pendingLocalCreatedItem = nil
                    throw PilotError.createRejected
                }
                pendingLocalCreatedItem = nil
                result.itemCreation = .saved(created.id)
                _ok = true
                return (result, true)
            } catch let error as PilotError where error == .createRejected {
                throw error
            } catch {
                let result = try presentation()
                _ok = true
                return (result, true)
            }
        }
        let journal = CreateJournal(directory: storage.directory, account: stored.snapshot.account)
        let transport = try makeTransport(for: stored.snapshot)
        let encrypted = try NativeSDK.encryptItem(name: title, notes: notes, details: details, operation: UUID(), key: current.key)
        let metadata = try SyncMetadata.validated(stored.snapshot.payload)
        guard try journal.entry() == nil else { return (try presentation(), false) }
        let retired = try journal.retiredDrafts()
        let journalKey = try storage.createJournalKey(account: stored.snapshot.account,
                                                       existingRequired: journal.needsKeyValidation())
        try journal.validateKey(journalKey)
        let tag = try CreateJournal.draftTag(
            name: title,
            notes: notes,
            details: details,
            additionalFields: additionalDraftFields,
            key: journalKey
        )
        let legacyTag: String? = additionalDraftFields.isEmpty ? nil : try CreateJournal.draftTag(
            name: title,
            notes: notes,
            details: details,
            additionalFields: [],
            key: journalKey
        )
        guard !retired.contains(tag), legacyTag.map({ !retired.contains($0) }) != false else {
            throw PilotError.duplicateCreate
        }
        try journal.write(.init(fingerprint: encrypted.fingerprint, draftTag: tag, saved: nil), key: journalKey)
        var rejected = false
        do {
            let (_, status) = try await transport.send(.createItem(encrypted, account: stored.snapshot.account.id,
                                                                  keyID: metadata.userDecryption?.userKeyId),
                                                       token: token, allowItemCreate: true)
            // On the qualified server these statuses reject admission or fail
            // validation before the cipher write. A generic 400 can follow
            // a committed cipher if a later server-side step fails.
            rejected = [401, 405, 411, 413, 415, 422, 429].contains(status)
        } catch PilotError.createRejected {
            rejected = true
        } catch {}
        try checked(operation)
        if rejected {
            try journal.clear()
            throw PilotError.createRejected
        }
        finish(operation)
        do {
            let result = try await sync()
            _ok = true
            return (result, true)
        } catch {
            let result = try presentation()
            _ok = true
            return (result, true)
        }
        #else
        throw PilotError.unavailable
        #endif
    }

    public func prepareItemEdit(item id: UUID, passwordProof: String? = nil) async throws -> ItemEditDraft {
        #if CLAVIGER_WRITE_BUILD
        let _t = Self.logEnter("prepareItemEdit")
        var _ok = false
        defer { Self.logExit("prepareItemEdit", since: _t, ok: _ok) }
        await waitForSyncIfNeeded()
        guard !busy, let active = opened else { throw PilotError.locked }
        guard try item(id).organizationId == nil else { throw PilotError.editUnsupported }
        let version = revision
        pendingItemEdit = nil
        if active.access == nil || active.expires <= .now.addingTimeInterval(30) {
            _ = try await sync()
            try checked(version)
        }
        let operation = try begin()
        defer { finish(operation) }
        guard let stored, let current = opened, let token = current.access else { throw PilotError.locked }
        let transport = try makeTransport(for: stored.snapshot)
        let expectedKeyID = try SyncMetadata.validated(stored.snapshot.payload).userDecryption?.userKeyId
        let base = try await readEditSnapshotWithFallback(id, using: transport, token: token, keyID: expectedKeyID)
        try checked(operation)
        guard base.keyID == expectedKeyID else { throw PilotError.reauthenticate }
        let selected = try NativeSDK.decryptEdit(base, key: current.key)
        var proofExpires: ContinuousClock.Instant?
        if selected.reprompt {
            guard let passwordProof, !passwordProof.isEmpty else { throw PilotError.wrongPassword }
            let snapshot = stored.snapshot
            _ = try await verifyMasterPassword(passwordProof, snapshot: snapshot)
            try checked(operation)
            proofExpires = ContinuousClock.now.advanced(by: .seconds(120))
        }
        let allowsPasswordChange: Bool
        if !base.isConditional {
            allowsPasswordChange = base.supportsPasswordChange
        } else if base.supportsPasswordChange,
           let (data, status) = try? await transport.send(.itemEditConfig, allowItemEdit: true), status == 200,
           let config = try? JSONSerialization.jsonObject(with: data) as? [String: Any],
           let features = config["featureStates"] as? [String: Bool] {
            allowsPasswordChange = features["claviger-password-change"] == true
        } else {
            allowsPasswordChange = false
        }
        try checked(operation)
        let ticket = UUID()
        pendingItemEdit = .init(ticket: ticket, item: id, base: base,
                                allowsPasswordChange: allowsPasswordChange, proofExpires: proofExpires)
        let metadata = try base.supportsMetadata
            ? ItemEditMetadata(folderID: selected.summary.folderID, folders: presentation().folders, favorite: selected.favorite)
            : nil
        let username = selected.kind == .login ? selected.fields.first { $0.id == "username" }?.value : nil
        let password = selected.kind == .login ? selected.fields.first { $0.id == "password" }?.value : nil
        let uris: [EditableURI] = selected.kind == .login
            ? ((selected.credentialURIs?.isEmpty == false)
                ? selected.credentialURIs!.map { EditableURI(uri: $0.uri, match: $0.match) }
                : selected.fields.filter { $0.id.hasPrefix("uri-") }.map { EditableURI(uri: $0.value) })
            : []
        var cardFields = [String: String]()
        if selected.kind == .card {
            for field in selected.fields where !field.id.hasPrefix("custom-") && !field.id.hasPrefix("field-") && field.id != "notes" {
                cardFields[field.id] = field.value
            }
        }
        var identityFields = [String: String]()
        if selected.kind == .identity {
            for field in selected.fields where !field.id.hasPrefix("custom-") && !field.id.hasPrefix("field-") && field.id != "notes" {
                identityFields[field.id] = field.value
            }
        }
        var sshFields = [String: String]()
        if selected.kind == .sshKey {
            for field in selected.fields where !field.id.hasPrefix("custom-") && !field.id.hasPrefix("field-") && field.id != "notes" {
                sshFields[field.id] = field.value
            }
        }
        let customFields: [EditableCustomField] = selected.fields
            .filter { $0.id.hasPrefix("field-") || $0.id.hasPrefix("custom-") }
            .map { field in
                let fieldType = field.fieldType ?? (field.secret ? 1 : ((field.value == "true" || field.value == "false") ? 2 : 0))
                return EditableCustomField(name: field.label, value: field.value, type: fieldType, linkedId: field.linkedId)
            }
        _ok = true
        return .init(id: ticket, kind: selected.kind, name: selected.name,
                     notes: selected.fields.first { $0.id == "notes" }?.value,
                     username: username, password: password, totp: selected.kind == .login ? selected.totp : nil,
                     uris: uris, cardFields: cardFields, identityFields: identityFields, sshFields: sshFields,
                     customFields: customFields,
                     reprompt: selected.reprompt, metadata: metadata,
                     passwordChangeNeedsProof: allowsPasswordChange ? (!selected.reprompt && base.isConditional) : nil)
        #else
        throw PilotError.editUnsupported
        #endif
    }

    private func verifyEditProof(_ edit: PendingItemEdit, password: String?, passwordChange: Bool,
                                 snapshot: Snapshot, operation: UInt64) async throws {
        let needsProof = edit.proofExpires.map { $0 <= ContinuousClock.now } ?? passwordChange
        if needsProof {
            guard let password, !password.isEmpty else { throw PilotError.wrongPassword }
            _ = try await verifyMasterPassword(password, snapshot: snapshot)
        }
        try checked(operation)
        guard pendingItemEdit?.ticket == edit.ticket else { throw PilotError.unavailable }
    }

    public func saveItemEdit(_ ticket: UUID, change: ItemEdit, passwordProof: String? = nil) async throws -> VaultPresentation {
        #if CLAVIGER_WRITE_BUILD
        let _t = Self.logEnter("saveItemEdit")
        var _ok = false
        defer { Self.logExit("saveItemEdit", since: _t, ok: _ok) }
        await waitForSyncIfNeeded()
        let operation = try begin()
        defer { finish(operation) }
        guard let edit = pendingItemEdit, edit.ticket == ticket, let stored,
              let current = opened, let token = current.access else { throw PilotError.unavailable }
        let transport = try makeTransport(for: stored.snapshot)
        let receiptOperation: String?
        if case .password = change {
            guard edit.allowsPasswordChange else { throw PilotError.editUnsupported }
            receiptOperation = ticket.uuidString.lowercased()
        } else {
            receiptOperation = nil
        }
        try await verifyEditProof(edit, password: passwordProof, passwordChange: receiptOperation != nil,
                                  snapshot: stored.snapshot, operation: operation)
        let encrypted = try NativeSDK.encryptEdit(change, snapshot: edit.base, key: current.key)
        if edit.base.isConditional {
            let request = ConditionalItemEditRequest(revision: edit.base.revision,
                                                     encryptedByKeyId: edit.base.keyID, change: encrypted, operation: receiptOperation)
            var response = try? await transport.send(.patchItemEdit(edit.item, request), token: token, allowItemEdit: true)
            try checked(operation)
            if receiptOperation != nil, response == nil || [502, 503, 504].contains(response?.1 ?? 0) {
                response = try? await transport.send(.patchItemEdit(edit.item, request), token: token, allowItemEdit: true)
            }
            try checked(operation)
            switch response?.1 {
            case 409: throw PilotError.editConflict
            case 404, 405, 501: throw PilotError.editUnsupported
            case 401: throw PilotError.reauthenticate
            default: break
            }

            func confirms(_ snapshot: ConditionalItemSnapshot) -> Bool {
                guard snapshot.revision != edit.base.revision, snapshot.keyID == edit.base.keyID,
                      let cipher = try? snapshot.record() else { return false }
                return encrypted.matches(cipher)
            }

            let receipt = response.flatMap { data, status in
                status == 200 ? try? ConditionalItemSnapshot(data, for: edit.item) : nil
            }
            if receipt.map(confirms) != true {
                // The server may have accepted the write before the receipt was lost.
                // Read once to reconcile, without retrying the mutation.
                let resolved = try? await readItemEdit(edit.item, using: transport, token: token)
                try checked(operation)
                guard resolved.map(confirms) == true else { throw PilotError.editUncertain }
            }
            pendingItemEdit = nil
        } else {
            var updatedRecord = encrypted.applying(to: try edit.base.record())
            Self.prepareStandardCipherPayload(&updatedRecord,
                                              encryptedFor: stored.snapshot.account.id,
                                              encryptedByKeyID: edit.base.keyID)
            let body = try JSONSerialization.data(withJSONObject: updatedRecord, options: .sortedKeys)
            let (_, status) = try await transport.send(.putStandardCipher(edit.item, body), token: token, allowItemEdit: true)
            if status == 200, pendingItemEdit?.ticket == ticket {
                pendingItemEdit = nil
            }
            try checked(operation)
            if let error = Self.standardCipherPutError(forStatus: status) {
                Self.logger.warning("putStandardCipher failed op=saveItemEdit status=\(status, privacy: .public)")
                throw error
            }
        }
        finish(operation)
        do {
            let synced = try await sync()
            _ok = true
            return synced
        } catch {
            try checked(operation)
            throw PilotError.editSavedNeedsSync
        }
        #else
        throw PilotError.editUnsupported
        #endif
    }

    public func saveItemEdits(_ ticket: UUID, changes: [ItemEdit], passwordProof: String? = nil) async throws -> VaultPresentation {
        guard !changes.isEmpty else { throw PilotError.unavailable }
        #if CLAVIGER_WRITE_BUILD
        let _t = Self.logEnter("saveItemEdits")
        var _ok = false
        defer { Self.logExit("saveItemEdits", since: _t, ok: _ok) }
        await waitForSyncIfNeeded()
        let operation = try begin()
        defer { finish(operation) }
        guard let edit = pendingItemEdit, edit.ticket == ticket, let stored,
              let current = opened, let token = current.access else { throw PilotError.unavailable }
        if edit.base.isConditional {
            let supportsConditionalRoute: Bool = {
                guard changes.count == 1 else { return false }
                switch changes[0] {
                case .name, .notes, .clearNotes, .folder, .favorite, .password:
                    return true
                default:
                    return false
                }
            }()
            if supportsConditionalRoute {
                finish(operation)
                let updated = try await saveItemEdit(ticket, change: changes[0], passwordProof: passwordProof)
                _ok = true
                return updated
            }
            // Apply multi-field or extended-field edits via standard PUT so no changes are ever dropped.
        }
        let includesPassword = changes.contains {
            switch $0 {
            case .password, .clearPassword: true
            default: false
            }
        }
        let requiresPasswordChangeProof = includesPassword && edit.base.isConditional
        if requiresPasswordChangeProof && !edit.allowsPasswordChange { throw PilotError.editUnsupported }
        try await verifyEditProof(edit, password: passwordProof, passwordChange: requiresPasswordChangeProof,
                                  snapshot: stored.snapshot, operation: operation)
        let transport = try makeTransport(for: stored.snapshot)
        var updatedRecord = try edit.base.record()
        for change in changes {
            switch change {
            case .username(let value):
                var login = (updatedRecord["login"] as? [String: Any]) ?? [:]
                if value.isEmpty {
                    login["username"] = NSNull()
                } else {
                    login["username"] = try NativeSDK.encryptItemString(value, field: "username", snapshot: edit.base, key: current.key)
                }
                updatedRecord["login"] = login
            case .password(let value):
                var login = (updatedRecord["login"] as? [String: Any]) ?? [:]
                if let previous = login["password"] as? String, previous.hasPrefix("2.") {
                    var history = (updatedRecord["passwordHistory"] as? [[String: Any]]) ?? []
                    history.insert([
                        "password": previous,
                        "lastUsedDate": ISO8601DateFormatter().string(from: .now),
                    ], at: 0)
                    updatedRecord["passwordHistory"] = Array(history.prefix(5))
                }
                login["password"] = try NativeSDK.encryptItemString(value, field: "password", snapshot: edit.base, key: current.key)
                updatedRecord["login"] = login
            case .clearPassword:
                var login = (updatedRecord["login"] as? [String: Any]) ?? [:]
                if let previous = login["password"] as? String, previous.hasPrefix("2.") {
                    var history = (updatedRecord["passwordHistory"] as? [[String: Any]]) ?? []
                    history.insert([
                        "password": previous,
                        "lastUsedDate": ISO8601DateFormatter().string(from: .now),
                    ], at: 0)
                    updatedRecord["passwordHistory"] = Array(history.prefix(5))
                }
                login["password"] = NSNull()
                updatedRecord["login"] = login
            case .uris(let list):
                var login = (updatedRecord["login"] as? [String: Any]) ?? [:]
                var encoded = [[String: Any]]()
                for entry in list {
                    let trimmed = entry.uri.trimmingCharacters(in: .whitespacesAndNewlines)
                    guard !trimmed.isEmpty else { continue }
                    let encrypted = try NativeSDK.encryptItemString(trimmed, field: "website", snapshot: edit.base, key: current.key)
                    let matchValue: Any = entry.match.map { $0 as Any } ?? NSNull()
                    encoded.append(["uri": encrypted, "match": matchValue])
                }
                login["uris"] = encoded
                updatedRecord["login"] = login
            case .reprompt(let flag):
                updatedRecord["reprompt"] = flag ? 1 : 0
            case .cardField(let key, let value):
                var card = (updatedRecord["card"] as? [String: Any]) ?? [:]
                if value.isEmpty {
                    card[key] = NSNull()
                } else {
                    card[key] = try NativeSDK.encryptItemString(value, field: "card.\(key)", snapshot: edit.base, key: current.key)
                }
                updatedRecord["card"] = card
            case .identityField(let key, let value):
                var identity = (updatedRecord["identity"] as? [String: Any]) ?? [:]
                if value.isEmpty {
                    identity[key] = NSNull()
                } else {
                    identity[key] = try NativeSDK.encryptItemString(value, field: "identity.\(key)", snapshot: edit.base, key: current.key)
                }
                updatedRecord["identity"] = identity
            case .sshField(let key, let value):
                var sshKey = (updatedRecord["sshKey"] as? [String: Any]) ?? [:]
                if value.isEmpty {
                    sshKey[key] = NSNull()
                } else {
                    sshKey[key] = try NativeSDK.encryptItemString(value, field: "notes", snapshot: edit.base, key: current.key)
                }
                updatedRecord["sshKey"] = sshKey
            case .customFields(let fields):
                var encoded = [[String: Any]]()
                for field in fields {
                    let encName = try NativeSDK.encryptItemString(field.name, field: "customName", snapshot: edit.base, key: current.key)
                    if field.type == 3 {
                        let linked = field.linkedId ?? 100
                        encoded.append(["name": encName, "value": NSNull(), "type": 3, "linkedId": linked])
                    } else if field.value.isEmpty {
                        encoded.append(["name": encName, "value": NSNull(), "type": field.type])
                    } else {
                        let encValue = try NativeSDK.encryptItemString(field.value, field: "customValue", snapshot: edit.base, key: current.key)
                        encoded.append(["name": encName, "value": encValue, "type": field.type])
                    }
                }
                updatedRecord["fields"] = encoded
            default:
                let encrypted = try NativeSDK.encryptEdit(change, snapshot: edit.base, key: current.key)
                updatedRecord = encrypted.applying(to: updatedRecord)
            }
        }
        Self.prepareStandardCipherPayload(&updatedRecord,
                                          encryptedFor: stored.snapshot.account.id,
                                          encryptedByKeyID: edit.base.keyID)
        let body = try JSONSerialization.data(withJSONObject: updatedRecord, options: .sortedKeys)
        let (_, status) = try await transport.send(.putStandardCipher(edit.item, body), token: token, allowItemEdit: true)
        if status == 200, pendingItemEdit?.ticket == ticket {
            pendingItemEdit = nil
        }
        try checked(operation)
        if let error = Self.standardCipherPutError(forStatus: status) {
            Self.logger.warning("putStandardCipher failed op=saveItemEdits status=\(status, privacy: .public)")
            throw error
        }
        finish(operation)
        do {
            let synced = try await sync()
            _ok = true
            return synced
        } catch {
            try checked(operation)
            throw PilotError.editSavedNeedsSync
        }
        #else
        throw PilotError.editUnsupported
        #endif
    }

    public func refreshPendingItemEdit(_ ticket: UUID) async throws {
        #if CLAVIGER_WRITE_BUILD
        guard let edit = pendingItemEdit, edit.ticket == ticket, let stored,
              let current = opened, let token = current.access else { return }
        let transport = try makeTransport(for: stored.snapshot)
        let expectedKeyID = try SyncMetadata.validated(stored.snapshot.payload).userDecryption?.userKeyId
        let freshBase: ConditionalItemSnapshot
        do {
            freshBase = try await readItemEdit(edit.item, using: transport, token: token)
        } catch PilotError.editUnsupported {
            freshBase = try await readStandardCipher(edit.item, using: transport, token: token, keyID: expectedKeyID)
        }
        guard pendingItemEdit?.ticket == ticket else { return }
        pendingItemEdit = .init(ticket: edit.ticket, item: edit.item, base: freshBase,
                                allowsPasswordChange: edit.allowsPasswordChange, proofExpires: edit.proofExpires)
        #endif
    }

    public func cancelItemEdit(_ ticket: UUID) {
        if pendingItemEdit?.ticket == ticket { pendingItemEdit = nil }
    }

    public func changeItemLifecycle(_ id: UUID, action: ItemLifecycleAction,
                                    password: String) async throws -> VaultPresentation {
        #if CLAVIGER_WRITE_BUILD
        let _t = Self.logEnter("changeItemLifecycle")
        var _ok = false
        defer { Self.logExit("changeItemLifecycle", since: _t, ok: _ok) }
        guard !password.isEmpty else { throw PilotError.wrongPassword }
        guard let opened, !opened.stale, opened.access != nil else { throw PilotError.editUnsupported }
        let version = revision
        if opened.expires <= .now.addingTimeInterval(30) {
            _ = try await sync()
            try checked(version)
        }
        let operation = try begin()
        defer { finish(operation) }
        guard let active = self.opened, let stored, let token = active.access else { throw PilotError.locked }
        let expected: ItemLifecycleState
        if active.vault.items.contains(where: { $0.id == id && $0.organizationId == nil }) { expected = .active }
        else if let item = active.vault.inactive?.first(where: { $0.id == id }) { expected = item.state }
        else { throw PilotError.editUnsupported }
        guard action.applies(to: expected) else { throw PilotError.editConflict }
        let transport = try makeTransport(for: stored.snapshot)
        let keyID = try SyncMetadata.validated(stored.snapshot.payload).userDecryption?.userKeyId
        func read() async throws -> ItemLifecycleReceipt {
            let (body, status) = try await transport.send(.getLifecycle(id), token: token, allowItemEdit: true)
            switch status {
            case 200: return try ItemLifecycleReceipt.read(body, item: id, keyID: keyID)
            case 401: throw PilotError.reauthenticate
            case 404, 405, 501: throw PilotError.editUnsupported
            default: throw PilotError.network
            }
        }
        let baseline: ItemLifecycleReceipt?
        do {
            baseline = try await read()
        } catch PilotError.editUnsupported {
            baseline = nil
        }
        try checked(operation)
        let snapshot = stored.snapshot
        _ = try await verifyMasterPassword(password, snapshot: snapshot)
        try checked(operation)
        guard let baseline else {
            let (_, status) = try await transport.send(.standardLifecycle(id, action), token: token, allowItemEdit: true)
            try checked(operation)
            switch status {
            case 200, 204: break
            case 401: throw PilotError.reauthenticate
            case 409, 412:
                if revision == operation {
                    finish(operation)
                    _ = try? await sync()
                }
                throw PilotError.editConflict
            case 404, 405, 501: throw PilotError.editUnsupported
            default: throw PilotError.network
            }
            finish(operation)
            do {
                let synced = try await sync()
                _ok = true
                return synced
            }
            catch {
                try checked(operation)
                throw PilotError.editSavedNeedsSync
            }
        }
        guard baseline.state == expected else { throw PilotError.editConflict }
        let request = ItemLifecycleRequest(revision: baseline.revision, userKeyId: keyID, action: action,
                                           operation: UUID().uuidString.lowercased())
        func send(_ mutation: ItemLifecycleRequest) async -> (Data, Int)? {
            try? await transport.send(.patchLifecycle(id, mutation), token: token, allowItemEdit: true)
        }
        var response = await send(request)
        try checked(operation)
        if response?.1 == 422 {
            // cas5 rejects the unknown operation field before evaluating the mutation.
            let legacy = ItemLifecycleRequest(revision: request.revision, userKeyId: request.userKeyId,
                                              action: request.action, operation: nil)
            response = await send(legacy)
            try checked(operation)
        } else if response == nil {
            response = await send(request)
            try checked(operation)
        }
        switch response?.1 {
        case 409: throw PilotError.editConflict
        case 401: throw PilotError.reauthenticate
        case 404, 405, 501: throw PilotError.editUnsupported
        default: break
        }
        func confirms(_ receipt: ItemLifecycleReceipt?) -> Bool {
            guard let receipt else { return false }
            return receipt.revision != baseline.revision && action.confirms(receipt.state)
        }
        let receipt = response.flatMap { body, status in
            status == 200 ? try? ItemLifecycleReceipt.read(body, item: id, keyID: keyID) : nil
        }
        if !confirms(receipt) {
            let recovered = try? await read()
            try checked(operation)
            guard confirms(recovered) else { throw PilotError.editUncertain }
        }
        finish(operation)
        do {
            let synced = try await sync()
            _ok = true
            return synced
        }
        catch {
            try checked(operation)
            throw PilotError.editSavedNeedsSync
        }
        #else
        throw PilotError.editUnsupported
        #endif
    }

    public func permanentDelete(_ id: UUID) async throws -> VaultPresentation {
        try await emptyTrash([id])
    }

    public func emptyTrash(_ ids: [UUID]) async throws -> VaultPresentation {
        #if CLAVIGER_WRITE_BUILD
        guard !ids.isEmpty else { return try presentation() }
        guard let opened, !opened.stale, opened.access != nil, let stored else { throw PilotError.editUnsupported }
        guard stored.snapshot.account.isLocal else {
            // Remote Vaultwarden DELETE /api/ciphers/<id> executes unconditionally without checking
            // deleted_at IS NOT NULL; fail closed until atomic conditional deletion is available.
            throw PilotError.editUnsupported
        }
        let version = revision
        if opened.expires <= .now.addingTimeInterval(30) {
            _ = try await sync()
            try checked(version)
        }
        let operation = try begin()
        var deletedAny = false
        defer { finish(operation) }
        guard let active = self.opened, let currentStored = self.stored, currentStored.snapshot.account.isLocal,
              let token = active.access else { throw PilotError.editUnsupported }
        let trashedIDs = Set((active.vault.inactive ?? []).filter { $0.state == .trash }.map(\.id))
        guard ids.allSatisfy({ trashedIDs.contains($0) }) else {
            throw PilotError.editConflict
        }
        let transport = try makeTransport(for: currentStored.snapshot)
        for id in ids {
            let status: Int
            do {
                (_, status) = try await transport.send(.deleteStandardCipher(id), token: token, allowItemEdit: true)
            } catch {
                if deletedAny && revision == operation {
                    finish(operation)
                    _ = try? await sync()
                }
                throw error
            }
            try checked(operation)
            switch status {
            case 200, 204, 404:
                deletedAny = true
            case 401:
                throw PilotError.reauthenticate
            case 409, 412:
                if revision == operation {
                    finish(operation)
                    _ = try? await sync()
                }
                throw PilotError.editConflict
            default:
                if deletedAny && revision == operation {
                    finish(operation)
                    _ = try? await sync()
                }
                throw PilotError.network
            }
        }
        finish(operation)
        let refreshed = try await sync()
        let surviving = Self.rawCipherIDs(in: self.stored?.snapshot.payload)
            .union(refreshed.items.map(\.id))
            .union(refreshed.inactive.map(\.id))
        guard !ids.contains(where: { surviving.contains($0) }) else {
            throw PilotError.editConflict
        }
        return refreshed
        #else
        throw PilotError.editUnsupported
        #endif
    }

    static func rawCipherIDs(in payload: Data?) -> Set<UUID> {
        guard let payload,
              let root = try? JSONSerialization.jsonObject(with: payload) as? [String: Any] else {
            return []
        }
        let rawCiphers = (root["ciphers"] as? [[String: Any]]) ?? (root["Ciphers"] as? [[String: Any]]) ?? []
        var ids = Set<UUID>()
        for raw in rawCiphers {
            if let idString = (raw["id"] as? String) ?? (raw["Id"] as? String),
               let id = UUID(uuidString: idString) {
                ids.insert(id)
            }
        }
        return ids
    }

    public func createFolder(name: String) async throws -> VaultPresentation {
        #if CLAVIGER_WRITE_BUILD
        let trimmed = name.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty else { throw PilotError.invalidInput }
        guard let opened, !opened.stale, opened.access != nil else { throw PilotError.editUnsupported }
        let version = revision
        if opened.expires <= .now.addingTimeInterval(30) {
            _ = try await sync()
            try checked(version)
        }
        let operation = try begin()
        defer { finish(operation) }
        guard let active = self.opened, let stored, let token = active.access else { throw PilotError.locked }
        let encryptedName = try NativeSDK.encryptItem(name: trimmed, notes: "", details: nil, operation: UUID(), key: active.key).name
        let transport = try makeTransport(for: stored.snapshot)
        let (_, status) = try await transport.send(.createFolder(encryptedName), token: token, allowItemEdit: true)
        try checked(operation)
        switch status {
        case 200, 201: break
        case 401: throw PilotError.reauthenticate
        default: throw PilotError.network
        }
        finish(operation)
        return try await sync()
        #else
        throw PilotError.editUnsupported
        #endif
    }

    public func renameFolder(_ id: UUID, name: String) async throws -> VaultPresentation {
        #if CLAVIGER_WRITE_BUILD
        let trimmed = name.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty else { throw PilotError.invalidInput }
        guard let opened, !opened.stale, opened.access != nil else { throw PilotError.editUnsupported }
        let version = revision
        if opened.expires <= .now.addingTimeInterval(30) {
            _ = try await sync()
            try checked(version)
        }
        let operation = try begin()
        defer { finish(operation) }
        guard let active = self.opened, let stored, let token = active.access else { throw PilotError.locked }
        let encryptedName = try NativeSDK.encryptItem(name: trimmed, notes: "", details: nil, operation: UUID(), key: active.key).name
        let transport = try makeTransport(for: stored.snapshot)
        let (_, status) = try await transport.send(.renameFolder(id, encryptedName), token: token, allowItemEdit: true)
        try checked(operation)
        switch status {
        case 200, 204: break
        case 401: throw PilotError.reauthenticate
        default: throw PilotError.network
        }
        finish(operation)
        return try await sync()
        #else
        throw PilotError.editUnsupported
        #endif
    }

    public func deleteFolder(_ id: UUID) async throws -> VaultPresentation {
        #if CLAVIGER_WRITE_BUILD
        guard let opened, !opened.stale, opened.access != nil else { throw PilotError.editUnsupported }
        let version = revision
        if opened.expires <= .now.addingTimeInterval(30) {
            _ = try await sync()
            try checked(version)
        }
        let operation = try begin()
        defer { finish(operation) }
        guard let active = self.opened, let stored, let token = active.access else { throw PilotError.locked }
        let transport = try makeTransport(for: stored.snapshot)
        let (_, status) = try await transport.send(.deleteFolder(id), token: token, allowItemEdit: true)
        try checked(operation)
        switch status {
        case 200, 204, 404: break
        case 401: throw PilotError.reauthenticate
        default: throw PilotError.network
        }
        finish(operation)
        return try await sync()
        #else
        throw PilotError.editUnsupported
        #endif
    }

    public func bulkMoveFolder(
        _ ids: [UUID],
        to folderID: UUID?,
        passwordProof: String? = nil
    ) async throws -> BulkMoveOutcome {
        #if CLAVIGER_WRITE_BUILD
        let _t = Self.logEnter("bulkMoveFolder")
        var _ok = false
        defer { Self.logExit("bulkMoveFolder", since: _t, ok: _ok) }
        guard !ids.isEmpty else {
            let empty = BulkMoveResult(ok: true, movedCount: 0, skippedCount: 0, failedCount: 0,
                                       movedIDs: [], skippedIDs: [], failed: [])
            _ok = true
            return BulkMoveOutcome(result: empty, presentation: try presentation())
        }
        await waitForSyncIfNeeded()
        guard let opened, !opened.stale, opened.access != nil else { throw PilotError.editUnsupported }
        let version = revision
        if opened.expires <= .now.addingTimeInterval(30) {
            _ = try await sync()
            try checked(version)
        }
        let operation = try begin()
        defer { finish(operation) }
        guard let active = self.opened, !active.stale, let stored, let token = active.access else {
            throw PilotError.editUnsupported
        }

        let allowReprompt: Bool
        if let passwordProof, !passwordProof.isEmpty {
            _ = try await verifyMasterPassword(passwordProof, snapshot: stored.snapshot)
            try checked(operation)
            allowReprompt = true
        } else {
            allowReprompt = false
        }

        if stored.snapshot.account.isLocal, testTransportOverride == nil {
            guard let localTransport else { throw PilotError.localVaultOffline }
            let result = try await localTransport.bulkMoveFolder(
                ids: ids,
                folderID: folderID,
                allowReprompt: allowReprompt
            )
            try checked(operation)
            finish(operation)
            do {
                // Always refresh local vault presentation even on 0-move no-ops so concurrent disk edits surface.
                let refreshed = try await sync()
                _ok = true
                return BulkMoveOutcome(result: result, presentation: refreshed)
            } catch PilotError.reauthenticate {
                throw PilotError.reauthenticate
            } catch PilotError.unsupportedPolicy {
                throw PilotError.unsupportedPolicy
            } catch {
                try checked(operation)
                _ok = true
                return BulkMoveOutcome(result: result, presentation: try presentation(), needsSync: true)
            }
        }

        // Remote Vaultwarden (or injected test transport): bounded per-item revision-safe runner.
        let targetFolderString = folderID?.uuidString.lowercased()
        if let targetFolderString {
            let folderExists = active.vault.folders.contains { $0.id.lowercased() == targetFolderString }
            guard folderExists else { throw PilotError.invalidInput }
        }
        let transport = try makeTransport(for: stored.snapshot)
        let expectedKeyID = try SyncMetadata.validated(stored.snapshot.payload).userDecryption?.userKeyId
        var byID = [UUID: DecryptedVault.Item](minimumCapacity: active.vault.items.count)
        for item in active.vault.items {
            byID[item.id] = item
        }

        var seen = Set<UUID>()
        var movedIDs: [String] = []
        var skippedIDs: [String] = []
        var failed: [BulkMoveFailure] = []
        var sawFreshRemoteDivergence = false

        for id in ids {
            try Task.checkCancellation()
            try checked(operation)
            guard seen.insert(id).inserted else { continue }
            let key = id.uuidString.lowercased()
            guard let item = byID[id] else {
                skippedIDs.append(key)
                continue
            }
            let hasOrg = item.organizationId.map { !$0.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty } ?? false
            let hasCol = !(item.collectionIds ?? []).isEmpty
            if hasOrg || hasCol {
                skippedIDs.append(key)
                continue
            }
            let currentFolder = item.folderId?.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
            let normalizedCurrent = (currentFolder?.isEmpty == false) ? currentFolder : nil
            if normalizedCurrent == targetFolderString {
                skippedIDs.append(key)
                continue
            }
            if item.reprompt && !allowReprompt {
                failed.append(BulkMoveFailure(id: key, code: "reprompt_required"))
                continue
            }

            let base: ConditionalItemSnapshot
            do {
                base = try await readEditSnapshotWithFallback(id, using: transport, token: token, keyID: expectedKeyID)
            } catch PilotError.reauthenticate {
                throw PilotError.reauthenticate
            } catch PilotError.unsupportedPolicy {
                throw PilotError.unsupportedPolicy
            } catch PilotError.editUnsupported {
                failed.append(BulkMoveFailure(id: key, code: "edit_unsupported"))
                continue
            } catch PilotError.editConflict {
                sawFreshRemoteDivergence = true
                failed.append(BulkMoveFailure(id: key, code: "revision_conflict"))
                continue
            } catch let err as PilotError {
                failed.append(BulkMoveFailure(id: key, code: err.rawValue))
                continue
            } catch {
                failed.append(BulkMoveFailure(id: key, code: "network"))
                continue
            }
            try checked(operation)
            guard base.keyID == expectedKeyID else {
                throw PilotError.reauthenticate
            }

            // Revalidate ownership, lifecycle, edit permission, target folder, and reprompt against the FRESH snapshot.
            if let freshRecord = try? base.record() {
                func nonEmptyString(_ raw: Any?) -> Bool {
                    guard let s = raw as? String else { return false }
                    return !s.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty
                }
                let freshOrg = nonEmptyString(freshRecord["organizationId"] ?? freshRecord["OrganizationId"])
                let freshCols = ((freshRecord["collectionIds"] ?? freshRecord["CollectionIds"]) as? [Any])?.isEmpty == false
                let freshArchived = nonEmptyString(freshRecord["archivedDate"] ?? freshRecord["ArchivedDate"])
                let freshDeleted = nonEmptyString(freshRecord["deletedDate"] ?? freshRecord["DeletedDate"])
                if freshOrg || freshCols || freshArchived || freshDeleted {
                    sawFreshRemoteDivergence = true
                    skippedIDs.append(key)
                    continue
                }
                if let editFlag = (freshRecord["edit"] ?? freshRecord["Edit"]) as? Bool, !editFlag {
                    sawFreshRemoteDivergence = true
                    failed.append(BulkMoveFailure(id: key, code: "edit_unsupported"))
                    continue
                }
                let freshFolderRaw = (freshRecord["folderId"] ?? freshRecord["FolderId"]) as? String
                let freshFolderNorm = freshFolderRaw.map { $0.trimmingCharacters(in: .whitespacesAndNewlines).lowercased() }
                if (freshFolderNorm?.isEmpty == false ? freshFolderNorm : nil) == targetFolderString {
                    sawFreshRemoteDivergence = true
                    skippedIDs.append(key)
                    continue
                }
                let freshReprompt: Bool
                if let b = (freshRecord["reprompt"] ?? freshRecord["Reprompt"]) as? Bool {
                    freshReprompt = b
                } else if let n = (freshRecord["reprompt"] ?? freshRecord["Reprompt"]) as? NSNumber {
                    freshReprompt = n.intValue != 0
                } else {
                    freshReprompt = false
                }
                if freshReprompt && !allowReprompt {
                    sawFreshRemoteDivergence = true
                    failed.append(BulkMoveFailure(id: key, code: "reprompt_required"))
                    continue
                }
            }

            let encrypted: ConditionalItemEditChange
            do {
                encrypted = try NativeSDK.encryptEdit(.folder(folderID), snapshot: base, key: active.key)
            } catch {
                failed.append(BulkMoveFailure(id: key, code: "encrypt_failed"))
                continue
            }

            if base.isConditional {
                let request = ConditionalItemEditRequest(
                    revision: base.revision,
                    encryptedByKeyId: base.keyID,
                    change: encrypted,
                    operation: nil
                )
                let response = try? await transport.send(.patchItemEdit(id, request), token: token, allowItemEdit: true)
                try checked(operation)
                switch response?.1 {
                case 401:
                    throw PilotError.reauthenticate
                case 409, 428:
                    sawFreshRemoteDivergence = true
                    failed.append(BulkMoveFailure(id: key, code: "revision_conflict"))
                    continue
                case 404, 405, 501:
                    failed.append(BulkMoveFailure(id: key, code: "edit_unsupported"))
                    continue
                case 400, 422:
                    failed.append(BulkMoveFailure(id: key, code: "create_rejected"))
                    continue
                default:
                    break
                }
                func confirms(_ snapshot: ConditionalItemSnapshot) -> Bool {
                    guard snapshot.revision != base.revision, snapshot.keyID == base.keyID,
                          let cipher = try? snapshot.record() else { return false }
                    return encrypted.matches(cipher)
                }
                let receipt = response.flatMap { data, status in
                    status == 200 ? try? ConditionalItemSnapshot(data, for: id) : nil
                }
                if receipt.map(confirms) != true {
                    let resolved: ConditionalItemSnapshot?
                    do {
                        resolved = try await readItemEdit(id, using: transport, token: token)
                    } catch PilotError.reauthenticate {
                        throw PilotError.reauthenticate
                    } catch PilotError.unsupportedPolicy {
                        throw PilotError.unsupportedPolicy
                    } catch {
                        resolved = nil
                    }
                    try checked(operation)
                    guard resolved.map(confirms) == true else {
                        sawFreshRemoteDivergence = true
                        failed.append(BulkMoveFailure(id: key, code: "edit_uncertain"))
                        continue
                    }
                }
                movedIDs.append(key)
            } else {
                var updatedRecord: [String: Any]
                do {
                    updatedRecord = encrypted.applying(to: try base.record())
                    let revStr = (updatedRecord["revisionDate"] as? String)?
                        .trimmingCharacters(in: .whitespacesAndNewlines) ?? ""
                    guard !revStr.isEmpty else {
                        failed.append(BulkMoveFailure(id: key, code: "missing_revision"))
                        continue
                    }
                    Self.prepareStandardCipherPayload(&updatedRecord,
                                                      encryptedFor: stored.snapshot.account.id,
                                                      encryptedByKeyID: base.keyID)
                } catch {
                    failed.append(BulkMoveFailure(id: key, code: "invalid_item"))
                    continue
                }
                let body: Data
                do {
                    body = try JSONSerialization.data(withJSONObject: updatedRecord, options: .sortedKeys)
                } catch {
                    failed.append(BulkMoveFailure(id: key, code: "invalid_item"))
                    continue
                }
                func confirmsStandardCipher(_ record: [String: Any]) -> Bool {
                    guard let recID = (record["id"] ?? record["Id"]) as? String,
                          recID.caseInsensitiveCompare(key) == .orderedSame else {
                        return false
                    }
                    let rawField = record["folderId"] ?? record["FolderId"]
                    if let targetFolderString {
                        guard let str = rawField as? String else { return false }
                        return str.trimmingCharacters(in: .whitespacesAndNewlines).lowercased() == targetFolderString
                    }
                    if rawField == nil || rawField is NSNull {
                        return true
                    }
                    if let str = rawField as? String {
                        return str.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty
                    }
                    return false
                }
                let putOutcome: (Data, Int)
                do {
                    putOutcome = try await transport.send(.putStandardCipher(id, body), token: token, allowItemEdit: true)
                } catch PilotError.reauthenticate {
                    throw PilotError.reauthenticate
                } catch PilotError.unsupportedPolicy {
                    throw PilotError.unsupportedPolicy
                } catch {
                    try checked(operation)
                    // Reconcile uncertain standard PUT via GET without retrying the mutation.
                    let reconciled: ConditionalItemSnapshot?
                    do {
                        reconciled = try await readStandardCipher(id, using: transport, token: token, keyID: expectedKeyID)
                    } catch PilotError.reauthenticate {
                        throw PilotError.reauthenticate
                    } catch PilotError.unsupportedPolicy {
                        throw PilotError.unsupportedPolicy
                    } catch {
                        reconciled = nil
                    }
                    try checked(operation)
                    if let rec = try? reconciled?.record(), confirmsStandardCipher(rec) {
                        movedIDs.append(key)
                    } else {
                        sawFreshRemoteDivergence = true
                        failed.append(BulkMoveFailure(id: key, code: "edit_uncertain"))
                    }
                    continue
                }
                try checked(operation)
                let (respData, status) = putOutcome
                if let error = Self.standardCipherPutError(forStatus: status) {
                    if error == .reauthenticate {
                        throw PilotError.reauthenticate
                    }
                    if error == .unsupportedPolicy {
                        throw PilotError.unsupportedPolicy
                    }
                    let code: String
                    switch error {
                    case .editConflict:
                        sawFreshRemoteDivergence = true
                        code = "revision_conflict"
                    case .createRejected:
                        code = "create_rejected"
                    default:
                        code = error.rawValue
                    }
                    failed.append(BulkMoveFailure(id: key, code: code))
                    continue
                }
                if let saved = (try? JSONSerialization.jsonObject(with: respData)) as? [String: Any],
                   confirmsStandardCipher(saved) {
                    movedIDs.append(key)
                } else {
                    sawFreshRemoteDivergence = true
                    failed.append(BulkMoveFailure(id: key, code: "edit_uncertain"))
                }
            }
        }

        let result = BulkMoveResult(
            ok: failed.isEmpty,
            movedCount: movedIDs.count,
            skippedCount: skippedIDs.count,
            failedCount: failed.count,
            movedIDs: movedIDs,
            skippedIDs: skippedIDs,
            failed: failed
        )
        finish(operation)
        if result.movedCount > 0 || sawFreshRemoteDivergence {
            do {
                let synced = try await sync()
                _ok = true
                return BulkMoveOutcome(result: result, presentation: synced)
            } catch PilotError.reauthenticate {
                throw PilotError.reauthenticate
            } catch PilotError.unsupportedPolicy {
                throw PilotError.unsupportedPolicy
            } catch {
                try checked(operation)
                _ok = true
                return BulkMoveOutcome(result: result, presentation: try presentation(), needsSync: true)
            }
        }
        _ok = true
        return BulkMoveOutcome(result: result, presentation: try presentation())
        #else
        throw PilotError.editUnsupported
        #endif
    }

    static func prepareStandardCipherPayload(
        _ record: inout [String: Any],
        encryptedFor accountID: UUID? = nil,
        encryptedByKeyID keyID: String? = nil
    ) {
        if let revisionDate = record["revisionDate"] as? String, !revisionDate.isEmpty {
            record["lastKnownRevisionDate"] = revisionDate
        }
        if let accountID {
            record["encryptedFor"] = accountID.uuidString.lowercased()
        }
        if let keyID, !keyID.isEmpty {
            record["encryptedByKeyId"] = keyID
        }
        for readOnlyKey in ["object", "attachments", "revisionDate", "creationDate", "deletedDate", "archivedDate",
                            "edit", "viewPassword", "organizationUseTotp", "data", "permissions"] {
            record.removeValue(forKey: readOnlyKey)
        }
    }

    static func standardCipherPutError(forStatus status: Int) -> PilotError? {
        switch status {
        case 200: nil
        case 401: .reauthenticate
        case 409, 428: .editConflict
        case 400, 422: .createRejected
        default: .network
        }
    }

    func readEditSnapshotWithFallback(
        _ id: UUID,
        using transport: any VaultTransport,
        token: String,
        keyID: String?
    ) async throws -> ConditionalItemSnapshot {
        do {
            return try await readItemEdit(id, using: transport, token: token)
        } catch PilotError.editUnsupported, PilotError.invalidSnapshot {
            return try await readStandardCipher(id, using: transport, token: token, keyID: keyID)
        }
    }

    private func readItemEdit(_ id: UUID, using transport: any VaultTransport, token: String) async throws -> ConditionalItemSnapshot {
        let (payload, status) = try await transport.send(.getItemEdit(id), token: token, allowItemEdit: true)
        switch status {
        case 200: return try ConditionalItemSnapshot(payload, for: id)
        case 401: throw PilotError.reauthenticate
        case 400, 403, 404, 405, 422, 501: throw PilotError.editUnsupported
        default: throw PilotError.network
        }
    }

    private func readStandardCipher(_ id: UUID, using transport: any VaultTransport, token: String,
                                    keyID: String?) async throws -> ConditionalItemSnapshot {
        let (payload, status) = try await transport.send(.getStandardCipher(id), token: token, allowItemEdit: true)
        switch status {
        case 200: return try ConditionalItemSnapshot(standardCipher: payload, for: id, keyID: keyID)
        case 401: throw PilotError.reauthenticate
        case 404, 405, 501: throw PilotError.editUnsupported
        default: throw PilotError.network
        }
    }

    public func acknowledgeCreate(closeUnconfirmed: Bool = false) throws -> VaultPresentation {
        #if CLAVIGER_WRITE_BUILD
        guard opened != nil, !busy, let stored else { throw PilotError.locked }
        if stored.snapshot.account.isLocal {
            if let pending = pendingLocalCreatedItem, pending.accountID == stored.snapshot.account.id {
                let isConfirmedInVault = opened?.vault.items.contains(where: { $0.id == pending.itemID }) == true
                if closeUnconfirmed {
                    guard !isConfirmedInVault else {
                        throw PilotError.unavailable
                    }
                    retiredLocalCreatedDrafts[pending.accountID, default: []].insert(pending.draftTag)
                    pendingLocalCreatedItem = nil
                } else {
                    guard isConfirmedInVault else {
                        throw PilotError.unavailable
                    }
                    pendingLocalCreatedItem = nil
                }
            }
            return try presentation()
        }
        let journal = CreateJournal(directory: storage.directory, account: stored.snapshot.account)
        if closeUnconfirmed {
            try journal.retire()
        } else {
            guard try journal.entry()?.saved != nil else { throw PilotError.unavailable }
            try journal.clear()
        }
        return try presentation()
        #else
        throw PilotError.unavailable
        #endif
    }

    public func resetCreateHistory() throws -> VaultPresentation {
        #if CLAVIGER_WRITE_BUILD
        guard opened != nil, !busy, let stored, try presentation().itemCreation == .historyUnavailable else {
            throw PilotError.unavailable
        }
        try CreateJournal(directory: storage.directory, account: stored.snapshot.account).setAside()
        return try presentation()
        #else
        throw PilotError.unavailable
        #endif
    }

    private func sorted(_ vault: DecryptedVault) -> [ItemSummary] {
        var folderNames = [UUID: String]()
        for folder in vault.folders {
            let trimmed = folder.name.trimmingCharacters(in: .whitespacesAndNewlines)
            if let id = UUID(uuidString: folder.id), !trimmed.isEmpty {
                folderNames[id] = trimmed
            }
        }
        var collectionNames = [UUID: String]()
        for collection in vault.collections ?? [] {
            let trimmed = collection.name.trimmingCharacters(in: .whitespacesAndNewlines)
            if let id = UUID(uuidString: collection.id), !trimmed.isEmpty {
                collectionNames[id] = trimmed
            }
        }
        return vault.items
            .map { $0.summary(folderNames: folderNames, collectionNames: collectionNames) }
            .sorted {
                let ordering = $0.name.localizedStandardCompare($1.name)
                return ordering == .orderedSame ? $0.id.uuidString < $1.id.uuidString : ordering == .orderedAscending
            }
    }

    #if CLAVIGER_FIXTURE_BUILD
    public func measureFixturePerformance() throws -> (ready: Double, search: Double) {
        guard let stored, let opened,
              var payload = try JSONSerialization.jsonObject(with: stored.snapshot.payload) as? [String: Any],
              let ciphers = payload["ciphers"] as? [[String: Any]], !ciphers.isEmpty else {
            throw PilotError.invalidSnapshot
        }
        payload["ciphers"] = (0..<1_000).map { index in
            var copy = ciphers[index % ciphers.count]
            copy["id"] = UUID().uuidString
            return copy
        }
        let snapshot = Snapshot(account: stored.snapshot.account, settings: stored.snapshot.settings, wrappedKey: stored.snapshot.wrappedKey,
                                payload: try JSONSerialization.data(withJSONObject: payload))
        var ready = [Double]()
        var search = [Double]()
        for _ in 0..<20 {
            let start = DispatchTime.now().uptimeNanoseconds
            let items = try sorted(NativeSDK.decrypt(snapshot, key: opened.key))
            ready.append(Double(DispatchTime.now().uptimeNanoseconds - start) / 1_000_000)
            guard items.count == 1_000 else { throw PilotError.invalidSnapshot }
            for term in ["claviger", "card", "note", "identity", "tOtP", "not-present"] {
                let start = DispatchTime.now().uptimeNanoseconds
                _ = ItemSummary.matching(term, in: items)
                search.append(Double(DispatchTime.now().uptimeNanoseconds - start) / 1_000_000)
            }
        }
        return (ready.sorted()[18], search.sorted()[113])
    }
    #endif

    /// Synchronous off-actor in-memory lookup (zero actor hop, zero await).
    /// Returns nil when vault is locked or item is absent.
    public nonisolated func detailSync(for id: UUID) -> ItemDetail? {
        syncReadLock.withLock { state in
            guard state.isOpen else { return nil }
            return state.itemsByID[id]?.detail
        }
    }

    public func detail(for id: UUID) throws -> ItemDetail {
        try syncReadLock.withLock { state in
            guard state.isOpen else { throw PilotError.locked }
            guard let selected = state.itemsByID[id] else { throw PilotError.unavailable }
            return selected.detail
        }
    }

    public func healthReport(now: Date = Date()) throws -> VaultHealthReport {
        guard let opened else { throw PilotError.locked }
        let folderNames = Dictionary(opened.vault.folders.compactMap { folder -> (UUID, String)? in
            guard let id = UUID(uuidString: folder.id) else { return nil }
            return (id, folder.name)
        }, uniquingKeysWith: { first, _ in first })
        let collectionNames = Dictionary((opened.vault.collections ?? []).compactMap { col -> (UUID, String)? in
            guard let id = UUID(uuidString: col.id) else { return nil }
            return (id, col.name)
        }, uniquingKeysWith: { first, _ in first })
        return VaultHealthReport(
            items: opened.vault.items,
            folderNames: folderNames,
            collectionNames: collectionNames,
            now: now
        )
    }

    public func checkWatchtowerBreaches(
        fetchPrefix: @Sendable (String) async throws -> String = WatchtowerHIBP.defaultFetchPrefix
    ) async throws -> [WatchtowerBreachFinding] {
        guard let opened else { throw PilotError.locked }
        let items = opened.vault.items
        let folderNames = Dictionary(opened.vault.folders.compactMap { folder -> (UUID, String)? in
            guard let id = UUID(uuidString: folder.id) else { return nil }
            return (id, folder.name)
        }, uniquingKeysWith: { first, _ in first })
        let collectionNames = Dictionary(uniqueKeysWithValues: (opened.vault.collections ?? []).compactMap { col -> (UUID, String)? in
            guard let id = UUID(uuidString: col.id) else { return nil }
            return (id, col.name)
        })
        return try await WatchtowerHIBP.checkBreaches(
            items: items,
            folderNames: folderNames,
            collectionNames: collectionNames,
            fetchPrefix: fetchPrefix
        )
    }

    public struct SSHKeyCreateOutcome: Sendable {
        public let presentation: VaultPresentation?
        public let createdID: UUID?
        public let syncError: Error?
    }

    /// Creates a real Bitwarden/Vaultwarden `type: 5` (`sshKey`) cipher on stock Vaultwarden or local `.claviger` vaults.
    public func createSSHKeyItem(
        name: String,
        privateKey: String,
        publicKey: String,
        fingerprint: String,
        notes: String = "",
        customFields: [EditableCustomField] = [],
        folderID: UUID? = nil,
        favorite: Bool = false,
        reprompt: Bool = false
    ) async throws -> VaultPresentation {
        let outcome = try await createSSHKeyItemOutcome(
            name: name,
            privateKey: privateKey,
            publicKey: publicKey,
            fingerprint: fingerprint,
            notes: notes,
            customFields: customFields,
            folderID: folderID,
            favorite: favorite,
            reprompt: reprompt
        )
        if let syncError = outcome.syncError {
            throw syncError
        }
        if let presentation = outcome.presentation {
            return presentation
        }
        throw PilotError.network
    }

    public func createSSHKeyItemOutcome(
        name: String,
        privateKey: String,
        publicKey: String,
        fingerprint: String,
        notes: String = "",
        customFields: [EditableCustomField] = [],
        folderID: UUID? = nil,
        favorite: Bool = false,
        reprompt: Bool = false,
        passwordProof: String? = nil,
        requireProofIfProtected: Bool = false
    ) async throws -> SSHKeyCreateOutcome {
        let trimmedName = name.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmedName.isEmpty else { throw PilotError.invalidInput }
        let initialRevision = revision
        await waitForSyncIfNeeded()
        try checked(initialRevision)
        guard let initialStored = self.stored, let initialOpened = self.opened, initialOpened.access != nil else {
            throw PilotError.locked
        }
        if reprompt && requireProofIfProtected {
            guard let passwordProof, !passwordProof.isEmpty else { throw PilotError.wrongPassword }
            _ = try await verifyMasterPassword(passwordProof, snapshot: initialStored.snapshot)
            try checked(initialRevision)
        } else if let passwordProof, !passwordProof.isEmpty {
            _ = try await verifyMasterPassword(passwordProof, snapshot: initialStored.snapshot)
            try checked(initialRevision)
        }
        guard let storedAfterProof = self.stored, let currentAfterProof = opened, let activeToken = currentAfterProof.access else {
            throw PilotError.locked
        }
        let operation = try begin()
        defer { finish(operation) }

        func encryptString(_ plain: String) throws -> String {
            let opID = UUID()
            if plain.utf8.count <= 2048 {
                return try NativeSDK.encryptItem(name: plain, notes: "", details: nil, operation: opID, key: currentAfterProof.key).name
            } else {
                return try NativeSDK.encryptItem(name: "x", notes: plain, details: nil, operation: opID, key: currentAfterProof.key).notes
            }
        }

        var sshObj: [String: Any] = [:]
        if !privateKey.isEmpty { sshObj["privateKey"] = try encryptString(privateKey) }
        if !publicKey.isEmpty { sshObj["publicKey"] = try encryptString(publicKey) }
        if !fingerprint.isEmpty { sshObj["keyFingerprint"] = try encryptString(fingerprint) }

        var cipher: [String: Any] = [
            "type": 5,
            "name": try encryptString(trimmedName),
            "favorite": favorite,
            "reprompt": reprompt ? 1 : 0,
            "sshKey": sshObj,
        ]
        if !notes.isEmpty {
            cipher["notes"] = try encryptString(notes)
        }
        if let folderID {
            cipher["folderId"] = folderID.uuidString.lowercased()
        }
        if !customFields.isEmpty {
            var encodedFields = [[String: Any]]()
            for field in customFields {
                let encName = try encryptString(field.name.isEmpty ? "Field" : field.name)
                if field.type == 3 {
                    encodedFields.append(["name": encName, "value": NSNull(), "type": 3, "linkedId": field.linkedId ?? 100])
                } else if field.value.isEmpty {
                    encodedFields.append(["name": encName, "value": NSNull(), "type": field.type])
                } else {
                    encodedFields.append(["name": encName, "value": try encryptString(field.value), "type": field.type])
                }
            }
            cipher["fields"] = encodedFields
        }

        let keyID = try SyncMetadata.validated(storedAfterProof.snapshot.payload).userDecryption?.userKeyId
        Self.prepareStandardCipherPayload(&cipher, encryptedFor: storedAfterProof.snapshot.account.id, encryptedByKeyID: keyID)
        let body = try JSONSerialization.data(withJSONObject: cipher, options: .sortedKeys)
        let transport = try makeTransport(for: storedAfterProof.snapshot)
        let (responseData, status) = try await transport.send(.createStandardCipher(body), token: activeToken, allowItemCreate: true)
        try checked(operation)
        guard status == 200 || status == 201 else { throw PilotError.unavailable }
        struct CreateCipherResponse: Decodable {
            let id: UUID?
            let cipher: Nested?
            struct Nested: Decodable { let id: UUID? }
        }
        let createReply = try? wireDecoder().decode(CreateCipherResponse.self, from: responseData)
        let confirmedID = createReply?.id ?? createReply?.cipher?.id
        finish(operation)
        do {
            let refreshed = try await sync()
            if let confirmedID, !refreshed.items.contains(where: { $0.id == confirmedID }) {
                return SSHKeyCreateOutcome(presentation: refreshed, createdID: confirmedID, syncError: PilotError.editConflict)
            }
            return SSHKeyCreateOutcome(presentation: refreshed, createdID: confirmedID, syncError: nil)
        } catch {
            return SSHKeyCreateOutcome(presentation: nil, createdID: confirmedID, syncError: error)
        }
    }

    public func listCLIItems() -> Result<[BiometricCLIItemSummary], BiometricCLIError> {
        guard let opened else { return .failure(.locked) }
        let summaries = opened.vault.items.map { item -> BiometricCLIItemSummary in
            let s = item.summary
            return BiometricCLIItemSummary(
                id: item.id.uuidString.lowercased(),
                name: item.name,
                type: item.kind.rawValue,
                username: item.reprompt ? nil : s.subtitle,
                favorite: item.favorite,
                folderId: item.folderId,
                tags: s.tags
            )
        }
        return .success(summaries)
    }

    public func getCLIItem(query: String, field: String?) -> Result<BiometricCLIValue, BiometricCLIError> {
        guard let opened else { return .failure(.locked) }
        let trimmed = query.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty else { return .failure(.invalidRequest("Empty query")) }
        let matched: DecryptedVault.Item? = {
            if let uuid = UUID(uuidString: trimmed) {
                return opened.vault.items.first { $0.id == uuid }
            }
            if let exact = opened.vault.items.first(where: { $0.name == trimmed }) {
                return exact
            }
            return opened.vault.items.first { $0.name.caseInsensitiveCompare(trimmed) == .orderedSame }
        }()
        guard let item = matched else { return .failure(.notFound) }
        if item.reprompt { return .failure(.repromptRequired) }

        var fieldMap = [String: String]()
        for f in item.fields {
            if f.id.hasPrefix("uri-") {
                if fieldMap["uri"] == nil { fieldMap["uri"] = f.value }
            } else if f.id.hasPrefix("field-") || f.id.hasPrefix("custom-") {
                fieldMap[f.label] = f.value
            } else {
                fieldMap[f.id] = f.value
            }
        }
        if let totp = item.totp, !totp.isEmpty {
            fieldMap["totp"] = totp
        }

        if let field, !field.isEmpty {
            let needle = field.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
            if needle == "totp", let totp = item.totp, !totp.isEmpty,
               let code = try? NativeSDK.totp(seed: totp, at: Date()).code {
                return .success(.string(code))
            }
            if let direct = fieldMap[field] {
                return .success(.string(direct))
            }
            if let ci = fieldMap.first(where: { $0.key.lowercased() == needle })?.value {
                return .success(.string(ci))
            }
            if let byLabel = item.fields.first(where: { $0.label.lowercased() == needle })?.value {
                return .success(.string(byLabel))
            }
            return .failure(.notFound)
        }

        return .success(.item(BiometricCLIItemProjection(
            id: item.id.uuidString.lowercased(),
            name: item.name,
            kind: item.kind.rawValue,
            fields: fieldMap
        )))
    }

    public func totpForCLI(itemID: UUID) -> Result<BiometricCLITOTPResult, BiometricCLIError> {
        guard let opened else { return .failure(.locked) }
        guard let item = opened.vault.items.first(where: { $0.id == itemID }) else {
            return .failure(.notFound)
        }
        if item.reprompt { return .failure(.repromptRequired) }
        guard let seed = item.totp, !seed.isEmpty else { return .failure(.notFound) }
        guard let generated = try? NativeSDK.totp(seed: seed, at: Date()) else {
            return .failure(.notFound)
        }
        return .success(BiometricCLITOTPResult(code: generated.code, period: Int(generated.period)))
    }

    public func downloadAttachment(item id: UUID, attachment: String, passwordProof: String?) async throws -> Data {
        guard let active = opened else { throw PilotError.locked }
        guard !active.stale, active.access != nil else { throw PilotError.signInRequired }
        let version = revision
        let selected = try item(id)
        guard selected.organizationId == nil, let reference = selected.attachments?.first(where: { $0.id == attachment }) else {
            throw PilotError.unavailable
        }
        if selected.reprompt, passwordProof?.isEmpty != false { throw PilotError.wrongPassword }
        guard let snapshot = stored?.snapshot else { throw PilotError.locked }
        if selected.reprompt, let passwordProof {
            _ = try await verifyMasterPassword(passwordProof, snapshot: snapshot)
            try checked(version)
        }
        if active.expires <= .now.addingTimeInterval(30) {
            _ = try await sync()
            try checked(version)
        }
        let operation = try begin()
        defer { finish(operation) }
        guard let current = opened, let latest = stored?.snapshot, let token = current.access,
              latest.account == snapshot.account, latest.wrappedKey == snapshot.wrappedKey else {
            throw PilotError.reauthenticate
        }
        let refreshed = try item(id)
        guard refreshed.organizationId == nil, refreshed.reprompt == selected.reprompt else {
            throw PilotError.editConflict
        }
        let (record, metadata) = try latest.attachment(attachment, in: id)
        guard Int(record.size) == reference.encryptedSize else { throw PilotError.attachmentIntegrity }
        let transport = try makeTransport(for: latest)
        let location = try await transport.attachmentLocation(item: id, expected: record, token: token)
        try checked(operation)
        let contents = try await transport.attachmentBytes(location, size: reference.encryptedSize)
        try checked(operation)
        let key = current.key
        let plain = try await Task.detached(priority: .userInitiated) {
            try key.openAttachment(contents, metadata: metadata)
        }.value
        try checked(operation)
        return plain
    }

    public nonisolated func attachmentWriteState(item id: UUID) async -> AttachmentWriteState {
        #if CLAVIGER_WRITE_BUILD
        let check = syncReadLock.withLock { state -> (
            eligible: Bool,
            isStale: Bool,
            hasAccess: Bool,
            isLocal: Bool,
            account: Account?,
            generation: UInt64,
            pendingItemID: UUID?,
            ownerEligible: Bool,
            cached: Bool?,
            inFlight: Task<Bool, Never>?
        ) in
            guard state.isOpen, let account = state.account else {
                return (false, true, false, false, nil, state.syncGeneration, nil, false, nil, nil)
            }
            let eligible = (state.itemsByID[id]?.organizationId == nil) && (state.itemsByID[id] != nil)
            let cached = state.cachedAttachmentWriteSupport.flatMap {
                $0.generation == state.syncGeneration && $0.accountID == account.id ? $0.supported : nil
            }
            let inFlight = state.inFlightAttachmentProbe.flatMap {
                $0.generation == state.syncGeneration && $0.accountID == account.id ? $0.task : nil
            }
            return (eligible, state.isStale, state.hasAccess, account.isLocal, account, state.syncGeneration, state.pendingAttachmentItemID, state.pendingAttachmentOwnerEligible, cached, inFlight)
        }
        guard let account = check.account else { return .unavailable }
        let journal = AttachmentRecoveryJournal(directory: storageDirectory, account: account)
        if journal.retained {
            if let pendingOwner = check.pendingItemID, check.ownerEligible {
                if pendingOwner == id {
                    return (!check.isStale && check.hasAccess) ? .pending : .discardOnly
                }
                return .unavailable
            }
            return .discardOnly
        }
        guard check.hasAccess, !check.isStale, check.eligible else { return .unavailable }
        if check.isLocal { return .available }
        if let cached = check.cached {
            return cached ? .available : .unavailable
        }

        let probeTask: Task<Bool, Never>
        if let existing = check.inFlight {
            probeTask = existing
        } else {
            let ca = fixtureCA
            let lock = syncReadLock
            let gen = check.generation
            let accountID = account.id
            let server = account.server
            let created = syncReadLock.withLock { state -> Task<Bool, Never> in
                if let existing = state.inFlightAttachmentProbe,
                   existing.generation == gen && existing.accountID == accountID {
                    return existing.task
                }
                if let cached = state.cachedAttachmentWriteSupport,
                   cached.generation == gen && cached.accountID == accountID {
                    return Task { cached.supported }
                }
                #if CLAVIGER_FIXTURE_BUILD
                let probeOverride = state.attachmentConfigProbeOverride
                #endif
                let task = Task.detached(priority: .utility) { () -> Bool in
                    let start = VaultSession.logEnter("attachmentWriteConfig")
                    #if CLAVIGER_FIXTURE_BUILD
                    lock.withLock { $0.attachmentConfigProbeCount += 1 }
                    let supported: Bool
                    if let probeOverride {
                        supported = await probeOverride()
                    } else if let endpoint = try? VaultEndpoint(server),
                              let transport = try? ReadOnlyTransport(endpoint: endpoint, fixtureCA: ca) {
                        supported = await VaultSession.probeAttachmentWriteConfig(using: transport)
                    } else {
                        supported = false
                    }
                    #else
                    let supported: Bool
                    if let endpoint = try? VaultEndpoint(server),
                       let transport = try? ReadOnlyTransport(endpoint: endpoint, fixtureCA: ca) {
                        supported = await VaultSession.probeAttachmentWriteConfig(using: transport)
                    } else {
                        supported = false
                    }
                    #endif
                    lock.withLock { st in
                        if st.syncGeneration == gen && st.account?.id == accountID && st.isOpen {
                            st.cachedAttachmentWriteSupport = (gen, accountID, supported)
                        }
                        if st.inFlightAttachmentProbe?.generation == gen && st.inFlightAttachmentProbe?.accountID == accountID {
                            st.inFlightAttachmentProbe = nil
                        }
                    }
                    VaultSession.logExit("attachmentWriteConfig", since: start, ok: supported)
                    return supported
                }
                state.inFlightAttachmentProbe = (gen, accountID, task)
                return task
            }
            probeTask = created
        }

        let supported = await probeTask.value
        let stillValid = syncReadLock.withLock { state in
            state.isOpen && !state.isStale && state.syncGeneration == check.generation && state.account?.id == account.id
        }
        return (supported && stillValid) ? .available : .unavailable
        #else
        return .unavailable
        #endif
    }

    public func discardAttachmentRecovery() throws {
        #if CLAVIGER_WRITE_BUILD
        guard !busy, opened != nil, let snapshot = stored?.snapshot else {
            throw PilotError.signInRequired
        }
        let journal = AttachmentRecoveryJournal(directory: storage.directory, account: snapshot.account)
        try journal.clear()
        syncReadLock.withLock {
            $0.pendingAttachmentItemID = nil
            $0.pendingAttachmentOwnerEligible = false
        }
        #else
        throw PilotError.unavailable
        #endif
    }

    public func changeAttachment(item id: UUID, change: AttachmentChange, passwordProof: String)
        async throws -> (vault: VaultPresentation, attachmentID: String, removed: Bool) {
        #if CLAVIGER_WRITE_BUILD
        let _t = Self.logEnter("changeAttachment")
        var _ok = false
        defer { Self.logExit("changeAttachment", since: _t, ok: _ok) }
        guard let active = opened else { throw PilotError.signInRequired }
        let targetReprompt = (try? item(id).reprompt) ?? true
        if targetReprompt && passwordProof.isEmpty { throw PilotError.wrongPassword }
        let version = revision
        if active.access == nil || active.stale || active.expires <= .now.addingTimeInterval(30) {
            _ = try await sync()
            try checked(version)
        }
        let running = try begin()
        defer { finish(running) }
        guard let current = opened, let token = current.access, let snapshot = stored?.snapshot else { throw PilotError.signInRequired }
        let key: LocalVaultKey
        if !passwordProof.isEmpty {
            key = try await verifyMasterPassword(passwordProof, snapshot: snapshot)
            try checked(running)
        } else {
            key = current.key
        }
        let keyID = try SyncMetadata.validated(snapshot.payload).userDecryption?.userKeyId
        let journal = AttachmentRecoveryJournal(directory: storage.directory, account: snapshot.account)
        let transport = try makeTransport(for: snapshot)
        let supportsConditionalAttachments = await supportsAttachmentWrites(using: transport)
        try checked(running)
        let hasStandardRecovery: Bool = {
            if case .upload(let url) = change,
               let pending = standardUploadRecovery["\(id.uuidString):\(url.standardizedFileURL.path)"] {
                return pending.itemID == id && (pending.accountID == nil || pending.accountID == snapshot.account.id)
            }
            return false
        }()
        if !journal.retained && (!supportsConditionalAttachments || hasStandardRecovery) {
            let result = try await performStandardAttachmentChange(
                item: id,
                change: change,
                snapshot: snapshot,
                key: key,
                keyID: keyID,
                token: token,
                transport: transport,
                running: running
            )
            _ok = true
            return result
        }
        let entry: AttachmentRecoveryJournal.Entry
        if case .retry = change {
            guard let retained = try journal.read(key: key, keyID: keyID) else { throw PilotError.unavailable }
            guard retained.plan.item == id else { throw PilotError.attachmentPending }
            entry = retained
        } else {
            guard !journal.retained else { throw PilotError.attachmentPending }
            guard let prepared = try await prepareAttachmentChange(item: id, change: change, snapshot: snapshot, key: key,
                keyID: keyID, token: token, transport: transport, binding: journal.binding, running: running) else {
                let result = try await performStandardAttachmentChange(
                    item: id,
                    change: change,
                    snapshot: snapshot,
                    key: key,
                    keyID: keyID,
                    token: token,
                    transport: transport,
                    running: running
                )
                _ok = true
                return result
            }
            entry = prepared
            try checked(running)
            try journal.write(entry, key: key)
            syncReadLock.withLock { state in
                state.pendingAttachmentItemID = entry.plan.item
                state.pendingAttachmentOwnerEligible = state.itemsByID[entry.plan.item].map { $0.organizationId == nil } ?? false
            }
        }
        let outgoing = try entry.operation()
        let response: (Data, Int)
        do {
            response = try await transport.send(outgoing, token: token, allowAttachmentWrite: true)
        } catch {
            try checked(running)
            throw PilotError.attachmentUncertain
        }
        try checked(running)
        switch response.1 {
        case 200: break
        case 401: throw PilotError.reauthenticate
        case 404, 405, 501: throw PilotError.unavailable
        case 409, 412: throw PilotError.editConflict
        case 400, 422: throw PilotError.unavailable
        default: throw PilotError.attachmentUncertain
        }
        let changed: String
        do {
            changed = try entry.confirm(AttachmentMutationReceipt(response.0, item: entry.plan.item, keyID: keyID))
        } catch {
            throw PilotError.attachmentUncertain
        }
        finish(running)
        let refreshed: VaultPresentation
        do { refreshed = try await sync() }
        catch {
            try checked(running)
            throw PilotError.attachmentUncertain
        }
        try checked(running)
        try journal.clear()
        syncReadLock.withLock {
            $0.pendingAttachmentItemID = nil
            $0.pendingAttachmentOwnerEligible = false
        }
        _ok = true
        return (refreshed, changed, entry.plan.removal != nil)
        #else
        throw PilotError.unavailable
        #endif
    }

    #if CLAVIGER_WRITE_BUILD
    private nonisolated static func probeAttachmentWriteConfig(using transport: any VaultTransport) async -> Bool {
        guard let (data, status) = try? await transport.send(.attachmentWriteConfig, allowAttachmentWrite: true),
              status == 200, let config = (try? JSONSerialization.jsonObject(with: data)) as? [String: Any],
              let features = config["featureStates"] as? [String: Bool] else { return false }
        return features["claviger-attachment-write"] == true
    }

    private func supportsAttachmentWrites(using transport: any VaultTransport) async -> Bool {
        let cached: (gen: UInt64, accountID: UUID, supported: Bool?) = syncReadLock.withLock { state in
            guard let accountID = state.account?.id else { return (state.syncGeneration, UUID(), nil) }
            if let hit = state.cachedAttachmentWriteSupport,
               hit.generation == state.syncGeneration && hit.accountID == accountID {
                return (state.syncGeneration, accountID, hit.supported)
            }
            return (state.syncGeneration, accountID, nil)
        }
        if let supported = cached.supported {
            return supported
        }
        let supported = await Self.probeAttachmentWriteConfig(using: transport)
        syncReadLock.withLock { state in
            if state.syncGeneration == cached.gen && state.account?.id == cached.accountID && state.isOpen {
                state.cachedAttachmentWriteSupport = (cached.gen, cached.accountID, supported)
            }
        }
        return supported
    }

    func readValidatedStandardCipherForAttachmentWrite(
        _ id: UUID,
        original: AttachmentMutationReceipt.Cipher,
        using transport: any VaultTransport,
        token: String,
        keyID: String?,
        running: UInt64?
    ) async throws -> ConditionalItemSnapshot {
        let base: ConditionalItemSnapshot
        do {
            base = try await readStandardCipher(id, using: transport, token: token, keyID: keyID)
        } catch let error as PilotError where error == .editUnsupported {
            throw PilotError.editConflict
        }
        if let running { try checked(running) }
        let liveCipher = try wireDecoder().decode(AttachmentMutationReceipt.Cipher.self, from: base.cipher)
        guard liveCipher.eligible, liveCipher.key == original.key else {
            throw PilotError.editConflict
        }
        return base
    }

    func validateStandardAttachmentRemoval(
        _ id: UUID,
        attachmentID: String,
        original: AttachmentMutationReceipt.Cipher,
        using transport: any VaultTransport,
        token: String,
        keyID: String?,
        running: UInt64? = nil
    ) async throws {
        guard VaultAttachment.validID(attachmentID),
              let shown = original.attachments?.first(where: { $0.id == attachmentID }) else {
            throw PilotError.editConflict
        }
        let base = try await readValidatedStandardCipherForAttachmentWrite(
            id,
            original: original,
            using: transport,
            token: token,
            keyID: keyID,
            running: running
        )
        let liveCipher = try wireDecoder().decode(AttachmentMutationReceipt.Cipher.self, from: base.cipher)
        guard let current = liveCipher.attachments?.first(where: { $0.id == attachmentID }),
              current.matches(shown) else {
            throw PilotError.editConflict
        }
    }

    enum UnconfirmedUploadResolution: Equatable {
        case verifiedPresent
        case cleanedUp
    }

    func resolveUnconfirmedStandardUpload(
        item id: UUID,
        recoveryKey: String,
        orphan: AttachmentRecord,
        pending: StandardUploadPending,
        token: String,
        transport: any VaultTransport,
        running: UInt64? = nil
    ) async throws -> UnconfirmedUploadResolution {
        // Vaultwarden v2 init inserts the DB attachment row before multipart bytes arrive.
        // Only delete an unconfirmed attachment when HTTP 404/410 proves it is absent or cleanly
        // downloaded 200 bytes fail size/digest checks; metadata mismatches, header errors, or
        // transient failures preserve standardUploadRecovery and never delete committed attachments.
        guard let advertisedSize = Int(orphan.size), advertisedSize == pending.expectedEncryptedSize else {
            throw PilotError.attachmentIntegrity
        }
        var locationResult: URL?
        do {
            let resolved = try await transport.attachmentLocation(item: id, expected: orphan, token: token)
            if let running { try checked(running) }
            locationResult = resolved
        } catch PilotError.unavailable {
            if let running { try checked(running) }
            locationResult = nil
        } catch {
            if let running { try checked(running) }
            throw error
        }
        let verifiedPresent: Bool
        if let location = locationResult {
            do {
                let downloaded = try await transport.downloadedAttachmentBytes(location, maxBytes: pending.expectedEncryptedSize)
                if let running { try checked(running) }
                verifiedPresent = downloaded.count == pending.expectedEncryptedSize
                    && AttachmentWriteEncoding.digest(downloaded) == pending.expectedEncryptedDigest
            } catch PilotError.unavailable {
                if let running { try checked(running) }
                verifiedPresent = false
            } catch {
                if let running { try checked(running) }
                throw error
            }
        } else {
            verifiedPresent = false
        }
        if verifiedPresent {
            return .verifiedPresent
        }
        let (_, cleanupStatus) = try await transport.send(.removeStandardAttachment(id, pending.attachmentID), token: token, allowAttachmentWrite: true)
        if let running { try checked(running) }
        switch cleanupStatus {
        case 200, 204, 404:
            standardUploadRecovery.removeValue(forKey: recoveryKey)
            return .cleanedUp
        case 401:
            throw PilotError.reauthenticate
        case 409, 412:
            throw PilotError.editConflict
        default:
            throw PilotError.network
        }
    }

    private func confirmStandardUploadSynced(
        item id: UUID,
        attachmentID: String,
        expectedEncryptedSize: Int,
        recoveryKey: String
    ) throws {
        let present = (try? item(id).attachments?.first(where: { $0.id == attachmentID }))
            .map { $0.encryptedSize == expectedEncryptedSize } == true
        guard present else { throw PilotError.editConflict }
        standardUploadRecovery.removeValue(forKey: recoveryKey)
    }

    private func decodeAttachmentWriteCipher(_ id: UUID, from snapshot: Snapshot) throws -> AttachmentMutationReceipt.Cipher {
        #if CLAVIGER_FIXTURE_BUILD
        syncReadLock.withLock { $0.attachmentSnapshotDecodeCount += 1 }
        #endif
        return try snapshot.attachmentWriteCipher(id)
    }

    private func performStandardAttachmentChange(
        item id: UUID,
        change: AttachmentChange,
        snapshot: Snapshot,
        key: LocalVaultKey,
        keyID: String?,
        token: String,
        transport: any VaultTransport,
        running: UInt64
    ) async throws -> (vault: VaultPresentation, attachmentID: String, removed: Bool) {
        let original = try decodeAttachmentWriteCipher(id, from: snapshot)
        switch change {
        case .upload(let url):
            let recoveryKey = "\(id.uuidString):\(url.standardizedFileURL.path)"
            nextStandardUploadAttemptToken &+= 1
            let attemptToken = nextStandardUploadAttemptToken
            standardUploadAttemptToken[recoveryKey] = attemptToken
            defer {
                if standardUploadAttemptToken[recoveryKey] == attemptToken {
                    standardUploadAttemptToken.removeValue(forKey: recoveryKey)
                }
            }
            if let pending = standardUploadRecovery[recoveryKey],
               pending.itemID == id,
               pending.accountID == nil || pending.accountID == snapshot.account.id {
                let currentDigest = try await Task.detached(priority: .userInitiated) {
                    try AttachmentWriteEncoding.plaintextDigest(url)
                }.value
                try checked(running)
                if pending.contentDigest == currentDigest {
                    if pending.committedOnServer {
                        finish(running)
                        let refreshed = try await sync()
                        do {
                            try confirmStandardUploadSynced(
                                item: id,
                                attachmentID: pending.attachmentID,
                                expectedEncryptedSize: pending.expectedEncryptedSize,
                                recoveryKey: recoveryKey
                            )
                            return (refreshed, pending.attachmentID, false)
                        } catch PilotError.editConflict {
                            let checkRunning = try begin()
                            defer { finish(checkRunning) }
                            guard let freshToken = self.opened?.access else { throw PilotError.reauthenticate }
                            let freshKey = self.opened?.key ?? key
                            let freshKeyID = self.stored.flatMap {
                                try? SyncMetadata.validated($0.snapshot.payload).userDecryption?.userKeyId
                            } ?? keyID
                            let base = try await readValidatedStandardCipherForAttachmentWrite(
                                id,
                                original: original,
                                using: transport,
                                token: freshToken,
                                keyID: freshKeyID,
                                running: checkRunning
                            )
                            let liveCipher = try wireDecoder().decode(AttachmentMutationReceipt.Cipher.self, from: base.cipher)
                            if liveCipher.attachments?.contains(where: { $0.id == pending.attachmentID }) == true {
                                throw PilotError.editConflict
                            }
                            standardUploadRecovery.removeValue(forKey: recoveryKey)
                            return try await uploadStandardAttachmentFresh(
                                item: id,
                                url: url,
                                recoveryKey: recoveryKey,
                                attemptToken: attemptToken,
                                baseCipher: base.cipher,
                                key: freshKey,
                                token: freshToken,
                                transport: transport,
                                running: checkRunning
                            )
                        }
                    }
                    let base = try await readValidatedStandardCipherForAttachmentWrite(
                        id,
                        original: original,
                        using: transport,
                        token: token,
                        keyID: keyID,
                        running: running
                    )
                    let liveCipher = try wireDecoder().decode(AttachmentMutationReceipt.Cipher.self, from: base.cipher)
                    if let orphan = liveCipher.attachments?.first(where: { $0.id == pending.attachmentID }) {
                        let resolution = try await resolveUnconfirmedStandardUpload(
                            item: id,
                            recoveryKey: recoveryKey,
                            orphan: orphan,
                            pending: pending,
                            token: token,
                            transport: transport,
                            running: running
                        )
                        if resolution == .verifiedPresent {
                            finish(running)
                            let refreshed = try await sync()
                            try confirmStandardUploadSynced(
                                item: id,
                                attachmentID: pending.attachmentID,
                                expectedEncryptedSize: pending.expectedEncryptedSize,
                                recoveryKey: recoveryKey
                            )
                            return (refreshed, pending.attachmentID, false)
                        }
                    } else {
                        standardUploadRecovery.removeValue(forKey: recoveryKey)
                    }
                } else if pending.committedOnServer {
                    standardUploadRecovery.removeValue(forKey: recoveryKey)
                } else {
                    let base = try await readValidatedStandardCipherForAttachmentWrite(
                        id,
                        original: original,
                        using: transport,
                        token: token,
                        keyID: keyID,
                        running: running
                    )
                    let liveCipher = try wireDecoder().decode(AttachmentMutationReceipt.Cipher.self, from: base.cipher)
                    if let orphan = liveCipher.attachments?.first(where: { $0.id == pending.attachmentID }) {
                        let resolution = try await resolveUnconfirmedStandardUpload(
                            item: id,
                            recoveryKey: recoveryKey,
                            orphan: orphan,
                            pending: pending,
                            token: token,
                            transport: transport,
                            running: running
                        )
                        if resolution == .verifiedPresent {
                            // Previous file bytes committed intact; safe to drop old dedup key and upload edited file.
                            standardUploadRecovery.removeValue(forKey: recoveryKey)
                        }
                    } else {
                        standardUploadRecovery.removeValue(forKey: recoveryKey)
                    }
                }
            }
            let base = try await readValidatedStandardCipherForAttachmentWrite(
                id,
                original: original,
                using: transport,
                token: token,
                keyID: keyID,
                running: running
            )
            return try await uploadStandardAttachmentFresh(
                item: id,
                url: url,
                recoveryKey: recoveryKey,
                attemptToken: attemptToken,
                baseCipher: base.cipher,
                key: key,
                token: token,
                transport: transport,
                running: running
            )
        case .remove(let attachmentID):
            try await validateStandardAttachmentRemoval(
                id,
                attachmentID: attachmentID,
                original: original,
                using: transport,
                token: token,
                keyID: keyID,
                running: running
            )
            let (_, status) = try await transport.send(.removeStandardAttachment(id, attachmentID), token: token, allowAttachmentWrite: true)
            try checked(running)
            switch status {
            case 200, 204: break
            case 401: throw PilotError.reauthenticate
            case 409, 412: throw PilotError.editConflict
            case 400, 422: throw PilotError.unavailable
            default: throw PilotError.network
            }
            finish(running)
            let refreshed = try await sync()
            return (refreshed, attachmentID, true)
        case .retry:
            throw PilotError.unavailable
        }
    }

    private func uploadStandardAttachmentFresh(
        item id: UUID,
        url: URL,
        recoveryKey: String,
        attemptToken: UInt64,
        baseCipher: Data,
        key: LocalVaultKey,
        token: String,
        transport: any VaultTransport,
        running: UInt64
    ) async throws -> (vault: VaultPresentation, attachmentID: String, removed: Bool) {
        let (metadata, bytes, uploadDigest) = try await Task.detached(priority: .userInitiated) {
            try key.sealAttachmentWithDigest(url, cipher: baseCipher)
        }.value
        try checked(running)
        let initAccountID = stored?.snapshot.account.id
        let initPayload = StandardAttachmentInit(key: metadata.key, fileName: metadata.fileName, fileSize: bytes.count)
        let (initData, initStatus) = try await transport.send(.initStandardAttachment(id, initPayload), token: token, allowAttachmentWrite: true)
        switch initStatus {
        case 200, 201: break
        case 401:
            try checked(running)
            throw PilotError.reauthenticate
        default:
            try checked(running)
            throw PilotError.network
        }
        guard let attachmentID = StandardAttachmentInit.parseAttachmentID(from: initData) else {
            try checked(running)
            throw PilotError.invalidSnapshot
        }
        // Record recovery before checked(running) only if this attempt still owns the key, so late responses never overwrite a newer retry.
        if let activeAccount = stored?.snapshot.account.id,
           activeAccount == initAccountID,
           standardUploadAttemptToken[recoveryKey] == attemptToken,
           standardUploadRecovery[recoveryKey] == nil {
            standardUploadRecovery[recoveryKey] = StandardUploadPending(
                accountID: initAccountID,
                itemID: id,
                attachmentID: attachmentID,
                contentDigest: uploadDigest,
                expectedEncryptedSize: bytes.count,
                expectedEncryptedDigest: metadata.sha256,
                committedOnServer: false
            )
        }
        try checked(running)
        let dataPayload = StandardAttachmentData(fileName: metadata.fileName, bytes: bytes)
        let (_, uploadStatus) = try await transport.send(.uploadStandardAttachmentData(id, attachmentID, dataPayload), token: token, allowAttachmentWrite: true)
        switch uploadStatus {
        case 200, 201, 204:
            if let activeAccount = stored?.snapshot.account.id,
               activeAccount == initAccountID,
               standardUploadAttemptToken[recoveryKey] == attemptToken,
               standardUploadRecovery[recoveryKey]?.attachmentID == attachmentID {
                standardUploadRecovery[recoveryKey] = StandardUploadPending(
                    accountID: initAccountID,
                    itemID: id,
                    attachmentID: attachmentID,
                    contentDigest: uploadDigest,
                    expectedEncryptedSize: bytes.count,
                    expectedEncryptedDigest: metadata.sha256,
                    committedOnServer: true
                )
            }
            try checked(running)
        case 401:
            try checked(running)
            throw PilotError.reauthenticate
        case 400, 403, 404, 413, 422:
            try checked(running)
            if let (_, cleanupStatus) = try? await transport.send(.removeStandardAttachment(id, attachmentID), token: token, allowAttachmentWrite: true),
               [200, 204, 404].contains(cleanupStatus),
               standardUploadRecovery[recoveryKey]?.attachmentID == attachmentID,
               standardUploadAttemptToken[recoveryKey] == attemptToken {
                standardUploadRecovery.removeValue(forKey: recoveryKey)
            }
            try checked(running)
            throw PilotError.unavailable
        default:
            try checked(running)
            throw PilotError.network
        }
        standardUploadRecovery[recoveryKey] = StandardUploadPending(
            accountID: initAccountID,
            itemID: id,
            attachmentID: attachmentID,
            contentDigest: uploadDigest,
            expectedEncryptedSize: bytes.count,
            expectedEncryptedDigest: metadata.sha256,
            committedOnServer: true
        )
        finish(running)
        let refreshed = try await sync()
        try confirmStandardUploadSynced(
            item: id,
            attachmentID: attachmentID,
            expectedEncryptedSize: bytes.count,
            recoveryKey: recoveryKey
        )
        return (refreshed, attachmentID, false)
    }

    private func prepareAttachmentChange(item id: UUID, change: AttachmentChange, snapshot: Snapshot,
        key: LocalVaultKey, keyID: String?, token: String, transport: any VaultTransport, binding: String,
        running: UInt64) async throws -> AttachmentRecoveryJournal.Entry? {
        let original = try decodeAttachmentWriteCipher(id, from: snapshot)
        let (data, status) = try await transport.send(.attachmentRevision(id), token: token, allowAttachmentWrite: true)
        try checked(running)
        if status == 404, original.type == 5 {
            // Bundled Vaultwarden conditional endpoint checks ciphers.atype BETWEEN 1 AND 4;
            // fall back cleanly to standard Bitwarden attachment writes for active SSH keys.
            return nil
        }
        guard status == 200 else { throw PilotError.unavailable }
        let base = try AttachmentMutationReceipt(data, item: id, keyID: keyID)
        guard base.cipher.key == original.key else { throw PilotError.editConflict }
        let request = AttachmentMutationRequest(revision: base.revision, encryptedByKeyId: keyID,
                                                 operation: UUID().uuidString.lowercased())
        switch change {
        case .upload(let url):
            let (metadata, bytes) = try await Task.detached(priority: .userInitiated) {
                try key.sealAttachment(url, cipher: base.record)
            }.value
            return .init(plan: .init(binding: binding, item: id, request: request, upload: metadata, removal: nil), bytes: bytes)
        case .remove(let attachment):
            guard VaultAttachment.validID(attachment),
                  let shown = original.attachments?.first(where: { $0.id == attachment }),
                  let current = base.cipher.attachments?.first(where: { $0.id == attachment }),
                  current.matches(shown) else { throw PilotError.editConflict }
            return .init(plan: .init(binding: binding, item: id, request: request, upload: nil, removal: attachment), bytes: Data())
        case .retry:
            throw PilotError.unavailable
        }
    }
    #endif

    public struct CredentialIndexMetadata: Sendable, Hashable {
        public let id: UUID
        public let username: String
        public let uris: [String]
        public let isFavorite: Bool
        public let reprompt: Bool
        public let isShared: Bool
    }

    /// Collects secret-free discoverable passkey identities via `list-passkey-identities` FFI
    /// for macOS/iOS QuickType (`ASCredentialIdentityStore`) indexing. Never exposes `keyValue`.
    public func passkeyIndexMetadata() throws -> [PasskeyIdentityIndexEntry] {
        guard let opened, let snapshot = stored?.snapshot else { throw PilotError.locked }
        return try NativeSDK.listPasskeyIdentities(snapshot: snapshot, key: opened.key)
    }

    /// Collects secret-free login metadata in a single O(N) pass for AutoFill identity indexing.
    public func credentialIndexMetadata() throws -> [CredentialIndexMetadata] {
        guard let opened else { throw PilotError.locked }
        return opened.vault.items.compactMap { item in
            guard item.kind == .login,
                  !item.reprompt,
                  item.organizationId == nil,
                  item.collectionIds?.isEmpty != false else {
                return nil
            }
            let username = item.fields.first(where: { !$0.secret && $0.id == "username" })?.value
                ?? item.summary.subtitle ?? ""
            var uris = item.fields
                .filter { !$0.secret && $0.id.hasPrefix("uri-") }
                .map(\.value)
            if uris.isEmpty, let host = item.summary.host {
                uris.append(host)
            }
            return CredentialIndexMetadata(
                id: item.id,
                username: username,
                uris: uris,
                isFavorite: item.favorite,
                reprompt: item.reprompt,
                isShared: false
            )
        }
    }

    public func credentialCandidates(for target: CredentialTarget) throws -> [CredentialCandidate] {
        guard !busy, let opened else { throw PilotError.locked }
        return opened.vault.items.compactMap { candidate in
            guard matchesCredential(candidate, target: target) else { return nil }
            return CredentialCandidate(id: candidate.id, title: candidate.name, requiresPassword: candidate.reprompt)
        }
    }

    public func websitePasskeyOffer(for request: WebsitePasskeyRequest) throws -> WebsitePasskeyOffer {
        guard !busy, let opened, let snapshot = stored?.snapshot else { throw PilotError.locked }
        pendingPasskeyOffer = nil
        let choices = try NativeSDK.passkeyChoices(request, snapshot: snapshot, key: opened.key)
        let offer = WebsitePasskeyOffer(id: UUID(), choices: choices)
        if !choices.isEmpty {
            pendingPasskeyOffer = PendingPasskeyOffer(offer: offer, request: request, snapshot: snapshot)
        }
        return offer
    }

    public func assertWebsitePasskey(
        offerID: UUID, item: UUID, credentialID: Data, passwordProof: String, biometricVerified: Bool = false
    ) async throws -> WebsitePasskeyAssertion {
        guard let current = opened, let snapshot = stored?.snapshot else { throw PilotError.locked }
        if !biometricVerified {
            guard !passwordProof.isEmpty else { throw PilotError.wrongPassword }
        }
        guard let pending = pendingPasskeyOffer, pending.offer.id == offerID,
              pending.snapshot.lastSync == snapshot.lastSync, pending.snapshot.payload == snapshot.payload,
              pending.offer.choices.contains(where: { $0.itemID == item && $0.credentialID == credentialID })
        else { throw PilotError.unavailable }

        let operation = try begin()
        defer { finish(operation) }
        let key: LocalVaultKey
        if biometricVerified {
            key = current.key
        } else {
            key = try await verifyMasterPassword(passwordProof, snapshot: snapshot)
        }
        try checked(operation)
        guard pendingPasskeyOffer?.offer.id == offerID else { throw PilotError.unavailable }
        pendingPasskeyOffer = nil
        return try NativeSDK.assertPasskey(pending.request, item: item, credentialID: credentialID,
                                          snapshot: snapshot, key: key)
    }

    public func cancelWebsitePasskeyOffer() {
        pendingPasskeyOffer = nil
    }

    func websitePasskeyRegistrationTargets(for request: WebsitePasskeyRegistrationRequest)
        async throws -> PasskeyRegistrationDestinations {
        let operation = try begin()
        defer { finish(operation) }
        guard let current = opened, let snapshot = stored?.snapshot else {
            throw PilotError.locked
        }
        let local = isLocalVault()
        if !local {
            guard current.access != nil else { throw PilotError.signInRequired }
            let transport = try makeTransport(for: snapshot)
            if await supportsPatchedPasskeyWrites(using: transport, operation: operation) {
                let keyID = try SyncMetadata.validated(snapshot.payload).userDecryption?.userKeyId
                let journal = try PasskeyRegistrationJournal(directory: storage.directory, account: snapshot.account, request: request)
                if let pending = try journal.read(key: current.key, keyID: keyID) { return .resume(pending.item) }
            }
        }
        return .available(try NativeSDK.passkeyRegistrationTargets(
            origin: request.origin,
            relyingPartyID: request.relyingPartyID,
            snapshot: snapshot,
            key: current.key
        ))
    }

    /// A trusted system provider or unlocked desktop bridge supplies the registration request and
    /// optional existing personal login. Supports local `.claviger` vaults, stock Vaultwarden
    /// (`POST /api/ciphers` & `PUT /api/ciphers/{id}` via `standardCipher`), and patched Vaultwarden.
    public func registerWebsitePasskey(_ request: WebsitePasskeyRegistrationRequest, item: UUID?,
                                      passwordProof: String, biometricVerified: Bool = false) async throws -> WebsitePasskeyRegistration {
        if !biometricVerified {
            guard !passwordProof.isEmpty else { throw PilotError.wrongPassword }
        }
        let revisionAtStart = revision
        _ = try await sync()
        try checked(revisionAtStart)

        let attestation: WebsitePasskeyRegistration
        let shouldResyncAfterWrite: Bool
        do {
            let running = try begin()
            defer { finish(running) }
            guard let current = opened, let snapshot = stored?.snapshot else { throw PilotError.locked }
            let local = isLocalVault()
            if !local {
                guard current.access != nil else { throw PilotError.signInRequired }
            }
            let key: LocalVaultKey
            if biometricVerified {
                key = current.key
            } else {
                key = try await verifyMasterPassword(passwordProof, snapshot: snapshot)
            }
            try checked(running)
            let transport = try makeTransport(for: snapshot)

            if local {
                attestation = try await registerStandardCipherPasskey(
                    request,
                    item: item,
                    snapshot: snapshot,
                    key: key,
                    keyID: nil,
                    token: nil,
                    includeOwnerMetadata: false,
                    transport: transport,
                    operation: running
                )
                shouldResyncAfterWrite = true
            } else {
                guard let token = current.access else { throw PilotError.signInRequired }
                let keyID = try SyncMetadata.validated(snapshot.payload).userDecryption?.userKeyId
                if await supportsPatchedPasskeyWrites(using: transport, operation: running) {
                    let journal = try PasskeyRegistrationJournal(directory: storage.directory, account: snapshot.account, request: request)
                    let entry: PasskeyRegistrationJournal.Entry
                    if let pending = try journal.read(key: key, keyID: keyID) {
                        guard pending.item == item else { throw PilotError.editConflict }
                        entry = pending
                    } else {
                        entry = try await stagePasskeyRegistration(
                            request, item: item, snapshot: snapshot, key: key,
                            keyID: keyID, token: token, transport: transport, journal: journal, operation: running
                        )
                    }
                    attestation = try entry.response.value()
                    let save = VaultEndpoint.Operation.saveWebsitePasskey(item, entry.mutation)
                    var reply = try? await transport.send(save, token: token, allowWebsitePasskey: true)
                    try checked(running)
                    if reply == nil || (reply?.1 ?? 0) >= 500 {
                        reply = try? await transport.send(save, token: token, allowWebsitePasskey: true)
                        try checked(running)
                    }
                    guard let (payload, status) = reply else { throw PilotError.network }
                    if status == 409 { throw PilotError.editConflict }
                    guard status == 200 else { throw PilotError.createRejected }
                    if let item {
                        let receipt = try ConditionalItemSnapshot(payload, for: item)
                        let record = try receipt.record()
                        let login = record["login"] as? [String: Any]
                        let credentials = login?["fido2Credentials"] as? [[String: Any]]
                        guard let baseRevision = entry.baseRevision, let encryptedID = entry.encryptedCredentialID,
                              receipt.keyID == keyID, receipt.revision != baseRevision,
                              credentials?.contains(where: { ($0["credentialId"] as? String) == encryptedID }) == true else {
                            throw PilotError.invalidSnapshot
                        }
                    } else {
                        guard let response = try JSONSerialization.jsonObject(with: payload) as? [String: Any],
                              (response["id"] as? String).flatMap(UUID.init(uuidString:)) != nil else { throw PilotError.invalidSnapshot }
                    }
                    shouldResyncAfterWrite = false
                } else {
                    attestation = try await registerStandardCipherPasskey(
                        request,
                        item: item,
                        snapshot: snapshot,
                        key: key,
                        keyID: keyID,
                        token: token,
                        includeOwnerMetadata: true,
                        transport: transport,
                        operation: running
                    )
                    shouldResyncAfterWrite = true
                }
            }
        }
        if shouldResyncAfterWrite {
            _ = try? await sync()
        }
        return attestation
    }

    private func registerStandardCipherPasskey(
        _ request: WebsitePasskeyRegistrationRequest,
        item: UUID?,
        snapshot: Snapshot,
        key: LocalVaultKey,
        keyID: String?,
        token: String?,
        includeOwnerMetadata: Bool,
        transport: any VaultTransport,
        operation: UInt64
    ) async throws -> WebsitePasskeyRegistration {
        var baseCipher: [String: Any]?
        if let item {
            let (payload, status) = try await transport.send(.getStandardCipher(item), token: token, allowWebsitePasskey: true)
            try checked(operation)
            if status == 401 { throw PilotError.reauthenticate }
            guard status == 200,
                  let dict = try JSONSerialization.jsonObject(with: payload) as? [String: Any] else {
                throw PilotError.unavailable
            }
            baseCipher = dict
        }

        let prepared = try NativeSDK.preparePasskey(
            request,
            base: nil,
            baseCipher: baseCipher,
            snapshot: snapshot,
            key: key
        )
        guard let sc = prepared.standardCipher else { throw PilotError.invalidSnapshot }
        let attestation = try prepared.response.value()
        let body = try sc.requestBody(
            account: snapshot.account.id,
            keyID: keyID,
            includeOwnerMetadata: includeOwnerMetadata
        )

        if let item {
            guard sc.mode == "update", sc.itemId == item else { throw PilotError.invalidSnapshot }
            let (payload, status) = try await transport.send(.putStandardCipher(item, body), token: token, allowWebsitePasskey: true)
            try checked(operation)
            if status == 401 { throw PilotError.reauthenticate }
            if status == 409 || status == 428 { throw PilotError.editConflict }
            guard status == 200 else { throw PilotError.createRejected }
            guard let response = try JSONSerialization.jsonObject(with: payload) as? [String: Any],
                  let login = (response["login"] ?? response["Login"]) as? [String: Any],
                  let credentials = (login["fido2Credentials"] ?? login["Fido2Credentials"]) as? [[String: Any]],
                  credentials.contains(where: { (($0["credentialId"] ?? $0["CredentialId"]) as? String) == sc.encryptedCredentialId }) else {
                throw PilotError.invalidSnapshot
            }
        } else {
            guard sc.mode == "create", sc.itemId == nil else { throw PilotError.invalidSnapshot }
            var reply = try? await transport.send(.createStandardCipher(body), token: token, allowWebsitePasskey: true)
            try checked(operation)
            if reply == nil || (reply?.1 ?? 0) >= 500 {
                reply = try? await transport.send(.createStandardCipher(body), token: token, allowWebsitePasskey: true)
                try checked(operation)
            }
            guard let (payload, status) = reply else { throw PilotError.network }
            if status == 401 { throw PilotError.reauthenticate }
            guard status == 200 else { throw PilotError.createRejected }
            guard let response = try JSONSerialization.jsonObject(with: payload) as? [String: Any],
                  ((response["id"] ?? response["Id"]) as? String).flatMap(UUID.init(uuidString:)) != nil else {
                throw PilotError.invalidSnapshot
            }
        }

        return attestation
    }

    private func stagePasskeyRegistration(_ request: WebsitePasskeyRegistrationRequest, item: UUID?,
        snapshot: Snapshot, key: LocalVaultKey, keyID: String?, token: String, transport: any VaultTransport,
        journal: PasskeyRegistrationJournal, operation: UInt64) async throws -> PasskeyRegistrationJournal.Entry {
        var base: ConditionalItemSnapshot?
        if let item {
            let (payload, status) = try await transport.send(.getItemEdit(item), token: token, allowItemEdit: true)
            try checked(operation)
            guard status == 200, let envelope = try JSONSerialization.jsonObject(with: payload) as? [String: Any],
                  envelope["editReceipt"] as? Bool == true else { throw PilotError.editUnsupported }
            let selected = try ConditionalItemSnapshot(payload, for: item)
            guard selected.keyID == keyID else { throw PilotError.reauthenticate }
            base = selected
        }
        let prepared = try NativeSDK.preparePasskey(request, base: base, snapshot: snapshot, key: key)
        guard prepared.mutation.itemId == item else { throw PilotError.invalidSnapshot }
        let mutation = try prepared.mutation.body(account: snapshot.account.id, keyID: keyID, base: base)
        let entry = PasskeyRegistrationJournal.Entry(binding: journal.binding, item: item, keyID: keyID,
            mutation: mutation, response: prepared.response, baseRevision: base?.revision,
            encryptedCredentialID: prepared.mutation.change?.value["credentialId"])
        try journal.write(entry, key: key)
        return entry
    }

    private func supportsPatchedPasskeyWrites(using transport: any VaultTransport, operation: UInt64) async -> Bool {
        guard let (data, status) = try? await transport.send(.websitePasskeyConfig, allowWebsitePasskey: true),
              (try? checked(operation)) != nil,
              status == 200,
              let config = try? JSONSerialization.jsonObject(with: data) as? [String: Any],
              let features = config["featureStates"] as? [String: Bool] else {
            return false
        }
        return features["claviger-passkey-write"] == true
    }

    public func credential(
        item id: UUID, for target: CredentialTarget, passwordProof: String?, biometricVerified: Bool = false
    ) async throws -> ProviderPassword {
        guard !busy, matchesCredential(try item(id), target: target) else { throw PilotError.unavailable }
        let current = try item(id)
        let password: String
        if biometricVerified {
            guard let value = current.fields.first(where: { $0.id == "password" })?.value else {
                throw PilotError.unavailable
            }
            password = value
        } else {
            var disclosure = try request(.reveal(field: "password"), item: id)
            if case .prompt(let authorization) = disclosure {
                guard let passwordProof, !passwordProof.isEmpty else {
                    cancelDisclosure()
                    throw PilotError.wrongPassword
                }
                disclosure = try await authorize(authorization, password: passwordProof)
            }
            guard case .value(let value) = disclosure else { throw PilotError.unavailable }
            password = value
        }
        let refreshed = try item(id)
        guard matchesCredential(refreshed, target: target),
              let username = refreshed.fields.first(where: { $0.id == "username" })?.value
        else { throw PilotError.unavailable }
        return ProviderPassword(username: username, password: password)
    }

    /// Live TOTP for system one-time-code AutoFill. Never returns the seed.
    public func providerOneTimeCode(
        item id: UUID, for target: CredentialTarget?, passwordProof: String?, biometricVerified: Bool = false
    ) async throws -> String {
        let selected = try item(id)
        if let target {
            guard !busy, matchesCredential(selected, target: target) else { throw PilotError.unavailable }
        } else {
            guard !busy, isProviderEligibleLogin(selected), selected.totp?.isEmpty == false else {
                throw PilotError.unavailable
            }
        }
        if biometricVerified || !selected.reprompt {
            guard let seed = selected.totp, !seed.isEmpty else { throw PilotError.unavailable }
            let code = try NativeSDK.totp(seed: seed, at: Date()).code
            guard !code.isEmpty else { throw PilotError.unavailable }
            let refreshed = try item(id)
            if let target {
                guard matchesCredential(refreshed, target: target) else { throw PilotError.unavailable }
            } else {
                guard isProviderEligibleLogin(refreshed) else { throw PilotError.unavailable }
            }
            guard refreshed.totp == seed else { throw PilotError.unavailable }
            return code
        }
        var disclosure = try request(.copyTOTP, item: id)
        if case .prompt(let authorization) = disclosure {
            guard let passwordProof, !passwordProof.isEmpty else {
                cancelDisclosure()
                throw PilotError.wrongPassword
            }
            disclosure = try await authorize(authorization, password: passwordProof)
        }
        guard case .value(let code) = disclosure, !code.isEmpty else { throw PilotError.unavailable }
        let refreshed = try item(id)
        if let target {
            guard matchesCredential(refreshed, target: target) else { throw PilotError.unavailable }
        } else {
            guard isProviderEligibleLogin(refreshed) else { throw PilotError.unavailable }
        }
        return code
    }

    private func matchesCredential(_ item: DecryptedVault.Item, target: CredentialTarget) -> Bool {
        isProviderEligibleLogin(item) && item.credentialURIs?.contains(where: { $0.matches(target) }) == true
    }

    private func isProviderEligibleLogin(_ item: DecryptedVault.Item) -> Bool {
        item.organizationId == nil
            && item.kind == .login
            && item.fields.contains(where: { $0.id == "username" && !$0.value.isEmpty })
            && item.fields.contains(where: { $0.id == "password" && !$0.value.isEmpty })
    }

    /// Returns personal (non-organization) login summaries eligible for CredentialProvider Search All fallback.
    public func providerEligibleLogins() throws -> [ItemSummary] {
        guard !busy, let opened else { throw PilotError.locked }
        return opened.vault.items
            .filter { isProviderEligibleLogin($0) }
            .map { $0.summary }
            .sorted { $0.name.localizedStandardCompare($1.name) == .orderedAscending }
    }

    /// Returns personal (non-organization) login summaries with TOTP eligible for CredentialProvider OTP Search All fallback.
    public func providerEligibleOneTimeCodeLogins() throws -> [ItemSummary] {
        guard !busy, let opened else { throw PilotError.locked }
        return opened.vault.items
            .filter { $0.organizationId == nil && $0.kind == .login && $0.totp != nil }
            .map { $0.summary }
            .sorted { $0.name.localizedStandardCompare($1.name) == .orderedAscending }
    }

    /// Discloses a personal (non-organization) TOTP code for CredentialProvider Search All fallback,
    /// enforcing organization exclusion and master-password reprompt.
    public func revealProviderFallbackOneTimeCode(item id: UUID, passwordProof: String? = nil) async throws -> String {
        guard !busy else { throw PilotError.unavailable }
        let selected = try item(id)
        guard selected.organizationId == nil, selected.kind == .login, selected.totp != nil else {
            throw PilotError.unavailable
        }
        var disclosure = try request(.copyTOTP, item: id)
        if case .prompt(let authorization) = disclosure {
            guard let passwordProof, !passwordProof.isEmpty else {
                cancelDisclosure()
                throw PilotError.wrongPassword
            }
            disclosure = try await authorize(authorization, password: passwordProof)
        }
        guard case .value(let code) = disclosure else { throw PilotError.unavailable }
        let refreshed = try item(id)
        guard refreshed.organizationId == nil, refreshed.kind == .login, refreshed.totp != nil else {
            throw PilotError.unavailable
        }
        return code
    }

    /// Discloses a personal (non-organization) login for CredentialProvider Search All fallback,
    /// enforcing organization exclusion and master-password reprompt.
    public func revealProviderFallbackPassword(item id: UUID, passwordProof: String? = nil) async throws -> ProviderPassword {
        guard !busy else { throw PilotError.unavailable }
        let selected = try item(id)
        guard isProviderEligibleLogin(selected) else { throw PilotError.unavailable }
        var disclosure = try request(.reveal(field: "password"), item: id)
        if case .prompt(let authorization) = disclosure {
            guard let passwordProof, !passwordProof.isEmpty else {
                cancelDisclosure()
                throw PilotError.wrongPassword
            }
            disclosure = try await authorize(authorization, password: passwordProof)
        }
        guard case .value(let password) = disclosure else { throw PilotError.unavailable }
        let refreshed = try item(id)
        guard isProviderEligibleLogin(refreshed),
              let username = refreshed.fields.first(where: { $0.id == "username" })?.value
        else { throw PilotError.unavailable }
        return ProviderPassword(username: username, password: password)
    }

    /// Synchronous off-actor disclosure/copy/TOTP request (zero actor hop, zero await).
    public nonisolated func requestSync(_ operation: ItemOperation, item id: UUID) throws -> ItemDisclosure {
        let lookup: (selected: DecryptedVault.Item, promptID: UUID?) = try syncReadLock.withLock { state in
            guard !state.isBusy else { throw PilotError.unavailable }
            guard state.isOpen else { throw PilotError.locked }
            guard let selected = state.itemsByID[id] else { throw PilotError.unavailable }
            if selected.reprompt {
                let req = Prompt(id: UUID(), item: id, operation: operation)
                state.prompt = req
                return (selected, req.id)
            }
            return (selected, nil)
        }
        if let promptID = lookup.promptID {
            return .prompt(promptID)
        }
        return try performSync(operation, on: lookup.selected)
    }

    public func request(_ operation: ItemOperation, item id: UUID) throws -> ItemDisclosure {
        try requestSync(operation, item: id)
    }

    public func authorize(_ authorization: UUID, password: String) async throws -> ItemDisclosure {
        try await verifyAuthorization(authorization, password: password, verificationBegan: nil)
    }

    private func verifyAuthorization(
        _ authorization: UUID,
        password: String,
        verificationBegan: (@Sendable () async -> Void)?
    ) async throws -> ItemDisclosure {
        let requested = syncReadLock.withLock { $0.prompt }
        guard !busy, let requested, requested.id == authorization, opened != nil, let stored else { throw PilotError.locked }
        let version = revision
        let snapshot = stored.snapshot
        do {
            await verificationBegan?()
            _ = try await verifyMasterPassword(password, snapshot: snapshot)
        } catch {
            syncReadLock.withLock { state in
                if state.prompt == requested { state.prompt = nil }
            }
            throw error
        }
        let currentRevision = revision
        let stillMatching = syncReadLock.withLock { state -> Bool in
            guard currentRevision == version, state.prompt == requested else { return false }
            state.prompt = nil
            return true
        }
        guard stillMatching else { throw PilotError.locked }
        return try performSync(requested.operation, on: item(requested.item))
    }

    /// Synchronous off-actor disclosure cancellation (zero actor hop, zero await).
    public nonisolated func cancelDisclosureSync() {
        syncReadLock.withLock { state in
            state.prompt = nil
            state.lease = nil
        }
    }

    public func cancelDisclosure() {
        cancelDisclosureSync()
    }

    /// Synchronous off-actor TOTP lease clear (zero actor hop, zero await).
    public nonisolated func hideCodeSync(lease id: UUID) {
        syncReadLock.withLock { state in
            if state.lease?.id == id { state.lease = nil }
        }
    }

    public func hideCode(lease id: UUID) {
        hideCodeSync(lease: id)
    }

    /// Synchronous off-actor TOTP refresh (zero actor hop, zero await).
    /// Returns nil if locked, busy, or lease is missing/expired.
    public nonisolated func currentCodeSync(lease id: UUID) -> ItemCode? {
        try? codeSync(lease: id, at: .now)
    }

    public func currentCode(lease id: UUID) throws -> ItemCode {
        try codeSync(lease: id, at: .now)
    }

    /// Immediately clears the off-actor read snapshot (used on Lock/SignOut so reads fail closed in < 1 ms even if actor is busy).
    public nonisolated func invalidateReadSnapshotSync() {
        let priorProbe: Task<Bool, Never>? = syncReadLock.withLock { state in
            state.itemsByID.removeAll(keepingCapacity: false)
            state.isOpen = false
            state.isStale = true
            state.hasAccess = false
            state.isLocal = false
            state.account = nil
            state.prompt = nil
            state.lease = nil
            state.cachedAttachmentWriteSupport = nil
            let probe = state.inFlightAttachmentProbe?.task
            state.inFlightAttachmentProbe = nil
            return probe
        }
        priorProbe?.cancel()
    }

    #if CLAVIGER_FIXTURE_BUILD
    public func fixtureAuthorize(
        _ authorization: UUID,
        password: String,
        verificationBegan: @escaping @Sendable () async -> Void
    ) async throws -> ItemDisclosure {
        try await verifyAuthorization(authorization, password: password, verificationBegan: verificationBegan)
    }

    public func fixtureCode(lease id: UUID, at time: Date) throws -> ItemCode {
        try codeSync(lease: id, at: time)
    }
    #endif

    private nonisolated func codeSync(lease id: UUID, at time: Date) throws -> ItemCode {
        let seed: String = try syncReadLock.withLock { state in
            guard !state.isBusy, state.isOpen, let lease = state.lease, lease.id == id,
                  ContinuousClock.now < lease.expiresAt,
                  let seed = state.itemsByID[lease.item]?.totp else { throw PilotError.unavailable }
            return seed
        }
        return try NativeSDK.totp(seed: seed, at: time)
    }

    public func lock() {
        lock(releaseOwner: true)
    }

    private func lock(releaseOwner: Bool) {
        revision &+= 1
        busy = false
        syncing = false
        resumeSyncWaiters()
        opened = nil
        localTransport = nil
        offlineLocalEnvelopeKey = nil
        activeKeyfileData = nil
        pendingItemEdit = nil
        pendingPasskeyOffer = nil
        notification?.task.cancel()
        notification = nil
        #if os(macOS) || os(iOS)
        touchIDPrompt?.cancel()
        touchIDPrompt = nil
        #endif
        cancelDisclosure()
        #if os(iOS)
        if releaseOwner {
            storeOwner = nil
            storeOwnerToken = nil
        }
        #endif
    }

    #if os(iOS)
    /// Releases the exclusive store lock while backgrounded during an auto-lock grace period
    /// so the AutoFill Credential Provider extension can read the shared store without hitting `storeInUse`.
    /// If an operation is currently busy, defers the release until it completes while still backgrounded.
    public func releaseStoreOwnershipForBackground() {
        if busy || syncing {
            pendingBackgroundStoreRelease = true
            return
        }
        pendingBackgroundStoreRelease = false
        storeOwner = nil
        storeOwnerToken = nil
    }

    /// Cancels any deferred background store-lock release when the app returns to the foreground,
    /// and reacquires exclusive store ownership if a vault is still open.
    public func cancelBackgroundStoreRelease() throws {
        pendingBackgroundStoreRelease = false
        if opened != nil {
            _ = try ownStore(refreshIfReacquired: true)
        }
    }
    #endif

    public func logOut() throws {
        #if os(iOS)
        pendingBackgroundStoreRelease = false
        #endif
        let ownerToken = try ownStore()
        defer {
            if ownerToken == nil || storeOwnerToken == ownerToken {
                storeOwner = nil
                storeOwnerToken = nil
            }
        }
        lock(releaseOwner: false)
        #if os(macOS) || os(iOS)
        guard storage.removeTouchID(from: stored) else { throw PilotError.storage }
        #endif
        let pinKey = stored.map { pinAccountKey(for: $0.snapshot) }
        try storage.remove()
        storage.removeLocalVaultBookmark()
        cachedKeyfileData = nil
        localVaultPath = nil
        pendingRenewal?.task.cancel()
        pendingRenewal = nil
        pendingRotatedTokens.removeAll()
        stored = nil
        standardUploadRecovery.removeAll()
        standardUploadAttemptToken.removeAll()
        pendingLocalCreatedItem = nil
        retiredLocalCreatedDrafts.removeAll()
        enrolled = false
        if let pinKey {
            PINUnlockStore.shared.remove(for: pinKey)
        }
    }

    @discardableResult
    private func ownStore(refreshIfReacquired: Bool = false) throws -> UUID? {
        if storeOwner == nil {
            let owner = try storage.acquireOwner()
            if refreshIfReacquired {
                if let cached = try storage.read() {
                    stored = cached
                    enrolled = true
                    try commitPendingRotatedTokens()
                    if cached.snapshot.account.isLocal {
                        localVaultPath = storage.resolveLocalVaultBookmark()
                    } else {
                        localVaultPath = nil
                    }
                } else if enrolled {
                    // Only clear stored when an enrolled offline cache was removed externally;
                    // preserve the in-memory snapshot for online-only sessions (enrolled == false).
                    stored = nil
                    enrolled = false
                    localVaultPath = storage.resolveLocalVaultBookmark()
                }
            }
            let token = UUID()
            storeOwner = owner
            storeOwnerToken = token
            return token
        }
        return nil
    }

    private nonisolated func performSync(_ operation: ItemOperation, on selected: DecryptedVault.Item) throws -> ItemDisclosure {
        switch operation {
        case .reveal(let id), .copy(let id):
            guard let value = selected.fields.first(where: { $0.id == id })?.value else { throw PilotError.unavailable }
            return .value(value)
        case .showTOTP:
            guard let seed = selected.totp else { throw PilotError.unavailable }
            let code = try NativeSDK.totp(seed: seed, at: .now)
            let id = UUID()
            let newLease = CodeLease(id: id, item: selected.id, expiresAt: ContinuousClock.now.advanced(by: .seconds(120)))
            let stillOpen = syncReadLock.withLock { state -> Bool in
                guard state.isOpen, !state.isBusy else { return false }
                state.lease = newLease
                return true
            }
            guard stillOpen else { throw PilotError.locked }
            return .rotating(code, lease: id)
        case .copyTOTP:
            guard let seed = selected.totp else { throw PilotError.unavailable }
            return .value(try NativeSDK.totp(seed: seed, at: .now).code)
        }
    }

    private func item(_ id: UUID) throws -> DecryptedVault.Item {
        guard let opened else { throw PilotError.locked }
        guard let selected = opened.vault.items.first(where: { $0.id == id }) else { throw PilotError.unavailable }
        return selected
    }

    private func open(_ snapshot: Snapshot, password: String, allowShared: Bool = false) async throws -> (key: LocalVaultKey, vault: DecryptedVault) {
        try await Task.detached(priority: .userInitiated) {
            try snapshot.validate()
            let key = try LocalVaultKey(password: password, snapshot: snapshot)
            return (key, try NativeSDK.decrypt(snapshot, key: key, allowShared: allowShared))
        }.value
    }

    private func renew(refresh: String?, snapshot: Snapshot, transport: ReadOnlyTransport) async throws -> (response: TokenResponse, refresh: String) {
        // A lock invalidates disclosure, but a renewed credential belongs to the same
        // still-enrolled snapshot until sign-out or replacement. Join its pending renewal
        // if the user unlocks and syncs again before the first response returns.
        var available = refresh
        if let current = stored, current.snapshot.account == snapshot.account,
           current.snapshot.lastSync == snapshot.lastSync {
            available = current.refresh
        }
        guard let original = available else { throw PilotError.signInRequired }
        if let pendingRenewal, pendingRenewal.account == snapshot.account,
           pendingRenewal.lastSync == snapshot.lastSync, pendingRenewal.original == original {
            let token = try await pendingRenewal.task.value
            try rememberRenewal(token, replacing: original, from: snapshot)
            return (token, token.refreshToken ?? original)
        }

        let id = UUID()
        let task = Task {
            let (body, status) = try await transport.send(.refresh(token: original))
            guard status == 200 else { throw TokenResponse.refreshFailure(status: status, payload: body) }
            return try TokenResponse.decode(body)
        }
        pendingRenewal = PendingRenewal(id: id, account: snapshot.account, lastSync: snapshot.lastSync, original: original, task: task)
        defer { if pendingRenewal?.id == id { pendingRenewal = nil } }
        let token = try await task.value
        try rememberRenewal(token, replacing: original, from: snapshot)
        return (token, token.refreshToken ?? original)
    }

    private func releaseStoreOwnerIfIOS(token: UUID?) {
        #if os(iOS)
        guard let token, storeOwnerToken == token else { return }
        storeOwner = nil
        storeOwnerToken = nil
        #endif
    }

    private func commitPendingRotatedTokens() throws {
        guard !pendingRotatedTokens.isEmpty, var current = stored else { return }
        var remaining: [PendingRotatedToken] = []
        var modified = false
        for pending in pendingRotatedTokens {
            guard current.snapshot.account == pending.account,
                  current.snapshot.wrappedKey == pending.wrappedKey,
                  current.touchIDEnrollment == pending.enrollment else {
                remaining.append(pending)
                continue
            }
            if current.refresh == pending.refresh {
                continue
            }
            if current.refresh == pending.replacing {
                current = StoredVault(snapshot: current.snapshot, refresh: pending.refresh,
                                      touchIDEnrollment: current.touchIDEnrollment)
                modified = true
            }
        }
        if modified {
            try storage.save(current)
            stored = current
        }
        pendingRotatedTokens = remaining
    }

    private func queuePendingRotatedToken(account: Account, wrappedKey: String, enrollment: UUID?,
                                          replacing usedRefresh: String?, refresh: String) {
        pendingRotatedTokens.removeAll {
            $0.account == account &&
            $0.wrappedKey == wrappedKey &&
            $0.enrollment == enrollment &&
            $0.replacing == usedRefresh
        }
        pendingRotatedTokens.append(PendingRotatedToken(
            account: account,
            wrappedKey: wrappedKey,
            enrollment: enrollment,
            replacing: usedRefresh,
            refresh: refresh
        ))
    }

    private func rememberRenewal(_ token: TokenResponse, replacing usedRefresh: String?, from original: Snapshot) throws {
        guard let refreshed = token.refreshToken, refreshed != usedRefresh, let stored,
              stored.snapshot.account == original.account,
              stored.snapshot.wrappedKey == original.wrappedKey, stored.refresh == usedRefresh else { return }
        if enrolled {
            let ownerToken: UUID?
            do {
                ownerToken = try ownStore(refreshIfReacquired: true)
            } catch PilotError.storeInUse {
                // Store the rotated refresh token outside `stored` so restore()/reacquire() never overwrites it.
                queuePendingRotatedToken(
                    account: original.account,
                    wrappedKey: original.wrappedKey,
                    enrollment: stored.touchIDEnrollment,
                    replacing: usedRefresh,
                    refresh: refreshed
                )
                self.stored = StoredVault(snapshot: stored.snapshot, refresh: refreshed,
                                          touchIDEnrollment: stored.touchIDEnrollment)
                return
            }
            defer { if opened == nil { releaseStoreOwnerIfIOS(token: ownerToken) } }
            guard let currentStored = self.stored,
                  currentStored.snapshot.account == original.account,
                  currentStored.snapshot.wrappedKey == original.wrappedKey,
                  currentStored.touchIDEnrollment == stored.touchIDEnrollment,
                  currentStored.refresh == usedRefresh else { return }
            let replacement = StoredVault(snapshot: currentStored.snapshot, refresh: refreshed,
                                          touchIDEnrollment: currentStored.touchIDEnrollment)
            do {
                try storage.save(replacement)
                self.stored = replacement
            } catch {
                queuePendingRotatedToken(
                    account: currentStored.snapshot.account,
                    wrappedKey: currentStored.snapshot.wrappedKey,
                    enrollment: currentStored.touchIDEnrollment,
                    replacing: usedRefresh,
                    refresh: refreshed
                )
                self.stored = replacement
                throw error
            }
        } else {
            let replacement = StoredVault(snapshot: stored.snapshot, refresh: refreshed,
                                          touchIDEnrollment: stored.touchIDEnrollment)
            self.stored = replacement
        }
    }

    private func updateTokens(_ current: OpenVault, snapshot: Snapshot, refresh: String?) throws {
        let replacement = StoredVault(snapshot: snapshot, refresh: refresh,
                                      touchIDEnrollment: stored?.touchIDEnrollment)
        if enrolled {
            let ownerToken = try ownStore()
            defer { if opened == nil { releaseStoreOwnerIfIOS(token: ownerToken) } }
            try storage.save(replacement)
        }
        stored = replacement
        opened = current
    }

    private func apply(_ token: TokenResponse, to current: inout OpenVault) {
        current.access = token.accessToken
        current.expires = .now.addingTimeInterval(TimeInterval(token.expiresIn))
    }

    private func finishSync(_ operation: UInt64) {
        if revision == operation {
            syncing = false
            #if os(iOS)
            if !busy && pendingBackgroundStoreRelease {
                pendingBackgroundStoreRelease = false
                storeOwner = nil
                storeOwnerToken = nil
            }
            #endif
        }
        resumeSyncWaiters()
    }

    private func resumeSyncWaiters() {
        let waiters = syncWaiters
        syncWaiters.removeAll()
        for waiter in waiters {
            waiter.resume()
        }
    }

    private func waitForSyncIfNeeded() async {
        while syncing {
            await withCheckedContinuation { continuation in
                syncWaiters.append(continuation)
            }
        }
    }

    #if CLAVIGER_FIXTURE_BUILD
    public func fixtureSetSyncing(_ active: Bool) {
        syncing = active
        if !active {
            resumeSyncWaiters()
        }
    }

    public func fixtureIsSyncing() -> Bool {
        syncing
    }

    /// Deliberately blocks actor VaultSession's executor synchronously until `release` is signaled,
    /// proving nonisolated sync read paths remain completely immune to actor stalls.
    public func fixtureBlockActorSynchronously(started: DispatchSemaphore, release: DispatchSemaphore) {
        started.signal()
        release.wait()
    }

    public nonisolated func fixtureSetAttachmentConfigProbe(_ probe: (@Sendable () async -> Bool)?) {
        syncReadLock.withLock { state in
            state.attachmentConfigProbeOverride = probe
            state.cachedAttachmentWriteSupport = nil
            state.inFlightAttachmentProbe?.task.cancel()
            state.inFlightAttachmentProbe = nil
        }
    }

    public nonisolated func fixtureSimulateOnlineAccountForAttachmentCache(server: String = "https://vault.example.test") {
        syncReadLock.withLock { state in
            let onlineAccount = Account(server: server, id: state.account?.id ?? UUID(), email: state.account?.email ?? "test@claviger.invalid", device: UUID())
            state.account = onlineAccount
            state.isLocal = false
            state.isStale = false
            state.hasAccess = true
            state.syncGeneration &+= 1
            state.cachedAttachmentWriteSupport = nil
            state.inFlightAttachmentProbe?.task.cancel()
            state.inFlightAttachmentProbe = nil
        }
    }

    public nonisolated func fixtureSetHasAccessForTesting(_ hasAccess: Bool) {
        syncReadLock.withLock { state in
            state.hasAccess = hasAccess
            state.syncGeneration &+= 1
        }
    }

    public nonisolated func fixtureAttachmentConfigProbeCount() -> Int {
        syncReadLock.withLock { $0.attachmentConfigProbeCount }
    }

    public nonisolated func fixtureAttachmentSnapshotDecodeCount() -> Int {
        syncReadLock.withLock { $0.attachmentSnapshotDecodeCount }
    }

    public nonisolated func fixtureResetAttachmentCounters() {
        syncReadLock.withLock {
            $0.attachmentConfigProbeCount = 0
            $0.attachmentSnapshotDecodeCount = 0
        }
    }
    #endif

    #if DEBUG || CLAVIGER_FIXTURE_BUILD
    var currentAccountForTesting: Account? { stored?.snapshot.account }
    var currentKeyForTesting: LocalVaultKey? { opened?.key }
    var currentLocalTransportForTesting: (any VaultTransport)? { localTransport }
    func recordPendingAttachmentItemForTesting(_ itemID: UUID) {
        syncReadLock.withLock { state in
            state.pendingAttachmentItemID = itemID
            state.pendingAttachmentOwnerEligible = state.itemsByID[itemID].map { $0.organizationId == nil } ?? false
        }
    }
    func setStandardUploadRecoveryForTesting(_ key: String, pending: StandardUploadPending) {
        standardUploadRecovery[key] = pending
    }
    func hasStandardUploadRecoveryForTesting(_ key: String) -> Bool {
        standardUploadRecovery[key] != nil
    }
    func standardUploadRecoveryAttachmentIDForTesting(_ key: String) -> String? {
        standardUploadRecovery[key]?.attachmentID
    }
    func standardUploadAttemptTokenCountForTesting() -> Int {
        standardUploadAttemptToken.count
    }
    func setLocalCreatePostSyncFailureOnceForTesting() {
        failNextLocalCreatePostSync = true
    }
    func draftConfirmationOutcomeForTesting(
        for presentation: VaultPresentation,
        name title: String,
        notes: String,
        details: NewItemDetails?,
        additionalDraftFields: [String] = [],
        submittedCurrentDraft: Bool
    ) throws -> NewItemSubmissionOutcome {
        #if CLAVIGER_WRITE_BUILD
        try draftConfirmationOutcome(
            for: presentation,
            name: title,
            notes: notes,
            details: details,
            additionalDraftFields: additionalDraftFields,
            submittedCurrentDraft: submittedCurrentDraft
        )
        #else
        throw PilotError.editUnsupported
        #endif
    }
    #endif

    private func begin() throws -> UInt64 {
        guard !busy, !syncing else { throw PilotError.unavailable }
        #if os(iOS)
        if opened != nil {
            _ = try ownStore(refreshIfReacquired: true)
        }
        #endif
        busy = true
        return revision
    }

    private func finish(_ operation: UInt64) {
        if revision == operation { busy = false }
    }

    private func checked(_ operation: UInt64) throws {
        guard operation == revision, !Task.isCancelled else { throw PilotError.locked }
    }

    private func authenticationError(_ payload: Data, status: Int) -> PilotError {
        guard status == 400 || status == 401 else { return .network }
        return TokenResponse.authenticationFailure(payload)
    }
}
