import AppKit
import ClavigerCore
import Observation
import SwiftUI

@Observable @MainActor
final class VaultModel {
    enum Phase { case starting, signedOut, locked, open }
    struct Verification: Identifiable {
        let id: UUID
        let item: UUID
        let operation: ItemOperation
    }

    private let session: VaultSession
    private let clipboard = ClipboardLease()
    private(set) var revision: UInt64 = 0
    private var disclosureRevision: UInt64 = 0
    private var lastActivity = ContinuousClock.now
    private var authorization: UUID?
    private var codeLease: UUID?

    var phase = Phase.starting
    var pending = false
    var alert: String?
    var status: String?
    var lastSyncError: String?
    var attachmentUploadingName: String?
    var attachmentError: String?
    var server = UserDefaults.standard.string(forKey: "pref.lastServerURL") ?? "" {
        didSet {
            let trimmed = server.trimmingCharacters(in: .whitespacesAndNewlines)
            if !trimmed.isEmpty && !trimmed.hasPrefix("local://") {
                UserDefaults.standard.set(trimmed, forKey: "pref.lastServerURL")
            }
        }
    }
    var email = UserDefaults.standard.string(forKey: "pref.lastEmail") ?? "" {
        didSet {
            let trimmed = email.trimmingCharacters(in: .whitespacesAndNewlines)
            if !trimmed.isEmpty {
                UserDefaults.standard.set(trimmed, forKey: "pref.lastEmail")
            }
        }
    }
    var isLocalVault = false
    var localVaultURL: URL?
    var rememberOffline = true
    var showOnlineSignIn = false
    var showAuthenticator = false
    var touchIDCanEnroll = false
    var touchIDEnrolled = false
    var pinEnrolled = false
    var pinLength: PINLength = .six
    var liveSync = UserDefaults.standard.bool(forKey: "vaultLiveSync") {
        didSet { UserDefaults.standard.set(liveSync, forKey: "vaultLiveSync") }
    }
    var vault: VaultPresentation? {
        didSet { vaultGeneration &+= 1 }
    }
    private(set) var vaultGeneration = 0
    var detail: ItemDetail?
    var verification: Verification?
    var selection: UUID?
    var revealed = [String: String]()
    var code: ItemCode?
    var generatedPassword = ""
    var searchFocusRequest = UUID()
    var openSettingsRequest = UUID()
    var touchIDSetupRequested = false
    var searchPresented = false
    var verificationError: String?
    var healthFindingsCount = 0
    private(set) var cachedHealthReport: (generation: Int, report: VaultHealthReport)?
    private(set) var healthReportFailed = false
    var quickAccessOpenItemRequest: (token: UUID, itemID: UUID)?
    var generatorOpen = false
    var newItemOpen = false
    var editItemOpen = false
    var archiveItemTarget: UUID?
    var activeBrowserTab: NativeMessagingActiveTab?

    @ObservationIgnored var onPhaseChanged: ((Phase) -> Void)?
    @ObservationIgnored private var selectionTask: Task<Void, Never>?
    @ObservationIgnored private var loadedSelection: UUID?
    @ObservationIgnored private var healthTask: Task<Void, Never>?
    @ObservationIgnored private var healthTaskGeneration: Int?

    init(stateDirectory: URL, fixtureCA: Data?) { session = VaultSession(stateDirectory: stateDirectory, fixtureCA: fixtureCA) }

    func restore() async {
        guard phase == .starting else { return }
        do {
            if let account = try await session.restore() {
                server = account.server
                email = account.email
                isLocalVault = await session.isLocalVault()
                localVaultURL = await session.localVaultURL()
                rememberOffline = true
                phase = .locked
                await refreshTouchID()
            } else {
                phase = .signedOut
            }
        } catch {
            phase = .signedOut
            showOnlineSignIn = true
            alert = readable(error)
        }
        onPhaseChanged?(phase)
    }

    func signIn(_ password: String, code: String) {
        guard !pending, phase == .signedOut || phase == .locked else { return }
        let current = revision
        let credentials = (server: server, email: email, offline: rememberOffline)
        pending = true
        alert = nil
        Task {
            defer { if current == revision { pending = false } }
            do {
                let result = try await session.signIn(server: credentials.server, email: credentials.email, password: password,
                                                      code: code, offline: credentials.offline)
                guard current == revision else { return }
                if let account = await session.lockedAccount() {
                    server = account.server
                    email = account.email
                }
                await autoEnrollTouchIDIfAppropriate(password: password)
                await refreshTouchID()
                guard current == revision else { return }
                present(result)
            } catch {
                guard current == revision else { return }
                if (error as? PilotError) == .authenticationCode { showAuthenticator = true }
                alert = readable(error)
            }
        }
    }

    func unlock(_ password: String, keyfileURL: URL? = nil) {
        guard !pending, phase == .locked else { return }
        let current = revision
        pending = true
        alert = nil
        Task { _ = await performUnlock(password, keyfileURL: keyfileURL, expectedRevision: current) }
    }

    func unlockAndAwait(_ password: String, keyfileURL: URL? = nil) async -> Bool {
        guard !pending, phase == .locked else { return phase == .open }
        let current = revision
        pending = true
        alert = nil
        return await performUnlock(password, keyfileURL: keyfileURL, expectedRevision: current)
    }

    private func performUnlock(_ password: String, keyfileURL: URL?, expectedRevision current: UInt64) async -> Bool {
        guard current == revision, phase == .locked else {
            if current == revision { pending = false }
            return false
        }
        do {
            let keyfile = try keyfileURL.map { try LocalVaultEnvelope.coordinatedRead(at: $0) }
            let result = try await session.unlock(password: password, keyfileData: keyfile)
            guard current == revision, phase == .locked else { return false }
            await autoEnrollTouchIDIfAppropriate(password: password)
            await refreshTouchID()
            guard current == revision, phase == .locked else { return false }
            present(result)
            pending = false
            if result.stale {
                _ = beginSync(userInitiated: false)
            }
            return true
        } catch {
            if current == revision {
                pending = false
                alert = readable(error)
            }
            return false
        }
    }

    func unlockWithTouchID() {
        guard !pending, phase == .locked, touchIDEnrolled else { return }
        let current = revision
        pending = true
        alert = nil
        Task { _ = await performUnlockWithTouchID(expectedRevision: current) }
    }

    func unlockWithTouchIDAndAwait() async -> Bool {
        guard !pending, phase == .locked, touchIDEnrolled else { return phase == .open }
        let current = revision
        pending = true
        alert = nil
        return await performUnlockWithTouchID(expectedRevision: current)
    }

    private func performUnlockWithTouchID(expectedRevision current: UInt64) async -> Bool {
        guard current == revision, phase == .locked else {
            if current == revision { pending = false }
            return false
        }
        do {
            let result = try await session.unlockWithTouchID()
            guard current == revision, phase == .locked else { return false }
            present(result)
            pending = false
            if result.stale {
                _ = beginSync(userInitiated: false)
            }
            return true
        } catch {
            if current == revision {
                pending = false
                alert = readable(error)
            }
            return false
        }
    }

    func unlockWithPIN(_ pin: String) {
        guard !pending, phase == .locked, pinEnrolled else { return }
        let current = revision
        pending = true
        alert = nil
        Task { _ = await performUnlockWithPIN(pin, expectedRevision: current) }
    }

    func unlockWithPINAndAwait(_ pin: String) async -> Bool {
        guard !pending, phase == .locked, pinEnrolled else { return phase == .open }
        let current = revision
        pending = true
        alert = nil
        return await performUnlockWithPIN(pin, expectedRevision: current)
    }

    private func performUnlockWithPIN(_ pin: String, expectedRevision current: UInt64) async -> Bool {
        guard current == revision, phase == .locked else {
            if current == revision { pending = false }
            return false
        }
        do {
            let result = try await session.unlockWithPIN(pin)
            guard current == revision, phase == .locked else { return false }
            await refreshTouchID()
            guard current == revision, phase == .locked else { return false }
            present(result)
            pending = false
            if result.stale {
                _ = beginSync(userInitiated: false)
            }
            return true
        } catch {
            await refreshTouchID()
            if current == revision {
                pending = false
                alert = (error as? LocalizedError)?.errorDescription ?? readable(error)
            }
            return false
        }
    }

    func enrollPIN(_ pin: String, length: PINLength) {
        guard phase == .open, !pending else { return }
        let current = revision
        pending = true
        alert = nil
        Task {
            defer { if current == revision { pending = false } }
            do {
                try await session.enrollPIN(pin, length: length)
                guard current == revision else { return }
                await refreshTouchID()
                if current == revision { status = "\(length.rawValue)-digit PIN enabled." }
            } catch {
                await refreshTouchID()
                if current == revision { alert = (error as? LocalizedError)?.errorDescription ?? readable(error) }
            }
        }
    }

    func disablePIN() {
        guard phase == .open, !pending else { return }
        Task {
            await session.disablePIN()
            await refreshTouchID()
            status = "PIN unlock disabled."
        }
    }

    func enableTouchID(password: String) async throws {
        guard phase == .open, !pending, verification == nil else { throw PilotError.locked }
        let current = revision
        pending = true
        alert = nil
        defer { if current == revision { pending = false } }
        do {
            try await session.enrollTouchID(password: password)
            UserDefaults.standard.set(false, forKey: "pref.touchIDUserDisabled")
            guard current == revision else { throw PilotError.locked }
            await refreshTouchID()
            if current == revision { status = "Touch ID enabled." }
        } catch {
            await refreshTouchID()
            throw error
        }
    }

    private func autoEnrollTouchIDIfAppropriate(password: String) async {
        guard !password.isEmpty, !UserDefaults.standard.bool(forKey: "pref.touchIDUserDisabled") else { return }
        let state = await session.touchIDState()
        guard state.canEnroll && !state.enrolled else { return }
        try? await session.enrollTouchID(password: password)
    }

    func setTouchID(password: String?) {
        guard phase == .open, !pending, verification == nil else { return }
        let current = revision
        pending = true
        alert = nil
        Task {
            defer { if current == revision { pending = false } }
            do {
                if let password {
                    try await session.enrollTouchID(password: password)
                    UserDefaults.standard.set(false, forKey: "pref.touchIDUserDisabled")
                } else {
                    try await session.disableTouchID()
                    UserDefaults.standard.set(true, forKey: "pref.touchIDUserDisabled")
                }
                guard current == revision else { return }
                await refreshTouchID()
                if current == revision { status = password == nil ? "Touch ID disabled." : "Touch ID enabled." }
            } catch {
                await refreshTouchID()
                if current == revision { alert = readable(error) }
            }
        }
    }

    private func refreshTouchID() async {
        let current = revision
        let state = await session.touchIDState()
        let pin = await session.pinState()
        guard current == revision else { return }
        touchIDCanEnroll = state.canEnroll
        touchIDEnrolled = state.enrolled
        pinEnrolled = pin.enrolled
        if let length = pin.length { pinLength = length }
    }

    func sync() {
        _ = beginSync(userInitiated: true)
    }

    func createLocalVault(at url: URL, password: String, keyfileURL: URL? = nil) {
        guard !pending, phase == .signedOut || phase == .locked else { return }
        let current = revision
        pending = true
        alert = nil
        Task {
            defer { if current == revision { pending = false } }
            do {
                let keyfileData = try keyfileURL.map { try LocalVaultEnvelope.coordinatedRead(at: $0) }
                let result = try await session.createLocalVault(at: url, password: password, keyfileData: keyfileData)
                guard current == revision else { return }
                isLocalVault = true
                localVaultURL = url
                server = "local://\(url.path)"
                email = url.lastPathComponent
                rememberOffline = true
                await refreshTouchID()
                guard current == revision else { return }
                present(result)
            } catch {
                if current == revision { alert = readable(error) }
            }
        }
    }

    func openLocalVault(at url: URL, password: String, keyfileURL: URL? = nil) {
        guard !pending, phase == .signedOut || phase == .locked else { return }
        let current = revision
        pending = true
        alert = nil
        Task {
            defer { if current == revision { pending = false } }
            do {
                let keyfileData = try keyfileURL.map { try LocalVaultEnvelope.coordinatedRead(at: $0) }
                let result = try await session.openLocalVault(at: url, password: password, keyfileData: keyfileData)
                guard current == revision else { return }
                isLocalVault = true
                localVaultURL = url
                server = "local://\(url.path)"
                email = url.lastPathComponent
                rememberOffline = true
                await refreshTouchID()
                guard current == revision else { return }
                present(result)
            } catch {
                if current == revision { alert = readable(error) }
            }
        }
    }

    func watchForVaultChanges() async {
        guard !isLocalVault else { return }
        let current = revision
        while current == revision, liveSync, phase == .open, !Task.isCancelled {
            do {
                try await session.waitForVaultChange()
                try await Task.sleep(for: .seconds(1))
                while pending && current == revision {
                    try await Task.sleep(for: .milliseconds(250))
                }
                guard current == revision, liveSync, !Task.isCancelled else { return }
                await beginSync(userInitiated: false)?.value
            } catch {
                if Task.isCancelled || current != revision { return }
                if (error as? PilotError) == .reauthenticate {
                    await beginSync(userInitiated: false)?.value
                }
                try? await Task.sleep(for: .seconds(15))
            }
        }
    }

    private func beginSync(userInitiated: Bool) -> Task<Void, Never>? {
        guard phase == .open, !pending else { return nil }
        if userInitiated { activity() }
        let current = revision
        pending = true
        alert = nil
        status = nil
        dismissDisclosure()
        return Task {
            defer { if current == revision { pending = false } }
            do {
                let fresh = try await session.sync()
                guard current == revision else { return }
                lastSyncError = nil
                present(fresh, userActivity: userInitiated)
                await selectionTask?.value
            } catch {
                guard current == revision else { return }
                lastSyncError = readable(error)
                if let failure = error as? PilotError, [.reauthenticate, .unsupportedPolicy].contains(failure) {
                    resetPresentation(next: .signedOut)
                    alert = readable(error)
                } else {
                    let last = try? await session.presentation()
                    guard current == revision else { return }
                    if let last {
                        present(last, userActivity: false)
                        await selectionTask?.value
                    } else {
                        // Revocation closes the core even if local cleanup fails.
                        resetPresentation(next: .signedOut)
                        showOnlineSignIn = true
                    }
                    if userInitiated || phase == .signedOut { alert = readable(error) }
                }
            }
        }
    }

    private(set) var activeInteractiveEditDraftID: UUID?

    var hasActiveInteractiveItemEdit: Bool {
        activeInteractiveEditDraftID != nil
    }

    func prepareItemEdit(_ item: UUID, password: String?) async throws -> ItemEditDraft {
        guard phase == .open, !pending else { throw PilotError.unavailable }
        activity()
        dismissDisclosure()
        let current = revision
        pending = true
        defer { if current == revision { pending = false } }
        let draft = try await session.prepareItemEdit(item: item, passwordProof: password)
        guard current == revision, phase == .open else {
            await session.cancelItemEdit(draft.id)
            throw PilotError.locked
        }
        activeInteractiveEditDraftID = draft.id
        return draft
    }

    func saveItemEdit(_ draft: ItemEditDraft, change: ItemEdit, passwordProof: String? = nil) async throws {
        try await saveItemEdits(draft, changes: [change], passwordProof: passwordProof)
    }

    func saveItemEdits(_ draft: ItemEditDraft, changes: [ItemEdit], passwordProof: String? = nil) async throws {
        guard phase == .open, !pending else { throw PilotError.unavailable }
        activity()
        let current = revision
        pending = true
        defer { if current == revision { pending = false } }
        let result = try await session.saveItemEdits(draft.id, changes: changes, passwordProof: passwordProof)
        if activeInteractiveEditDraftID == draft.id {
            activeInteractiveEditDraftID = nil
        }
        guard current == revision else { throw PilotError.locked }
        present(result)
        await selectionTask?.value
    }

    func refreshItemEdit(_ ticket: UUID) async {
        try? await session.refreshPendingItemEdit(ticket)
    }

    func cancelItemEdit(_ ticket: UUID) {
        if activeInteractiveEditDraftID == ticket {
            activeInteractiveEditDraftID = nil
        }
        Task { await session.cancelItemEdit(ticket) }
    }

    func changeItemLifecycle(_ item: UUID, action: ItemLifecycleAction, password: String) async throws {
        guard phase == .open, !pending else { throw PilotError.unavailable }
        activity()
        dismissDisclosure()
        let current = revision
        pending = true
        defer { if current == revision { pending = false } }
        let result = try await session.changeItemLifecycle(item, action: action, password: password)
        guard current == revision else { throw PilotError.locked }
        present(result)
    }

    func permanentDelete(_ item: UUID) {
        guard phase == .open, !pending else { return }
        activity()
        dismissDisclosure()
        let current = revision
        pending = true
        alert = nil
        Task {
            defer { if current == revision { pending = false } }
            do {
                let result = try await session.permanentDelete(item)
                guard current == revision else { return }
                present(result)
                status = "Item permanently deleted."
            } catch {
                if current == revision { alert = readable(error) }
            }
        }
    }

    func emptyTrash() {
        let trashedIDs = (vault?.inactive ?? []).filter { $0.state == .trash }.map(\.id)
        guard phase == .open, !pending, !trashedIDs.isEmpty else { return }
        activity()
        dismissDisclosure()
        let current = revision
        pending = true
        alert = nil
        Task {
            defer { if current == revision { pending = false } }
            do {
                let result = try await session.emptyTrash(trashedIDs)
                guard current == revision else { return }
                present(result)
                status = "Trash emptied."
            } catch {
                if current == revision { alert = readable(error) }
            }
        }
    }

    func createFolder(name: String) {
        let trimmed = name.trimmingCharacters(in: .whitespacesAndNewlines)
        guard phase == .open, !pending, !trimmed.isEmpty else { return }
        activity()
        let current = revision
        pending = true
        alert = nil
        Task {
            defer { if current == revision { pending = false } }
            do {
                let result = try await session.createFolder(name: trimmed)
                guard current == revision else { return }
                present(result)
                status = "Folder created."
            } catch {
                if current == revision { alert = readable(error) }
            }
        }
    }

    func renameFolder(_ id: UUID, name: String) {
        let trimmed = name.trimmingCharacters(in: .whitespacesAndNewlines)
        guard phase == .open, !pending, !trimmed.isEmpty else { return }
        activity()
        let current = revision
        pending = true
        alert = nil
        Task {
            defer { if current == revision { pending = false } }
            do {
                let result = try await session.renameFolder(id, name: trimmed)
                guard current == revision else { return }
                present(result)
                status = "Folder renamed."
            } catch {
                if current == revision { alert = readable(error) }
            }
        }
    }

    func deleteFolder(_ id: UUID) {
        guard phase == .open, !pending else { return }
        activity()
        let current = revision
        pending = true
        alert = nil
        Task {
            defer { if current == revision { pending = false } }
            do {
                let result = try await session.deleteFolder(id)
                guard current == revision else { return }
                present(result)
                status = "Folder deleted."
            } catch {
                if current == revision { alert = readable(error) }
            }
        }
    }

    func createItem(name: String, notes: String, details: NewItemDetails?,
                    totp: String? = nil, uris: [EditableURI] = [], customFields: [EditableCustomField] = [],
                    folderID: UUID? = nil, favorite: Bool = false, reprompt: Bool = false,
                    pendingAttachments: [URL] = []) async -> Bool {
        let trimmedName = name.trimmingCharacters(in: .whitespacesAndNewlines)
        guard phase == .open, !pending, !trimmedName.isEmpty else { return false }
        let existingIDs = Set((vault?.items ?? []).map(\.id))
        activity()
        dismissDisclosure()
        let current = revision
        pending = true
        alert = nil
        defer { if current == revision { pending = false } }
        do {
            let view = try await session.createItem(name: trimmedName, notes: notes, details: details)
            guard current == revision else { return false }
            present(view)
            let createdID: UUID?
            if case .saved(let id) = view.itemCreation, !existingIDs.contains(id) {
                createdID = id
            } else {
                createdID = nil
            }
            var extraEdits = [ItemEdit]()
            if let totp = totp?.trimmingCharacters(in: .whitespacesAndNewlines), !totp.isEmpty {
                extraEdits.append(.totp(totp))
            }
            let nonEmptyURIs = uris.filter { !$0.uri.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty }
            if nonEmptyURIs.count > 1 || nonEmptyURIs.first?.match != nil {
                extraEdits.append(.uris(nonEmptyURIs))
            }
            if !customFields.isEmpty {
                extraEdits.append(.customFields(customFields))
            }
            if let folderID {
                extraEdits.append(.folder(folderID))
            }
            if favorite {
                extraEdits.append(.favorite(true))
            }
            if reprompt {
                extraEdits.append(.reprompt(true))
            }
            var partialFailure = false
            if let createdID, !pendingAttachments.isEmpty {
                for url in pendingAttachments {
                    guard current == revision else { return false }
                    do {
                        let receipt = try await session.changeAttachment(item: createdID, change: .upload(url), passwordProof: "")
                        if current == revision { present(receipt.vault) }
                    } catch {
                        partialFailure = true
                        if current == revision { alert = "Item created, but attachment \(url.lastPathComponent) failed: \(readable(error))" }
                    }
                }
            }
            guard current == revision else { return false }
            if let createdID, !extraEdits.isEmpty {
                do {
                    let draft = try await session.prepareItemEdit(item: createdID, passwordProof: nil)
                    let updated = try await session.saveItemEdits(draft.id, changes: extraEdits)
                    if current == revision { present(updated) }
                } catch {
                    partialFailure = true
                    if current == revision { alert = "Item created, but extra fields could not be saved: \(readable(error))" }
                }
            }
            guard current == revision else { return false }
            switch view.itemCreation {
            case .saved:
                if let acknowledged = try? await session.acknowledgeCreate(closeUnconfirmed: false), current == revision {
                    present(acknowledged)
                }
                return !partialFailure
            case .uncertain:
                alert = "The item may have been created, but confirmation was lost. Sync to verify."
                return false
            case .historyUnavailable:
                alert = "Local create history is unavailable. Reset create history or sync to continue."
                return false
            case .available, .unavailable:
                alert = "The item could not be saved."
                return false
            }
        } catch {
            guard current == revision else { return false }
            let remaining = try? await session.presentation()
            guard current == revision else { return false }
            if let remaining {
                present(remaining)
                if remaining.itemCreation == .uncertain {
                    return true
                }
            } else {
                resetPresentation(next: .signedOut)
            }
            alert = readable(error)
            return false
        }
    }

    func acknowledgeCreate(closeUnconfirmed: Bool = false, resetHistory: Bool = false) async {
        guard phase == .open, !pending else { return }
        let current = revision
        pending = true
        defer { if current == revision { pending = false } }
        do {
            let fresh = if resetHistory {
                try await session.resetCreateHistory()
            } else {
                try await session.acknowledgeCreate(closeUnconfirmed: closeUnconfirmed)
            }
            if current == revision { present(fresh) }
        } catch {
            if current == revision { alert = readable(error) }
        }
    }

    func lock() {
        guard phase == .open || pending else { return }
        let next: Phase = phase == .signedOut ? .signedOut : .locked
        resetPresentation(next: next)
        let current = revision
        pending = true
        Task {
            await session.lock()
            let account = await session.lockedAccount()
            guard current == revision else { return }
            if let account {
                phase = .locked
                server = account.server
                email = account.email
            }
            await refreshTouchID()
            guard current == revision else { return }
            pending = false
        }
    }

    func signOut() {
        resetPresentation(next: .locked)
        touchIDCanEnroll = false
        touchIDEnrolled = false
        let current = revision
        pending = true
        Task {
            defer { if current == revision { pending = false } }
            do {
                try await session.logOut()
                guard current == revision else { return }
                phase = .signedOut
                showAuthenticator = false
                showOnlineSignIn = false
                rememberOffline = false
                isLocalVault = false
                localVaultURL = nil
                email = ""
                server = ""
            } catch {
                if current == revision { alert = readable(error) }
            }
        }
    }

    func ensureHealthReport(force: Bool = false) {
        guard phase == .open else { return }
        let generation = vaultGeneration
        if !force {
            if cachedHealthReport?.generation == generation { return }
            if healthTask != nil && healthTaskGeneration == generation { return }
        }
        healthTask?.cancel()
        healthTask = nil
        healthTaskGeneration = generation
        healthReportFailed = false
        let current = revision
        healthTask = Task { [weak self] in
            guard let self else { return }
            do {
                let report = try await self.session.healthReport()
                guard !Task.isCancelled, current == self.revision, self.phase == .open, self.vaultGeneration == generation else { return }
                self.cachedHealthReport = (generation, report)
                self.healthReportFailed = false
                self.healthFindingsCount = Set(report.reused.map(\.id) + report.short.map(\.id)).count
            } catch is CancellationError {
                if self.healthTaskGeneration == generation {
                    self.healthTask = nil
                    self.healthTaskGeneration = nil
                }
                if self.phase == .open, self.vaultGeneration == generation, self.cachedHealthReport?.generation != generation {
                    self.ensureHealthReport()
                }
                return
            } catch {
                guard !Task.isCancelled, current == self.revision, self.phase == .open, self.vaultGeneration == generation else { return }
                self.healthReportFailed = true
            }
            if self.healthTaskGeneration == generation {
                self.healthTask = nil
                self.healthTaskGeneration = nil
            }
        }
    }

    func openItemFromQuickAccess(_ itemID: UUID) {
        quickAccessOpenItemRequest = (UUID(), itemID)
        select(itemID)
    }

    func healthReport(for generation: Int) async throws -> VaultHealthReport {
        guard phase == .open, vaultGeneration == generation else { throw CancellationError() }
        if let cached = cachedHealthReport, cached.generation == generation {
            return cached.report
        }
        let report = try await session.healthReport()
        guard phase == .open, vaultGeneration == generation else { throw CancellationError() }
        cachedHealthReport = (generation, report)
        healthReportFailed = false
        healthFindingsCount = Set(report.reused.map(\.id) + report.short.map(\.id)).count
        return report
    }

    func select(_ id: UUID?) {
        selection = id
        syncSelection(id)
    }

    func syncSelection(_ id: UUID?) {
        if id == loadedSelection, id == nil ? detail == nil : detail?.summary.id == id {
            return
        }
        loadedSelection = id
        selectionTask?.cancel()
        selectionTask = nil
        activity()
        dismissDisclosure()
        alert = nil
        detail = nil
        let current = revision
        let disclosure = disclosureRevision
        selectionTask = Task {
            await session.cancelDisclosure()
            guard !Task.isCancelled else { return }
            if let id { await reloadDetail(id, at: current, disclosure: disclosure) }
        }
    }

    func performCopy(_ operation: ItemOperation, item: UUID) async -> Bool {
        guard phase == .open else { return false }
        activity()
        let current = revision
        do {
            let result = try await session.request(operation, item: item)
            guard current == revision else { return false }
            return apply(result, item: item, operation: operation)
        } catch {
            if current == revision { alert = readable(error) }
            return false
        }
    }

    func resolveLoginForAutofill(itemID: UUID) async -> Result<NativeMessagingFillPayload, NativeMessagingError> {
        guard phase == .open else { return .failure(.locked) }
        let current = revision
        guard let summary = vault?.items.first(where: { $0.id == itemID }) else {
            return .failure(.notFound)
        }
        if summary.reprompt {
            return .failure(.repromptRequired)
        }
        activity()
        var username = ""
        var password = ""
        var totp: String?

        if let userDisclosure = try? await session.request(.copy(field: "username"), item: itemID) {
            guard current == revision, phase == .open else { return .failure(.locked) }
            switch userDisclosure {
            case .value(let val): username = val
            case .prompt: return .failure(.repromptRequired)
            case .rotating: break
            }
        }
        guard current == revision, phase == .open else { return .failure(.locked) }
        do {
            let passDisclosure = try await session.request(.copy(field: "password"), item: itemID)
            guard current == revision, phase == .open else { return .failure(.locked) }
            switch passDisclosure {
            case .value(let val): password = val
            case .prompt: return .failure(.repromptRequired)
            case .rotating: break
            }
        } catch {
            guard current == revision, phase == .open else { return .failure(.locked) }
            if username.isEmpty {
                return .failure(.failed(readable(error)))
            }
        }
        if summary.hasTOTP, let totpDisclosure = try? await session.request(.copyTOTP, item: itemID) {
            guard current == revision, phase == .open else { return .failure(.locked) }
            if case .value(let code) = totpDisclosure {
                totp = code
            }
        }
        guard current == revision, phase == .open else { return .failure(.locked) }
        return .success(NativeMessagingFillPayload(itemId: itemID, username: username, password: password, totp: totp))
    }

    func request(_ operation: ItemOperation, item: UUID) {
        guard phase == .open, selection == item, !pending else { return }
        activity()
        let current = revision
        let requestedAt = disclosureRevision
        Task {
            do {
                let result = try await session.request(operation, item: item)
                guard current == revision, requestedAt == disclosureRevision, selection == item else { return }
                apply(result, item: item, operation: operation)
            } catch {
                if current == revision, requestedAt == disclosureRevision, selection == item { alert = readable(error) }
            }
        }
    }

    var attachmentSelectionRevision: UInt64 { disclosureRevision }

    func saveAttachment(_ attachment: VaultAttachment, item: UUID, selectedAt: UInt64, to destination: URL, proof: String?) async {
        guard phase == .open, selection == item, selectedAt == disclosureRevision, !pending else { return }
        activity()
        let current = revision
        pending = true
        defer { if current == revision { pending = false } }
        do {
            let contents = try await session.downloadAttachment(item: item, attachment: attachment.id, passwordProof: proof)
            guard current == revision, selectedAt == disclosureRevision, selection == item else { return }
            try contents.write(to: destination, options: .atomic)
            status = "Attachment saved."
        } catch {
            guard current == revision, selectedAt == disclosureRevision, selection == item else { return }
            alert = readable(error)
        }
    }

    func attachmentWriteState(item: UUID) async -> AttachmentWriteState {
        let selectedAt = disclosureRevision
        let state = await session.attachmentWriteState(item: item)
        return phase == .open && selection == item && selectedAt == disclosureRevision ? state : .unavailable
    }

    func changeAttachment(item: UUID, selectedAt: UInt64, change: AttachmentChange, proof: String) async -> Bool {
        guard phase == .open, selection == item, selectedAt == disclosureRevision, !pending else { return false }
        activity()
        let current = revision
        pending = true
        alert = nil
        attachmentError = nil
        switch change {
        case .upload(let url): attachmentUploadingName = url.lastPathComponent
        case .remove: attachmentUploadingName = "attachment"
        case .retry: attachmentUploadingName = "pending attachment"
        }
        defer {
            if current == revision {
                pending = false
                attachmentUploadingName = nil
            }
        }
        do {
            let receipt = try await session.changeAttachment(item: item, change: change, passwordProof: proof)
            guard current == revision, selectedAt == disclosureRevision, selection == item else { return false }
            vault = receipt.vault
            let updated = try await session.detail(for: item)
            guard current == revision, selectedAt == disclosureRevision, selection == item else { return false }
            detail = updated
            status = receipt.removed ? "Attachment removed." : "Attachment uploaded."
            return true
        } catch {
            if current == revision {
                let msg = readable(error)
                attachmentError = msg
                alert = msg
            }
            return false
        }
    }

    func discardAttachmentRecovery(item: UUID) async {
        guard phase == .open, selection == item, !pending else { return }
        let current = revision
        do {
            try await session.discardAttachmentRecovery()
            if current == revision { status = "Attachment recovery discarded." }
        } catch {
            if current == revision { alert = readable(error) }
        }
    }

    func authorize(_ password: String, verification: Verification, onCopy: (() -> Void)? = nil) {
        let current = revision
        verificationError = nil
        Task {
            do {
                let result = try await session.authorize(verification.id, password: password)
                guard current == revision, selection == verification.item, authorization == verification.id else { return }
                authorization = nil
                self.verification = nil
                self.verificationError = nil
                if apply(result, item: verification.item, operation: verification.operation) { onCopy?() }
            } catch {
                guard current == revision, selection == verification.item, authorization == verification.id else { return }
                let message = readable(error)
                let retry = try? await session.request(verification.operation, item: verification.item)
                guard current == revision, selection == verification.item, authorization == verification.id else { return }
                if case .prompt(let nextID) = retry {
                    authorization = nextID
                    self.verification = .init(id: nextID, item: verification.item, operation: verification.operation)
                    self.verificationError = message
                } else {
                    authorization = nil
                    self.verification = nil
                    self.verificationError = nil
                    alert = message
                }
            }
        }
    }

    func cancelPrompt() {
        guard authorization != nil else { return }
        authorization = nil
        verification = nil
        verificationError = nil
        codeLease = nil
        code = nil
        Task { await session.cancelDisclosure() }
    }

    func hide(_ field: String) { revealed[field] = nil }
    func hideCode() {
        guard let existing = codeLease else { return }
        codeLease = nil
        code = nil
        Task { await session.hideCode(lease: existing) }
    }
    func focusSearch() {
        activity()
        searchPresented = true
        searchFocusRequest = UUID()
    }
    func activity() { lastActivity = ContinuousClock.now }

    func enforceIdleLock() {
        let timeout = ClavigerPreferences.shared.autoLockSeconds
        guard timeout > 0 else { return }
        if phase == .open, lastActivity.duration(to: .now) >= .seconds(timeout) {
            lock()
        }
    }

    func heartbeat() async {
        enforceIdleLock()
        guard phase == .open else { return }
        if let lease = codeLease {
            let next = try? await session.currentCode(lease: lease)
            if lease == codeLease {
                code = next
                if next == nil { codeLease = nil }
            }
        }
    }

    func copyGenerated() {
        guard phase == .open, !generatedPassword.isEmpty else { return }
        activity()
        copy(generatedPassword)
    }

    private func reloadDetail(_ id: UUID, at current: UInt64, disclosure: UInt64) async {
        let result = try? await session.detail(for: id)
        guard current == revision, disclosure == disclosureRevision, selection == id else { return }
        detail = result
        if result == nil {
            loadedSelection = nil
        }
        if let result, result.hasTOTP, !result.summary.reprompt {
            if let totp = try? await session.request(.showTOTP, item: id),
               current == revision, disclosure == disclosureRevision, selection == id {
                apply(totp, item: id, operation: .showTOTP)
            }
        }
    }

    @discardableResult
    private func apply(_ disclosure: ItemDisclosure, item: UUID, operation: ItemOperation) -> Bool {
        switch disclosure {
        case .prompt(let id):
            authorization = id
            verification = .init(id: id, item: item, operation: operation)
        case .value(let value):
            if case .reveal(let field) = operation { revealed[field] = value }
            else { return copy(value) }
        case .rotating(let code, let lease):
            self.code = code
            codeLease = lease
        }
        return false
    }

    func copySecret(_ value: String) {
        activity()
        copy(value)
    }

    @discardableResult
    private func copy(_ value: String) -> Bool {
        let seconds = ClavigerPreferences.shared.clipboardClearSeconds
        if clipboard.copy(value, clearAfter: seconds) {
            status = seconds > 0 ? "Copied. Clipboard clears in \(seconds) seconds." : "Copied to clipboard."
            return true
        } else {
            status = "Could not copy to the clipboard."
            return false
        }
    }

    private func present(_ result: VaultPresentation, userActivity: Bool = true) {
        if userActivity { activity() }
        vault = result
        dismissDisclosure()
        phase = .open
        if let selection {
            if !result.items.contains(where: { $0.id == selection }) {
                select(nil)
            } else {
                loadedSelection = nil
                syncSelection(selection)
            }
        }
        ensureHealthReport()
        onPhaseChanged?(phase)
    }

    private func dismissDisclosure() {
        disclosureRevision &+= 1
        cancelPrompt()
        revealed.removeAll()
        codeLease = nil
        code = nil
    }

    private func resetPresentation(next: Phase) {
        revision &+= 1
        selectionTask?.cancel()
        selectionTask = nil
        loadedSelection = nil
        healthTask?.cancel()
        healthTask = nil
        healthTaskGeneration = nil
        cachedHealthReport = nil
        healthReportFailed = false
        pending = false
        activeInteractiveEditDraftID = nil
        phase = next
        if next == .signedOut {
            touchIDCanEnroll = false
            touchIDEnrolled = false
            pinEnrolled = false
        }
        selection = nil
        vault = nil
        detail = nil
        status = nil
        alert = nil
        dismissDisclosure()
        generatedPassword = ""
        searchPresented = false
        verificationError = nil
        healthFindingsCount = 0
        generatorOpen = false
        newItemOpen = false
        editItemOpen = false
        archiveItemTarget = nil
        clipboard.clear()
        onPhaseChanged?(phase)
    }

    private func readable(_ error: Error) -> String {
        (error as? PilotError)?.errorDescription ?? "Claviger could not complete this operation."
    }
}
