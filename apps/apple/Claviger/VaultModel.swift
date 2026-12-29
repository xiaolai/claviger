import AppKit
import ClavigerCore
import LocalAuthentication
import Observation
import os
import SwiftUI

@Observable @MainActor
final class VaultModel {
    private static let logger = Logger(subsystem: "pro.claviger.macos", category: "VaultModel")
    enum Phase { case starting, signedOut, locked, open }
    struct Verification: Identifiable {
        let id: UUID
        let item: UUID
        let vaultID: UUID?
        let operation: ItemOperation
        let allowBackgroundPrompt: Bool

        init(id: UUID, item: UUID, vaultID: UUID?, operation: ItemOperation, allowBackgroundPrompt: Bool = false) {
            self.id = id
            self.item = item
            self.vaultID = vaultID
            self.operation = operation
            self.allowBackgroundPrompt = allowBackgroundPrompt
        }
    }

    private let session: VaultSession
    let clipboard = ClipboardLease()
    private(set) var revision: UInt64 = 0
    private var disclosureRevision: UInt64 = 0
    private var lastActivity = ContinuousClock.now
    private var authorization: UUID?
    private var codeLease: UUID?

    var phase = Phase.starting
    var pending = false
    var isTouchIDPromptActive = false
    var lastTouchIDCancelledAt: Date?
    var isPasswordOrPINPending: Bool { pending && !isTouchIDPromptActive }
    var syncing = false
    var alert: String?
    var status: String?
    var copyToast: String?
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
    var touchIDHardwareAvailable = false
    var pinEnrolled = false
    var pinLength: PINLength = .six
    var liveSync = UserDefaults.standard.bool(forKey: "vaultLiveSync") {
        didSet { UserDefaults.standard.set(liveSync, forKey: "vaultLiveSync") }
    }
    var vault: VaultPresentation? {
        didSet { vaultGeneration &+= 1 }
    }
    private(set) var vaultGeneration = 0
    private(set) var searchRecencyGeneration = 0
    var detail: ItemDetail?
    var verification: Verification?
    @ObservationIgnored private var _workspaceSelection: WorkspaceItemRef?
    @ObservationIgnored private var _workspaceSelections: Set<WorkspaceItemRef> = []
    var workspaceSelections: Set<WorkspaceItemRef> {
        get {
            access(keyPath: \.workspaceSelections)
            return _workspaceSelections
        }
        set {
            guard newValue != _workspaceSelections else { return }
            let nextSingle = newValue.count == 1 ? newValue.first : nil
            let singleChanged = nextSingle != _workspaceSelection
            let idChanged = nextSingle?.itemID != _workspaceSelection?.itemID
            withMutation(keyPath: \.workspaceSelections) {
                _workspaceSelections = newValue
                if singleChanged {
                    withMutation(keyPath: \.workspaceSelection) {
                        if idChanged {
                            withMutation(keyPath: \.selection) {
                                _workspaceSelection = nextSingle
                            }
                        } else {
                            _workspaceSelection = nextSingle
                        }
                    }
                }
            }
            selectionVaultID = nextSingle?.vaultID
        }
    }
    var workspaceSelection: WorkspaceItemRef? {
        get {
            access(keyPath: \.workspaceSelection)
            access(keyPath: \.selection)
            return _workspaceSelection
        }
        set {
            let nextSet: Set<WorkspaceItemRef> = newValue.map { [$0] } ?? []
            guard newValue != _workspaceSelection || nextSet != _workspaceSelections else { return }
            let idChanged = newValue?.itemID != _workspaceSelection?.itemID
            let setChanged = nextSet != _workspaceSelections
            withMutation(keyPath: \.workspaceSelection) {
                if idChanged {
                    withMutation(keyPath: \.selection) {
                        _workspaceSelection = newValue
                    }
                } else {
                    _workspaceSelection = newValue
                }
                if setChanged {
                    withMutation(keyPath: \.workspaceSelections) {
                        _workspaceSelections = nextSet
                    }
                }
            }
            selectionVaultID = newValue?.vaultID
        }
    }
    var selection: UUID? {
        get {
            access(keyPath: \.selection)
            access(keyPath: \.workspaceSelection)
            return _workspaceSelection?.itemID
        }
        set {
            workspaceSelection = newValue.map { WorkspaceItemRef(vaultID: selectionVaultID, itemID: $0) }
        }
    }
    var revealed = [String: String]()
    var code: ItemCode?
    var generatedPassword = ""
    var searchFocusRequest = UUID()
    var openSettingsRequest = UUID()
    var openDataFoldersRequest = UUID()
    var touchIDSetupRequested = false
    var verificationError: String?
    var healthFindingsCount = 0
    private(set) var cachedHealthReport: (generation: Int, report: VaultHealthReport)?
    private(set) var healthReportFailed = false
    private(set) var breachFindings: [WatchtowerBreachFinding]?
    private(set) var checkingBreaches = false
    private(set) var breachCheckError: String?
    var quickAccessOpenItemRequest: (token: UUID, itemID: UUID)?
    var generatorOpen = false
    var newItemOpen = false
    var pendingOTPAuthPayload: OTPAuthPayload?
    var importWizardOpen = false
    var mountVaultSheetOpen = false
    var vaultHealthOpen = false
    var touchIDSetupOpen = false
    var editItemTarget: WorkspaceItemRef?
    var archiveItemTarget: WorkspaceItemRef?
    var largeTypeItemTarget: WorkspaceItemRef?
    var activeBrowserTab: NativeMessagingActiveTab?
    #if CLAVIGER_FIXTURE_BUILD
    var fixtureRouteActive = false
    var fixtureActiveRoute: FaberRoute.RouteID?
    var fixtureColorScheme: ColorScheme?
    var fixtureSyncConflictOpen = false
    var fixtureSyncConflictEmpty = false
    var fixtureEmptyGenerator = false
    var fixtureAutoFillOpen = false
    var fixtureAutoFillLocked = false
    var fixtureAutoFillEmpty = false
    var fixtureNarrowRequested = false
    var fixtureEmptyRequested = false
    var fixtureAttachmentProofRequest: UUID?
    var fixtureRouteRequest = UUID()
    private var fixtureDetailsByID = [UUID: ItemDetail]()
    #endif

    var workspaceScope: VaultWorkspaceScope = .allVaults
    private(set) var mountedVaults: [MountedVaultDescriptor] = []
    private(set) var selectionVaultID: UUID?
    private(set) var detailVaultID: UUID?
    @ObservationIgnored private let mountedVaultStore = MountedVaultStore()
    @ObservationIgnored private var activeReconnectingVaultURL: URL?
    @ObservationIgnored private var activeMountingVaultURLs = Set<URL>()
    @ObservationIgnored private var workspaceOmniSearch: OmniSearchEngine?
    @ObservationIgnored private var activeAuthorizationSession: VaultSession?
    @ObservationIgnored private var activeCodeLeaseSession: VaultSession?
    @ObservationIgnored private var activeEditDraftSessions = [UUID: (session: VaultSession, mountedVaultID: UUID?)]()

    @ObservationIgnored var onPhaseChanged: ((Phase) -> Void)?
    @ObservationIgnored private var activeSyncTask: Task<Void, Never>?
    @ObservationIgnored private var selectionCoordinator: SelectionDetailCoordinator<ItemDetail>!
    @ObservationIgnored private var healthTask: Task<Void, Never>?
    @ObservationIgnored private var healthTaskGeneration: Int?
    @ObservationIgnored private var copyToastTask: Task<Void, Never>?
    @ObservationIgnored private var touchIDTask: Task<Bool, Never>?
    @ObservationIgnored private var touchIDGeneration: UInt64 = 0
    @ObservationIgnored private var autoFillIdentitySyncTask: Task<Void, Never>?
    @ObservationIgnored private let autoFillIdentityCoordinator = AutoFillIdentityCoordinator()

    init(stateDirectory: URL, fixtureCA: Data?) {
        session = VaultSession(stateDirectory: stateDirectory, fixtureCA: fixtureCA)
        selectionCoordinator = SelectionDetailCoordinator<ItemDetail> { [weak self] nextDetail in
            self?.detail = nextDetail
        }
    }

    private static func shortID(_ id: UUID?) -> String {
        guard let id else { return "nil" }
        return String(id.uuidString.prefix(8))
    }

    func restore() async {
        #if CLAVIGER_FIXTURE_BUILD
        if fixtureRouteActive { return }
        #endif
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
        if isTouchIDPromptActive {
            cancelTouchIDPromptIfActive()
        }
        guard !pending, phase == .locked else { return }
        let current = revision
        pending = true
        alert = nil
        Task { _ = await performUnlock(password, keyfileURL: keyfileURL, expectedRevision: current) }
    }

    func unlockAndAwait(_ password: String, keyfileURL: URL? = nil) async -> Bool {
        if isTouchIDPromptActive {
            cancelTouchIDPromptIfActive()
        }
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
            let resolvedLocalURL = isLocalVault ? await session.localVaultURL() : nil
            guard current == revision, phase == .locked else { return false }
            if isLocalVault { localVaultURL = resolvedLocalURL }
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
        touchIDGeneration &+= 1
        let gen = touchIDGeneration
        pending = true
        isTouchIDPromptActive = true
        lastTouchIDCancelledAt = nil
        alert = nil
        touchIDTask = Task { [weak self] in
            guard let self else { return false }
            return await self.performUnlockWithTouchID(expectedRevision: current, generation: gen)
        }
    }

    func unlockWithTouchIDAndAwait() async -> Bool {
        if isTouchIDPromptActive, let existing = touchIDTask {
            return await existing.value
        }
        guard !pending, phase == .locked, touchIDEnrolled else { return phase == .open }
        let current = revision
        touchIDGeneration &+= 1
        let gen = touchIDGeneration
        pending = true
        isTouchIDPromptActive = true
        lastTouchIDCancelledAt = nil
        alert = nil
        let task = Task { [weak self] in
            guard let self else { return false }
            return await self.performUnlockWithTouchID(expectedRevision: current, generation: gen)
        }
        touchIDTask = task
        return await task.value
    }

    func cancelTouchIDPromptIfActive() {
        guard isTouchIDPromptActive || touchIDTask != nil else { return }
        touchIDGeneration &+= 1
        touchIDTask?.cancel()
        touchIDTask = nil
        isTouchIDPromptActive = false
        pending = false
        alert = nil
    }

    private func performUnlockWithTouchID(expectedRevision current: UInt64, generation gen: UInt64) async -> Bool {
        guard current == revision, gen == touchIDGeneration, phase == .locked else {
            if current == revision, gen == touchIDGeneration {
                pending = false
                isTouchIDPromptActive = false
                touchIDTask = nil
            }
            return false
        }
        do {
            let result = try await session.unlockWithTouchID()
            guard current == revision, gen == touchIDGeneration, phase == .locked else { return false }
            let resolvedLocalURL = isLocalVault ? await session.localVaultURL() : nil
            guard current == revision, gen == touchIDGeneration, phase == .locked else { return false }
            lastTouchIDCancelledAt = nil
            isTouchIDPromptActive = false
            touchIDTask = nil
            if isLocalVault { localVaultURL = resolvedLocalURL }
            present(result)
            pending = false
            if result.stale {
                _ = beginSync(userInitiated: false)
            }
            return true
        } catch {
            guard current == revision, gen == touchIDGeneration else { return false }
            pending = false
            isTouchIDPromptActive = false
            touchIDTask = nil
            if (error as? PilotError) == .touchIDCancelled || error is CancellationError || Task.isCancelled {
                alert = nil
                lastTouchIDCancelledAt = .now
            } else {
                alert = readable(error)
            }
            return false
        }
    }

    func unlockWithPIN(_ pin: String) {
        if isTouchIDPromptActive {
            cancelTouchIDPromptIfActive()
        }
        guard !pending, phase == .locked, pinEnrolled else { return }
        let current = revision
        pending = true
        alert = nil
        Task { _ = await performUnlockWithPIN(pin, expectedRevision: current) }
    }

    func unlockWithPINAndAwait(_ pin: String) async -> Bool {
        if isTouchIDPromptActive {
            cancelTouchIDPromptIfActive()
        }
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
            let resolvedLocalURL = isLocalVault ? await session.localVaultURL() : nil
            guard current == revision, phase == .locked else { return false }
            if isLocalVault { localVaultURL = resolvedLocalURL }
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
                if current == revision { status = L10n("vault.toast.pin_enabled_fmt", length.rawValue) }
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
            status = L10n("vault.toast.pin_disabled")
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
            if current == revision { status = L10n("vault.toast.touch_id_enabled") }
        } catch {
            await refreshTouchID()
            throw error
        }
    }

    private func autoEnrollTouchIDIfAppropriate(password: String) async {
        guard !password.isEmpty, !UserDefaults.standard.bool(forKey: "pref.touchIDUserDisabled") else { return }
        guard await session.hasBiometricHardware() else { return }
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
                if current == revision { status = password == nil ? L10n("vault.toast.touch_id_disabled") : L10n("vault.toast.touch_id_enabled") }
            } catch {
                await refreshTouchID()
                if current == revision { alert = readable(error) }
            }
        }
    }

    private func refreshTouchID() async {
        let current = revision
        let state = await session.touchIDState()
        let hasBiometrics = await session.hasBiometricHardware()
        let pin = await session.pinState()
        guard current == revision else { return }
        touchIDCanEnroll = state.canEnroll
        touchIDEnrolled = state.enrolled
        touchIDHardwareAvailable = hasBiometrics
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

    @discardableResult
    func reconnectLocalVault(at url: URL) async -> Bool {
        guard !pending, phase == .open, isLocalVault else { return false }
        let canonicalURL = url.standardizedFileURL.resolvingSymlinksInPath()
        if mountedVaultStore.containsURL(canonicalURL) || activeMountingVaultURLs.contains(canonicalURL) {
            let message = readable(PilotError.invalidInput)
            lastSyncError = message
            alert = message
            return false
        }
        let current = revision
        pending = true
        alert = nil
        activeReconnectingVaultURL = canonicalURL
        defer {
            activeReconnectingVaultURL = nil
            if current == revision { pending = false }
        }
        do {
            let result = try await session.reconnectLocalVault(at: url)
            guard current == revision else { return false }
            guard !mountedVaultStore.containsURL(canonicalURL), !activeMountingVaultURLs.contains(canonicalURL) else {
                let message = readable(PilotError.invalidInput)
                lastSyncError = message
                alert = message
                return false
            }
            localVaultURL = url
            server = "local://\(url.path)"
            lastSyncError = nil
            present(result)
            return true
        } catch {
            if current == revision {
                let message = readable(error)
                lastSyncError = message
                alert = message
            }
            return false
        }
    }

    func pickAndReconnectLocalVault(completion: ((Bool) -> Void)? = nil) {
        guard !pending, phase == .open, isLocalVault else {
            completion?(false)
            return
        }
        let panel = NSOpenPanel()
        panel.title = L10n("auth.local.choose_file")
        panel.canChooseFiles = true
        panel.canChooseDirectories = false
        panel.allowsMultipleSelection = false
        if let dir = localVaultURL?.deletingLastPathComponent() {
            panel.directoryURL = dir
        }
        guard panel.runModal() == .OK, let url = panel.url else {
            completion?(false)
            return
        }
        Task {
            let ok = await reconnectLocalVault(at: url)
            completion?(ok)
        }
    }

    func watchForVaultChanges() async {
        guard !isLocalVault else { return }
        let current = revision
        while current == revision, liveSync, phase == .open, !Task.isCancelled {
            do {
                try await session.waitForVaultChange()
                try await Task.sleep(for: .seconds(1))
                while (pending || syncing) && current == revision {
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
        #if CLAVIGER_FIXTURE_BUILD
        if fixtureRouteActive { return nil }
        #endif
        guard phase == .open, !syncing, !pending else { return nil }
        if userInitiated {
            activity()
            dismissDisclosure()
        }
        let current = revision
        syncing = true
        if userInitiated {
            alert = nil
            status = nil
        }
        let task = Task {
            defer {
                if current == revision {
                    syncing = false
                    activeSyncTask = nil
                }
            }
            do {
                let fresh = try await session.sync()
                guard current == revision, phase == .open else { return }
                let resolvedLocalURL = isLocalVault ? await session.localVaultURL() : nil
                guard current == revision, phase == .open else { return }
                if isLocalVault { localVaultURL = resolvedLocalURL }
                lastSyncError = nil
                present(fresh, userActivity: userInitiated)
                await selectionCoordinator.awaitCurrentTask()
            } catch {
                guard current == revision else { return }
                lastSyncError = readable(error)
                if let failure = error as? PilotError, [.reauthenticate, .unsupportedPolicy].contains(failure) {
                    try? await session.logOut()
                    resetPresentation(next: .signedOut)
                    alert = readable(error)
                } else {
                    let last = try? await session.presentation()
                    guard current == revision else { return }
                    if let last {
                        present(last, userActivity: false)
                        await selectionCoordinator.awaitCurrentTask()
                    } else {
                        // Revocation closes the core even if local cleanup fails.
                        resetPresentation(next: .signedOut)
                        showOnlineSignIn = true
                    }
                    if userInitiated || phase == .signedOut { alert = readable(error) }
                }
            }
        }
        activeSyncTask = task
        return task
    }

    private(set) var activeInteractiveEditDraftID: UUID?

    var hasActiveInteractiveItemEdit: Bool {
        activeInteractiveEditDraftID != nil
    }

    func prepareItemEdit(_ item: UUID, vaultID: UUID? = nil, useExplicitVaultID: Bool = true, password: String?) async throws -> ItemEditDraft {
        #if CLAVIGER_FIXTURE_BUILD
        if fixtureRouteActive {
            return FaberRoute.SyntheticVault.editDraft(itemID: item, empty: fixtureEmptyRequested)
        }
        #endif
        guard phase == .open, !pending else {
            Self.logger.warning("prepareItemEdit blocked: phase=\(String(describing: self.phase), privacy: .public) pending=\(self.pending, privacy: .public)")
            throw PilotError.unavailable
        }
        if let syncTask = activeSyncTask {
            Self.logger.debug("prepareItemEdit waiting for background sync")
            await syncTask.value
        }
        guard phase == .open, !pending else {
            Self.logger.warning("prepareItemEdit blocked after sync: phase=\(String(describing: self.phase), privacy: .public) pending=\(self.pending, privacy: .public)")
            throw PilotError.unavailable
        }
        guard let route = resolveActiveRoute(for: item, explicitVaultID: vaultID, useExplicit: useExplicitVaultID) else {
            throw PilotError.unavailable
        }
        activity()
        dismissDisclosure()
        let current = revision
        pending = true
        defer { if current == revision { pending = false } }
        let draft = try await route.session.prepareItemEdit(item: item, passwordProof: password)
        guard current == revision, phase == .open, !Task.isCancelled else {
            await route.session.cancelItemEdit(draft.id)
            throw Task.isCancelled ? CancellationError() : PilotError.locked
        }
        activeEditDraftSessions[draft.id] = (route.session, route.vaultID)
        activeInteractiveEditDraftID = draft.id
        return draft
    }

    func saveItemEdit(_ draft: ItemEditDraft, change: ItemEdit, passwordProof: String? = nil) async throws {
        try await saveItemEdits(draft, changes: [change], passwordProof: passwordProof)
    }

    func saveItemEdits(_ draft: ItemEditDraft, changes: [ItemEdit], passwordProof: String? = nil) async throws {
        if let syncTask = activeSyncTask {
            Self.logger.debug("saveItemEdits waiting for background sync")
            await syncTask.value
        }
        guard phase == .open, !pending else { throw PilotError.unavailable }
        activity()
        let current = revision
        pending = true
        defer { if current == revision { pending = false } }
        let route = activeEditDraftSessions[draft.id]
        let targetSession = route?.session ?? session
        let result = try await targetSession.saveItemEdits(draft.id, changes: changes, passwordProof: passwordProof)
        activeEditDraftSessions.removeValue(forKey: draft.id)
        if activeInteractiveEditDraftID == draft.id {
            activeInteractiveEditDraftID = nil
        }
        guard current == revision else { throw PilotError.locked }
        if let mountedID = route?.mountedVaultID {
            updateMountedPresentation(result, vaultID: mountedID)
        } else {
            present(result)
        }
        await selectionCoordinator.awaitCurrentTask()
    }

    func refreshItemEdit(_ ticket: UUID) async {
        let targetSession = activeEditDraftSessions[ticket]?.session ?? session
        try? await targetSession.refreshPendingItemEdit(ticket)
    }

    func cancelItemEdit(_ ticket: UUID) {
        if activeInteractiveEditDraftID == ticket {
            activeInteractiveEditDraftID = nil
        }
        let targetSession = activeEditDraftSessions.removeValue(forKey: ticket)?.session ?? session
        Task { await targetSession.cancelItemEdit(ticket) }
    }

    func changeItemLifecycle(_ item: UUID, vaultID: UUID? = nil, action: ItemLifecycleAction, password: String) async throws {
        guard phase == .open, !pending else { throw PilotError.unavailable }
        activity()
        dismissDisclosure()
        let current = revision
        pending = true
        defer { if current == revision { pending = false } }
        do {
            let outcome = try await mountedVaultStore.changeItemLifecycle(
                itemID: item,
                vaultID: vaultID,
                action: action,
                password: password,
                primary: session
            )
            guard current == revision else { throw PilotError.locked }
            if let mountedID = vaultID, outcome.mountedUpdated {
                applyMountedPresentationUpdate(vaultID: mountedID)
            } else {
                present(outcome.presentation)
            }
        } catch {
            guard current == revision else { throw error }
            if vaultID == nil {
                _ = await applyPrimarySessionFailure(error, revisionGuard: current)
            } else if let vaultID, let entry = mountedVaultStore.entry(for: vaultID) {
                if (try? await entry.session.presentation()) == nil {
                    guard current == revision else { throw error }
                    unmountLocalVault(vaultID)
                } else {
                    guard current == revision else { throw error }
                    applyMountedPresentationUpdate(vaultID: vaultID)
                }
            }
            throw error
        }
    }

    func supportsPermanentDelete(vaultID: UUID?) -> Bool {
        vaultID != nil || isLocalVault
    }

    func permanentDelete(_ item: UUID, vaultID: UUID? = nil) {
        guard phase == .open, !pending, supportsPermanentDelete(vaultID: vaultID) else { return }
        activity()
        dismissDisclosure()
        let current = revision
        pending = true
        alert = nil
        Task {
            defer { if current == revision { pending = false } }
            do {
                let outcome = try await mountedVaultStore.permanentDelete(itemID: item, vaultID: vaultID, primary: session)
                guard current == revision else { return }
                if let mountedID = vaultID, outcome.mountedUpdated {
                    applyMountedPresentationUpdate(vaultID: mountedID)
                } else {
                    present(outcome.presentation)
                }
                status = L10n("vault.toast.item_deleted")
            } catch {
                guard current == revision else { return }
                _ = await handleScopedSessionError(error, vaultID: vaultID, revisionGuard: current)
            }
        }
    }

    func emptyTrash(targets: [WorkspaceInactiveItem]) {
        let trashedTargets = targets.filter { $0.item.state == .trash && supportsPermanentDelete(vaultID: $0.vaultID) }
        guard phase == .open, !pending, !trashedTargets.isEmpty else { return }
        activity()
        dismissDisclosure()
        let current = revision
        pending = true
        alert = nil
        Task {
            defer { if current == revision { pending = false } }
            do {
                let outcome = try await mountedVaultStore.emptyTrash(targets: trashedTargets, primary: session)
                guard current == revision else { return }
                applyEmptyTrashOutcome(outcome)
                status = L10n("vault.toast.trash_emptied")
            } catch let partial as EmptyTrashPartialError {
                guard current == revision else { return }
                applyEmptyTrashOutcome(partial.outcome)
                _ = await handleScopedSessionError(partial.underlyingError, vaultID: partial.failedVaultID, revisionGuard: current)
            } catch {
                guard current == revision else { return }
                _ = await handleScopedSessionError(error, vaultID: nil, revisionGuard: current)
            }
        }
    }

    private func applyEmptyTrashOutcome(_ outcome: EmptyTrashOutcome) {
        if let primaryResult = outcome.primaryResult {
            present(primaryResult, clearAlert: false)
        }
        if outcome.mountedUpdated {
            refreshWorkspaceAfterMountedMutation()
        }
    }

    @discardableResult
    private func handleScopedSessionError(_ error: Error, vaultID: UUID?, revisionGuard current: UInt64) async -> Bool {
        if let vaultID {
            if let entry = mountedVaultStore.entry(for: vaultID),
               (try? await entry.session.presentation()) == nil {
                guard current == revision else { return false }
                unmountLocalVault(vaultID)
            } else {
                guard current == revision else { return false }
                if mountedVaultStore.entry(for: vaultID) != nil {
                    applyMountedPresentationUpdate(vaultID: vaultID)
                }
            }
            alert = readable(error)
            return false
        }
        return await applyPrimarySessionFailure(error, revisionGuard: current)
    }

    @discardableResult
    private func applyPrimarySessionFailure(_ error: Error, alertMessage: String? = nil, revisionGuard current: UInt64) async -> Bool {
        let pilot = error as? PilotError
        let terminalAuth = pilot == .reauthenticate || pilot == .unsupportedPolicy || pilot == .signInRequired
        let activePresentation = try? await session.presentation()
        guard current == revision else { return false }
        if terminalAuth || activePresentation == nil {
            let hasLocked = (await session.lockedAccount()) != nil
            guard current == revision else { return false }
            let nextPhase: Phase = (pilot == .reauthenticate || pilot == .unsupportedPolicy || !hasLocked) ? .signedOut : .locked
            let wasLocal = isLocalVault
            if nextPhase == .signedOut {
                try? await session.logOut()
            } else {
                await session.lock()
            }
            guard current == revision else { return false }
            resetPresentation(next: nextPhase)
            clearAutoFillIdentities()
            if nextPhase == .signedOut && !wasLocal && pilot != .reauthenticate && pilot != .unsupportedPolicy {
                showOnlineSignIn = true
            }
            alert = alertMessage ?? readable(error)
            return true
        }
        if let activePresentation {
            present(activePresentation, userActivity: false, clearAlert: false)
        }
        alert = alertMessage ?? readable(error)
        return false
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
                status = L10n("vault.toast.folder_created")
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
                status = L10n("vault.toast.folder_renamed")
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
                status = L10n("vault.toast.folder_deleted")
            } catch {
                if current == revision { alert = readable(error) }
            }
        }
    }

    func folders(forVaultID vaultID: UUID?) -> [VaultFolder] {
        mountedVaultStore.folders(forVaultID: vaultID, primaryFolders: vault?.folders ?? [])
    }

    func isVaultStale(vaultID: UUID?) -> Bool {
        mountedVaultStore.isStale(forVaultID: vaultID, primaryStale: vault?.stale ?? true)
    }

    func bulkMoveFolder(
        refs: [WorkspaceItemRef],
        to folderID: UUID?,
        passwordProof: String? = nil
    ) async throws -> BulkMoveResult {
        guard phase == .open, !pending else { throw PilotError.unavailable }
        let itemsByRef = Dictionary(allWorkspaceItems.map { ($0.workspaceKey, $0) }, uniquingKeysWith: { first, _ in first })
        let selectedItems = refs.compactMap { itemsByRef[$0] }
        let distinctVaults = Set(selectedItems.map(\.vaultID))
        guard !selectedItems.isEmpty else {
            return BulkMoveResult(ok: true, movedCount: 0, skippedCount: 0, failedCount: 0,
                                  movedIDs: [], skippedIDs: [], failed: [])
        }
        guard distinctVaults.count == 1 else {
            alert = L10n("bulk.cross_vault_blocked")
            throw PilotError.invalidInput
        }
        let targetVaultID = distinctVaults.first ?? nil
        guard !isVaultStale(vaultID: targetVaultID) else { throw PilotError.editUnsupported }
        guard let targetSession = mountedVaultStore.session(forVaultID: targetVaultID, primary: session) else {
            throw PilotError.unavailable
        }
        activity()
        let current = revision
        pending = true
        alert = nil
        defer { if current == revision { pending = false } }
        do {
            let outcome = try await targetSession.bulkMoveFolder(
                selectedItems.map(\.id),
                to: folderID,
                passwordProof: passwordProof
            )
            guard current == revision else { throw PilotError.locked }
            if let mountedID = targetVaultID {
                mountedVaultStore.updatePresentation(outcome.presentation, for: mountedID)
                applyMountedPresentationUpdate(vaultID: mountedID)
            } else {
                present(outcome.presentation)
            }
            let message = BulkMoveFeedback.message(for: outcome.result)
            status = message
            showCopyToast(message)
            if outcome.needsSync {
                alert = outcome.result.movedCount > 0
                    ? PilotError.editSavedNeedsSync.localizedDescription
                    : "Sync required to refresh the vault."
            } else if outcome.result.failedCount > 0 {
                alert = message
            }
            return outcome.result
        } catch PilotError.wrongPassword {
            throw PilotError.wrongPassword
        } catch {
            if current == revision {
                _ = await handleScopedSessionError(error, vaultID: targetVaultID, revisionGuard: current)
            }
            throw error
        }
    }

    func performBulkMove(refs: [WorkspaceItemRef], to folderID: UUID?, passwordProof: String? = nil) {
        Task { @MainActor in
            _ = try? await bulkMoveFolder(refs: refs, to: folderID, passwordProof: passwordProof)
        }
    }

    func exportEncryptedVault(to url: URL, masterPasswordProof: String) async throws -> VaultSession.VaultExportReport {
        try await session.exportEncryptedLocalVault(to: url, masterPasswordProof: masterPasswordProof)
    }

    func exportDecryptedVaultJSON(to url: URL, masterPasswordProof: String) async throws -> VaultSession.VaultExportReport {
        let (data, report) = try await session.exportFullDecryptedVaultJSON(masterPasswordProof: masterPasswordProof)
        try LocalVaultEnvelope.coordinatedAtomicWrite(data, to: url)
        return report
    }

    func prepareImportPlan(from url: URL, format: VaultImportFormat? = nil) throws -> VaultImportPlan {
        try VaultImporter.parse(fileURL: url, format: format, existingItems: vault?.items ?? [])
    }

    func commitImport(_ plan: VaultImportPlan, duplicateStrategy: VaultImportDuplicateStrategy = .skip) async throws -> VaultImportResult {
        activity()
        let current = revision
        pending = true
        alert = nil
        defer { if current == revision { pending = false } }
        let result = try await session.importPlan(plan, duplicateStrategy: duplicateStrategy)
        let refreshed = try await session.presentation()
        if current == revision {
            present(refreshed)
            status = L10nPlural("import.imported.status.count", count: result.importedCount)
        }
        return result
    }

    var primaryVaultDisplayName: String {
        if isLocalVault {
            return localVaultURL?.deletingPathExtension().lastPathComponent ?? L10n("vault.source.personal_local")
        }
        if let host = URL(string: server)?.host, !host.isEmpty {
            return "Vaultwarden (\(host))"
        }
        return "Vaultwarden"
    }

    var allWorkspaceItems: [ItemSummary] {
        mountedVaultStore.mergedItems(
            primaryName: primaryVaultDisplayName,
            primaryItems: vault?.items ?? [],
            scope: workspaceScope
        )
    }

    var allWorkspaceInactiveItems: [WorkspaceInactiveItem] {
        mountedVaultStore.mergedInactiveItems(
            primaryName: primaryVaultDisplayName,
            primaryItems: vault?.inactive ?? [],
            scope: workspaceScope
        )
    }

    var allWorkspaceTags: [(tag: String, count: Int)] {
        MultiVaultWorkspace.allTags(in: allWorkspaceItems)
    }

    func mountLocalVault(url: URL, password: String, keyfileURL: URL?) async throws {
        guard phase == .open else { throw PilotError.locked }
        guard !pending else { throw PilotError.unavailable }
        let canonicalURL = url.standardizedFileURL.resolvingSymlinksInPath()
        guard activeReconnectingVaultURL != canonicalURL, !activeMountingVaultURLs.contains(canonicalURL) else {
            throw PilotError.invalidInput
        }
        activeMountingVaultURLs.insert(canonicalURL)
        defer { activeMountingVaultURLs.remove(canonicalURL) }
        let initialRevision = revision
        let result = try await mountedVaultStore.mount(
            url: url,
            password: password,
            keyfileURL: keyfileURL,
            primaryVaultURL: localVaultURL,
            isStillValid: { [weak self] in
                guard let self else { return false }
                let primaryCanonical = self.localVaultURL?.standardizedFileURL.resolvingSymlinksInPath()
                return self.phase == .open
                    && self.revision == initialRevision
                    && primaryCanonical != canonicalURL
                    && self.activeReconnectingVaultURL != canonicalURL
            }
        )
        mountedVaults = mountedVaultStore.descriptors
        rebuildWorkspaceSearchIndex()
        vaultGeneration &+= 1
        status = L10n("vault.toast.mounted_fmt", result.descriptor.name, L10nPlural("vault.items.count", count: result.itemCount))
    }

    func unmountLocalVault(_ id: UUID) {
        guard let removed = mountedVaultStore.unmount(id) else { return }
        mountedVaults = mountedVaultStore.descriptors
        activeEditDraftSessions = activeEditDraftSessions.filter { $0.value.mountedVaultID != id }
        if activeAuthorizationSession === removed.session {
            activeAuthorizationSession = nil
            authorization = nil
            verification = nil
            verificationError = nil
        }
        if activeCodeLeaseSession === removed.session {
            activeCodeLeaseSession = nil
            codeLease = nil
            code = nil
        }
        if workspaceScope == .mounted(id) {
            workspaceScope = .allVaults
        }
        let remaining = workspaceSelections.filter { $0.vaultID != id }
        if remaining != workspaceSelections {
            workspaceSelections = remaining
        }
        if selectionVaultID == id || detailVaultID == id {
            if remaining.count > 1 {
                syncSelection(nil)
            } else {
                select(remaining.first?.itemID, vaultID: remaining.first?.vaultID, useExplicitVaultID: true)
            }
        }
        rebuildWorkspaceSearchIndex()
        vaultGeneration &+= 1
        status = L10n("vault.toast.unmounted_fmt", removed.descriptor.name)
    }

    func setWorkspaceScope(_ scope: VaultWorkspaceScope) {
        guard workspaceScope != scope else { return }
        workspaceScope = scope
        reconcileSelectionWithWorkspace()
    }

    private func reconcileSelectionWithWorkspace() {
        let visibleKeys = Set(allWorkspaceItems.map(\.workspaceKey))
        if workspaceSelections.count > 1 {
            let filtered = workspaceSelections.intersection(visibleKeys)
            if filtered != workspaceSelections {
                workspaceSelections = filtered
                if filtered.count == 1, let only = filtered.first {
                    syncSelection(only.itemID, vaultID: only.vaultID, useExplicitVaultID: true)
                } else if filtered.isEmpty {
                    syncSelection(nil)
                }
            }
            return
        }
        guard let current = workspaceSelection else { return }
        if !visibleKeys.contains(current) {
            select(nil)
        }
    }

    var totalWorkspaceItemCount: Int {
        let active = (vault?.items.count ?? 0) + mountedVaultStore.descriptors.reduce(0) { $0 + $1.itemCount }
        let inactive = mountedVaultStore.mergedInactiveItems(
            primaryName: primaryVaultDisplayName,
            primaryItems: vault?.inactive ?? [],
            scope: .allVaults
        ).count
        return active + inactive
    }

    private func rebuildWorkspaceSearchIndex() {
        guard !mountedVaultStore.isEmpty else {
            workspaceOmniSearch = nil
            return
        }
        let engine = OmniSearchEngine()
        let items = mountedVaultStore.mergedItems(
            primaryName: primaryVaultDisplayName,
            primaryItems: vault?.items ?? [],
            scope: .allVaults
        )
        let inactive = mountedVaultStore.mergedInactiveItems(
            primaryName: primaryVaultDisplayName,
            primaryItems: vault?.inactive ?? [],
            scope: .allVaults
        )
        var weakRefs = Set<WorkspaceItemRef>()
        var reusedRefs = Set<WorkspaceItemRef>()
        let primaryHealth = session.passwordHealthIDs()
        for id in primaryHealth.weak { weakRefs.insert(WorkspaceItemRef(vaultID: nil, itemID: id)) }
        for id in primaryHealth.reused { reusedRefs.insert(WorkspaceItemRef(vaultID: nil, itemID: id)) }
        for desc in mountedVaultStore.descriptors {
            guard let entry = mountedVaultStore.entry(for: desc.id) else { continue }
            let mountedHealth = entry.session.passwordHealthIDs()
            for id in mountedHealth.weak { weakRefs.insert(WorkspaceItemRef(vaultID: desc.id, itemID: id)) }
            for id in mountedHealth.reused { reusedRefs.insert(WorkspaceItemRef(vaultID: desc.id, itemID: id)) }
        }
        let rawItems = MultiVaultWorkspace.searchRawItems(
            summaries: items,
            inactive: inactive,
            weakRefs: weakRefs,
            reusedRefs: reusedRefs
        )
        _ = engine.rebuild(items: rawItems)
        workspaceOmniSearch = engine
    }

    private func resolveActiveRoute(
        for itemID: UUID,
        explicitVaultID: UUID? = nil,
        useExplicit: Bool = false
    ) -> (vaultID: UUID?, session: VaultSession)? {
        if useExplicit {
            if let explicitVaultID {
                return mountedVaultStore.entry(for: explicitVaultID).map { (explicitVaultID, $0.session) }
            }
            return (nil, session)
        }
        if detail?.summary.id == itemID {
            if let dVault = detailVaultID {
                return mountedVaultStore.entry(for: dVault).map { (dVault, $0.session) }
            }
            return (nil, session)
        }
        if selection == itemID {
            if let sVault = selectionVaultID {
                return mountedVaultStore.entry(for: sVault).map { (sVault, $0.session) }
            }
            return (nil, session)
        }
        let mounted = mountedVaultStore.descriptors.compactMap { desc -> (id: UUID, activeIDs: Set<UUID>)? in
            guard let entry = mountedVaultStore.entry(for: desc.id) else { return nil }
            return (desc.id, Set(entry.items.map(\.id)))
        }
        let route = MultiVaultWorkspace.resolveActiveVaultTarget(
            for: itemID,
            scope: workspaceScope,
            primaryActiveIDs: Set((vault?.items ?? []).map(\.id)),
            mounted: mounted
        )
        switch route {
        case .primary:
            return (nil, session)
        case .mounted(let vaultID):
            return mountedVaultStore.entry(for: vaultID).map { (vaultID, $0.session) }
        case .none:
            return nil
        }
    }

    private func updateMountedPresentation(_ result: VaultPresentation, vaultID: UUID) {
        mountedVaultStore.updatePresentation(result, for: vaultID)
        applyMountedPresentationUpdate(vaultID: vaultID)
    }

    private func applyMountedPresentationUpdate(vaultID: UUID) {
        refreshWorkspaceAfterMountedMutation()
        if let current = workspaceSelection {
            let matchesCurrent = allWorkspaceItems.contains { $0.workspaceKey == current }
            if !matchesCurrent {
                select(nil)
            } else if detailVaultID == vaultID {
                syncSelection(current.itemID, forceReload: true, vaultID: current.vaultID, useExplicitVaultID: true)
            }
        }
    }

    private func refreshWorkspaceAfterMountedMutation() {
        mountedVaults = mountedVaultStore.descriptors
        rebuildWorkspaceSearchIndex()
        vaultGeneration &+= 1
    }

    func createSSHKeyItem(
        name: String,
        privateKey: String,
        publicKey: String,
        fingerprint: String,
        notes: String = "",
        customFields: [EditableCustomField] = [],
        folderID: UUID? = nil,
        favorite: Bool = false,
        reprompt: Bool = false,
        pendingAttachments: [URL] = [],
        passwordProof: String = ""
    ) async -> ItemCreationOutcome {
        let trimmedName = name.trimmingCharacters(in: .whitespacesAndNewlines)
        guard phase == .open, !pending, !trimmedName.isEmpty else { return .failed }
        let baseline = CreatedItemFormState(
            kind: .sshKey,
            name: trimmedName,
            notes: notes,
            sshPrivateKey: privateKey,
            sshPublicKey: publicKey,
            sshFingerprint: fingerprint,
            customFields: customFields,
            folderID: folderID,
            favorite: favorite,
            reprompt: reprompt
        )
        activity()
        dismissDisclosure()
        let current = revision
        pending = true
        alert = nil
        defer { if current == revision { pending = false } }
        do {
            let created = try await session.createSSHKeyItemOutcome(
                name: trimmedName,
                privateKey: privateKey,
                publicKey: publicKey,
                fingerprint: fingerprint,
                notes: notes,
                customFields: customFields,
                folderID: folderID,
                favorite: favorite,
                reprompt: reprompt,
                passwordProof: passwordProof,
                requireProofIfProtected: reprompt && !pendingAttachments.isEmpty
            )
            guard current == revision else { return .failed }
            if let pres = created.presentation {
                present(pres, clearAlert: false)
            }
            if let syncErr = created.syncError {
                guard let createdID = created.createdID else {
                    let msg = L10n("vault.error.create_unconfirmed")
                    if await applyPrimarySessionFailure(syncErr, alertMessage: msg, revisionGuard: current) {
                        return .failed
                    }
                    return .unconfirmedAttachmentsBlocked
                }
                let msg = L10n("vault.error.secondary_fields_failed_fmt", trimmedName, readable(syncErr))
                if await applyPrimarySessionFailure(syncErr, alertMessage: msg, revisionGuard: current) {
                    return .failed
                }
                return .partialFailure(
                    createdID: createdID,
                    remainingAttachments: pendingAttachments,
                    journaledAttachmentURL: nil,
                    proofRequired: (syncErr as? PilotError) == .wrongPassword,
                    needsSecondaryEdits: false,
                    needsSyncRefresh: true,
                    baseline: baseline
                )
            }
            guard let createdID = created.createdID else {
                if !pendingAttachments.isEmpty {
                    alert = L10n("vault.error.attachment_after_create_fmt",
                                 pendingAttachments[0].lastPathComponent,
                                 L10n("vault.error.create_unconfirmed"))
                    return .unconfirmedAttachmentsBlocked
                }
                status = L10n("vault.toast.ssh_saved_fmt", trimmedName)
                return .completed(nil)
            }
            let upload = await uploadAttachmentsSequentially(
                pendingAttachments,
                itemID: createdID,
                journaledURL: nil,
                passwordProof: passwordProof,
                revisionGuard: current
            )
            guard current == revision, !upload.terminalSessionClosed else { return .failed }
            if !upload.remaining.isEmpty {
                return .partialFailure(
                    createdID: createdID,
                    remainingAttachments: upload.remaining,
                    journaledAttachmentURL: upload.journaledURL,
                    proofRequired: upload.proofRequired,
                    needsSecondaryEdits: false,
                    needsSyncRefresh: false,
                    baseline: baseline
                )
            }
            status = L10n("vault.toast.ssh_saved_fmt", trimmedName)
            return .completed(createdID)
        } catch {
            if current == revision {
                _ = await applyPrimarySessionFailure(error, revisionGuard: current)
            }
            return .failed
        }
    }

    func checkWatchtowerBreaches() {
        guard phase == .open, !checkingBreaches else { return }
        checkingBreaches = true
        breachCheckError = nil
        let current = revision
        let generation = vaultGeneration
        Task { [weak self] in
            guard let self else { return }
            do {
                let findings = try await self.session.checkWatchtowerBreaches()
                guard current == self.revision, self.phase == .open, self.vaultGeneration == generation else { return }
                self.breachFindings = findings
                self.checkingBreaches = false
            } catch {
                guard current == self.revision else { return }
                self.breachCheckError = L10n("watchtower.hibp.unreachable_mac")
                self.checkingBreaches = false
            }
        }
    }

    func exportEmergencyKitPDF(to url: URL, keyfileURL: URL? = nil) throws {
        guard phase == .open else { throw PilotError.locked }
        var keyHex: String?
        if let keyfileURL {
            let data = try LocalVaultEnvelope.coordinatedRead(at: keyfileURL)
            if !data.isEmpty && data.count <= 4096 {
                keyHex = data.map { String(format: "%02x", $0) }.joined()
            }
        }
        let location = isLocalVault
            ? (localVaultURL?.path ?? L10n("vault.source.local_file"))
            : (server.isEmpty ? L10n("vault.source.vaultwarden_server") : server)
        let content = EmergencyKitContent(
            vaultName: primaryVaultDisplayName,
            isLocalVault: isLocalVault,
            vaultLocation: location,
            accountEmail: isLocalVault ? nil : email,
            serverURL: isLocalVault ? nil : server,
            keyfileBackupHex: keyHex
        )
        _ = try EmergencyKitPDF.write(content, to: url)
    }

    func listCLIItemsForBridge() async -> Result<[BiometricCLIItemSummary], BiometricCLIError> {
        guard phase == .open else { return .failure(.locked) }
        return await session.listCLIItems()
    }

    func getCLIItemForBridge(query: String, field: String?) async -> Result<BiometricCLIValue, BiometricCLIError> {
        guard phase == .open else { return .failure(.locked) }
        return await session.getCLIItem(query: query, field: field)
    }

    func totpForCLIItemBridge(itemID: UUID) async -> Result<BiometricCLITOTPResult, BiometricCLIError> {
        guard phase == .open else { return .failure(.locked) }
        return await session.totpForCLI(itemID: itemID)
    }

    private func uploadAttachmentsSequentially(
        _ urls: [URL],
        itemID: UUID,
        journaledURL: URL?,
        passwordProof: String,
        revisionGuard current: UInt64
    ) async -> DesktopCreateCompletionExecutor.AttachmentSequenceResult {
        await DesktopCreateCompletionExecutor.uploadAttachments(
            urls,
            itemID: itemID,
            journaledURL: journaledURL,
            passwordProof: passwordProof,
            client: session,
            isStillValid: { [weak self] in self?.revision == current },
            onPresentation: { [weak self] view in
                self?.present(view, clearAlert: false)
            },
            onPendingAttachmentConflict: { [weak self] in
                guard let self else { return }
                if self.alert == nil {
                    self.alert = self.readable(PilotError.attachmentPending)
                }
            },
            onAttachmentError: { [weak self] url, error in
                guard let self, self.revision == current else { return false }
                let msg = L10n("vault.error.attachment_after_create_fmt", url.lastPathComponent, self.readable(error))
                return await self.applyPrimarySessionFailure(error, alertMessage: msg, revisionGuard: current)
            }
        )
    }

    private static func formState(
        name: String,
        notes: String,
        details: NewItemDetails?,
        totp: String?,
        uris: [EditableURI],
        customFields: [EditableCustomField],
        folderID: UUID?,
        favorite: Bool,
        reprompt: Bool
    ) -> CreatedItemFormState {
        switch details {
        case .login(let login):
            return CreatedItemFormState(
                kind: .login,
                name: name,
                notes: notes,
                username: login.username,
                password: login.password,
                totp: totp ?? "",
                uris: uris,
                customFields: customFields,
                folderID: folderID,
                favorite: favorite,
                reprompt: reprompt
            )
        case .personal(let personal):
            switch personal.kind {
            case .card:
                return CreatedItemFormState(
                    kind: .card,
                    name: name,
                    notes: notes,
                    cardFields: personal.fields,
                    customFields: customFields,
                    folderID: folderID,
                    favorite: favorite,
                    reprompt: reprompt
                )
            case .identity:
                return CreatedItemFormState(
                    kind: .identity,
                    name: name,
                    notes: notes,
                    identityFields: personal.fields,
                    customFields: customFields,
                    folderID: folderID,
                    favorite: favorite,
                    reprompt: reprompt
                )
            }
        case nil:
            return CreatedItemFormState(
                kind: .note,
                name: name,
                notes: notes,
                customFields: customFields,
                folderID: folderID,
                favorite: favorite,
                reprompt: reprompt
            )
        }
    }

    static func draftSnapshot(
        name: String, notes: String, details: NewItemDetails?,
        totp: String?, uris: [EditableURI], customFields: [EditableCustomField],
        folderID: UUID?, favorite: Bool, reprompt: Bool,
        pendingAttachments: [URL]
    ) -> CreatedItemDraftSnapshot {
        let trimmedName = name.trimmingCharacters(in: .whitespacesAndNewlines)
        let baseline = formState(
            name: trimmedName,
            notes: notes,
            details: details,
            totp: totp,
            uris: uris,
            customFields: customFields,
            folderID: folderID,
            favorite: favorite,
            reprompt: reprompt
        )
        var draftScope: [String] = []
        if let trimmedTotp = totp?.trimmingCharacters(in: .whitespacesAndNewlines), !trimmedTotp.isEmpty {
            draftScope += ["totp", trimmedTotp]
        }
        let normalizedURIs = MultiVaultWorkspace.normalizedLoginCreationURIs(uris, primaryWebsite: "").urisToSave ?? []
        for uri in normalizedURIs {
            draftScope += ["uri", uri.uri, uri.match.map(String.init) ?? ""]
        }
        for field in customFields {
            let trimmedFieldName = field.name.trimmingCharacters(in: .whitespacesAndNewlines)
            guard !trimmedFieldName.isEmpty || !field.value.isEmpty || field.type == 3 else { continue }
            draftScope += ["cf", trimmedFieldName, field.value, String(field.type), field.linkedId.map(String.init) ?? ""]
        }
        if let folderID {
            draftScope += ["folder", folderID.uuidString]
        }
        if favorite {
            draftScope += ["favorite", "1"]
        }
        if reprompt {
            draftScope += ["reprompt", "1"]
        }
        for attachment in pendingAttachments {
            draftScope += ["attachment", attachment.standardizedFileURL.path]
        }
        return CreatedItemDraftSnapshot(
            name: trimmedName,
            notes: notes,
            details: details,
            draftScope: draftScope,
            baseline: baseline
        )
    }

    func createItem(name: String, notes: String, details: NewItemDetails?,
                    totp: String? = nil, uris: [EditableURI] = [], customFields: [EditableCustomField] = [],
                    folderID: UUID? = nil, favorite: Bool = false, reprompt: Bool = false,
                    pendingAttachments: [URL] = [], passwordProof: String = "",
                    previousAttempt: CreatedItemDraftSnapshot? = nil) async -> ItemCreationOutcome {
        let trimmedName = name.trimmingCharacters(in: .whitespacesAndNewlines)
        guard phase == .open, !pending, !trimmedName.isEmpty else { return .failed }
        let currentDraft = Self.draftSnapshot(
            name: trimmedName,
            notes: notes,
            details: details,
            totp: totp,
            uris: uris,
            customFields: customFields,
            folderID: folderID,
            favorite: favorite,
            reprompt: reprompt,
            pendingAttachments: pendingAttachments
        )
        let baseline = currentDraft.baseline
        let draftScope = currentDraft.draftScope
        activity()
        dismissDisclosure()
        let current = revision
        pending = true
        alert = nil
        defer { if current == revision { pending = false } }
        do {
            let submission = try await session.submitNewItem(
                name: trimmedName,
                notes: notes,
                details: details,
                additionalDraftFields: draftScope
            )
            let view = submission.presentation
            guard current == revision else { return .failed }
            present(view, clearAlert: false)
            if submission.reconciledOtherDraft {
                if let prev = previousAttempt,
                   prev.baseline.kind == baseline.kind,
                   case .saved(let savedID) = view.itemCreation,
                   (try? await session.confirmSavedDraft(
                       name: prev.name,
                       notes: prev.notes,
                       details: prev.details,
                       additionalDraftFields: prev.draftScope
                   )) == savedID {
                    if let acknowledged = try? await session.acknowledgeCreate(closeUnconfirmed: false), current == revision {
                        present(acknowledged, clearAlert: false)
                    }
                    return await executeCreateCompletion(
                        id: savedID,
                        currentForm: baseline,
                        baseline: prev.baseline,
                        needsSecondaryEdits: true,
                        needsSyncRefresh: false,
                        pendingAttachments: pendingAttachments,
                        journaledAttachmentURL: nil,
                        passwordProof: passwordProof,
                        revisionGuard: current
                    )
                }
                alert = view.itemCreation == .historyUnavailable
                    ? L10n("vault.error.create_history_unavailable")
                    : L10n("vault.error.create_unconfirmed")
                return .failed
            }
            guard let createdID = submission.confirmedDraftID else {
                switch view.itemCreation {
                case .uncertain:
                    alert = L10n("vault.error.create_unconfirmed")
                case .historyUnavailable:
                    alert = L10n("vault.error.create_history_unavailable")
                case .available, .unavailable, .saved:
                    alert = L10n("vault.error.item_save_failed")
                }
                return .failed
            }
            let extraEdits = CreatedItemEditPlanner.buildCreationExtraEdits(
                details: details,
                totp: totp,
                uris: uris,
                customFields: customFields,
                folderID: folderID,
                favorite: favorite,
                reprompt: reprompt
            )
            var secondaryEditsApplied = extraEdits.isEmpty
            var secondarySyncPending = false
            var proofRequired = false
            if !extraEdits.isEmpty {
                var activeDraftID: UUID?
                do {
                    let draft = try await session.prepareItemEdit(item: createdID, passwordProof: nil)
                    activeDraftID = draft.id
                    guard current == revision else {
                        await session.cancelItemEdit(draft.id)
                        return .failed
                    }
                    let updated = try await session.saveItemEdits(draft.id, changes: extraEdits)
                    activeDraftID = nil
                    guard current == revision else { return .failed }
                    present(updated, clearAlert: false)
                    guard updated.items.contains(where: { $0.id == createdID }) else {
                        alert = L10n("vault.error.secondary_fields_failed_fmt", trimmedName, readable(PilotError.editConflict))
                        return .failed
                    }
                    secondaryEditsApplied = true
                } catch {
                    if let activeDraftID {
                        await session.cancelItemEdit(activeDraftID)
                    }
                    guard current == revision else { return .failed }
                    if (error as? PilotError) == .editSavedNeedsSync {
                        secondaryEditsApplied = true
                        secondarySyncPending = true
                    }
                    let msg = L10n("vault.error.secondary_fields_failed_fmt", trimmedName, readable(error))
                    if await applyPrimarySessionFailure(error, alertMessage: msg, revisionGuard: current) {
                        return .failed
                    }
                    if (error as? PilotError) == .wrongPassword {
                        proofRequired = true
                    }
                }
            }
            guard current == revision else { return .failed }
            var remainingAttachments = pendingAttachments
            var journaledAttachmentURL: URL?
            if secondaryEditsApplied && !secondarySyncPending {
                let upload = await uploadAttachmentsSequentially(
                    pendingAttachments,
                    itemID: createdID,
                    journaledURL: nil,
                    passwordProof: passwordProof,
                    revisionGuard: current
                )
                guard current == revision, !upload.terminalSessionClosed else { return .failed }
                remainingAttachments = upload.remaining
                journaledAttachmentURL = upload.journaledURL
                proofRequired = proofRequired || upload.proofRequired
            }
            guard current == revision else { return .failed }
            if let acknowledged = try? await session.acknowledgeCreate(closeUnconfirmed: false), current == revision {
                present(acknowledged, clearAlert: false)
            }
            if !remainingAttachments.isEmpty || !secondaryEditsApplied || secondarySyncPending {
                return .partialFailure(
                    createdID: createdID,
                    remainingAttachments: remainingAttachments,
                    journaledAttachmentURL: journaledAttachmentURL,
                    proofRequired: proofRequired,
                    needsSecondaryEdits: !secondaryEditsApplied,
                    needsSyncRefresh: secondarySyncPending,
                    baseline: baseline
                )
            }
            return .completed(createdID)
        } catch {
            guard current == revision else { return .failed }
            if await applyPrimarySessionFailure(error, revisionGuard: current) {
                return .failed
            }
            if let remaining = try? await session.presentation(), current == revision {
                present(remaining, clearAlert: false)
                alert = remaining.itemCreation == .uncertain ? L10n("vault.error.create_unconfirmed") : readable(error)
            }
            return .failed
        }
    }

    func completeCreatedItem(
        id createdID: UUID,
        currentForm: CreatedItemFormState,
        baseline: CreatedItemFormState,
        needsSecondaryEdits: Bool,
        needsSyncRefresh: Bool,
        pendingAttachments: [URL],
        journaledAttachmentURL: URL?,
        passwordProof: String = ""
    ) async -> ItemCreationOutcome {
        let trimmedName = currentForm.name.trimmingCharacters(in: .whitespacesAndNewlines)
        guard phase == .open, !pending, !trimmedName.isEmpty else {
            return .partialFailure(
                createdID: createdID,
                remainingAttachments: pendingAttachments,
                journaledAttachmentURL: journaledAttachmentURL,
                proofRequired: false,
                needsSecondaryEdits: needsSecondaryEdits,
                needsSyncRefresh: needsSyncRefresh,
                baseline: baseline
            )
        }
        activity()
        dismissDisclosure()
        let current = revision
        pending = true
        alert = nil
        defer { if current == revision { pending = false } }
        return await executeCreateCompletion(
            id: createdID,
            currentForm: currentForm,
            baseline: baseline,
            needsSecondaryEdits: needsSecondaryEdits,
            needsSyncRefresh: needsSyncRefresh,
            pendingAttachments: pendingAttachments,
            journaledAttachmentURL: journaledAttachmentURL,
            passwordProof: passwordProof,
            revisionGuard: current
        )
    }

    private func executeCreateCompletion(
        id createdID: UUID,
        currentForm: CreatedItemFormState,
        baseline: CreatedItemFormState,
        needsSecondaryEdits: Bool,
        needsSyncRefresh: Bool,
        pendingAttachments: [URL],
        journaledAttachmentURL: URL?,
        passwordProof: String,
        revisionGuard current: UInt64
    ) async -> ItemCreationOutcome {
        let trimmedName = currentForm.name.trimmingCharacters(in: .whitespacesAndNewlines)
        return await DesktopCreateCompletionExecutor.execute(
            id: createdID,
            currentForm: currentForm,
            baseline: baseline,
            needsSecondaryEdits: needsSecondaryEdits,
            needsSyncRefresh: needsSyncRefresh,
            pendingAttachments: pendingAttachments,
            journaledAttachmentURL: journaledAttachmentURL,
            passwordProof: passwordProof,
            client: session,
            isStillValid: { [weak self] in self?.revision == current },
            onPresentation: { [weak self] view in
                self?.present(view, clearAlert: false)
            },
            onPendingAttachmentConflict: { [weak self] in
                guard let self else { return }
                if self.alert == nil {
                    self.alert = self.readable(PilotError.attachmentPending)
                }
            },
            onSecondaryError: { [weak self] error in
                guard let self else { return true }
                let msg = L10n("vault.error.secondary_fields_failed_fmt", trimmedName, self.readable(error))
                return await self.applyPrimarySessionFailure(error, alertMessage: msg, revisionGuard: current)
            },
            onAttachmentError: { [weak self] url, error in
                guard let self else { return true }
                let msg = L10n("vault.error.attachment_after_create_fmt", url.lastPathComponent, self.readable(error))
                return await self.applyPrimarySessionFailure(error, alertMessage: msg, revisionGuard: current)
            }
        )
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
        #if CLAVIGER_FIXTURE_BUILD
        if fixtureRouteActive {
            fixtureSyncConflictOpen = false
            fixtureAutoFillOpen = false
            generatorOpen = false
            newItemOpen = false
            detail = nil
            selection = nil
            code = nil
            revealed.removeAll()
            fixtureActiveRoute = .locked
            phase = .locked
            fixtureRouteRequest = UUID()
            onPhaseChanged?(phase)
            return
        }
        #endif
        guard phase == .open || pending || syncing else { return }
        BulkItemDragRegistry.shared.invalidate()
        let next: Phase = phase == .signedOut ? .signedOut : .locked
        resetPresentation(next: next)
        clearAutoFillIdentities()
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
        _ = mountedVaultStore.unmountAll(clearPreservedRecovery: true)
        resetPresentation(next: .locked)
        pendingOTPAuthPayload = nil
        clearAutoFillIdentities()
        touchIDCanEnroll = false
        touchIDEnrolled = false
        let current = revision
        pending = true
        Task {
            defer { if current == revision { pending = false } }
            do {
                try await session.logOut()
                guard current == revision else { return }
                pendingOTPAuthPayload = nil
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
        #if CLAVIGER_FIXTURE_BUILD
        if fixtureRouteActive {
            let report = FaberRoute.SyntheticVault.healthReport(empty: fixtureEmptyRequested)
            cachedHealthReport = (vaultGeneration, report)
            healthReportFailed = false
            healthFindingsCount = report.totalFindingsCount
            return
        }
        #endif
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
            if !force {
                try? await Task.sleep(for: .milliseconds(300))
            }
            guard let self, !Task.isCancelled else { return }
            do {
                let report = try await self.session.healthReport()
                guard !Task.isCancelled, current == self.revision, self.phase == .open, self.vaultGeneration == generation else { return }
                self.cachedHealthReport = (generation, report)
                self.healthReportFailed = false
                self.healthFindingsCount = Set(
                    report.reused.map(\.id) + report.short.map(\.id) + report.weak.map(\.id)
                    + report.insecureHTTP.map(\.id) + report.expiringCards.map(\.id)
                    + report.twoFactorEligible.map(\.id)
                ).count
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
        if case .mounted = workspaceScope {
            workspaceScope = .allVaults
        }
        quickAccessOpenItemRequest = (UUID(), itemID)
        select(itemID, vaultID: nil, useExplicitVaultID: true)
    }

    func healthReport(for generation: Int) async throws -> VaultHealthReport {
        #if CLAVIGER_FIXTURE_BUILD
        if fixtureRouteActive {
            let report = FaberRoute.SyntheticVault.healthReport()
            cachedHealthReport = (generation, report)
            healthReportFailed = false
            healthFindingsCount = report.totalFindingsCount
            return report
        }
        #endif
        guard phase == .open, vaultGeneration == generation else { throw CancellationError() }
        if let cached = cachedHealthReport, cached.generation == generation {
            return cached.report
        }
        let report = try await session.healthReport()
        guard phase == .open, vaultGeneration == generation else { throw CancellationError() }
        cachedHealthReport = (generation, report)
        healthReportFailed = false
        healthFindingsCount = Set(
            report.reused.map(\.id) + report.short.map(\.id) + report.weak.map(\.id)
            + report.insecureHTTP.map(\.id) + report.expiringCards.map(\.id)
            + report.twoFactorEligible.map(\.id)
        ).count
        return report
    }

    func select(_ id: UUID?, vaultID: UUID? = nil, useExplicitVaultID: Bool = false) {
        let resolvedVaultID: UUID?
        let targetID: UUID?
        if let id {
            if useExplicitVaultID {
                if let vaultID, mountedVaultStore.entry(for: vaultID) == nil {
                    resolvedVaultID = nil
                    targetID = nil
                } else {
                    resolvedVaultID = vaultID
                    targetID = id
                }
            } else if let route = resolveActiveRoute(for: id) {
                resolvedVaultID = route.vaultID
                targetID = id
            } else {
                resolvedVaultID = nil
                targetID = nil
            }
        } else {
            resolvedVaultID = nil
            targetID = nil
        }
        selectionVaultID = resolvedVaultID
        workspaceSelection = targetID.map { WorkspaceItemRef(vaultID: resolvedVaultID, itemID: $0) }
        syncSelection(targetID, forceReload: targetID != nil && resolvedVaultID != detailVaultID, vaultID: resolvedVaultID, useExplicitVaultID: true)
        if let targetID {
            recordSearchUse(itemID: targetID, vaultID: resolvedVaultID)
        }
    }

    func syncSelection(_ id: UUID?, forceReload: Bool = false, vaultID: UUID? = nil, useExplicitVaultID: Bool = false, clearAlert: Bool = true) {
        let prevID = detail?.summary.id
        let resolvedID: UUID?
        let resolvedVaultID: UUID?
        if let id {
            if useExplicitVaultID {
                if let vaultID, mountedVaultStore.entry(for: vaultID) == nil {
                    resolvedID = nil
                    resolvedVaultID = nil
                } else {
                    resolvedID = id
                    resolvedVaultID = vaultID
                }
            } else if let route = resolveActiveRoute(for: id) {
                resolvedID = id
                resolvedVaultID = route.vaultID
            } else {
                resolvedID = nil
                resolvedVaultID = nil
            }
            selectionVaultID = resolvedVaultID
            if workspaceSelection?.itemID != resolvedID || workspaceSelection?.vaultID != resolvedVaultID {
                workspaceSelection = resolvedID.map { WorkspaceItemRef(vaultID: resolvedVaultID, itemID: $0) }
            }
        } else {
            resolvedID = nil
            resolvedVaultID = nil
            selectionVaultID = nil
        }
        let effectiveForceReload = forceReload || (resolvedID != nil && resolvedVaultID != detailVaultID)
        let decision = selectionCoordinator.sync(
            to: resolvedID,
            forceReload: effectiveForceReload,
            detailID: \.summary.id,
            onClear: {
                self.activity()
                self.dismissDisclosure()
                self.detailVaultID = nil
                if clearAlert { self.alert = nil }
                self.session.cancelDisclosureSync()
            },
            onStartLoad: { _ in
                self.activity()
                self.dismissDisclosure()
                if clearAlert { self.alert = nil }
                self.session.cancelDisclosureSync()
            },
            loadSync: { targetID in
                self.reloadDetailSync(targetID, vaultID: resolvedVaultID)
            }
        )
        let decisionLabel: String
        switch decision {
        case .noop: decisionLabel = "noop"
        case .clear: decisionLabel = "clear"
        case .load: decisionLabel = "load"
        }
        Self.logger.notice(
            "syncSelection decision=\(decisionLabel, privacy: .public) id=\(Self.shortID(resolvedID), privacy: .public) prev=\(Self.shortID(prevID), privacy: .public) force=\(effectiveForceReload, privacy: .public)"
        )
    }

    func selectCreatedPrimaryItem(_ id: UUID) {
        if case .mounted = workspaceScope {
            workspaceScope = .allVaults
        }
        select(id, vaultID: nil, useExplicitVaultID: true)
    }

    func omniSearch(_ request: OmniSearchRequest) -> OmniSearchResponse {
        guard phase == .open else { return .empty }
        #if CLAVIGER_FIXTURE_BUILD
        if fixtureRouteActive {
            return FaberRoute.SyntheticVault.search(items: vault?.items ?? [], query: request.query)
        }
        #endif
        if let workspaceOmniSearch, !mountedVaultStore.isEmpty {
            return workspaceOmniSearch.search(request)
        }
        return session.omniSearch(request)
    }

    func primaryOmniSearch(_ request: OmniSearchRequest) -> OmniSearchResponse {
        guard phase == .open else { return .empty }
        return session.omniSearch(request)
    }

    func recordSearchUse(itemID: UUID, vaultID: UUID? = nil, query: String = "") {
        #if CLAVIGER_FIXTURE_BUILD
        if fixtureRouteActive { return }
        #endif
        guard phase == .open else { return }
        let targetSession: VaultSession
        if let vaultID {
            guard let entry = mountedVaultStore.entry(for: vaultID) else { return }
            targetSession = entry.session
        } else {
            targetSession = session
        }
        Task { [weak self] in
            guard let self else { return }
            await targetSession.recordSearchUse(itemID: itemID, query: query)
            self.searchRecencyGeneration &+= 1
        }
    }

    struct QuickAccessPeekDetail {
        let nonSecretFields: [(label: String, value: String)]
        let totpCode: String?
        let passkeys: [PasskeySummary]
        let isProtected: Bool
    }

    func quickAccessSelectedActions(for item: ItemSummary) -> QuickAccessSelectedActions {
        guard phase == .open else {
            return QuickAccessSelectedActions.resolve(for: item, detail: nil, liveTOTP: nil)
        }
        let detail = session.detailSync(for: item.id)
        let hasTOTP = detail?.hasTOTP ?? item.hasTOTP
        var liveTOTP: QuickAccessLiveTOTP?
        if hasTOTP, !item.reprompt, let disclosure = try? session.requestSync(.copyTOTP, item: item.id) {
            if case .rotating(let rotating, let leaseID) = disclosure {
                liveTOTP = QuickAccessLiveTOTP(code: rotating.code, period: Int(rotating.period))
                session.hideCodeSync(lease: leaseID)
            } else if case .value(let code) = disclosure {
                liveTOTP = QuickAccessLiveTOTP(code: code, period: 30)
            }
        }
        return QuickAccessSelectedActions.resolve(for: item, detail: detail, liveTOTP: liveTOTP)
    }

    func peekDetail(for itemID: UUID) -> QuickAccessPeekDetail? {
        guard phase == .open else { return nil }
        guard let detail = session.detailSync(for: itemID) else { return nil }
        if detail.summary.reprompt {
            return QuickAccessPeekDetail(nonSecretFields: [], totpCode: nil, passkeys: [], isProtected: true)
        }
        let safeFields: [(label: String, value: String)] = detail.fields
            .compactMap { field -> (label: String, value: String)? in
                guard !field.secret, let val = field.value?.trimmingCharacters(in: .whitespacesAndNewlines), !val.isEmpty else {
                    return nil
                }
                return (label: field.label, value: val)
            }
            .prefix(4)
            .map { $0 }
        var liveCode: String?
        if detail.hasTOTP, let disclosure = try? session.requestSync(.copyTOTP, item: itemID) {
            if case .rotating(let code, let leaseID) = disclosure {
                liveCode = code.code
                session.hideCodeSync(lease: leaseID)
            } else if case .value(let code) = disclosure {
                liveCode = code
            }
        }
        return QuickAccessPeekDetail(
            nonSecretFields: safeFields,
            totpCode: liveCode,
            passkeys: detail.passkeys,
            isProtected: false
        )
    }

    func performCopy(_ operation: ItemOperation, item: UUID) async -> Bool {
        guard phase == .open else { return false }
        activity()
        do {
            let result = try session.requestSync(operation, item: item)
            let ok = apply(result, item: item, vaultID: nil, operation: operation, session: session, allowBackgroundPrompt: true)
            if ok {
                recordSearchUse(itemID: item)
            }
            return ok
        } catch {
            alert = readable(error)
            return false
        }
    }

    func resolveLoginForAutofill(itemID: UUID) async -> Result<NativeMessagingFillPayload, NativeMessagingError> {
        guard phase == .open else { return .failure(.locked) }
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

        if let userDisclosure = try? session.requestSync(.copy(field: "username"), item: itemID) {
            switch userDisclosure {
            case .value(let val): username = val
            case .prompt: return .failure(.repromptRequired)
            case .rotating: break
            }
        }
        do {
            let passDisclosure = try session.requestSync(.copy(field: "password"), item: itemID)
            switch passDisclosure {
            case .value(let val): password = val
            case .prompt: return .failure(.repromptRequired)
            case .rotating: break
            }
        } catch {
            if username.isEmpty {
                return .failure(.failed(readable(error)))
            }
        }
        if summary.hasTOTP, let totpDisclosure = try? session.requestSync(.copyTOTP, item: itemID) {
            if case .value(let code) = totpDisclosure {
                totp = code
            }
        }
        return .success(NativeMessagingFillPayload(itemId: itemID, username: username, password: password, totp: totp))
    }

    func request(_ operation: ItemOperation, item: UUID, vaultID: UUID? = nil, useExplicitVaultID: Bool = false) {
        #if CLAVIGER_FIXTURE_BUILD
        if fixtureRouteActive {
            guard let itemDetail = fixtureDetailsByID[item] else { return }
            switch operation {
            case .showTOTP:
                code = FaberRoute.SyntheticVault.totpCode
            case .copyTOTP:
                _ = copy(FaberRoute.SyntheticVault.totpCode.code, label: Self.copyLabel(for: operation))
            case .reveal(let field):
                if let val = itemDetail.fields.first(where: { $0.id == field })?.value {
                    revealed[field] = val
                }
            case .copy(let field):
                if let val = itemDetail.fields.first(where: { $0.id == field })?.value {
                    _ = copy(val, label: Self.copyLabel(for: operation))
                }
            }
            return
        }
        #endif
        let label = Self.copyLabel(for: operation)
        let idPrefix = Self.shortID(item)
        guard phase == .open else {
            Self.logger.notice("request ignored: vault phase is \(String(describing: self.phase), privacy: .public) op=\(label, privacy: .public) item=\(idPrefix, privacy: .public)")
            return
        }
        let targetRef = WorkspaceItemRef(
            vaultID: useExplicitVaultID ? vaultID : selectionVaultID,
            itemID: item
        )
        let activeRef = workspaceSelection ?? detail.map {
            WorkspaceItemRef(vaultID: detailVaultID, itemID: $0.summary.id)
        }
        guard activeRef == targetRef else {
            Self.logger.notice("request ignored: item/vault mismatch for op=\(label, privacy: .public) item=\(idPrefix, privacy: .public)")
            return
        }
        guard let route = resolveActiveRoute(for: item, explicitVaultID: vaultID, useExplicit: useExplicitVaultID) else {
            Self.logger.notice("request ignored: route unavailable for op=\(label, privacy: .public) item=\(idPrefix, privacy: .public)")
            return
        }
        Self.logger.notice("request start op=\(label, privacy: .public) item=\(idPrefix, privacy: .public)")
        activity()
        do {
            let result = try route.session.requestSync(operation, item: item)
            apply(result, item: item, vaultID: route.vaultID, operation: operation, session: route.session)
            Self.logger.notice("request ok op=\(label, privacy: .public) item=\(idPrefix, privacy: .public)")
        } catch {
            let errorCode = (error as? PilotError)?.rawValue ?? String(describing: type(of: error))
            Self.logger.notice("request failed for op=\(label, privacy: .public) item=\(idPrefix, privacy: .public): \(errorCode, privacy: .public)")
            alert = readable(error)
        }
    }

    var attachmentSelectionRevision: UInt64 { disclosureRevision }

    func saveAttachment(_ attachment: VaultAttachment, item: UUID, vaultID: UUID?, selectedAt: UInt64, to destination: URL, proof: String?) async {
        let expectedRef = WorkspaceItemRef(vaultID: vaultID, itemID: item)
        guard phase == .open, workspaceSelection == expectedRef, selectedAt == disclosureRevision, !pending else { return }
        guard let route = resolveActiveRoute(for: item, explicitVaultID: vaultID, useExplicit: true) else { return }
        activity()
        let current = revision
        pending = true
        defer { if current == revision { pending = false } }
        do {
            let contents = try await route.session.downloadAttachment(item: item, attachment: attachment.id, passwordProof: proof)
            guard current == revision, selectedAt == disclosureRevision, workspaceSelection == expectedRef else { return }
            try contents.write(to: destination, options: .atomic)
            status = L10n("vault.toast.attachment_saved")
        } catch {
            guard current == revision, selectedAt == disclosureRevision, workspaceSelection == expectedRef else { return }
            alert = readable(error)
        }
    }

    func attachmentWriteState(item: UUID, vaultID: UUID?) async -> AttachmentWriteState {
        let selectedAt = disclosureRevision
        let targetRef = WorkspaceItemRef(vaultID: vaultID, itemID: item)
        guard phase == .open,
              workspaceSelection == targetRef,
              let route = resolveActiveRoute(for: item, explicitVaultID: vaultID, useExplicit: true) else { return .unavailable }
        let state = await route.session.attachmentWriteState(item: item)
        return phase == .open && workspaceSelection == targetRef && selectedAt == disclosureRevision ? state : .unavailable
    }

    func changeAttachment(item: UUID, vaultID: UUID?, selectedAt: UInt64, change: AttachmentChange, proof: String) async -> Bool {
        let expectedRef = WorkspaceItemRef(vaultID: vaultID, itemID: item)
        guard phase == .open, workspaceSelection == expectedRef, selectedAt == disclosureRevision, !pending else { return false }
        guard let route = resolveActiveRoute(for: item, explicitVaultID: vaultID, useExplicit: true) else { return false }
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
            let receipt = try await route.session.changeAttachment(item: item, change: change, passwordProof: proof)
            guard current == revision, selectedAt == disclosureRevision, workspaceSelection == expectedRef else { return false }
            if let mountedID = route.vaultID {
                updateMountedPresentation(receipt.vault, vaultID: mountedID)
            } else {
                vault = receipt.vault
            }
            if let updated = route.session.detailSync(for: item) {
                let vaultName = route.vaultID.flatMap { mountedVaultStore.entry(for: $0)?.descriptor.name } ?? primaryVaultDisplayName
                selectionCoordinator.applyExternalDetail(updated.withVault(id: route.vaultID, name: vaultName), id: item)
            } else {
                selectionCoordinator.reset()
            }
            status = receipt.removed ? L10n("vault.toast.attachment_removed") : L10n("vault.toast.attachment_uploaded")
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

    @discardableResult
    func discardAttachmentRecovery(item: UUID, vaultID: UUID?) async -> Bool {
        let expectedRef = WorkspaceItemRef(vaultID: vaultID, itemID: item)
        guard phase == .open, !pending else { return false }
        let route: (vaultID: UUID?, session: VaultSession)
        if newItemOpen, vaultID == nil {
            route = (nil, session)
        } else {
            guard workspaceSelection == expectedRef,
                  let resolved = resolveActiveRoute(for: item, explicitVaultID: vaultID, useExplicit: true) else { return false }
            route = resolved
        }
        let current = revision
        do {
            try await route.session.discardAttachmentRecovery()
            if current == revision { status = L10n("vault.toast.attachment_recovery_discarded") }
            return true
        } catch {
            if current == revision { alert = readable(error) }
            return false
        }
    }

    private func isVerificationActive(_ verification: Verification, at capturedRevision: UInt64) -> Bool {
        guard capturedRevision == revision, phase == .open, authorization == verification.id else {
            return false
        }
        if verification.allowBackgroundPrompt {
            return true
        }
        return workspaceSelection == WorkspaceItemRef(vaultID: verification.vaultID, itemID: verification.item)
    }

    func authorize(_ password: String, verification: Verification, onCopy: (() -> Void)? = nil) {
        guard let targetSession = activeAuthorizationSession
            ?? resolveActiveRoute(for: verification.item, explicitVaultID: verification.vaultID, useExplicit: true)?.session else {
            return
        }
        let current = revision
        verificationError = nil
        Task {
            do {
                let result = try await targetSession.authorize(verification.id, password: password)
                guard isVerificationActive(verification, at: current) else { return }
                authorization = nil
                activeAuthorizationSession = nil
                self.verification = nil
                self.verificationError = nil
                if apply(
                    result,
                    item: verification.item,
                    vaultID: verification.vaultID,
                    operation: verification.operation,
                    session: targetSession,
                    allowBackgroundPrompt: verification.allowBackgroundPrompt
                ) { onCopy?() }
            } catch {
                guard isVerificationActive(verification, at: current) else { return }
                let message = readable(error)
                let retry = try? targetSession.requestSync(verification.operation, item: verification.item)
                guard isVerificationActive(verification, at: current) else { return }
                if case .prompt(let nextID) = retry {
                    authorization = nextID
                    activeAuthorizationSession = targetSession
                    self.verification = .init(
                        id: nextID,
                        item: verification.item,
                        vaultID: verification.vaultID,
                        operation: verification.operation,
                        allowBackgroundPrompt: verification.allowBackgroundPrompt
                    )
                    self.verificationError = message
                } else {
                    authorization = nil
                    activeAuthorizationSession = nil
                    self.verification = nil
                    self.verificationError = nil
                    alert = message
                }
            }
        }
    }

    func cancelPrompt() {
        guard authorization != nil else { return }
        let targetSession = activeAuthorizationSession ?? session
        authorization = nil
        activeAuthorizationSession = nil
        verification = nil
        verificationError = nil
        codeLease = nil
        activeCodeLeaseSession = nil
        code = nil
        targetSession.cancelDisclosureSync()
        if targetSession !== session {
            session.cancelDisclosureSync()
        }
    }

    func hide(_ field: String) { revealed[field] = nil }
    func hideCode() {
        guard let existing = codeLease else { return }
        let targetSession = activeCodeLeaseSession ?? session
        codeLease = nil
        activeCodeLeaseSession = nil
        code = nil
        targetSession.hideCodeSync(lease: existing)
    }
    func focusSearch() {
        activity()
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
            let targetSession = activeCodeLeaseSession ?? session
            let next = targetSession.currentCodeSync(lease: lease)
            if lease == codeLease {
                if code != next {
                    code = next
                }
                if next == nil {
                    codeLease = nil
                    activeCodeLeaseSession = nil
                }
            }
        }
    }

    func copyGenerated() {
        guard phase == .open, !generatedPassword.isEmpty else { return }
        activity()
        copy(generatedPassword)
    }

    private func reloadDetailSync(_ id: UUID, vaultID: UUID?) -> SelectionLoadOutcome<ItemDetail> {
        #if CLAVIGER_FIXTURE_BUILD
        if fixtureRouteActive {
            guard phase == .open, let itemDetail = fixtureDetailsByID[id] else { return .missing }
            detailVaultID = nil
            code = itemDetail.hasTOTP ? FaberRoute.SyntheticVault.totpCode : nil
            return .loaded(itemDetail)
        }
        #endif
        let idPrefix = Self.shortID(id)
        guard phase == .open else {
            Self.logger.notice("reloadDetail stale id=\(idPrefix, privacy: .public)")
            return .stale
        }
        guard let targetSession = mountedVaultStore.session(forVaultID: vaultID, primary: session) else {
            Self.logger.notice("reloadDetail missing mounted vault id=\(idPrefix, privacy: .public)")
            return .missing
        }
        guard let result = targetSession.detailSync(for: id) else {
            Self.logger.notice("reloadDetail missing id=\(idPrefix, privacy: .public)")
            return .missing
        }
        detailVaultID = vaultID
        let targetName = vaultID.flatMap { mountedVaultStore.entry(for: $0)?.descriptor.name } ?? primaryVaultDisplayName
        let taggedResult = result.withVault(id: vaultID, name: targetName)
        Self.logger.notice("reloadDetail ok id=\(idPrefix, privacy: .public) fields=\(taggedResult.fields.count, privacy: .public) hasTOTP=\(taggedResult.hasTOTP, privacy: .public)")
        if taggedResult.hasTOTP, !taggedResult.summary.reprompt {
            do {
                let totp = try targetSession.requestSync(.showTOTP, item: id)
                apply(totp, item: id, vaultID: vaultID, operation: .showTOTP, session: targetSession)
            } catch {
                let errorCode = (error as? PilotError)?.rawValue ?? String(describing: type(of: error))
                Self.logger.notice("reloadDetail totpError id=\(idPrefix, privacy: .public) code=\(errorCode, privacy: .public)")
            }
        }
        return .loaded(taggedResult)
    }

    @discardableResult
    private func apply(
        _ disclosure: ItemDisclosure,
        item: UUID,
        vaultID: UUID? = nil,
        operation: ItemOperation,
        session targetSession: VaultSession? = nil,
        allowBackgroundPrompt: Bool = false
    ) -> Bool {
        switch disclosure {
        case .prompt(let id):
            guard let resolvedSession = targetSession ?? resolveActiveRoute(for: item, explicitVaultID: vaultID, useExplicit: true)?.session else { return false }
            authorization = id
            activeAuthorizationSession = resolvedSession
            verification = .init(id: id, item: item, vaultID: vaultID, operation: operation, allowBackgroundPrompt: allowBackgroundPrompt)
        case .value(let value):
            if case .reveal(let field) = operation { revealed[field] = value }
            else { return copy(value, label: Self.copyLabel(for: operation)) }
        case .rotating(let code, let lease):
            guard let resolvedSession = targetSession ?? resolveActiveRoute(for: item, explicitVaultID: vaultID, useExplicit: true)?.session else { return false }
            self.code = code
            codeLease = lease
            activeCodeLeaseSession = resolvedSession
        }
        return false
    }

    static func copyLabel(for operation: ItemOperation) -> String {
        switch operation {
        case .copy(let field):
            switch field {
            case "username": return L10n("item.field.username")
            case "password": return L10n("item.field.password")
            case "notes": return L10n("item.field.notes")
            case "number": return L10n("item.field.card_number_full")
            case "email": return L10n("item.field.email")
            default: return field.capitalized
            }
        case .copyTOTP:
            return L10n("item.field.otp")
        case .reveal, .showTOTP:
            return L10n("common.value")
        }
    }

    func copySecret(_ value: String) {
        copySecret(value, label: nil)
    }

    func copySecret(_ value: String, label: String?) {
        activity()
        if copy(value, label: label), let activeRef = workspaceSelection ?? detail?.summary.workspaceKey {
            recordSearchUse(itemID: activeRef.itemID, vaultID: activeRef.vaultID)
        }
    }

    static func copyFeedback(label: String?, clearAfter seconds: Int) -> (toast: String, status: String) {
        let trimmed = label?.trimmingCharacters(in: .whitespacesAndNewlines)
        let copiedWord = L10n("common.copied")
        if let subject = trimmed, !subject.isEmpty,
           subject.caseInsensitiveCompare("Copied") != .orderedSame,
           subject.caseInsensitiveCompare(copiedWord) != .orderedSame {
            let toast = seconds > 0
                ? L10n("vault.toast.copied_subject_clears_fmt", subject, seconds)
                : L10n("vault.toast.copied_subject_fmt", subject)
            let status = seconds > 0
                ? L10n("vault.toast.copied_subject_a11y_clears_fmt", subject, seconds)
                : L10n("vault.toast.copied_subject_a11y_fmt", subject)
            return (toast, status)
        } else {
            let toast = seconds > 0
                ? L10n("vault.toast.copied_clears_fmt", seconds)
                : L10n("vault.toast.copied_clipboard")
            let status = seconds > 0
                ? L10n("vault.toast.copied_a11y_clears_fmt", seconds)
                : L10n("vault.toast.copied_clipboard")
            return (toast, status)
        }
    }

    @discardableResult
    private func copy(_ value: String, label: String? = nil) -> Bool {
        let seconds = ClavigerPreferences.shared.clipboardClearSeconds
        let logSubject = label ?? "generic"
        if clipboard.copy(value, clearAfter: seconds) {
            let feedback = Self.copyFeedback(label: label, clearAfter: seconds)
            status = feedback.status
            showCopyToast(feedback.toast)
            Self.logger.notice("copy ok label=\(logSubject, privacy: .public) ttl=\(seconds, privacy: .public)s")
            return true
        } else {
            status = L10n("vault.toast.copy_failed")
            Self.logger.notice("copy failed label=\(logSubject, privacy: .public)")
            return false
        }
    }

    private func showCopyToast(_ text: String) {
        copyToastTask?.cancel()
        copyToast = text
        copyToastTask = Task { [weak self] in
            try? await Task.sleep(for: .seconds(ClavigerMetrics.HUD.vaultToastDuration))
            if !Task.isCancelled {
                self?.copyToast = nil
            }
        }
    }

    func queryWebsitePasskeys(
        rpId: String,
        allowedCredentialIds: [Data]
    ) async -> Result<[NativeMessagingPasskeyCandidate], NativeMessagingError> {
        guard phase == .open else { return .failure(.locked) }
        do {
            let probeHash = Data(repeating: 0, count: 32)
            let req = WebsitePasskeyRequest(
                relyingPartyID: rpId,
                allowedCredentialIDs: allowedCredentialIds,
                clientDataHash: probeHash
            )
            let offer = try await session.websitePasskeyOffer(for: req)
            await session.cancelWebsitePasskeyOffer()
            let candidates: [NativeMessagingPasskeyCandidate] = offer.choices.compactMap { choice in
                guard let credID = choice.credentialID else { return nil }
                return NativeMessagingPasskeyCandidate(
                    itemId: choice.itemID,
                    title: choice.title,
                    credentialId: WebsitePasskeyEncoding.encode(credID),
                    userName: choice.userName,
                    userHandle: choice.userHandle.map(WebsitePasskeyEncoding.encode),
                    requiresPassword: choice.requiresPassword
                )
            }
            return .success(candidates)
        } catch let error as PilotError where error == .locked {
            return .failure(.locked)
        } catch {
            return .failure(.failed(readable(error)))
        }
    }

    func assertWebsitePasskey(
        rpId: String,
        itemId: UUID,
        credentialId: Data,
        allowedCredentialIds: [Data],
        clientDataHash: Data
    ) async -> Result<NativeMessagingPasskeyAssertionResult, NativeMessagingError> {
        guard phase == .open else { return .failure(.locked) }
        let initialRevision = revision
        let deadline = ContinuousClock.now + .seconds(14)
        do {
            let req = WebsitePasskeyRequest(
                relyingPartyID: rpId,
                allowedCredentialIDs: allowedCredentialIds,
                clientDataHash: clientDataHash
            )
            let offer = try await session.websitePasskeyOffer(for: req)
            guard let matched = offer.choices.first(where: { $0.itemID == itemId && $0.credentialID == credentialId }) else {
                await session.cancelWebsitePasskeyOffer()
                return .failure(.notFound)
            }
            if matched.requiresPassword {
                await session.cancelWebsitePasskeyOffer()
                return .failure(.repromptRequired)
            }
            let verified = await verifyPasskeyUserPresence(
                reason: "Verify your identity to sign in to \(rpId) with your passkey."
            )
            guard verified else {
                await session.cancelWebsitePasskeyOffer()
                return .failure(.failed("User verification was cancelled."))
            }
            guard ContinuousClock.now < deadline else {
                await session.cancelWebsitePasskeyOffer()
                return .failure(.failed("Passkey request timed out."))
            }
            guard phase == .open, revision == initialRevision else {
                await session.cancelWebsitePasskeyOffer()
                return .failure(.locked)
            }
            let assertion = try await session.assertWebsitePasskey(
                offerID: offer.id,
                item: itemId,
                credentialID: credentialId,
                passwordProof: "",
                biometricVerified: true
            )
            guard phase == .open, revision == initialRevision else { return .failure(.locked) }
            activity()
            return .success(NativeMessagingPasskeyAssertionResult(
                credentialId: WebsitePasskeyEncoding.encode(assertion.credentialID),
                userHandle: assertion.userHandle.map(WebsitePasskeyEncoding.encode),
                authenticatorData: WebsitePasskeyEncoding.encode(assertion.authenticatorData),
                signature: WebsitePasskeyEncoding.encode(assertion.signature)
            ))
        } catch let error as PilotError where error == .locked {
            return .failure(.locked)
        } catch {
            return .failure(.failed(readable(error)))
        }
    }

    func createWebsitePasskey(
        origin: String,
        rpId: String,
        rpName: String?,
        userHandle: Data,
        userName: String,
        userDisplayName: String,
        excludedCredentialIds: [Data],
        clientDataHash: Data,
        itemId: UUID?
    ) async -> Result<NativeMessagingPasskeyCreateResult, NativeMessagingError> {
        guard phase == .open else { return .failure(.locked) }
        let initialRevision = revision
        let deadline = ContinuousClock.now + .seconds(14)
        do {
            let verified = await verifyPasskeyUserPresence(
                reason: "Verify your identity to create a passkey for \(rpId)."
            )
            guard verified else {
                return .failure(.failed("User verification was cancelled."))
            }
            guard ContinuousClock.now < deadline else {
                return .failure(.failed("Passkey request timed out."))
            }
            guard phase == .open, revision == initialRevision else {
                return .failure(.locked)
            }
            let req = WebsitePasskeyRegistrationRequest(
                relyingPartyID: rpId,
                relyingPartyName: rpName,
                origin: origin,
                clientDataHash: clientDataHash,
                userHandle: userHandle,
                userName: userName,
                userDisplayName: userDisplayName,
                excludedCredentialIDs: excludedCredentialIds
            )
            let registered = try await session.registerWebsitePasskey(
                req,
                item: itemId,
                passwordProof: "",
                biometricVerified: true
            )
            guard phase == .open, revision == initialRevision else { return .failure(.locked) }
            if let fresh = try? await session.sync() {
                present(fresh)
            } else {
                scheduleAutoFillIdentitySync()
            }
            return .success(NativeMessagingPasskeyCreateResult(
                credentialId: WebsitePasskeyEncoding.encode(registered.credentialID),
                attestationObject: WebsitePasskeyEncoding.encode(registered.attestationObject),
                authenticatorData: WebsitePasskeyEncoding.encode(registered.authenticatorData),
                publicKey: WebsitePasskeyEncoding.encode(registered.publicKey),
                publicKeyAlgorithm: -7
            ))
        } catch let error as PilotError where error == .locked {
            return .failure(.locked)
        } catch {
            return .failure(.failed(readable(error)))
        }
    }

    private func verifyPasskeyUserPresence(reason: String) async -> Bool {
        let context = LAContext()
        var authError: NSError?
        let policy: LAPolicy = context.canEvaluatePolicy(.deviceOwnerAuthenticationWithBiometrics, error: &authError)
            ? .deviceOwnerAuthenticationWithBiometrics
            : .deviceOwnerAuthentication
        guard context.canEvaluatePolicy(policy, error: &authError) else {
            return false
        }
        return await withCheckedContinuation { continuation in
            context.evaluatePolicy(policy, localizedReason: reason) { success, _ in
                continuation.resume(returning: success)
            }
        }
    }

    private func scheduleAutoFillIdentitySync() {
        let currentRevision = revision
        let session = self.session
        let coordinator = self.autoFillIdentityCoordinator
        autoFillIdentitySyncTask?.cancel()
        autoFillIdentitySyncTask = Task.detached(priority: .utility) { [weak self] in
            guard !Task.isCancelled else { return }
            let passwords = (try? await session.credentialIndexMetadata()) ?? []
            let passkeys = (try? await session.passkeyIndexMetadata()) ?? []
            guard !Task.isCancelled else { return }
            let stillOpen = await MainActor.run { [weak self] in
                guard let self else { return false }
                return self.revision == currentRevision && self.phase == .open
            }
            guard !Task.isCancelled, stillOpen else { return }
            _ = await coordinator.sync(passwords: passwords, passkeys: passkeys)
        }
    }

    private func clearAutoFillIdentities() {
        autoFillIdentitySyncTask?.cancel()
        autoFillIdentitySyncTask = nil
        let coordinator = self.autoFillIdentityCoordinator
        Task.detached(priority: .utility) {
            await coordinator.clearAll()
        }
    }

    private func present(_ result: VaultPresentation, userActivity: Bool = true, clearAlert: Bool = true) {
        if userActivity { activity() }
        vault = result
        breachFindings = nil
        breachCheckError = nil
        rebuildWorkspaceSearchIndex()
        dismissDisclosure()
        phase = .open
        if let current = workspaceSelection {
            if !allWorkspaceItems.contains(where: { $0.workspaceKey == current }) {
                select(nil)
            } else {
                syncSelection(current.itemID, forceReload: true, vaultID: current.vaultID, useExplicitVaultID: true, clearAlert: clearAlert)
            }
        }
        ensureHealthReport()
        scheduleAutoFillIdentitySync()
        onPhaseChanged?(phase)
    }

    private func dismissDisclosure() {
        disclosureRevision &+= 1
        cancelPrompt()
        revealed.removeAll()
        codeLease = nil
        code = nil
    }

    func shutdownForTermination() async {
        BiometricCLIBridge.shared.revokeAllGrants()
        await mountedVaultStore.unmountAllAndAwaitCleanup()
        lock()
    }

    private func resetPresentation(next: Phase) {
        revision &+= 1
        BulkItemDragRegistry.shared.invalidate()
        BiometricCLIBridge.shared.revokeAllGrants()
        _ = mountedVaultStore.unmountAll()
        mountedVaults = []
        selectionVaultID = nil
        detailVaultID = nil
        activeAuthorizationSession = nil
        activeCodeLeaseSession = nil
        activeEditDraftSessions.removeAll()
        workspaceScope = .allVaults
        workspaceOmniSearch = nil
        session.invalidateReadSnapshotSync()
        selectionCoordinator.reset()
        healthTask?.cancel()
        healthTask = nil
        healthTaskGeneration = nil
        cachedHealthReport = nil
        healthReportFailed = false
        breachFindings = nil
        checkingBreaches = false
        breachCheckError = nil
        cancelTouchIDPromptIfActive()
        lastTouchIDCancelledAt = nil
        pending = false
        syncing = false
        activeSyncTask = nil
        activeInteractiveEditDraftID = nil
        phase = next
        if next == .signedOut {
            touchIDCanEnroll = false
            touchIDEnrolled = false
            pinEnrolled = false
            pendingOTPAuthPayload = nil
        }
        selection = nil
        workspaceSelections = []
        vault = nil
        detail = nil
        status = nil
        copyToastTask?.cancel()
        copyToastTask = nil
        copyToast = nil
        alert = nil
        dismissDisclosure()
        generatedPassword = ""
        verificationError = nil
        healthFindingsCount = 0
        generatorOpen = false
        newItemOpen = false
        importWizardOpen = false
        editItemTarget = nil
        archiveItemTarget = nil
        largeTypeItemTarget = nil
        clipboard.clear()
        onPhaseChanged?(phase)
    }

    @discardableResult
    func handleIncomingURL(_ url: URL) -> Bool {
        #if CLAVIGER_FIXTURE_BUILD
        if let parsed = FaberRoute.parse(url) {
            applyFixtureRoute(parsed)
            return true
        }
        #endif
        guard let scheme = url.scheme?.lowercased(),
              scheme == "otpauth" || scheme == "apple-otpauth" else {
            return false
        }
        guard let payload = OTPAuthPayload.parse(url), payload.type == "totp" else {
            alert = L10n("otp.error.no_qr_clipboard")
            return false
        }
        pendingOTPAuthPayload = payload
        if phase == .open {
            newItemOpen = true
        }
        return true
    }

    #if CLAVIGER_FIXTURE_BUILD
    func applyFixtureRoute(_ parsed: FaberRoute.ParsedRoute) {
        revision &+= 1
        fixtureRouteActive = true
        fixtureActiveRoute = parsed.route
        fixtureColorScheme = parsed.prefersDarkScheme.map { $0 ? .dark : .light }
        fixtureNarrowRequested = parsed.fixture == .narrow
        fixtureEmptyRequested = parsed.fixture == .empty
        fixtureSyncConflictOpen = false
        fixtureSyncConflictEmpty = false
        fixtureEmptyGenerator = false
        fixtureAutoFillOpen = false
        fixtureAutoFillLocked = false
        fixtureAutoFillEmpty = false
        fixtureAttachmentProofRequest = nil
        generatorOpen = false
        newItemOpen = false
        importWizardOpen = false
        mountVaultSheetOpen = false
        vaultHealthOpen = false
        touchIDSetupOpen = false
        editItemTarget = nil
        archiveItemTarget = nil
        largeTypeItemTarget = nil
        verification = nil
        alert = nil
        status = nil
        pending = false
        syncing = false
        revealed.removeAll()
        code = nil
        server = FaberRoute.SyntheticVault.account.server
        email = FaberRoute.SyntheticVault.account.email
        isLocalVault = false
        localVaultURL = nil
        touchIDCanEnroll = false
        touchIDEnrolled = false
        touchIDHardwareAvailable = false
        pinEnrolled = false
        let isEmpty = parsed.fixture == .empty
        let presentation = FaberRoute.SyntheticVault.presentation(empty: isEmpty)
        fixtureDetailsByID = isEmpty ? [:] : FaberRoute.SyntheticVault.detailsByID

        switch parsed.route {
        case .locked:
            vault = nil
            detail = nil
            selection = nil
            phase = .locked
        case .vault:
            vault = presentation
            detail = nil
            selection = nil
            phase = .open
        case .itemDetail:
            vault = presentation
            let target = FaberRoute.SyntheticVault.resolveDetail(itemID: parsed.itemID)
            if !isEmpty {
                fixtureDetailsByID[target.summary.id] = target
                phase = .open
                workspaceSelection = target.summary.workspaceKey
                detailVaultID = nil
                detail = target
                code = target.hasTOTP ? FaberRoute.SyntheticVault.totpCode : nil
            } else {
                detail = nil
                selection = nil
                phase = .open
            }
        case .generator:
            vault = presentation
            detail = nil
            selection = nil
            phase = .open
            fixtureEmptyGenerator = isEmpty
            generatedPassword = ""
            generatorOpen = true
        case .settings:
            vault = presentation
            detail = nil
            selection = nil
            phase = .open
            openSettingsRequest = UUID()
        case .syncConflict:
            vault = presentation
            detail = nil
            selection = nil
            phase = .open
            fixtureSyncConflictEmpty = isEmpty
            fixtureSyncConflictOpen = true
        case .autofill:
            let locked = parsed.fixture == .locked
            fixtureAutoFillLocked = locked
            fixtureAutoFillEmpty = isEmpty
            if locked {
                vault = nil
                detail = nil
                selection = nil
                phase = .locked
            } else {
                vault = presentation
                detail = nil
                selection = nil
                phase = .open
            }
            fixtureAutoFillOpen = true
        case .health:
            vault = presentation
            detail = nil
            selection = nil
            phase = .open
            cachedHealthReport = (generation: vaultGeneration, report: FaberRoute.SyntheticVault.healthReport(empty: isEmpty))
            vaultHealthOpen = true
        case .itemEdit:
            vault = presentation
            detail = nil
            selection = nil
            phase = .open
            editItemTarget = WorkspaceItemRef(vaultID: nil, itemID: FaberRoute.SyntheticVault.githubID)
        case .itemCreate:
            vault = presentation
            detail = nil
            selection = nil
            phase = .open
            newItemOpen = true
        case .importWizard:
            vault = presentation
            detail = nil
            selection = nil
            phase = .open
            importWizardOpen = true
        case .largeType:
            vault = presentation
            detail = nil
            selection = nil
            phase = .open
        case .verification:
            vault = presentation
            detail = nil
            selection = nil
            phase = .open
            verification = Verification(
                id: UUID(),
                item: FaberRoute.SyntheticVault.githubID,
                vaultID: nil,
                operation: .reveal(field: "password")
            )
        case .touchIDSetup:
            vault = presentation
            detail = nil
            selection = nil
            phase = .open
            touchIDCanEnroll = !isEmpty
            touchIDSetupOpen = true
        case .attachmentProof:
            vault = presentation
            let target = FaberRoute.SyntheticVault.resolveDetail(itemID: parsed.itemID)
            fixtureDetailsByID[target.summary.id] = target
            phase = .open
            workspaceSelection = target.summary.workspaceKey
            detailVaultID = nil
            detail = target
            fixtureAttachmentProofRequest = UUID()
        case .bulkMove, .itemLifecycle:
            vault = presentation
            detail = nil
            selection = nil
            phase = .open
        case .qrscanner, .confirm, .security:
            vault = presentation
            detail = nil
            selection = nil
            phase = .open
        }
        fixtureRouteRequest = UUID()
        onPhaseChanged?(phase)
    }

    func completeFixtureUnlock() {
        guard fixtureRouteActive else { return }
        applyFixtureRoute(.init(route: .vault, fixture: .populated))
    }

    func resolveFixtureSyncConflictKeepLocal() {
        guard fixtureRouteActive else { return }
        fixtureSyncConflictOpen = false
        fixtureActiveRoute = .vault
        status = "Resolved conflict by keeping local revision."
        fixtureRouteRequest = UUID()
    }
    #endif

    private func readable(_ error: Error) -> String {
        (error as? PilotError)?.errorDescription ?? L10n("common.generic_error")
    }
}
