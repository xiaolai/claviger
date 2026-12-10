import AuthenticationServices
import AVFoundation
import LocalAuthentication
import Observation
import SwiftUI
import UIKit
import UniformTypeIdentifiers
import VisionKit

@main
struct ClavigerMobileApp: App {
    @State private var session = MobileSession()

    var body: some Scene {
        WindowGroup {
            MobileVault(model: session)
                #if CLAVIGER_FIXTURE_BUILD
                .task { await SimulatorSDKProbe.runIfRequested() }
                #endif
        }
    }
}

@Observable @MainActor
private final class MobileSession {
    private(set) var vault: VaultPresentation?
    private(set) var account: LockedVault?
    private(set) var pending = true
    private(set) var alert: String?
    private(set) var biometricCanEnroll = false
    private(set) var biometricEnrolled = false
    private(set) var pinEnrolled = false
    private(set) var pinLength: PINLength = .six
    private(set) var isLocalVault = false
    private(set) var autofillEnabled: Bool?
    private(set) var requiresTwoFactor = false
    private(set) var toastMessage: String?
    private(set) var toastTrigger = 0
    var clipboardClearSeconds: Int {
        didSet {
            UserDefaults.standard.set(clipboardClearSeconds, forKey: MobileMetrics.Clipboard.clearSecondsKey)
        }
    }
    var autoLockSeconds: Int {
        didSet {
            UserDefaults.standard.set(autoLockSeconds, forKey: MobileMetrics.AutoLock.secondsKey)
        }
    }
    private var backgroundLockTracker = BackgroundAutoLockTracker()
    private var toastTask: Task<Void, Never>?
    private var credentialIndexTask: Task<Void, Never>?
    private let credentialIndexer = CredentialIdentityIndexer()
    private var generation = 0
    private var started = false
    private var lockGeneration: UInt64 = 0
    private var pendingActiveRestoreLockGeneration: UInt64?

    var biometricLabel: String {
        let context = LAContext()
        _ = context.canEvaluatePolicy(.deviceOwnerAuthenticationWithBiometrics, error: nil)
        return context.biometryType == .faceID ? "Face ID" : "Touch ID"
    }

    var biometricSymbol: String {
        let context = LAContext()
        _ = context.canEvaluatePolicy(.deviceOwnerAuthenticationWithBiometrics, error: nil)
        return context.biometryType == .faceID ? "faceid" : "touchid"
    }

    private let core: VaultSession

    func omniSearch(_ request: OmniSearchRequest) -> OmniSearchResponse {
        core.omniSearch(request)
    }

    func recordSearchUse(itemID: UUID, query: String = "") {
        Task {
            await core.recordSearchUse(itemID: itemID, query: query)
        }
    }

    init(core: VaultSession? = nil) {
        if UserDefaults.standard.object(forKey: MobileMetrics.Clipboard.clearSecondsKey) != nil {
            self.clipboardClearSeconds = UserDefaults.standard.integer(forKey: MobileMetrics.Clipboard.clearSecondsKey)
        } else {
            self.clipboardClearSeconds = MobileMetrics.Clipboard.defaultClearSeconds
        }
        if UserDefaults.standard.object(forKey: MobileMetrics.AutoLock.secondsKey) != nil {
            self.autoLockSeconds = UserDefaults.standard.integer(forKey: MobileMetrics.AutoLock.secondsKey)
        } else {
            self.autoLockSeconds = MobileMetrics.AutoLock.defaultSeconds
        }
        let support = FileManager.default.urls(for: .applicationSupportDirectory, in: .userDomainMask)[0]
        let legacyDirectory = support.appendingPathComponent("Claviger", isDirectory: true)
        let stateDirectory: URL
        if let shared = CredentialProviderRequest.sharedStateDirectory() {
            Self.migrateLegacyStateIfNeeded(from: legacyDirectory, to: shared)
            stateDirectory = shared
        } else {
            stateDirectory = legacyDirectory
        }
        #if CLAVIGER_DEVICE_FIXTURE_BUILD
        let fixtureCA = ProcessInfo.processInfo.environment["CLAVIGER_EDITOR_TEST_CA"].flatMap { Data(base64Encoded: $0) }
        self.core = core ?? VaultSession(stateDirectory: stateDirectory, fixtureCA: fixtureCA)
        #else
        self.core = core ?? VaultSession(stateDirectory: stateDirectory)
        #endif
    }

    func copyToClipboard(_ value: String, label: String) {
        MobileClipboardLease.shared.copy(value, clearAfter: clipboardClearSeconds)
        toastTrigger += 1
        let message = clipboardClearSeconds > 0
            ? "\(label) copied · Clears in \(clipboardClearSeconds)s"
            : "\(label) copied"
        toastMessage = message
        toastTask?.cancel()
        toastTask = Task {
            do { try await Task.sleep(for: .seconds(MobileMetrics.Clipboard.toastDurationSeconds)) }
            catch { return }
            if toastMessage == message { toastMessage = nil }
        }
    }

    func refreshAutoFillStatus() async {
        let state = await ASCredentialIdentityStore.shared.state()
        autofillEnabled = state.isEnabled
    }

    private static func migrateLegacyStateIfNeeded(from legacy: URL, to shared: URL) {
        VaultStorage.migrateLegacyState(from: legacy, to: shared)
    }

    func restore(force: Bool = false) async {
        guard force || !started else { return }
        guard vault == nil else { return }
        if force {
            guard !pending else { return }
            pending = true
        }
        started = true
        let version = generation
        defer { if version == generation { pending = false } }
        do {
            let restored = try await core.restore()
            let local = await core.isLocalVault()
            if version == generation || (vault == nil && account == nil) {
                account = restored
                isLocalVault = local || (restored?.server.hasPrefix("local://") == true)
                alert = nil
                await refreshBiometrics()
                await refreshAutoFillStatus()
            }
        } catch {
            guard version == generation else { return }
            started = false
            alert = error.localizedDescription
        }
    }

    func submit(server: String, email: String, password: String, code: String, remember: Bool, online: Bool) async {
        guard !pending, vault == nil, !password.isEmpty else { return }
        pending = true
        alert = nil
        let version = generation
        defer { if version == generation { pending = false } }
        do {
            let view: VaultPresentation
            if online {
                view = try await core.signIn(server: server, email: email, password: password, code: code, offline: remember)
            } else {
                view = try await core.unlock(password: password)
            }
            let cached = await core.offlineAccount()
            let local = await core.isLocalVault()
            guard version == generation else { return }
            requiresTwoFactor = false
            account = cached
            isLocalVault = local || (cached?.server.hasPrefix("local://") == true)
            vault = view
            scheduleCredentialIndexing(for: view)
            await refreshBiometrics()
            await refreshAutoFillStatus()
            if biometricCanEnroll && !biometricEnrolled && !UserDefaults.standard.bool(forKey: "pref.touchIDUserDisabled") {
                try? await core.enrollTouchID(password: password)
                await refreshBiometrics()
            }
        } catch {
            guard version == generation else { return }
            let message = error.localizedDescription
            if message.localizedCaseInsensitiveContains("authenticator")
                || message.localizedCaseInsensitiveContains("two-factor")
                || message.localizedCaseInsensitiveContains("2fa")
                || message.localizedCaseInsensitiveContains("verification code") {
                requiresTwoFactor = true
            }
            alert = message
        }
    }

    func openLocalVault(at url: URL, password: String, keyfileURL: URL? = nil) async {
        guard !pending, vault == nil, !password.isEmpty else { return }
        pending = true
        alert = nil
        let version = generation
        defer { if version == generation { pending = false } }
        let accessed = url.startAccessingSecurityScopedResource()
        defer { if accessed { url.stopAccessingSecurityScopedResource() } }
        let keyfileAccessed = keyfileURL?.startAccessingSecurityScopedResource() ?? false
        defer { if keyfileAccessed { keyfileURL?.stopAccessingSecurityScopedResource() } }
        do {
            let keyfileData = try keyfileURL.map { try Data(contentsOf: $0) }
            let view = try await core.openLocalVault(at: url, password: password, keyfileData: keyfileData)
            await finishLocalVaultOpen(view: view, url: url, version: version)
        } catch {
            guard version == generation else { return }
            alert = error.localizedDescription
        }
    }

    func createLocalVault(named name: String, password: String, keyfileURL: URL? = nil) async {
        guard !pending, vault == nil, !password.isEmpty else { return }
        let docs = FileManager.default.urls(for: .documentDirectory, in: .userDomainMask)[0]
        let targetURL: URL
        do {
            targetURL = try LocalVaultFileNaming.resolveNewVaultURL(name: name, in: docs)
        } catch {
            alert = error.localizedDescription
            return
        }
        await createLocalVault(at: targetURL, password: password, keyfileURL: keyfileURL)
    }

    func createLocalVault(at url: URL, password: String, keyfileURL: URL? = nil) async {
        guard !pending, vault == nil, !password.isEmpty else { return }
        pending = true
        alert = nil
        let version = generation
        defer { if version == generation { pending = false } }
        let keyfileAccessed = keyfileURL?.startAccessingSecurityScopedResource() ?? false
        defer { if keyfileAccessed { keyfileURL?.stopAccessingSecurityScopedResource() } }
        do {
            let keyfileData = try keyfileURL.map { try Data(contentsOf: $0) }
            let view = try await core.createLocalVault(at: url, password: password, keyfileData: keyfileData)
            await finishLocalVaultOpen(view: view, url: url, version: version)
        } catch let cocoaError as CocoaError where cocoaError.code == .fileWriteFileExists {
            guard version == generation else { return }
            alert = LocalVaultFileNamingError.fileAlreadyExists(url.lastPathComponent).localizedDescription
        } catch {
            guard version == generation else { return }
            alert = error.localizedDescription
        }
    }

    private func finishLocalVaultOpen(view: VaultPresentation, url: URL, version: Int) async {
        let cached = await core.offlineAccount()
        guard version == generation else { return }
        requiresTwoFactor = false
        isLocalVault = true
        account = cached ?? LockedVault(server: "local://\(url.path)", email: url.lastPathComponent)
        vault = view
        scheduleCredentialIndexing(for: view)
        await refreshBiometrics()
        await refreshAutoFillStatus()
    }

    func sync() async {
        guard !pending, vault != nil else { return }
        pending = true
        alert = nil
        let version = generation
        defer { if version == generation { pending = false } }
        do {
            let view = try await core.sync()
            guard version == generation else { return }
            vault = view
            scheduleCredentialIndexing(for: view)
        } catch {
            let cached = try? await core.presentation()
            guard version == generation else { return }
            if let cached {
                vault = cached
                scheduleCredentialIndexing(for: cached)
            } else {
                lock()
            }
            alert = error.localizedDescription
        }
    }

    func detail(for id: UUID) async -> ItemDetail? {
        guard vault != nil else { return nil }
        let version = generation
        let detail = try? await core.detail(for: id)
        return version == generation && vault != nil ? detail : nil
    }

    func healthReport() async throws -> VaultHealthReport {
        guard !pending, vault != nil else { throw PilotError.locked }
        let version = generation
        let report = try await core.healthReport()
        guard version == generation, !Task.isCancelled, vault != nil else { throw PilotError.locked }
        return report
    }

    func checkWatchtowerBreaches() async throws -> [WatchtowerBreachFinding] {
        guard vault != nil else { throw PilotError.locked }
        let version = generation
        let findings = try await core.checkWatchtowerBreaches()
        guard version == generation, !Task.isCancelled, vault != nil else { throw PilotError.locked }
        return findings
    }

    func renderEmergencyKitPDFData() throws -> Data {
        guard vault != nil, let account else { throw PilotError.locked }
        let content = EmergencyKitContent(
            vaultName: isLocalVault ? account.email : (URL(string: account.server)?.host ?? "Vaultwarden"),
            isLocalVault: isLocalVault,
            vaultLocation: isLocalVault ? account.email : account.server,
            accountEmail: isLocalVault ? nil : account.email,
            serverURL: isLocalVault ? nil : account.server
        )
        return try EmergencyKitPDF.render(content)
    }

    func revealField(_ field: String, in item: ItemSummary, proof: String?) async throws -> String {
        guard !pending, vault?.items.contains(where: { $0.id == item.id }) == true else { throw PilotError.locked }
        pending = true
        let version = generation
        defer { if version == generation { pending = false } }
        var result = try await core.request(.reveal(field: field), item: item.id)
        if case .prompt(let ticket) = result {
            guard let proof, !proof.isEmpty else {
                await core.cancelDisclosure()
                throw PilotError.wrongPassword
            }
            result = try await core.authorize(ticket, password: proof)
        }
        guard version == generation, !Task.isCancelled, vault != nil,
              case .value(let value) = result else { throw PilotError.locked }
        return value
    }

    func copyField(_ field: String, label: String, in item: ItemSummary, proof: String?) async throws {
        guard !pending, vault?.items.contains(where: { $0.id == item.id }) == true else { throw PilotError.locked }
        pending = true
        let version = generation
        defer { if version == generation { pending = false } }
        var result = try await core.request(.copy(field: field), item: item.id)
        if case .prompt(let ticket) = result {
            guard let proof, !proof.isEmpty else {
                await core.cancelDisclosure()
                throw PilotError.wrongPassword
            }
            result = try await core.authorize(ticket, password: proof)
        }
        guard version == generation, !Task.isCancelled, vault != nil,
              case .value(let value) = result else { throw PilotError.locked }
        copyToClipboard(value, label: label)
    }

    func copyTOTP(in item: ItemSummary, proof: String?) async throws {
        guard !pending, vault?.items.contains(where: { $0.id == item.id }) == true else { throw PilotError.locked }
        pending = true
        let version = generation
        defer { if version == generation { pending = false } }
        var result = try await core.request(.copyTOTP, item: item.id)
        if case .prompt(let ticket) = result {
            guard let proof, !proof.isEmpty else {
                await core.cancelDisclosure()
                throw PilotError.wrongPassword
            }
            result = try await core.authorize(ticket, password: proof)
        }
        guard version == generation, !Task.isCancelled, vault != nil,
              case .value(let value) = result else { throw PilotError.locked }
        copyToClipboard(value, label: "One-time code")
    }

    func prepareImportPlan(from url: URL, format: VaultImportFormat? = nil) throws -> VaultImportPlan {
        let accessed = url.startAccessingSecurityScopedResource()
        defer { if accessed { url.stopAccessingSecurityScopedResource() } }
        return try VaultImporter.parse(fileURL: url, format: format, existingItems: vault?.items ?? [])
    }

    func commitImport(_ plan: VaultImportPlan, duplicateStrategy: VaultImportDuplicateStrategy = .skip) async throws -> VaultImportResult {
        guard !pending, vault != nil else { throw PilotError.locked }
        pending = true
        let version = generation
        defer { if version == generation { pending = false } }
        let result = try await core.importPlan(plan, duplicateStrategy: duplicateStrategy)
        let refreshed = try await core.presentation()
        if version == generation {
            vault = refreshed
        }
        return result
    }

    func buildEncryptedExportData(masterPasswordProof: String) async throws -> (Data, VaultSession.VaultExportReport) {
        guard !pending, vault != nil else { throw PilotError.locked }
        let tempURL = FileManager.default.temporaryDirectory
            .appendingPathComponent("claviger-export-\(UUID().uuidString).claviger")
        defer { try? FileManager.default.removeItem(at: tempURL) }
        let report = try await core.exportEncryptedLocalVault(to: tempURL, masterPasswordProof: masterPasswordProof)
        let data = try Data(contentsOf: tempURL)
        return (data, report)
    }

    func buildDecryptedExportJSON(masterPasswordProof: String) async throws -> (Data, VaultSession.VaultExportReport) {
        guard !pending, vault != nil else { throw PilotError.locked }
        return try await core.exportFullDecryptedVaultJSON(masterPasswordProof: masterPasswordProof)
    }

    var attachmentGeneration: Int { generation }

    func saveAttachment(_ attachment: VaultAttachment, item: UUID, name: String, directory: URL,
                        proof: String?, requestedAt: Int) async throws {
        guard requestedAt == generation, !pending, vault?.stale == false,
              vault?.items.contains(where: { $0.id == item }) == true else { throw PilotError.locked }
        pending = true
        defer { if requestedAt == generation { pending = false } }
        let bytes = try await core.downloadAttachment(item: item, attachment: attachment.id, passwordProof: proof)
        guard requestedAt == generation, !Task.isCancelled, vault != nil else { throw PilotError.locked }
        let access = directory.startAccessingSecurityScopedResource()
        defer { if access { directory.stopAccessingSecurityScopedResource() } }
        try MobileAttachmentSave.write(bytes, named: name, in: directory)
    }

    func attachmentWriteState(item: UUID) async -> AttachmentWriteState {
        guard vault?.stale == false else { return .unavailable }
        let version = generation
        let state = await core.attachmentWriteState(item: item)
        return version == generation && vault?.stale == false ? state : .unavailable
    }

    func changeAttachment(_ change: AttachmentChange, item: UUID, proof: String, requestedAt: Int) async throws -> Bool {
        guard requestedAt == generation, !pending, vault?.stale == false,
              vault?.items.contains(where: { $0.id == item }) == true else { throw PilotError.locked }
        pending = true
        defer { if requestedAt == generation { pending = false } }
        do {
            let result = try await core.changeAttachment(item: item, change: change, passwordProof: proof)
            guard requestedAt == generation, !Task.isCancelled, vault != nil else { throw PilotError.locked }
            vault = result.vault
            return result.removed
        } catch {
            let current = try? await core.presentation()
            if requestedAt == generation && !Task.isCancelled {
                if let current { vault = current }
                else { lock() }
            }
            throw error
        }
    }

    func discardAttachmentRecovery(requestedAt: Int) async throws {
        guard requestedAt == generation, !pending, vault?.stale == false else { throw PilotError.locked }
        pending = true
        defer { if requestedAt == generation { pending = false } }
        try await core.discardAttachmentRecovery()
        guard requestedAt == generation, !Task.isCancelled, vault != nil else { throw PilotError.locked }
    }

    #if CLAVIGER_WRITE_BUILD
    func createItem(name: String, notes: String, details: NewItemDetails?) async -> Bool {
        guard !pending, vault?.itemCreation == .available else { return false }
        pending = true
        alert = nil
        let version = generation
        defer { if version == generation { pending = false } }
        do {
            let view = try await core.createItem(name: name, notes: notes, details: details)
            guard version == generation else { return false }
            vault = view
            scheduleCredentialIndexing(for: view)
            switch view.itemCreation {
            case .saved, .uncertain, .historyUnavailable: return true
            case .available, .unavailable: alert = "The item could not be saved."
            }
        } catch {
            let remaining = try? await core.presentation()
            guard version == generation else { return false }
            if let remaining {
                vault = remaining
                scheduleCredentialIndexing(for: remaining)
                switch remaining.itemCreation {
                case .saved, .uncertain, .historyUnavailable: return true
                case .available, .unavailable: break
                }
            } else {
                lock()
            }
            alert = error.localizedDescription
        }
        return false
    }

    func acknowledgeCreate(closeUnconfirmed: Bool = false, resetHistory: Bool = false) async {
        guard !pending, vault != nil else { return }
        pending = true
        alert = nil
        let version = generation
        defer { if version == generation { pending = false } }
        do {
            let view = if resetHistory {
                try await core.resetCreateHistory()
            } else {
                try await core.acknowledgeCreate(closeUnconfirmed: closeUnconfirmed)
            }
            if version == generation {
                vault = view
                scheduleCredentialIndexing(for: view)
            }
        } catch {
            if version == generation { alert = error.localizedDescription }
        }
    }

    func editDraft(for item: UUID, proof: String?) async throws -> ItemEditDraft {
        guard !pending, vault?.stale == false else { throw PilotError.unavailable }
        pending = true
        let version = generation
        defer { if version == generation { pending = false } }
        let draft = try await core.prepareItemEdit(item: item, passwordProof: proof)
        guard version == generation, !Task.isCancelled else {
            await core.cancelItemEdit(draft.id)
            throw PilotError.locked
        }
        return draft
    }

    func saveEdits(_ draft: ItemEditDraft, changes: [ItemEdit], passwordProof: String? = nil) async throws {
        guard !pending, vault?.stale == false else { throw PilotError.locked }
        pending = true
        alert = nil
        let version = generation
        defer { if version == generation { pending = false } }
        do {
            let updated = try await core.saveItemEdits(draft.id, changes: changes, passwordProof: passwordProof)
            guard version == generation else { throw PilotError.locked }
            vault = updated
            scheduleCredentialIndexing(for: updated)
        } catch PilotError.editSavedNeedsSync {
            guard version == generation else { throw PilotError.locked }
            alert = PilotError.editSavedNeedsSync.localizedDescription
        }
    }

    func toggleFavorite(for item: ItemSummary) async {
        guard !item.reprompt, !pending, vault?.stale == false, item.collectionIDs.isEmpty else { return }
        do {
            let draft = try await editDraft(for: item.id, proof: nil)
            try await saveEdits(draft, changes: [.favorite(!item.favorite)])
        } catch {
            alert = error.localizedDescription
        }
    }

    func cancelEdit(_ draft: ItemEditDraft) async {
        await core.cancelItemEdit(draft.id)
    }

    func changeLifecycle(_ item: UUID, action: ItemLifecycleAction, password: String) async throws {
        guard !pending, vault?.stale == false else { throw PilotError.unavailable }
        pending = true
        let version = generation
        defer { if version == generation { pending = false } }
        let updated = try await core.changeItemLifecycle(item, action: action, password: password)
        guard version == generation, !Task.isCancelled else { throw PilotError.locked }
        vault = updated
        scheduleCredentialIndexing(for: updated)
    }
    #endif

    func showCode(for item: ItemSummary, proof: String? = nil) async throws -> (code: ItemCode, lease: UUID)? {
        guard vault != nil, !pending else { return nil }
        let version = generation
        var result = try await core.request(.showTOTP, item: item.id)
        if case .prompt(let ticket) = result {
            guard let proof, !proof.isEmpty else {
                await core.cancelDisclosure()
                throw PilotError.wrongPassword
            }
            result = try await core.authorize(ticket, password: proof)
        }
        guard case .rotating(let code, let lease) = result else { return nil }
        guard version == generation, vault != nil else {
            await core.hideCode(lease: lease)
            return nil
        }
        return (code, lease)
    }

    func currentCode(lease: UUID) async -> ItemCode? {
        let version = generation
        let result = try? await core.currentCode(lease: lease)
        return version == generation && vault != nil ? result : nil
    }

    func hideCode(lease: UUID) async { await core.hideCode(lease: lease) }

    func removeOfflineVault() async {
        guard !pending, vault == nil, account != nil else { return }
        pending = true
        let version = generation
        defer { if version == generation { pending = false } }
        do {
            let pendingIndex = credentialIndexTask
            credentialIndexTask = nil
            pendingIndex?.cancel()
            try await core.logOut()
            await pendingIndex?.value
            await credentialIndexer.clearAll()
            guard version == generation else { return }
            account = nil
            alert = nil
        } catch {
            let remaining = await core.offlineAccount()
            guard version == generation else { return }
            account = remaining
            alert = error.localizedDescription
        }
    }

    func refreshBiometrics() async {
        let version = generation
        let state = await core.touchIDState()
        guard version == generation else { return }
        biometricCanEnroll = state.canEnroll
        biometricEnrolled = state.enrolled
        let pin = await core.pinState()
        guard version == generation else { return }
        pinEnrolled = pin.enrolled
        if let length = pin.length { pinLength = length }
    }

    func enrollPIN(_ pin: String, length: PINLength, keyfileData: Data? = nil) async throws {
        guard !pending, vault != nil else { throw PilotError.locked }
        pending = true
        alert = nil
        let version = generation
        defer { if version == generation { pending = false } }
        try await core.enrollPIN(pin, length: length, keyfileData: keyfileData)
        guard version == generation else { return }
        await refreshBiometrics()
    }

    func disablePIN() async {
        await core.disablePIN()
        await refreshBiometrics()
    }

    func unlockWithPIN(_ pin: String) async {
        guard !pending, vault == nil else { return }
        pending = true
        alert = nil
        let version = generation
        defer { if version == generation { pending = false } }
        do {
            let view = try await core.unlockWithPIN(pin)
            let cached = await core.offlineAccount()
            let local = await core.isLocalVault()
            guard version == generation else { return }
            account = cached
            isLocalVault = local || (cached?.server.hasPrefix("local://") == true)
            vault = view
            scheduleCredentialIndexing(for: view)
            await refreshBiometrics()
            await refreshAutoFillStatus()
        } catch {
            await refreshBiometrics()
            guard version == generation else { return }
            alert = (error as? LocalizedError)?.errorDescription ?? error.localizedDescription
        }
    }

    func enrollBiometrics(password: String) async throws {
        guard !pending, vault != nil, !password.isEmpty else { throw PilotError.locked }
        pending = true
        alert = nil
        let version = generation
        defer { if version == generation { pending = false } }
        try await core.enrollTouchID(password: password)
        UserDefaults.standard.set(false, forKey: "pref.touchIDUserDisabled")
        guard version == generation else { return }
        await refreshBiometrics()
    }

    func disableBiometrics() async throws {
        guard !pending, vault != nil else { throw PilotError.locked }
        pending = true
        alert = nil
        let version = generation
        defer { if version == generation { pending = false } }
        try await core.disableTouchID()
        UserDefaults.standard.set(true, forKey: "pref.touchIDUserDisabled")
        guard version == generation else { return }
        await refreshBiometrics()
    }

    func unlockWithBiometrics() async {
        guard !pending, vault == nil else { return }
        pending = true
        alert = nil
        let version = generation
        defer { if version == generation { pending = false } }
        do {
            let view = try await core.unlockWithTouchID()
            let cached = await core.offlineAccount()
            let local = await core.isLocalVault()
            guard version == generation else { return }
            account = cached
            isLocalVault = local || (cached?.server.hasPrefix("local://") == true)
            vault = view
            scheduleCredentialIndexing(for: view)
            await refreshBiometrics()
            await refreshAutoFillStatus()
        } catch {
            guard version == generation else { return }
            alert = error.localizedDescription
        }
    }

    func lock(clearClipboard: Bool = true) {
        backgroundLockTracker.reset()
        generation += 1
        lockGeneration &+= 1
        let version = generation
        let currentLockGeneration = lockGeneration
        if clearClipboard {
            MobileClipboardLease.shared.clearIfOwned()
        }
        MobileGeneratorHistory.shared.clear()
        toastTask?.cancel()
        toastMessage = nil
        credentialIndexTask?.cancel()
        credentialIndexTask = nil
        vault = nil
        alert = nil
        requiresTwoFactor = false
        pending = true
        var backgroundTask: UIBackgroundTaskIdentifier = .invalid
        let endBackgroundTask = { @MainActor in
            if backgroundTask != .invalid {
                UIApplication.shared.endBackgroundTask(backgroundTask)
                backgroundTask = .invalid
            }
        }
        var lockTask: Task<Void, Never>?
        let session = core
        backgroundTask = UIApplication.shared.beginBackgroundTask(withName: "ClavigerLockRelease") {
            lockTask?.cancel()
            Task.detached(priority: .userInitiated) {
                await session.lock()
            }
            Task { @MainActor in
                if version == self.generation {
                    self.pending = false
                }
                endBackgroundTask()
            }
        }
        lockTask = Task {
            defer {
                endBackgroundTask()
            }
            await core.lock()
            let cached = await core.offlineAccount()
            let local = await core.isLocalVault()
            guard !Task.isCancelled, version == generation else { return }
            account = cached
            isLocalVault = local || (cached?.server.hasPrefix("local://") == true)
            await refreshBiometrics()
            guard !Task.isCancelled, version == generation else { return }
            pending = false
            if pendingActiveRestoreLockGeneration == currentLockGeneration {
                pendingActiveRestoreLockGeneration = nil
                await restore(force: true)
            }
        }
    }

    func shouldLockImmediatelyOnBackground(at now: Date = Date()) -> Bool {
        if vault == nil {
            guard pending else {
                backgroundLockTracker.reset()
                return false
            }
            return backgroundLockTracker.didEnterBackground(at: now, timeoutSeconds: autoLockSeconds)
        }
        return backgroundLockTracker.didEnterBackground(at: now, timeoutSeconds: autoLockSeconds)
    }

    func releaseStoreOwnershipForBackground() async {
        await core.releaseStoreOwnershipForBackground()
    }

    func cancelBackgroundStoreRelease() async {
        do {
            try await core.cancelBackgroundStoreRelease()
        } catch {
            // If exclusive store ownership cannot be reacquired (e.g. extension still active),
            // lock cleanly rather than writing without ownership.
            lock(clearClipboard: false)
        }
    }

    func shouldLockOnForegroundReturn(at now: Date = Date()) -> Bool {
        if vault == nil && !pending {
            backgroundLockTracker.reset()
            return false
        }
        return backgroundLockTracker.shouldLockOnForeground(at: now, timeoutSeconds: autoLockSeconds)
    }

    func handleSceneActive() async {
        if vault == nil {
            if pending {
                pendingActiveRestoreLockGeneration = lockGeneration
            } else {
                await restore(force: true)
            }
        }
        await refreshAutoFillStatus()
    }

    private func scheduleCredentialIndexing(for _: VaultPresentation) {
        let version = generation
        credentialIndexTask?.cancel()
        credentialIndexTask = Task.detached(priority: .utility) { [weak self, core, credentialIndexer] in
            guard !Task.isCancelled,
                  let metadata = try? await core.credentialIndexMetadata(),
                  !Task.isCancelled else {
                return
            }
            let inputs = metadata.map {
                CredentialIdentityInput(
                    cipherID: $0.id,
                    username: $0.username,
                    uris: $0.uris,
                    isFavorite: $0.isFavorite,
                    reprompt: $0.reprompt,
                    isShared: $0.isShared
                )
            }
            let passkeyEntries = (try? await core.passkeyIndexMetadata()) ?? []
            let passkeyInputs: [PasskeyIdentityInput] = passkeyEntries.compactMap { entry in
                guard let credID = entry.credentialIDData, let handle = entry.userHandleData else {
                    return nil
                }
                return PasskeyIdentityInput(
                    cipherID: entry.itemId,
                    relyingPartyIdentifier: entry.rpId,
                    userName: entry.userName,
                    credentialID: credID,
                    userHandle: handle,
                    reprompt: entry.reprompt,
                    isShared: false
                )
            }
            let stillActive = await MainActor.run { [weak self] in
                guard let self else { return false }
                return self.generation == version && self.vault != nil
            }
            guard !Task.isCancelled, stillActive else { return }
            _ = await credentialIndexer.sync(items: inputs, passkeys: passkeyInputs)
        }
    }
}

private struct MobileVault: View {
    @Environment(\.scenePhase) private var scenePhase
    @Environment(\.horizontalSizeClass) private var horizontalSizeClass
    let model: MobileSession
    let creaseProvider: any CreaseGeometryProviding = DefaultCreaseGeometryProvider()
    private enum FolderScope: Hashable {
        case all, unfiled, folder(UUID)
    }
    private enum CompactTab: Hashable {
        case vault, generator, health, settings
    }
    private enum OnboardingSource: String, CaseIterable, Identifiable {
        case server = "Self-Hosted Server"
        case localFile = "Local Vault"
        var id: Self { self }
    }
    private enum LocalVaultAction: String, CaseIterable, Identifiable {
        case openExisting = "Open Existing"
        case createNew = "Create New"
        var id: Self { self }
    }
    @Environment(\.openURL) private var openURL
    @Environment(\.accessibilityReduceMotion) private var reduceMotion
    @Environment(\.accessibilityReduceTransparency) private var reduceTransparency
    @State private var selectedTab: CompactTab = .vault
    @State private var path: [ItemSummary] = []
    @State private var selectedItem: ItemSummary?
    @State private var columnVisibility: NavigationSplitViewVisibility = .all
    @State private var previousPosture: FoldPosture?
    @State private var deskDisplayMode = false
    @State private var secretMaskGeneration = 0
    @State private var showsSettings = false
    @State private var showsGenerator = false
    @AppStorage(FoldableLayout.lockOnFoldPreferenceKey) private var lockOnFold = true
    @AppStorage("pref.lastServerURL") private var lastServerURL = ""
    @AppStorage("pref.lastEmail") private var lastEmail = ""
    @AppStorage("pref.dismissedSetupChecklist") private var dismissedSetupChecklist = false
    @State private var query = ""
    @State private var folderScope = FolderScope.all
    @State private var collectionID: UUID?
    @State private var itemKind: ItemKind?
    @State private var favoritesOnly = false
    @State private var onboardingSource: OnboardingSource = .server
    @State private var localVaultAction: LocalVaultAction = .openExisting
    @State private var server = ""
    @State private var email = ""
    @State private var password = ""
    @State private var localConfirmPassword = ""
    @State private var localVaultName = "Claviger"
    @State private var selectedLocalVaultURL: URL?
    @State private var selectedKeyfileURL: URL?
    @State private var showsLocalFileImporter = false
    @State private var showsKeyfileImporter = false
    @State private var showsSetupQRScanner = false
    @State private var setupScanError: String?
    @State private var showsTwoFactorField = false
    @State private var unlockWithPasswordOverride = false
    @State private var showsSignInPassword = false
    @State private var code = ""
    @State private var remember = true
    @State private var pinInput = ""
    @State private var signInOnline = false
    @State private var confirmRemoval = false
    @State private var showsHealth = false
    @State private var didAutoPromptBiometrics = false
    #if CLAVIGER_WRITE_BUILD
    private enum VaultSheet: String, Identifiable {
        case lifecycle, create
        var id: String { rawValue }
    }
    @State private var sheet: VaultSheet?
    @State private var confirmCloseCheck = false
    @State private var confirmResetHistory = false
    #endif

    var body: some View {
        #if CLAVIGER_WRITE_BUILD
        navigation
            .sheet(item: $sheet) { sheet in
                switch sheet {
                case .lifecycle: MobileLifecycleSheet(model: model)
                case .create: MobileCreateSheet(model: model)
                }
            }
            .onChange(of: selectedItemIsVisible) {
                if !selectedItemIsVisible { path = [] }
            }
            .onChange(of: model.vault != nil) {
                if model.vault == nil { dismissWriterControls() }
            }
            .alert("Close this save check?", isPresented: $confirmCloseCheck) {
                Button("Keep Checking", role: .cancel) {}
                Button("Close Check") { Task { await model.acknowledgeCreate(closeUnconfirmed: true) } }
            } message: {
                Text("The item may still appear after a sync. You can start a different draft.")
            }
            .alert("Start new save history?", isPresented: $confirmResetHistory) {
                Button("Cancel", role: .cancel) {}
                Button("Start New History") { Task { await model.acknowledgeCreate(resetHistory: true) } }
            } message: {
                Text("Check your vault for items you tried to save. Starting over removes duplicate protection for those drafts.")
            }
        #else
        navigation
        #endif
    }

    #if CLAVIGER_WRITE_BUILD
    private var selectedItemIsVisible: Bool {
        guard let selected = path.last else { return true }
        return model.vault?.items.contains { $0.id == selected.id } == true
    }

    @ViewBuilder
    private var creationStatus: some View {
        switch model.vault?.itemCreation {
        case .saved:
            Section {
                Text("Item saved").accessibilityIdentifier("CreateStatus")
                Button("Done") { Task { await model.acknowledgeCreate() } }
                    .accessibilityIdentifier("AcknowledgeCreate")
            }
        case .uncertain:
            Section {
                Text(model.vault?.stale == true ? "Save unconfirmed. Sign in online to check for the item."
                     : "Save unconfirmed. Sync to check for the item.")
                    .accessibilityIdentifier("CreateStatus")
                Button("Check Now") { Task { await model.sync() } }.accessibilityIdentifier("CheckCreate")
                    .disabled(model.vault?.stale != false)
                Button("Close Check") { confirmCloseCheck = true }
            }
        case .historyUnavailable:
            Section {
                Text("Save history is unavailable.").accessibilityIdentifier("CreateStatus")
                Button("Start New History") { confirmResetHistory = true }
            }
        default: EmptyView()
        }
    }

    private func dismissWriterControls() {
        sheet = nil
        confirmCloseCheck = false
        confirmResetHistory = false
    }
    #endif

    private var navigation: some View {
        GeometryReader { proxy in
            let creases = creaseProvider.currentCreases(in: nil, size: proxy.size)
            let supportsDeskDisplay = horizontalSizeClass == .regular || !creases.isEmpty
            let posture = FoldableLayout.resolvePosture(
                size: proxy.size,
                isCompactHorizontal: horizontalSizeClass == .compact,
                creases: creases,
                deskDisplayRequested: deskDisplayMode
            )
            Group {
                if model.vault == nil {
                    NavigationStack {
                        signIn
                            .navigationTitle("Claviger")
                            .navigationBarTitleDisplayMode(.inline)
                    }
                } else {
                    switch posture {
                    case .compactCover:
                        compactTabNavigation(supportsDeskDisplay: supportsDeskDisplay)
                    case .bookDual:
                        bookDualNavigation(
                            containerWidth: proxy.size.width,
                            verticalCrease: creases.first(where: { $0.axis == .vertical }),
                            supportsDeskDisplay: supportsDeskDisplay
                        )
                    case .wideTriple:
                        wideTripleNavigation(supportsDeskDisplay: supportsDeskDisplay)
                    case .tabletopFlex:
                        MobileTabletopView(
                            model: model,
                            items: filteredItems,
                            selectedItem: $selectedItem,
                            query: $query,
                            horizontalCrease: creases.first(where: { $0.axis == .horizontal }),
                            containerHeight: proxy.size.height,
                            secretMaskGeneration: secretMaskGeneration,
                            onExitDeskDisplay: { deskDisplayMode = false },
                            onLock: lock
                        )
                    }
                }
            }
            .onAppear { previousPosture = posture }
            .onChange(of: posture) { _, newPosture in
                handlePostureTransition(from: previousPosture, to: newPosture)
                previousPosture = newPosture
            }
        }
        .overlay(alignment: .bottom) {
            if let toast = model.toastMessage {
                MobileCopiedToast(message: toast)
                    .padding(.bottom, MobileMetrics.Spacing.xl + MobileMetrics.Touch.minTarget)
                    .transition(reduceMotion ? .opacity : .move(edge: .bottom).combined(with: .opacity))
            }
        }
        .animation(reduceMotion ? nil : .spring(duration: MobileMetrics.Animation.toastDuration), value: model.toastMessage)
        .sensoryFeedback(.success, trigger: model.toastTrigger)
        .privacySensitive()
        .overlay {
            if scenePhase != .active {
                Rectangle().fill(.background).ignoresSafeArea()
                    .accessibilityHidden(true)
            }
        }
        .task { await model.restore() }
        .onChange(of: scenePhase) {
            if scenePhase == .background {
                if model.shouldLockImmediatelyOnBackground() {
                    // Preserve copied secrets on background switch so UIPasteboard's
                    // .expirationDate handles timed expiry while the user pastes into another app.
                    lockVault(clearClipboard: false)
                } else if model.vault != nil || model.pending {
                    // Release exclusive App Group store lock during grace period (or defer until in-flight
                    // unlock completes) so iOS AutoFill can read the shared store without hitting storeInUse.
                    Task {
                        await model.releaseStoreOwnershipForBackground()
                    }
                }
            } else if scenePhase == .active {
                Task {
                    await model.cancelBackgroundStoreRelease()
                }
                if model.shouldLockOnForegroundReturn() {
                    lockVault(clearClipboard: false)
                }
                Task {
                    await model.handleSceneActive()
                }
            }
        }
        .onChange(of: model.vault != nil) {
            if model.vault == nil {
                path = []
                selectedItem = nil
                selectedTab = .vault
                deskDisplayMode = false
                resetFilters()
                showsHealth = false
                showsSettings = false
                showsGenerator = false
            }
        }
        .sheet(isPresented: $showsHealth) {
            MobileVaultHealth(model: model, lock: lock, isModal: true) { item in
                guard model.vault?.items.contains(where: { $0.id == item.id }) == true else { return }
                showsHealth = false
                resetFilters()
                selectedItem = item
                path = [item]
            }
        }
        .sheet(isPresented: $showsSettings) {
            MobileSettingsSheet(model: model, lockOnFold: $lockOnFold, isModal: true)
        }
        .sheet(isPresented: $showsGenerator) {
            MobileGeneratorView(onCopy: { model.copyToClipboard($0, label: "Password") })
        }
        .onChange(of: model.vault?.folders) {
            if case .folder(let id) = folderScope, model.vault?.folders.contains(where: { $0.id == id }) != true {
                folderScope = .all
            }
        }
        .onChange(of: model.vault?.collections) {
            if let collectionID, model.vault?.collections.contains(where: { $0.id == collectionID }) != true {
                self.collectionID = nil
            }
        }
        .onChange(of: collectionID) { if collectionID != nil { folderScope = .all } }
        .onChange(of: folderScope) { if folderScope != .all { collectionID = nil } }
        .confirmationDialog("Remove this offline vault?", isPresented: $confirmRemoval) {
            Button("Remove Offline Vault", role: .destructive) {
                Task { await model.removeOfflineVault() }
            }
        } message: {
            Text("You can sign in again when you’re online.")
        }
    }

    private var filteredItems: [ItemSummary] {
        guard let vault = model.vault else { return [] }
        let scoped = vault.items.filter(matchesFilters)
        let trimmed = query.trimmingCharacters(in: .whitespacesAndNewlines)
        let response = model.omniSearch(
            OmniSearchRequest(
                query: trimmed,
                limit: max(vault.items.count, 200)
            )
        )
        let byID = Dictionary(scoped.map { ($0.id, $0) }, uniquingKeysWith: { first, _ in first })
        let ranked = response.hits.compactMap { $0.uuid.flatMap { byID[$0] } }
        if ranked.isEmpty && trimmed.isEmpty {
            return scoped
        }
        return ranked
    }

    private func handlePostureTransition(from previous: FoldPosture?, to current: FoldPosture) {
        if model.vault != nil, FoldableLayout.shouldLockOnPostureChange(previous: previous, current: current, lockOnFold: lockOnFold) {
            lock()
            return
        }
        if FoldableLayout.shouldMaskSecretsOnPostureChange(previous: previous, current: current) {
            secretMaskGeneration += 1
        }
        if current == .compactCover, let active = selectedItem, path.last?.id != active.id {
            path = [active]
        } else if current != .compactCover, selectedItem == nil, let active = path.last {
            selectedItem = active
        }
    }

    private func compactTabNavigation(supportsDeskDisplay: Bool) -> some View {
        TabView(selection: $selectedTab) {
            NavigationStack(path: $path) {
                vaultListContent(useNavigationLinks: true, isCompact: true)
                    .navigationTitle("Claviger")
                    .navigationDestination(for: ItemSummary.self) { item in
                        MobileItem(item: item, model: model, secretMaskGeneration: secretMaskGeneration)
                    }
                    .toolbar { vaultToolbar(isCompact: true, supportsDeskDisplay: supportsDeskDisplay) }
            }
            .tabItem { Label("Vault", systemImage: "shield.fill") }
            .tag(CompactTab.vault)

            MobileGeneratorView(onCopy: { model.copyToClipboard($0, label: "Password") })
                .tabItem { Label("Generator", systemImage: "dice.fill") }
                .tag(CompactTab.generator)

            MobileVaultHealth(model: model, lock: lock, isModal: false) { item in
                guard model.vault?.items.contains(where: { $0.id == item.id }) == true else { return }
                resetFilters()
                selectedItem = item
                path = [item]
                selectedTab = .vault
            }
            .tabItem { Label("Health", systemImage: "checkmark.shield.fill") }
            .tag(CompactTab.health)

            MobileSettingsSheet(model: model, lockOnFold: $lockOnFold, isModal: false)
                .tabItem { Label("Settings", systemImage: "gearshape.fill") }
                .tag(CompactTab.settings)
        }
    }

    private func bookDualNavigation(containerWidth: CGFloat, verticalCrease: CreaseGeometry?, supportsDeskDisplay: Bool) -> some View {
        let split = FoldableLayout.bookSplitMetrics(containerWidth: containerWidth, verticalCrease: verticalCrease)
        let halfGutter = split.effectiveGutter / 2
        return NavigationSplitView(columnVisibility: .constant(.doubleColumn)) {
            vaultListContent(useNavigationLinks: false, isCompact: false)
                .navigationTitle("Claviger")
                .toolbar { vaultToolbar(isCompact: false, supportsDeskDisplay: supportsDeskDisplay) }
                .padding(.trailing, halfGutter)
                .navigationSplitViewColumnWidth(min: FoldableLayout.bookLeftMinWidth, ideal: split.leftPaneWidth)
        } detail: {
            NavigationStack {
                inspectorDetail
            }
            .padding(.leading, halfGutter)
        }
        .navigationSplitViewStyle(.balanced)
    }

    private func wideTripleNavigation(supportsDeskDisplay: Bool) -> some View {
        NavigationSplitView(columnVisibility: $columnVisibility) {
            List {
                Section("Library") {
                    Button("All Items", systemImage: "tray.full") { resetFilters() }
                    Button("Favorites", systemImage: "star.fill") { favoritesOnly = true }
                    ForEach([ItemKind.login, .note, .card, .identity], id: \.self) { kind in
                        Button(kind.label, systemImage: kind.symbol) { itemKind = kind }
                    }
                }
                if let folders = model.vault?.folders, !folders.isEmpty {
                    Section("Folders") {
                        ForEach(folders) { folder in
                            Button(folder.name, systemImage: "folder") { folderScope = .folder(folder.id) }
                        }
                    }
                }
                Section("Tools") {
                    Button("Generator", systemImage: "dice.fill") { showsGenerator = true }
                    Button("Vault Health", systemImage: "checkmark.shield") { showsHealth = true }
                        .accessibilityIdentifier("VaultHealth")
                    Button("Settings", systemImage: "gearshape") { showsSettings = true }
                }
            }
            .navigationTitle("Library")
        } content: {
            vaultListContent(useNavigationLinks: false, isCompact: false)
                .navigationTitle("Claviger")
                .toolbar { vaultToolbar(isCompact: false, supportsDeskDisplay: supportsDeskDisplay) }
        } detail: {
            NavigationStack {
                inspectorDetail
            }
        }
        .navigationSplitViewStyle(.balanced)
    }

    @ViewBuilder
    private var inspectorDetail: some View {
        if let active = selectedItem, model.vault?.items.contains(where: { $0.id == active.id }) == true {
            MobileItem(item: active, model: model, secretMaskGeneration: secretMaskGeneration)
                .id(active.id)
        } else {
            ContentUnavailableView("Select an Item", systemImage: "key.fill",
                                   description: Text("Choose a vault item to inspect its details."))
        }
    }

    @ViewBuilder
    private func vaultListContent(useNavigationLinks: Bool, isCompact: Bool) -> some View {
        if let vault = model.vault {
            let items = filteredItems
            List {
                #if CLAVIGER_WRITE_BUILD
                creationStatus
                #endif
                if query.isEmpty {
                    setupChecklistSection(isCompact: isCompact)
                    Section {
                        Button {
                            if isCompact { selectedTab = .health }
                            else { showsHealth = true }
                        } label: {
                            HStack(spacing: MobileMetrics.Spacing.md) {
                                Image(systemName: "checkmark.shield.fill")
                                    .font(.title3)
                                    .foregroundStyle(.green)
                                VStack(alignment: .leading, spacing: MobileMetrics.Spacing.xxs) {
                                    Text("Vault Health")
                                        .font(.subheadline.weight(.semibold))
                                        .foregroundStyle(.primary)
                                    Text("Check for weak or reused passwords")
                                        .font(.caption)
                                        .foregroundStyle(.secondary)
                                }
                                Spacer()
                                Image(systemName: "chevron.right")
                                    .font(.caption.weight(.semibold))
                                    .foregroundStyle(.tertiary)
                            }
                        }
                        .accessibilityIdentifier("VaultHealth")
                    }
                }
                Section {
                    if items.isEmpty {
                        ContentUnavailableView(
                            "No matching items.",
                            systemImage: "magnifyingglass",
                            description: Text("Try adjusting your search or active filters.")
                        )
                        .listRowBackground(Color.clear)
                    } else {
                        ForEach(items) { item in
                            if useNavigationLinks {
                                NavigationLink(value: item) {
                                    vaultItemRow(item)
                                }
                                .swipeActions(edge: .trailing, allowsFullSwipe: true) {
                                    trailingSwipeActions(for: item)
                                }
                                .swipeActions(edge: .leading, allowsFullSwipe: true) {
                                    leadingSwipeActions(for: item)
                                }
                                .contextMenu { itemContextMenu(for: item) }
                            } else {
                                let isSelected = selectedItem?.id == item.id
                                Button {
                                    selectedItem = item
                                } label: {
                                    vaultItemRow(item)
                                        .frame(maxWidth: .infinity, alignment: .leading)
                                        .contentShape(Rectangle())
                                }
                                .buttonStyle(.plain)
                                .listRowBackground(
                                    isSelected
                                        ? Color.accentColor.opacity(MobileMetrics.Opacity.selectedRow)
                                        : Color(uiColor: .secondarySystemGroupedBackground)
                                )
                                .swipeActions(edge: .trailing, allowsFullSwipe: true) {
                                    trailingSwipeActions(for: item)
                                }
                                .swipeActions(edge: .leading, allowsFullSwipe: true) {
                                    leadingSwipeActions(for: item)
                                }
                                .contextMenu { itemContextMenu(for: item) }
                            }
                        }
                    }
                }
            }
            .listStyle(.insetGrouped)
            .refreshable { await model.sync() }
            .searchable(text: $query, placement: .navigationBarDrawer(displayMode: .always), prompt: "Search logins, cards, notes")
            .safeAreaInset(edge: .top, spacing: MobileMetrics.Spacing.none) {
                filterChipStrip(vault: vault)
            }
            .disabled(model.pending)
            .safeAreaInset(edge: .bottom) {
                if let alert = model.alert {
                    Text(alert).font(.footnote).padding(MobileMetrics.Spacing.sm).frame(maxWidth: .infinity)
                        .background {
                            if reduceTransparency {
                                Color(uiColor: .secondarySystemBackground)
                            } else {
                                Rectangle().fill(.regularMaterial)
                            }
                        }
                } else if vault.stale {
                    Text("Offline snapshot").font(.footnote).padding(MobileMetrics.Spacing.sm).frame(maxWidth: .infinity)
                        .background {
                            if reduceTransparency {
                                Color(uiColor: .secondarySystemBackground)
                            } else {
                                Rectangle().fill(.regularMaterial)
                            }
                        }
                }
            }
        }
    }

    private func vaultItemRow(_ item: ItemSummary) -> some View {
        HStack(spacing: MobileMetrics.Spacing.md) {
            MobileItemBadgeView(
                name: item.name,
                host: item.host,
                kind: item.kind,
                size: MobileMetrics.Badge.row
            )
            VStack(alignment: .leading, spacing: MobileMetrics.Spacing.xxs) {
                Text(item.name)
                    .font(.body.weight(.medium))
                    .foregroundStyle(.primary)
                    .lineLimit(1)
                    .truncationMode(.tail)
                Text(item.reprompt ? item.kind.label : (item.subtitle ?? item.host ?? item.kind.label))
                    .font(.subheadline)
                    .foregroundStyle(.secondary)
                    .lineLimit(1)
                    .truncationMode(.tail)
            }
            Spacer(minLength: MobileMetrics.Spacing.xs)
            HStack(spacing: MobileMetrics.Spacing.tight) {
                if item.favorite {
                    Image(systemName: "star.fill")
                        .font(.caption)
                        .foregroundStyle(.yellow)
                        .accessibilityLabel("Favorite")
                }
                if item.hasTOTP {
                    Image(systemName: "clock")
                        .font(.caption)
                        .foregroundStyle(.secondary)
                        .accessibilityLabel("Has one-time code")
                }
                if item.reprompt {
                    Image(systemName: "lock.shield.fill")
                        .font(.caption)
                        .foregroundStyle(.orange)
                        .accessibilityLabel("Protected")
                }
            }
        }
        .padding(.vertical, MobileMetrics.Spacing.xxs)
    }

    @ViewBuilder
    private func trailingSwipeActions(for item: ItemSummary) -> some View {
        if !item.reprompt {
            if item.kind == .login {
                Button {
                    Task { try? await model.copyField("password", label: "Password", in: item, proof: nil) }
                } label: {
                    Label("Password", systemImage: "key.fill")
                }
                .tint(.blue)

                Button {
                    Task { try? await model.copyField("username", label: "Username", in: item, proof: nil) }
                } label: {
                    Label("Username", systemImage: "person.fill")
                }
                .tint(.indigo)
            } else if item.kind == .card {
                Button {
                    Task { try? await model.copyField("number", label: "Card number", in: item, proof: nil) }
                } label: {
                    Label("Card Number", systemImage: "creditcard.fill")
                }
                .tint(.blue)
            }
        }
    }

    @ViewBuilder
    private func leadingSwipeActions(for item: ItemSummary) -> some View {
        #if CLAVIGER_WRITE_BUILD
        if !item.reprompt && model.vault?.stale == false && item.collectionIDs.isEmpty {
            Button {
                Task { await model.toggleFavorite(for: item) }
            } label: {
                Label(item.favorite ? "Unfavorite" : "Favorite", systemImage: item.favorite ? "star.slash" : "star.fill")
            }
            .tint(.orange)
        }
        #endif
    }

    @ViewBuilder
    private func itemContextMenu(for item: ItemSummary) -> some View {
        if !item.reprompt {
            if item.kind == .login {
                Button("Copy Username", systemImage: "person") {
                    Task { try? await model.copyField("username", label: "Username", in: item, proof: nil) }
                }
                Button("Copy Password", systemImage: "key") {
                    Task { try? await model.copyField("password", label: "Password", in: item, proof: nil) }
                }
            }
            if item.hasTOTP {
                Button("Copy One-Time Code", systemImage: "clock") {
                    Task { try? await model.copyTOTP(in: item, proof: nil) }
                }
            }
            #if CLAVIGER_WRITE_BUILD
            if model.vault?.stale == false && item.collectionIDs.isEmpty {
                Divider()
                Button(item.favorite ? "Remove from Favorites" : "Add to Favorites",
                       systemImage: item.favorite ? "star.slash" : "star") {
                    Task { await model.toggleFavorite(for: item) }
                }
            }
            #endif
        }
    }

    private func filterChipStrip(vault: VaultPresentation) -> some View {
        ScrollView(.horizontal, showsIndicators: false) {
            HStack(spacing: MobileMetrics.Spacing.sm) {
                filterMenuChip
                folderMenuChip(vault.folders)
                if !vault.collections.isEmpty {
                    collectionMenuChip(vault.collections)
                }

                Divider().frame(height: MobileMetrics.Control.dividerHeight)

                quickFilterChip("All", isSelected: itemKind == nil && !favoritesOnly && folderScope == .all && collectionID == nil) {
                    itemKind = nil
                    favoritesOnly = false
                    folderScope = .all
                    collectionID = nil
                }
                quickFilterChip("Favorites", systemImage: "star.fill", isSelected: favoritesOnly) {
                    favoritesOnly.toggle()
                }
                ForEach([ItemKind.login, .card, .note, .identity], id: \.self) { kind in
                    quickFilterChip(kind.label, systemImage: kind.symbol, isSelected: itemKind == kind) {
                        itemKind = (itemKind == kind) ? nil : kind
                    }
                }
            }
            .padding(.horizontal, MobileMetrics.Spacing.lg)
            .padding(.vertical, MobileMetrics.Spacing.sm)
        }
        .background {
            if reduceTransparency {
                Color(uiColor: .secondarySystemBackground)
            } else {
                Rectangle().fill(.bar)
            }
        }
    }

    private func quickFilterChip(_ title: String, systemImage: String? = nil, isSelected: Bool, action: @escaping () -> Void) -> some View {
        Button(action: action) {
            HStack(spacing: MobileMetrics.Spacing.xs) {
                if let systemImage {
                    Image(systemName: systemImage)
                        .font(.caption)
                }
                Text(title)
                    .font(.subheadline.weight(isSelected ? .semibold : .regular))
                    .lineLimit(1)
            }
            .fixedSize(horizontal: true, vertical: false)
            .padding(.horizontal, MobileMetrics.Spacing.md)
            .frame(height: MobileMetrics.Touch.chipHeight)
            .foregroundStyle(isSelected ? .white : .primary)
            .background(
                Capsule()
                    .fill(isSelected ? Color.accentColor : Color(uiColor: .secondarySystemGroupedBackground))
            )
        }
        .buttonStyle(.plain)
        .fixedSize(horizontal: true, vertical: false)
    }

    private var filterMenuChip: some View {
        Menu {
            Button {
                favoritesOnly.toggle()
            } label: {
                if favoritesOnly { Label("Favorites", systemImage: "checkmark") }
                else { Text("Favorites") }
            }
            Picker("Item type", selection: $itemKind) {
                Text("All types").tag(nil as ItemKind?)
                ForEach([ItemKind.login, .note, .card, .identity], id: \.self) { kind in
                    Text(kind.label).tag(Optional(kind))
                }
            }
        } label: {
            HStack(spacing: MobileMetrics.Spacing.xs) {
                Image(systemName: favoritesOnly ? "star.fill" : "line.3.horizontal.decrease.circle")
                    .font(.caption)
                Text(itemKind?.label ?? "Filter")
                    .font(.subheadline.weight(.medium))
                    .lineLimit(1)
            }
            .fixedSize(horizontal: true, vertical: false)
            .padding(.horizontal, MobileMetrics.Spacing.md)
            .frame(height: MobileMetrics.Touch.chipHeight)
            .foregroundStyle((itemKind != nil || favoritesOnly) ? .white : .primary)
            .background(
                Capsule()
                    .fill((itemKind != nil || favoritesOnly) ? Color.accentColor : Color(uiColor: .secondarySystemGroupedBackground))
            )
        }
        .fixedSize(horizontal: true, vertical: false)
        .accessibilityLabel("Vault filters")
        .accessibilityValue([itemKind?.label ?? "All types", favoritesOnly ? "Favorites" : nil]
            .compactMap { $0 }.joined(separator: ", "))
        .accessibilityIdentifier("VaultFilters")
    }

    private func folderMenuChip(_ folders: [VaultFolder]) -> some View {
        Menu {
            Picker("Folder", selection: $folderScope) {
                Text("All folders").tag(FolderScope.all)
                Text("No folder").tag(FolderScope.unfiled)
                ForEach(folders) { folder in
                    Text(folder.name).tag(FolderScope.folder(folder.id))
                }
            }
        } label: {
            HStack(spacing: MobileMetrics.Spacing.xs) {
                Image(systemName: "folder")
                    .font(.caption)
                Text(folderLabel(folders))
                    .font(.subheadline.weight(.medium))
                    .lineLimit(1)
            }
            .fixedSize(horizontal: true, vertical: false)
            .padding(.horizontal, MobileMetrics.Spacing.md)
            .frame(height: MobileMetrics.Touch.chipHeight)
            .foregroundStyle(folderScope != .all ? .white : .primary)
            .background(
                Capsule()
                    .fill(folderScope != .all ? Color.accentColor : Color(uiColor: .secondarySystemGroupedBackground))
            )
        }
        .fixedSize(horizontal: true, vertical: false)
        .accessibilityIdentifier("VaultFolders")
    }

    private func collectionMenuChip(_ collections: [VaultFolder]) -> some View {
        Menu {
            Picker("Collection", selection: $collectionID) {
                Text("All collections").tag(nil as UUID?)
                ForEach(collections) { collection in
                    Text(collection.name).tag(Optional(collection.id))
                }
            }
        } label: {
            HStack(spacing: MobileMetrics.Spacing.xs) {
                Image(systemName: "rectangle.stack")
                    .font(.caption)
                Text(collections.first(where: { $0.id == collectionID })?.name ?? "Collections")
                    .font(.subheadline.weight(.medium))
                    .lineLimit(1)
            }
            .fixedSize(horizontal: true, vertical: false)
            .padding(.horizontal, MobileMetrics.Spacing.md)
            .frame(height: MobileMetrics.Touch.chipHeight)
            .foregroundStyle(collectionID != nil ? .white : .primary)
            .background(
                Capsule()
                    .fill(collectionID != nil ? Color.accentColor : Color(uiColor: .secondarySystemGroupedBackground))
            )
        }
        .fixedSize(horizontal: true, vertical: false)
        .accessibilityIdentifier("VaultCollections")
    }

    @ToolbarContentBuilder
    private func vaultToolbar(isCompact: Bool, supportsDeskDisplay: Bool) -> some ToolbarContent {
        if model.vault != nil {
            ToolbarItemGroup(placement: .topBarTrailing) {
                #if CLAVIGER_WRITE_BUILD
                if path.isEmpty && model.vault?.itemCreation == .available {
                    Button("New Item", systemImage: "plus") { sheet = .create }
                        .accessibilityIdentifier("CreateItem")
                        .disabled(model.pending)
                }
                Button("Archive & Trash", systemImage: "archivebox") { sheet = .lifecycle }
                    .accessibilityIdentifier("ArchiveTrash")
                    .disabled(model.pending)
                #endif
                if supportsDeskDisplay {
                    Button("Desk Display", systemImage: "rectangle.split.1x2") {
                        deskDisplayMode.toggle()
                    }
                    .accessibilityIdentifier("DeskDisplayToggle")
                }
                if !isCompact {
                    Button("Settings", systemImage: "gearshape") {
                        showsSettings = true
                    }
                    .accessibilityIdentifier("VaultSettings")
                    Button("Sync", systemImage: "arrow.clockwise") {
                        path = []
                        selectedItem = nil
                        Task { await model.sync() }
                    }
                    .disabled(model.pending)
                }
                Button("Lock", systemImage: "lock", action: lock)
            }
        }
    }

    private func folderLabel(_ folders: [VaultFolder]) -> String {
        switch folderScope {
        case .all: "Folders"
        case .unfiled: "No folder"
        case .folder(let id): folders.first(where: { $0.id == id })?.name ?? "Folders"
        }
    }

    private func matchesFilters(_ item: ItemSummary) -> Bool {
        guard (itemKind == nil || item.kind == itemKind), (!favoritesOnly || item.favorite),
              collectionID.map(item.collectionIDs.contains) ?? true else { return false }
        switch folderScope {
        case .all: return true
        case .unfiled: return item.folderID == nil && item.collectionIDs.isEmpty
        case .folder(let id): return item.folderID == id
        }
    }

    private func resetFilters() {
        query = ""
        folderScope = .all
        collectionID = nil
        itemKind = nil
        favoritesOnly = false
    }

    @ViewBuilder
    private func setupChecklistSection(isCompact: Bool) -> some View {
        let needsBiometrics = model.biometricCanEnroll && !model.biometricEnrolled
        let needsAutoFill = model.autofillEnabled == false
        if !dismissedSetupChecklist && (needsBiometrics || needsAutoFill) {
            Section {
                VStack(alignment: .leading, spacing: MobileMetrics.Spacing.md) {
                    HStack {
                        Label("Finish Setup", systemImage: "sparkles")
                            .font(.subheadline.weight(.semibold))
                        Spacer()
                        Button("Dismiss") {
                            dismissedSetupChecklist = true
                        }
                        .font(.caption)
                        .lineLimit(1)
                        .fixedSize(horizontal: true, vertical: false)
                        .buttonStyle(.borderless)
                    }

                    if needsBiometrics {
                        HStack(spacing: MobileMetrics.Spacing.md) {
                            Image(systemName: model.biometricSymbol)
                                .foregroundStyle(Color.accentColor)
                                .frame(width: MobileMetrics.Control.checklistIconWidth)
                            VStack(alignment: .leading, spacing: MobileMetrics.Spacing.xxs) {
                                Text("Turn on \(model.biometricLabel)")
                                    .font(.subheadline.weight(.medium))
                                Text("Unlock your vault quickly without typing your master password.")
                                    .font(.caption)
                                    .foregroundStyle(.secondary)
                            }
                            Spacer()
                            Button("Set Up") {
                                if isCompact { selectedTab = .settings }
                                else { showsSettings = true }
                            }
                            .lineLimit(1)
                            .fixedSize(horizontal: true, vertical: false)
                            .buttonStyle(.bordered)
                            .controlSize(.small)
                        }
                    }

                    if needsAutoFill {
                        HStack(spacing: MobileMetrics.Spacing.md) {
                            Image(systemName: "key.viewfinder")
                                .foregroundStyle(Color.accentColor)
                                .frame(width: MobileMetrics.Control.checklistIconWidth)
                            VStack(alignment: .leading, spacing: MobileMetrics.Spacing.xxs) {
                                Text("Enable System AutoFill")
                                    .font(.subheadline.weight(.medium))
                                Text("Fill passwords and passkeys in Safari and apps.")
                                    .font(.caption)
                                    .foregroundStyle(.secondary)
                            }
                            Spacer()
                            Button("Settings") {
                                if let settingsURL = URL(string: UIApplication.openSettingsURLString) {
                                    openURL(settingsURL)
                                }
                            }
                            .lineLimit(1)
                            .fixedSize(horizontal: true, vertical: false)
                            .buttonStyle(.bordered)
                            .controlSize(.small)
                        }
                    }
                }
                .padding(.vertical, MobileMetrics.Spacing.xs)
            }
        }
    }

    private var signIn: some View {
        let online = model.account == nil || signInOnline
        let showingLocalOnboarding = model.account == nil && onboardingSource == .localFile
        let showingPINUnlock = !online && model.pinEnrolled && !unlockWithPasswordOverride
        let show2FA = showsTwoFactorField || model.requiresTwoFactor

        return Form {
            Section {
                VStack(spacing: MobileMetrics.Spacing.sm) {
                    ClavigerBrandMark(size: MobileMetrics.Control.brandMarkHero)
                    Text(online ? (showingLocalOnboarding ? "Local Vault" : "Sign In to Claviger") : "Claviger Locked")
                        .font(.title2.bold())
                    if let account = model.account {
                        let accountLabel = account.server.hasPrefix("local://")
                            ? "Local Vault · \(account.email)"
                            : "\(account.email) · \(URL(string: account.server)?.host ?? account.server)"
                        Text(accountLabel)
                            .font(.caption)
                            .foregroundStyle(.secondary)
                            .lineLimit(1)
                            .truncationMode(.middle)
                            .padding(.horizontal, MobileMetrics.Spacing.md)
                            .padding(.vertical, MobileMetrics.Spacing.xs)
                            .background(Capsule().fill(Color(uiColor: .secondarySystemGroupedBackground)))
                    }
                }
                .frame(maxWidth: .infinity)
                .padding(.vertical, MobileMetrics.Spacing.sm)
                .listRowBackground(Color.clear)
            }

            if model.account == nil {
                Section {
                    Picker("Vault Source", selection: $onboardingSource) {
                        ForEach(OnboardingSource.allCases) { source in
                            Text(source.rawValue).tag(source)
                        }
                    }
                    .pickerStyle(.segmented)
                    .listRowInsets(EdgeInsets())
                    .listRowBackground(Color.clear)
                    .accessibilityIdentifier("OnboardingSourcePicker")
                }
            }

            if showingPINUnlock {
                Section {
                    VStack(spacing: MobileMetrics.Spacing.lg) {
                        HStack(spacing: MobileMetrics.Spacing.md) {
                            ForEach(0..<model.pinLength.rawValue, id: \.self) { index in
                                Circle()
                                    .fill(index < pinInput.count ? Color.accentColor : Color.secondary.opacity(MobileMetrics.Opacity.pinDotEmpty))
                                    .frame(width: MobileMetrics.Control.pinDotSize, height: MobileMetrics.Control.pinDotSize)
                            }
                        }
                        .accessibilityElement(children: .ignore)
                        .accessibilityLabel("PIN entry")
                        .accessibilityValue("\(pinInput.count) of \(model.pinLength.rawValue) digits entered")
                        .padding(.top, MobileMetrics.Spacing.xs)

                        MobilePINKeypadView(
                            disabled: model.pending,
                            biometricSymbol: model.biometricEnrolled ? model.biometricSymbol : nil,
                            biometricLabel: model.biometricLabel,
                            onDigit: { digit in
                                guard !model.pending, pinInput.count < model.pinLength.rawValue else { return }
                                pinInput.append(digit)
                                if pinInput.count == model.pinLength.rawValue {
                                    let candidate = pinInput
                                    pinInput = ""
                                    Task { await model.unlockWithPIN(candidate) }
                                }
                            },
                            onBackspace: {
                                guard !pinInput.isEmpty else { return }
                                pinInput.removeLast()
                            },
                            onBiometrics: {
                                Task { await model.unlockWithBiometrics() }
                            }
                        )

                        Button("Use Master Password") {
                            pinInput = ""
                            unlockWithPasswordOverride = true
                        }
                        .font(.subheadline)
                        .disabled(model.pending)
                        .accessibilityIdentifier("UseMasterPasswordButton")
                    }
                    .frame(maxWidth: .infinity)
                    .padding(.vertical, MobileMetrics.Spacing.sm)
                    .listRowBackground(Color.clear)
                }
            } else if showingLocalOnboarding {
                Section {
                    Picker("Local Vault Action", selection: $localVaultAction) {
                        ForEach(LocalVaultAction.allCases) { action in
                            Text(action.rawValue).tag(action)
                        }
                    }
                    .pickerStyle(.segmented)
                    .listRowInsets(EdgeInsets())
                    .listRowBackground(Color.clear)
                } footer: {
                    Text("Device-local encrypted vault file stored on this device with no server sync.")
                }

                if localVaultAction == .openExisting {
                    Section("Local Vault File") {
                        Button {
                            showsLocalFileImporter = true
                        } label: {
                            HStack {
                                Label(selectedLocalVaultURL?.lastPathComponent ?? "Choose Local Vault File", systemImage: "folder")
                                Spacer()
                                Image(systemName: "chevron.right")
                                    .font(.caption.weight(.semibold))
                                    .foregroundStyle(.tertiary)
                            }
                        }
                        .accessibilityIdentifier("ChooseLocalVaultButton")

                        Button {
                            showsKeyfileImporter = true
                        } label: {
                            HStack {
                                Label(selectedKeyfileURL?.lastPathComponent ?? "Optional Keyfile (.clavigerkey)", systemImage: "key.card")
                                Spacer()
                                if selectedKeyfileURL != nil {
                                    Text("Change")
                                        .font(.caption)
                                        .foregroundStyle(.secondary)
                                } else {
                                    Image(systemName: "chevron.right")
                                        .font(.caption.weight(.semibold))
                                        .foregroundStyle(.tertiary)
                                }
                            }
                        }
                        .accessibilityIdentifier("ChooseLocalKeyfileButton")

                        if selectedKeyfileURL != nil {
                            Button("Remove Keyfile", role: .destructive) {
                                selectedKeyfileURL = nil
                            }
                            .font(.caption)
                        }

                        HStack {
                            Group {
                                if showsSignInPassword { TextField("Master password", text: $password) }
                                else { SecureField("Master password", text: $password) }
                            }
                            .textInputAutocapitalization(.never)
                            .autocorrectionDisabled()
                            .accessibilityIdentifier("VaultPassword")
                            MobileIconActionButton(
                                label: showsSignInPassword ? "Hide master password" : "Show master password",
                                systemImage: showsSignInPassword ? "eye.slash" : "eye"
                            ) {
                                showsSignInPassword.toggle()
                            }
                        }
                    }

                    Section {
                        Button {
                            guard let url = selectedLocalVaultURL else { return }
                            let secret = password
                            let keyfile = selectedKeyfileURL
                            password = ""
                            showsSignInPassword = false
                            Task { await model.openLocalVault(at: url, password: secret, keyfileURL: keyfile) }
                        } label: {
                            Text("Open Local Vault")
                                .font(.headline)
                                .frame(maxWidth: .infinity)
                        }
                        .buttonStyle(.borderedProminent)
                        .controlSize(.large)
                        .disabled(model.pending || selectedLocalVaultURL == nil || password.isEmpty)
                        .listRowInsets(EdgeInsets())
                        .listRowBackground(Color.clear)
                    }
                } else {
                    Section("New Local Vault") {
                        TextField("Vault name", text: $localVaultName, prompt: Text("vault-backup.dat"))
                            .autocorrectionDisabled()
                            .accessibilityIdentifier("LocalVaultName")

                        HStack {
                            Group {
                                if showsSignInPassword { TextField("Master password", text: $password) }
                                else { SecureField("Master password", text: $password) }
                            }
                            .textInputAutocapitalization(.never)
                            .autocorrectionDisabled()
                            .accessibilityIdentifier("VaultPassword")
                            MobileIconActionButton(
                                label: showsSignInPassword ? "Hide master password" : "Show master password",
                                systemImage: showsSignInPassword ? "eye.slash" : "eye"
                            ) {
                                showsSignInPassword.toggle()
                            }
                        }

                        SecureField("Confirm master password", text: $localConfirmPassword)
                            .textInputAutocapitalization(.never)
                            .autocorrectionDisabled()
                            .accessibilityIdentifier("ConfirmLocalVaultPassword")

                        if !localConfirmPassword.isEmpty && localConfirmPassword != password {
                            Text("Passwords do not match.")
                                .font(.caption)
                                .foregroundStyle(.red)
                        }
                    }

                    Section {
                        Button {
                            let name = localVaultName
                            let secret = password
                            password = ""
                            localConfirmPassword = ""
                            showsSignInPassword = false
                            Task { await model.createLocalVault(named: name, password: secret) }
                        } label: {
                            Text("Create Local Vault")
                                .font(.headline)
                                .frame(maxWidth: .infinity)
                        }
                        .buttonStyle(.borderedProminent)
                        .controlSize(.large)
                        .disabled(model.pending || password.isEmpty || password != localConfirmPassword)
                        .listRowInsets(EdgeInsets())
                        .listRowBackground(Color.clear)
                    }
                }
            } else {
                Section(online ? "Account" : "Master Password") {
                    if online, model.account == nil {
                        Button {
                            startSetupQRScan()
                        } label: {
                            Label("Scan Setup QR", systemImage: "qrcode.viewfinder")
                        }
                        .accessibilityIdentifier("ScanSetupQRButton")

                        if let setupScanError {
                            Label(setupScanError, systemImage: "exclamationmark.circle")
                                .font(.caption)
                                .foregroundStyle(.red)
                        }

                        TextField("Server address", text: $server, prompt: Text(verbatim: "https://claviger.pro"))
                            .keyboardType(.URL).textInputAutocapitalization(.never).autocorrectionDisabled()
                            .accessibilityIdentifier("VaultServer")
                        TextField("Email address", text: $email).keyboardType(.emailAddress)
                            .textInputAutocapitalization(.never).autocorrectionDisabled()
                            .accessibilityIdentifier("VaultEmail")
                    }

                    HStack(spacing: MobileMetrics.Spacing.none) {
                        Group {
                            if showsSignInPassword { TextField("Master password", text: $password) }
                            else { SecureField("Master password", text: $password) }
                        }
                        .textInputAutocapitalization(.never)
                        .autocorrectionDisabled()
                        .accessibilityIdentifier("VaultPassword")

                        MobileIconActionButton(
                            label: showsSignInPassword ? "Hide master password" : "Show master password",
                            systemImage: showsSignInPassword ? "eye.slash" : "eye",
                            tint: .secondary
                        ) {
                            showsSignInPassword.toggle()
                        }

                        if !online && model.biometricEnrolled {
                            MobileIconActionButton(
                                label: "Unlock with \(model.biometricLabel)",
                                systemImage: model.biometricSymbol
                            ) {
                                Task { await model.unlockWithBiometrics() }
                            }
                            .accessibilityIdentifier("UnlockBiometrics")
                            .disabled(model.pending)
                        }
                    }

                    if online {
                        if show2FA {
                            SecureField("Authenticator code", text: $code)
                                .keyboardType(.numberPad)
                                .accessibilityIdentifier("VaultTwoFactorCode")
                        } else {
                            Button("Have an authenticator code?") {
                                showsTwoFactorField = true
                            }
                            .font(.subheadline)
                        }
                        Toggle("Enable offline unlock", isOn: $remember)
                    }
                }

                Section {
                    let canSubmit = !model.pending && !password.isEmpty
                        && (!online || model.account != nil
                            || (!server.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty
                                && !email.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty))
                    Button {
                        let input = (password, code)
                        let resolvedServer = model.account?.server ?? server
                        let resolvedEmail = model.account?.email ?? email
                        if !resolvedServer.isEmpty && !resolvedServer.hasPrefix("local://") {
                            lastServerURL = resolvedServer
                        }
                        if !resolvedEmail.isEmpty {
                            lastEmail = resolvedEmail
                        }
                        password = ""
                        code = ""
                        showsSignInPassword = false
                        Task {
                            await model.submit(server: resolvedServer, email: resolvedEmail,
                                               password: input.0, code: input.1, remember: remember, online: online)
                        }
                    } label: {
                        Text(online ? "Sign In" : "Unlock")
                            .font(.headline)
                            .frame(maxWidth: .infinity)
                    }
                    .buttonStyle(.borderedProminent)
                    .controlSize(.large)
                    .disabled(!canSubmit)
                    .listRowInsets(EdgeInsets())
                    .listRowBackground(Color.clear)
                }

                if !online && model.pinEnrolled && unlockWithPasswordOverride {
                    Section {
                        Button("Use Quick PIN") {
                            password = ""
                            showsSignInPassword = false
                            unlockWithPasswordOverride = false
                        }
                        .frame(maxWidth: .infinity, alignment: .center)
                        .disabled(model.pending)
                    }
                }
            }

            if model.account != nil {
                Section {
                    if !model.isLocalVault {
                        Button(online ? "Unlock Offline" : "Sign In Online") {
                            signInOnline.toggle()
                            unlockWithPasswordOverride = false
                        }
                        .disabled(model.pending)
                    }
                    Button("Remove Offline Vault", role: .destructive) { confirmRemoval = true }
                        .disabled(model.pending)
                }
            }

            if let alert = model.alert {
                Section {
                    Label(alert, systemImage: "exclamationmark.circle")
                        .font(.subheadline)
                        .foregroundStyle(.red)
                }
            }

            Section {
                Text(ClavigerBuildInfo.displayString)
                    .font(.caption)
                    .foregroundStyle(.tertiary)
                    .frame(maxWidth: .infinity, alignment: .center)
                    .listRowBackground(Color.clear)
            }
        }
        .frame(maxWidth: MobileMetrics.Control.authMaxWidth)
        .frame(maxWidth: .infinity, maxHeight: .infinity)
        .background(Color(uiColor: .systemGroupedBackground).ignoresSafeArea())
        .fileImporter(
            isPresented: $showsLocalFileImporter,
            allowedContentTypes: [.item],
            allowsMultipleSelection: false
        ) { result in
            if case .success(let urls) = result, let first = urls.first {
                selectedLocalVaultURL = first
            }
        }
        .fileImporter(
            isPresented: $showsKeyfileImporter,
            allowedContentTypes: [.item],
            allowsMultipleSelection: false
        ) { result in
            if case .success(let urls) = result, let first = urls.first {
                selectedKeyfileURL = first
            }
        }
        .sheet(isPresented: $showsSetupQRScanner) {
            MobileQRScannerSheet { payload in
                applySetupQR(payload)
                showsSetupQRScanner = false
            }
        }
        .onAppear {
            if server.isEmpty && !lastServerURL.isEmpty { server = lastServerURL }
            if email.isEmpty && !lastEmail.isEmpty { email = lastEmail }
            triggerMobileBiometricsIfReady(online: online)
        }
        .onChange(of: model.biometricEnrolled) {
            triggerMobileBiometricsIfReady(online: online)
        }
        .onChange(of: model.pending) {
            if !model.pending {
                triggerMobileBiometricsIfReady(online: online)
            }
        }
        .onChange(of: model.vault != nil) {
            if model.vault != nil {
                didAutoPromptBiometrics = false
                unlockWithPasswordOverride = false
                showsTwoFactorField = false
            } else {
                triggerMobileBiometricsIfReady(online: online)
            }
        }
    }

    private func startSetupQRScan() {
        setupScanError = nil
        guard DataScannerViewController.isSupported, DataScannerViewController.isAvailable else {
            setupScanError = "Camera QR scanning is unavailable on this device."
            return
        }
        switch AVCaptureDevice.authorizationStatus(for: .video) {
        case .denied, .restricted:
            setupScanError = "Camera access is denied. Enable Camera access in Settings."
        default:
            showsSetupQRScanner = true
        }
    }

    private func applySetupQR(_ payload: String) {
        let trimmed = payload.trimmingCharacters(in: .whitespacesAndNewlines)
        if let data = trimmed.data(using: .utf8),
           let json = try? JSONSerialization.jsonObject(with: data) as? [String: Any] {
            if let scannedServer = (json["server"] as? String) ?? (json["url"] as? String), !scannedServer.isEmpty {
                server = scannedServer
            }
            if let scannedEmail = json["email"] as? String, !scannedEmail.isEmpty {
                email = scannedEmail
            }
            setupScanError = nil
            return
        }
        if let components = URLComponents(string: trimmed),
           let scheme = components.scheme?.lowercased(),
           (scheme == "https" || scheme == "http"),
           let host = components.host, !host.isEmpty {
            var base = "\(scheme)://\(host)"
            if let port = components.port { base += ":\(port)" }
            server = base
            if let scannedEmail = components.queryItems?.first(where: { $0.name == "email" })?.value, !scannedEmail.isEmpty {
                email = scannedEmail
            }
            setupScanError = nil
            return
        }
        setupScanError = "Scanned QR code is not a valid Claviger setup code."
    }

    private func triggerMobileBiometricsIfReady(online: Bool) {
        guard model.vault == nil, !online, model.biometricEnrolled, !model.pending, !didAutoPromptBiometrics else { return }
        didAutoPromptBiometrics = true
        Task { await model.unlockWithBiometrics() }
    }

    private func lock() {
        lockVault(clearClipboard: true)
    }

    private func lockVault(clearClipboard: Bool) {
        #if CLAVIGER_WRITE_BUILD
        dismissWriterControls()
        #endif
        showsHealth = false
        showsSettings = false
        showsGenerator = false
        deskDisplayMode = false
        password = ""
        localConfirmPassword = ""
        pinInput = ""
        unlockWithPasswordOverride = false
        showsTwoFactorField = false
        showsSignInPassword = false
        code = ""
        resetFilters()
        path = []
        selectedItem = nil
        selectedTab = .vault
        signInOnline = false
        model.lock(clearClipboard: clearClipboard)
    }
}

private struct MobilePINKeypadView: View {
    let disabled: Bool
    let biometricSymbol: String?
    let biometricLabel: String
    let onDigit: (String) -> Void
    let onBackspace: () -> Void
    let onBiometrics: () -> Void

    private let rows: [[String]] = [
        ["1", "2", "3"],
        ["4", "5", "6"],
        ["7", "8", "9"],
    ]

    var body: some View {
        VStack(spacing: MobileMetrics.Spacing.md) {
            ForEach(rows, id: \.self) { row in
                HStack(spacing: MobileMetrics.Spacing.xl) {
                    ForEach(row, id: \.self) { digit in
                        keypadDigitButton(digit)
                    }
                }
            }
            HStack(spacing: MobileMetrics.Spacing.xl) {
                if let biometricSymbol {
                    Button(action: onBiometrics) {
                        Image(systemName: biometricSymbol)
                            .font(.title2)
                            .foregroundStyle(Color.accentColor)
                            .frame(width: MobileMetrics.Control.keypadButtonSize, height: MobileMetrics.Control.keypadButtonSize)
                            .background(Circle().fill(Color(uiColor: .secondarySystemGroupedBackground)))
                    }
                    .buttonStyle(.plain)
                    .disabled(disabled)
                    .accessibilityLabel("Unlock with \(biometricLabel)")
                    .accessibilityIdentifier("UnlockBiometrics")
                } else {
                    Color.clear
                        .frame(width: MobileMetrics.Control.keypadButtonSize, height: MobileMetrics.Control.keypadButtonSize)
                        .accessibilityHidden(true)
                }

                keypadDigitButton("0")

                Button(action: onBackspace) {
                    Image(systemName: "delete.left")
                        .font(.title3)
                        .foregroundStyle(.primary)
                        .frame(width: MobileMetrics.Control.keypadButtonSize, height: MobileMetrics.Control.keypadButtonSize)
                        .background(Circle().fill(Color(uiColor: .secondarySystemGroupedBackground)))
                }
                .buttonStyle(.plain)
                .disabled(disabled)
                .accessibilityLabel("Delete digit")
            }
        }
    }

    private func keypadDigitButton(_ digit: String) -> some View {
        Button {
            onDigit(digit)
        } label: {
            Text(digit)
                .font(.title2.weight(.semibold).monospacedDigit())
                .foregroundStyle(.primary)
                .frame(width: MobileMetrics.Control.keypadButtonSize, height: MobileMetrics.Control.keypadButtonSize)
                .background(Circle().fill(Color(uiColor: .secondarySystemGroupedBackground)))
        }
        .buttonStyle(.plain)
        .disabled(disabled)
        .accessibilityLabel("Digit \(digit)")
    }
}

private struct MobileSettingsSheet: View {
    let model: MobileSession
    @Binding var lockOnFold: Bool
    var isModal: Bool = true
    @Environment(\.dismiss) private var dismiss
    @Environment(\.openURL) private var openURL
    @State private var promptingBiometrics = false
    @State private var biometricPassword = ""
    @State private var biometricError: String?
    @State private var pinLengthChoice: PINLength = .six
    @State private var promptingPIN = false
    @State private var pinDraft = ""
    @State private var pinConfirmDraft = ""
    @State private var pinError: String?
    @State private var copiedVersion = false
    @State private var pickingImportFile = false
    @State private var importPlanPreview: VaultImportPlan?
    @State private var importDuplicateStrategy: VaultImportDuplicateStrategy = .skip
    @State private var importCommitInProgress = false
    @State private var importExportStatus: String?
    @State private var promptingEncryptedExport = false
    @State private var promptingDecryptedExport = false
    @State private var exportPasswordProof = ""
    @State private var pendingExportDocument: MobileVaultExportDocument?
    @State private var pendingExportContentType: UTType = .data
    @State private var pendingExportFilename = "claviger-vault-backup.claviger"
    @State private var presentingFileExporter = false

    var body: some View {
        NavigationStack {
            Form {
                if let account = model.account {
                    Section(model.isLocalVault ? "Local Vault" : "Account & Sync") {
                        if model.isLocalVault {
                            LabeledContent("File", value: account.email)
                            LabeledContent("Sync", value: "Device-local only")
                                .foregroundStyle(.secondary)
                        } else {
                            LabeledContent("Email", value: account.email)
                            LabeledContent("Server", value: URL(string: account.server)?.host ?? account.server)
                            if let lastSync = model.vault?.lastSync {
                                LabeledContent("Last Synced", value: lastSync.formatted(date: .abbreviated, time: .shortened))
                            }
                            Button("Sync Now", systemImage: "arrow.clockwise") {
                                Task { await model.sync() }
                            }
                            .disabled(model.pending)
                        }
                    }
                }
                Section("System AutoFill") {
                    HStack {
                        Label("AutoFill Passwords", systemImage: "key.viewfinder")
                        Spacer()
                        if model.autofillEnabled == true {
                            Label("Enabled", systemImage: "checkmark.circle.fill")
                                .font(.subheadline)
                                .foregroundStyle(.green)
                        } else if model.autofillEnabled == false {
                            Text("Not Enabled")
                                .font(.subheadline)
                                .foregroundStyle(.secondary)
                        } else {
                            Text("Checking…")
                                .font(.subheadline)
                                .foregroundStyle(.secondary)
                        }
                    }
                    if model.autofillEnabled != true {
                        Button("Open AutoFill Settings", systemImage: "gear") {
                            if let settingsURL = URL(string: UIApplication.openSettingsURLString) {
                                openURL(settingsURL)
                            }
                        }
                        Button("Re-check Status", systemImage: "arrow.clockwise") {
                            Task { await model.refreshAutoFillStatus() }
                        }
                    }
                }
                Section("Biometrics") {
                    if model.biometricCanEnroll || model.biometricEnrolled {
                        Toggle("Unlock with \(model.biometricLabel)", isOn: Binding(
                            get: { model.biometricEnrolled },
                            set: { enabled in
                                biometricError = nil
                                if enabled {
                                    biometricPassword = ""
                                    promptingBiometrics = true
                                } else {
                                    Task {
                                        do { try await model.disableBiometrics() }
                                        catch { biometricError = error.localizedDescription }
                                    }
                                }
                            }
                        ))
                        .accessibilityIdentifier("BiometricUnlockToggle")
                        .disabled(model.pending)
                    } else {
                        LabeledContent(model.biometricLabel, value: "Unavailable (enable offline unlock first)")
                            .foregroundStyle(.secondary)
                    }
                    if let biometricError {
                        Text(biometricError)
                            .font(.footnote)
                            .foregroundStyle(.secondary)
                    }
                }
                Section("PIN Unlock") {
                    Picker("PIN length", selection: $pinLengthChoice) {
                        ForEach(PINLength.allCases) { option in
                            Text(option.label).tag(option)
                        }
                    }
                    .disabled(model.pending)
                    .onChange(of: pinLengthChoice) {
                        if model.pinEnrolled && pinLengthChoice != model.pinLength {
                            pinDraft = ""
                            pinConfirmDraft = ""
                            promptingPIN = true
                        }
                    }
                    Toggle("Unlock with PIN", isOn: Binding(
                        get: { model.pinEnrolled },
                        set: { enabled in
                            pinError = nil
                            if enabled {
                                pinDraft = ""
                                pinConfirmDraft = ""
                                promptingPIN = true
                            } else {
                                Task { await model.disablePIN() }
                            }
                        }
                    ))
                    .accessibilityIdentifier("PINUnlockToggle")
                    .disabled(model.pending)
                    if model.pinEnrolled {
                        Button("Change PIN") {
                            pinDraft = ""
                            pinConfirmDraft = ""
                            promptingPIN = true
                        }
                        .disabled(model.pending)
                    }
                    if let pinError {
                        Text(pinError)
                            .font(.footnote)
                            .foregroundStyle(.secondary)
                    }
                }
                Section("Security & Clipboard") {
                    Picker("Auto-Lock", selection: Binding(
                        get: { model.autoLockSeconds },
                        set: { model.autoLockSeconds = $0 }
                    )) {
                        ForEach(AutoLockTimeout.allCases) { option in
                            Text(option.label).tag(option.rawValue)
                        }
                    }
                    .accessibilityIdentifier("AutoLockTimeoutPicker")
                    Picker("Clear Clipboard", selection: Binding(
                        get: { model.clipboardClearSeconds },
                        set: { model.clipboardClearSeconds = $0 }
                    )) {
                        Text("15 seconds").tag(15)
                        Text("30 seconds").tag(30)
                        Text("60 seconds").tag(60)
                        Text("Never").tag(0)
                    }
                    Toggle("Lock when folded", isOn: $lockOnFold)
                        .accessibilityIdentifier("LockOnFoldToggle")
                }
                Section("Import & Export") {
                    Button("Import Vault (1Password, Bitwarden, CSV)…", systemImage: "square.and.arrow.down.on.square") {
                        importExportStatus = nil
                        pickingImportFile = true
                    }
                    .disabled(model.pending || model.vault == nil)
                    .accessibilityIdentifier("MobileImportVaultButton")

                    Button("Export Encrypted Vault (.claviger)…", systemImage: "lock.doc") {
                        exportPasswordProof = ""
                        importExportStatus = nil
                        promptingEncryptedExport = true
                    }
                    .disabled(model.pending || model.vault == nil)
                    .accessibilityIdentifier("MobileExportEncryptedButton")

                    Button("Export Decrypted JSON…", systemImage: "doc.plaintext") {
                        exportPasswordProof = ""
                        importExportStatus = nil
                        promptingDecryptedExport = true
                    }
                    .disabled(model.pending || model.vault == nil)
                    .accessibilityIdentifier("MobileExportDecryptedButton")

                    Button("Export Emergency Kit PDF…", systemImage: "doc.richtext") {
                        importExportStatus = nil
                        do {
                            let pdfData = try model.renderEmergencyKitPDFData()
                            pendingExportDocument = MobileVaultExportDocument(data: pdfData)
                            pendingExportContentType = .pdf
                            pendingExportFilename = "Claviger-Emergency-Kit.pdf"
                            presentingFileExporter = true
                            importExportStatus = "Prepared Emergency Kit PDF."
                        } catch {
                            importExportStatus = "Emergency Kit failed: \(error.localizedDescription)"
                        }
                    }
                    .disabled(model.pending || model.vault == nil)
                    .accessibilityIdentifier("MobileExportEmergencyKitButton")

                    if let importExportStatus {
                        Text(importExportStatus)
                            .font(.footnote)
                            .foregroundStyle(.secondary)
                    }
                }
                Section("About") {
                    LabeledContent("Version") {
                        Text(ClavigerBuildInfo.version)
                            .monospacedDigit()
                    }
                    .accessibilityIdentifier("SettingsAboutVersion")
                    LabeledContent("Build") {
                        Text(ClavigerBuildInfo.buildNumber)
                            .monospacedDigit()
                    }
                    .accessibilityIdentifier("SettingsAboutBuild")
                    if !ClavigerBuildInfo.gitSHA.isEmpty {
                        LabeledContent("Commit") {
                            Text(ClavigerBuildInfo.gitSHA)
                                .font(.body.monospaced())
                        }
                        .accessibilityIdentifier("SettingsAboutCommit")
                    }
                    Button(
                        copiedVersion ? "Copied Version Info" : "Copy Version Info",
                        systemImage: copiedVersion ? "checkmark" : "doc.on.doc"
                    ) {
                        UIPasteboard.general.string = ClavigerBuildInfo.copyableSummary
                        copiedVersion = true
                        Task {
                            try? await Task.sleep(for: .seconds(2))
                            copiedVersion = false
                        }
                    }
                    .accessibilityIdentifier("SettingsCopyVersionButton")
                    LabeledContent("Author") {
                        Link("\(ClavigerBuildInfo.authorHandle) (\(ClavigerBuildInfo.authorURLString))", destination: ClavigerBuildInfo.authorURL)
                            .lineLimit(1)
                            .truncationMode(.middle)
                    }
                    .accessibilityIdentifier("SettingsAboutAuthor")
                    LabeledContent("GitHub") {
                        Link(ClavigerBuildInfo.repositoryDisplayName, destination: ClavigerBuildInfo.repositoryURL)
                            .lineLimit(1)
                            .truncationMode(.middle)
                    }
                    .accessibilityIdentifier("SettingsAboutGitHub")
                }
            }
            .navigationTitle("Settings")
            .navigationBarTitleDisplayMode(isModal ? .inline : .large)
            .toolbar {
                if isModal {
                    ToolbarItem(placement: .confirmationAction) {
                        Button("Done") { dismiss() }
                    }
                }
            }
            .alert("Enable \(model.biometricLabel)", isPresented: $promptingBiometrics) {
                SecureField("Master password", text: $biometricPassword)
                Button("Cancel", role: .cancel) { biometricPassword = "" }
                Button("Enable") {
                    let input = biometricPassword
                    biometricPassword = ""
                    Task {
                        do { try await model.enrollBiometrics(password: input) }
                        catch { biometricError = error.localizedDescription }
                    }
                }
                .disabled(biometricPassword.isEmpty)
            } message: {
                Text("Confirm your master password to enable \(model.biometricLabel) unlock.")
            }
            .onAppear {
                if model.pinEnrolled { pinLengthChoice = model.pinLength }
            }
            .fileImporter(
                isPresented: $pickingImportFile,
                allowedContentTypes: [.data, .json, .commaSeparatedText, .zip],
                allowsMultipleSelection: false
            ) { result in
                switch result {
                case .success(let urls):
                    guard let url = urls.first else { return }
                    do {
                        importPlanPreview = try model.prepareImportPlan(from: url)
                        importDuplicateStrategy = .skip
                        importExportStatus = nil
                    } catch {
                        importExportStatus = "Import failed: \(error.localizedDescription)"
                    }
                case .failure(let error):
                    importExportStatus = "Could not open file: \(error.localizedDescription)"
                }
            }
            .sheet(isPresented: Binding(
                get: { importPlanPreview != nil },
                set: { if !$0 { importPlanPreview = nil } }
            )) {
                if let plan = importPlanPreview {
                    MobileImportPreviewSheet(
                        plan: plan,
                        duplicateStrategy: $importDuplicateStrategy,
                        importing: $importCommitInProgress,
                        onCancel: { importPlanPreview = nil },
                        onCommit: {
                            importCommitInProgress = true
                            Task {
                                do {
                                    let res = try await model.commitImport(plan, duplicateStrategy: importDuplicateStrategy)
                                    importPlanPreview = nil
                                    importCommitInProgress = false
                                    importExportStatus = "Imported \(res.importedCount) items, \(res.createdFolderCount) folders (\(res.skippedDuplicateCount) skipped)."
                                } catch {
                                    importCommitInProgress = false
                                    importExportStatus = "Import failed: \(error.localizedDescription)"
                                }
                            }
                        }
                    )
                }
            }
            .alert("Export Encrypted Vault", isPresented: $promptingEncryptedExport) {
                SecureField("Master password", text: $exportPasswordProof)
                Button("Cancel", role: .cancel) { exportPasswordProof = "" }
                Button("Export (.claviger)") {
                    let proof = exportPasswordProof
                    exportPasswordProof = ""
                    Task {
                        do {
                            let (data, report) = try await model.buildEncryptedExportData(masterPasswordProof: proof)
                            pendingExportDocument = MobileVaultExportDocument(data: data)
                            pendingExportContentType = .data
                            pendingExportFilename = "claviger-vault-backup.claviger"
                            presentingFileExporter = true
                            importExportStatus = "Prepared encrypted backup (\(report.activeCount) active, \(report.folderCount) folders)."
                        } catch {
                            importExportStatus = "Export failed: \(error.localizedDescription)"
                        }
                    }
                }
                .disabled(exportPasswordProof.isEmpty)
            } message: {
                Text("Confirm your master password to export an AES-256-GCM encrypted .claviger backup.")
            }
            .alert("Export Decrypted JSON", isPresented: $promptingDecryptedExport) {
                SecureField("Master password", text: $exportPasswordProof)
                Button("Cancel", role: .cancel) { exportPasswordProof = "" }
                Button("Export JSON", role: .destructive) {
                    let proof = exportPasswordProof
                    exportPasswordProof = ""
                    Task {
                        do {
                            let (data, report) = try await model.buildDecryptedExportJSON(masterPasswordProof: proof)
                            pendingExportDocument = MobileVaultExportDocument(data: data)
                            pendingExportContentType = .json
                            pendingExportFilename = "claviger-vault-export.json"
                            presentingFileExporter = true
                            importExportStatus = "Prepared decrypted JSON (\(report.activeCount) active, \(report.folderCount) folders)."
                        } catch {
                            importExportStatus = "Export failed: \(error.localizedDescription)"
                        }
                    }
                }
                .disabled(exportPasswordProof.isEmpty)
            } message: {
                Text("Warning: This exports unencrypted plaintext JSON containing your passwords and secrets. Enter your master password to confirm.")
            }
            .fileExporter(
                isPresented: $presentingFileExporter,
                document: pendingExportDocument,
                contentType: pendingExportContentType,
                defaultFilename: pendingExportFilename
            ) { result in
                pendingExportDocument = nil
                switch result {
                case .success(let url):
                    importExportStatus = "Exported to \(url.lastPathComponent)."
                case .failure(let error):
                    importExportStatus = "Export canceled or failed: \(error.localizedDescription)"
                }
            }
            .task { await model.refreshAutoFillStatus() }
            .alert("Set \(pinLengthChoice.rawValue)-digit PIN", isPresented: $promptingPIN) {
                SecureField("\(pinLengthChoice.rawValue)-digit PIN", text: $pinDraft)
                    .keyboardType(.numberPad)
                SecureField("Confirm \(pinLengthChoice.rawValue)-digit PIN", text: $pinConfirmDraft)
                    .keyboardType(.numberPad)
                Button("Cancel", role: .cancel) {
                    pinDraft = ""
                    pinConfirmDraft = ""
                    if model.pinEnrolled { pinLengthChoice = model.pinLength }
                }
                Button("Save PIN") {
                    let candidate = PINUnlockCrypto.filterDigits(pinDraft, length: pinLengthChoice)
                    let confirmed = PINUnlockCrypto.filterDigits(pinConfirmDraft, length: pinLengthChoice)
                    pinDraft = ""
                    pinConfirmDraft = ""
                    guard PINUnlockCrypto.canSavePIN(pin: candidate, confirm: confirmed, length: pinLengthChoice) else {
                        pinError = "PINs must match and be exactly \(pinLengthChoice.rawValue) digits."
                        return
                    }
                    Task {
                        do { try await model.enrollPIN(candidate, length: pinLengthChoice) }
                        catch { pinError = (error as? LocalizedError)?.errorDescription ?? error.localizedDescription }
                    }
                }
                .disabled(!PINUnlockCrypto.canSavePIN(pin: pinDraft, confirm: pinConfirmDraft, length: pinLengthChoice))
            } message: {
                Text("Enter and confirm a \(pinLengthChoice.rawValue)-digit numeric PIN. After 5 incorrect attempts, PIN unlock is wiped.")
            }
        }
        .privacySensitive()
    }
}

private struct MobileTabletopView: View {
    let model: MobileSession
    let items: [ItemSummary]
    @Binding var selectedItem: ItemSummary?
    @Binding var query: String
    let horizontalCrease: CreaseGeometry?
    let containerHeight: CGFloat
    let secretMaskGeneration: Int
    let onExitDeskDisplay: () -> Void
    let onLock: () -> Void

    @State private var detail: ItemDetail?
    @State private var code: ItemCode?
    @State private var lease: UUID?
    @State private var revealedPassword: String?

    var body: some View {
        let split = FoldableLayout.tabletopSplitMetrics(
            containerHeight: containerHeight,
            horizontalCrease: horizontalCrease
        )
        VStack(spacing: MobileMetrics.Spacing.none) {
            topStage
                .frame(maxWidth: .infinity)
                .frame(height: split.topPaneHeight)
                .padding(.horizontal)

            Color.clear
                .frame(height: split.creaseSafeZoneHeight)
                .accessibilityHidden(true)

            bottomControlDeck
                .frame(maxWidth: .infinity)
                .frame(height: split.bottomPaneHeight)
                .padding(.horizontal)
        }
        .onChange(of: secretMaskGeneration) {
            revealedPassword = nil
            hideCode()
        }
        .task(id: selectedItem?.id) {
            revealedPassword = nil
            hideCode()
            guard let item = selectedItem else { detail = nil; return }
            detail = await model.detail(for: item.id)
            if detail?.hasTOTP == true, !item.reprompt, let shown = try? await model.showCode(for: item) {
                code = shown.code
                lease = shown.lease
            }
        }
        .task(id: revealedPassword) {
            guard revealedPassword != nil else { return }
            do { try await Task.sleep(for: .seconds(FoldableLayout.revealAutoHideSeconds)) }
            catch { return }
            revealedPassword = nil
        }
        .task(id: lease) {
            guard let active = lease else { return }
            while !Task.isCancelled {
                do { try await Task.sleep(for: .seconds(1)) }
                catch { return }
                let refreshed = await model.currentCode(lease: active)
                guard !Task.isCancelled, lease == active else { return }
                code = refreshed
                if refreshed == nil { lease = nil; return }
            }
        }
        .onDisappear {
            revealedPassword = nil
            hideCode()
        }
    }

    @ViewBuilder
    private var topStage: some View {
        VStack(spacing: MobileMetrics.Spacing.md) {
            if let item = selectedItem {
                HStack(spacing: MobileMetrics.Spacing.sm) {
                    MobileItemBadgeView(name: item.name, host: item.host, kind: item.kind, size: MobileMetrics.Badge.row)
                    Text(item.name)
                        .font(.title2.bold())
                        .lineLimit(1)
                        .truncationMode(.tail)
                }
                if let code, !item.reprompt {
                    TimelineView(.periodic(from: .now, by: 1)) { context in
                        let period = max(1, Int(code.period))
                        let remaining = period - (Int(context.date.timeIntervalSince1970) % period)
                        HStack(spacing: MobileMetrics.Spacing.lg) {
                            Text(formatTOTPCode(code.code))
                                .font(.system(size: MobileMetrics.Typography.tabletopTOTPSize, weight: .bold, design: .monospaced))
                                .monospacedDigit()
                            MobileTOTPRingView(
                                remaining: remaining,
                                period: period,
                                size: MobileMetrics.TOTP.tabletopRingSize,
                                strokeWidth: MobileMetrics.TOTP.tabletopRingStroke
                            )
                            MobileIconActionButton(label: "Copy one-time code", systemImage: "doc.on.doc") {
                                model.copyToClipboard(code.code, label: "One-time code")
                            }
                        }
                        .padding(MobileMetrics.Spacing.md)
                        .background(.thinMaterial, in: RoundedRectangle(cornerRadius: MobileMetrics.Radius.card))
                        .onTapGesture { model.copyToClipboard(code.code, label: "One-time code") }
                    }
                }
                if let revealedPassword {
                    HStack(spacing: MobileMetrics.Spacing.sm) {
                        ColorCodedSecretText(
                            value: revealedPassword,
                            font: .system(size: 22, weight: .semibold, design: .monospaced)
                        )
                        .lineLimit(2)
                        .minimumScaleFactor(0.6)
                        MobileIconActionButton(label: "Copy password", systemImage: "doc.on.doc") {
                            model.copyToClipboard(revealedPassword, label: "Password")
                        }
                    }
                    .padding(MobileMetrics.Spacing.md)
                    .background(.thinMaterial, in: RoundedRectangle(cornerRadius: MobileMetrics.Radius.card))
                    .onTapGesture { model.copyToClipboard(revealedPassword, label: "Password") }
                } else {
                    Text("••••••••••••")
                        .font(.title3.monospaced())
                        .foregroundStyle(.secondary)
                }
            } else {
                ContentUnavailableView("Select an Item Below", systemImage: "rectangle.split.1x2")
            }
        }
        .frame(maxWidth: .infinity, maxHeight: .infinity)
    }

    private var bottomControlDeck: some View {
        VStack(spacing: MobileMetrics.Spacing.md) {
            TextField("Search vault", text: $query)
                .textFieldStyle(.roundedBorder)
            ScrollView(.horizontal, showsIndicators: false) {
                HStack(spacing: MobileMetrics.Spacing.sm) {
                    ForEach(items.prefix(12)) { item in
                        Button(item.name) {
                            selectedItem = item
                        }
                        .buttonStyle(.bordered)
                    }
                }
            }
            HStack(spacing: MobileMetrics.Spacing.md) {
                Button(revealedPassword == nil ? "Reveal" : "Hide", systemImage: revealedPassword == nil ? "eye" : "eye.slash") {
                    if revealedPassword != nil {
                        revealedPassword = nil
                    } else if let item = selectedItem, !item.reprompt {
                        Task {
                            revealedPassword = try? await model.revealField("password", in: item, proof: nil)
                        }
                    }
                }
                .buttonStyle(.borderedProminent)
                .frame(minHeight: FoldableLayout.actionTileMinHeight)
                .disabled(selectedItem == nil || selectedItem?.reprompt == true)

                Button("Exit Desk") { onExitDeskDisplay() }
                    .buttonStyle(.bordered)
                    .frame(minHeight: FoldableLayout.actionTileMinHeight)

                Button("Lock", systemImage: "lock", action: onLock)
                    .buttonStyle(.bordered)
                    .frame(minHeight: FoldableLayout.actionTileMinHeight)
            }
        }
        .frame(maxWidth: .infinity, maxHeight: .infinity)
    }

    private func hideCode() {
        let active = lease
        lease = nil
        code = nil
        if let active {
            Task { await model.hideCode(lease: active) }
        }
    }
}

private struct MobileVaultHealth: View {
    let model: MobileSession
    let lock: () -> Void
    var isModal: Bool = true
    let select: (ItemSummary) -> Void
    @Environment(\.dismiss) private var dismiss
    @State private var report: VaultHealthReport?
    @State private var failed = false
    @State private var breaches: [WatchtowerBreachFinding]?
    @State private var checkingBreaches = false
    @State private var breachError: String?

    var body: some View {
        NavigationStack {
            List {
                if model.vault != nil {
                    Section {
                        if let report {
                            let issueCount = report.totalFindingsCount
                            HStack(spacing: MobileMetrics.Spacing.md) {
                                Image(systemName: issueCount == 0 ? "checkmark.shield.fill" : "exclamationmark.shield.fill")
                                    .font(.largeTitle)
                                    .foregroundStyle(report.score >= 85 ? .green : (report.score >= 60 ? .orange : .red))
                                VStack(alignment: .leading, spacing: MobileMetrics.Spacing.xxs) {
                                    Text("Watchtower Score: \(report.score) / 100")
                                        .font(.headline)
                                        .monospacedDigit()
                                        .accessibilityIdentifier("HealthCount")
                                    Text("\(report.passwordsChecked) passwords checked · \(issueCount) finding\(issueCount == 1 ? "" : "s")")
                                        .font(.subheadline)
                                        .foregroundStyle(.secondary)
                                }
                            }
                            .padding(.vertical, MobileMetrics.Spacing.xs)
                            if model.vault?.stale == true {
                                Text("Using the last synced vault.").font(.caption).foregroundStyle(.secondary)
                            }
                        } else if failed {
                            Text("Couldn’t check the vault.").foregroundStyle(.secondary)
                        } else {
                            ProgressView("Running Watchtower audit…")
                        }
                        Text("Protected and shared logins are excluded.")
                            .font(.caption)
                            .foregroundStyle(.secondary)
                    }
                    Section("Breach Check (HIBP k-Anonymity)") {
                        Button {
                            checkingBreaches = true
                            breachError = nil
                            Task {
                                do {
                                    breaches = try await model.checkWatchtowerBreaches()
                                } catch {
                                    breachError = "Could not reach Have I Been Pwned."
                                }
                                checkingBreaches = false
                            }
                        } label: {
                            Label(checkingBreaches ? "Checking Breaches…" : "Check Breaches (HIBP)",
                                  systemImage: "shield.lefthalf.filled.badge.checkmark")
                        }
                        .disabled(checkingBreaches)
                        Text("Opt-in: sends only 5-character SHA-1 prefixes. Passwords and domains never leave this device.")
                            .font(.caption)
                            .foregroundStyle(.secondary)
                        if let breachError {
                            Text(breachError).font(.caption).foregroundStyle(.red)
                        }
                        if let breaches {
                            if breaches.isEmpty {
                                Label("No compromised passwords found.", systemImage: "checkmark.circle.fill")
                                    .foregroundStyle(.green)
                            } else {
                                ForEach(breaches) { entry in
                                    Button {
                                        select(entry.item)
                                        if isModal { dismiss() }
                                    } label: {
                                        HStack {
                                            Text(entry.item.name)
                                            Spacer()
                                            Text("\(entry.breachCount.formatted()) breaches")
                                                .font(.caption)
                                                .foregroundStyle(.red)
                                        }
                                    }
                                }
                            }
                        }
                    }
                    if let report {
                        findings("Reused passwords", items: report.reused)
                        findings("Weak passwords", items: report.weak)
                        findings("Fewer than \(VaultHealthReport.shortPasswordThreshold) characters", items: report.short)
                        findings("Unencrypted HTTP websites", items: report.insecureHTTP.map(\.item))
                        findings("Expiring & expired cards", items: report.expiringCards.map(\.item))
                        findings("2FA available", items: report.twoFactorEligible.map(\.item))
                    }
                }
            }
            .listStyle(.insetGrouped)
            .accessibilityIdentifier("HealthReport")
            .navigationTitle("Vault Health")
            .navigationBarTitleDisplayMode(isModal ? .inline : .large)
            .toolbar {
                if isModal {
                    ToolbarItem(placement: .cancellationAction) {
                        Button("Done") { dismiss() }
                    }
                }
                ToolbarItem(placement: .primaryAction) {
                    Button("Lock", systemImage: "lock", action: lock)
                        .accessibilityIdentifier("HealthLock")
                }
            }
            .task(id: model.vault?.lastSync) {
                failed = false
                do { report = try await model.healthReport() }
                catch { if !Task.isCancelled { failed = true } }
            }
        }
        .privacySensitive()
    }

    private func findings(_ title: String, items: [ItemSummary]) -> some View {
        Section(title) {
            if items.isEmpty {
                Label("None found", systemImage: "checkmark.circle.fill")
                    .foregroundStyle(.secondary)
            } else {
                ForEach(items) { item in
                    Button {
                        select(item)
                    } label: {
                        HStack(spacing: MobileMetrics.Spacing.md) {
                            MobileItemBadgeView(name: item.name, host: item.host, kind: item.kind, size: MobileMetrics.Badge.row)
                            VStack(alignment: .leading, spacing: MobileMetrics.Spacing.xxs) {
                                Text(item.name)
                                    .font(.body.weight(.medium))
                                    .foregroundStyle(.primary)
                                if let sub = item.subtitle ?? item.host {
                                    Text(sub)
                                        .font(.caption)
                                        .foregroundStyle(.secondary)
                                }
                            }
                            Spacer()
                            Image(systemName: "chevron.right")
                                .font(.caption.weight(.semibold))
                                .foregroundStyle(.tertiary)
                        }
                    }
                    .accessibilityLabel(item.name)
                }
            }
        }
    }
}

private struct MobileItem: View {
    private enum ProtectedAction {
        case revealField(String)
        case copyField(String, String)
        case largeType(String, String)
        case revealTOTP
        case copyTOTP
    }

    private struct LargeTypePayload: Identifiable {
        let id = UUID()
        let title: String
        let value: String
    }

    @Environment(\.openURL) private var openURL
    @Environment(\.horizontalSizeClass) private var horizontalSizeClass
    let item: ItemSummary
    let model: MobileSession
    let secretMaskGeneration: Int
    @State private var detail: ItemDetail?
    @State private var attachmentWriteState = AttachmentWriteState.unavailable
    @State private var lease: UUID?
    @State private var code: ItemCode?
    @State private var present = false
    @State private var requestingCode = false
    @State private var revealedFields: [String: String] = [:]
    @State private var copiedFieldID: String?
    @State private var largeTypePayload: LargeTypePayload?
    @State private var pendingAction: ProtectedAction?
    @State private var provingField = false
    @State private var fieldProof = ""
    @State private var fieldAlert: String?
    @State private var historyExpanded = false
    #if CLAVIGER_WRITE_BUILD
    @State private var showingEditor = false
    @State private var pendingLifecycleConfirm: ItemLifecycleAction?
    @State private var pendingLifecycleProof: ItemLifecycleAction?
    @State private var lifecyclePassword = ""
    #endif

    private var liveSummary: ItemSummary {
        model.vault?.items.first(where: { $0.id == item.id }) ?? item
    }

    private var bottomScrollClearance: CGFloat {
        // Keep the final rows above the floating tab bar on compact devices.
        if #available(iOS 26, *), horizontalSizeClass == .compact {
            return MobileMetrics.Spacing.compactDetailScrollBottom
        }
        return MobileMetrics.Spacing.none
    }

    var body: some View {
        List {
            if let detail, model.vault != nil {
                heroHeaderSection

                let primaryFields = detail.fields.filter { !isWebsiteField($0) && $0.id != "notes" && !isCustomField($0) }
                let websiteFields = detail.fields.filter(isWebsiteField)
                let customFields = detail.fields.filter(isCustomField)
                let notesField = detail.fields.first(where: { $0.id == "notes" })

                if !primaryFields.isEmpty {
                    Section(primarySectionTitle) {
                        ForEach(primaryFields) { field in
                            credentialFieldRow(field)
                        }
                    }
                }

                if detail.hasTOTP {
                    Section("Verification Code") {
                        totpRow
                    }
                }

                if !websiteFields.isEmpty {
                    Section("Websites") {
                        ForEach(websiteFields) { field in
                            websiteFieldRow(field)
                        }
                    }
                }

                if !customFields.isEmpty {
                    Section("Custom Fields") {
                        ForEach(customFields) { field in
                            credentialFieldRow(field)
                        }
                    }
                }

                if let notesField {
                    Section("Notes") {
                        notesFieldRow(notesField)
                    }
                }

                if let fieldAlert {
                    Section {
                        Label(fieldAlert, systemImage: "exclamationmark.circle")
                            .font(.subheadline)
                            .foregroundStyle(.red)
                            .accessibilityIdentifier("RevealStatus")
                    }
                }

                if !detail.passwordHistory.isEmpty {
                    Section {
                        DisclosureGroup("Password History (\(detail.passwordHistory.count))", isExpanded: $historyExpanded) {
                            ForEach(Array(detail.passwordHistory.enumerated()), id: \.offset) { _, entry in
                                MobilePasswordHistoryRow(entry: entry) { pwd in
                                    model.copyToClipboard(pwd, label: "Previous password")
                                }
                            }
                        }
                    }
                }

                MobileAttachments(detail: detail, model: model, writeState: $attachmentWriteState).id(item.id)

                if detail.creationDate != nil || detail.revisionDate != nil {
                    Section("Item Information") {
                        if let created = detail.creationDate {
                            timestampRow("Created", date: created)
                        }
                        if let modified = detail.revisionDate {
                            timestampRow("Modified", date: modified)
                        }
                    }
                }
            }
        }
        .listStyle(.insetGrouped)
        .safeAreaPadding(.bottom, bottomScrollClearance)
        .navigationTitle(liveSummary.name)
        .navigationBarTitleDisplayMode(.inline)
        #if CLAVIGER_WRITE_BUILD
        .toolbar {
            if model.vault?.stale == false && item.collectionIDs.isEmpty {
                ToolbarItem(placement: .topBarTrailing) {
                    Button("Edit", systemImage: "pencil") {
                        hide()
                        showingEditor = true
                    }
                    .accessibilityIdentifier("EditItem")
                    .disabled(model.pending)
                }
                ToolbarItem(placement: .topBarTrailing) {
                    Menu {
                        if let secretField = detail?.fields.first(where: { $0.id == "password" })
                            ?? detail?.fields.first(where: \.secret) {
                            Button("Copy \(secretField.label)", systemImage: "doc.on.doc") {
                                handleCopy(field: secretField)
                            }
                            Button("Show in Large Type", systemImage: "textformat.size") {
                                handleLargeType(field: secretField)
                            }
                        } else if let firstField = detail?.fields.first {
                            Button("Copy \(firstField.label)", systemImage: "doc.on.doc") {
                                handleCopy(field: firstField)
                            }
                        }
                        if !liveSummary.reprompt {
                            Button(
                                liveSummary.favorite ? "Remove from Favorites" : "Add to Favorites",
                                systemImage: liveSummary.favorite ? "star.slash" : "star"
                            ) {
                                Task { await model.toggleFavorite(for: liveSummary) }
                            }
                        }
                        Divider()
                        Button("Archive", systemImage: "archivebox") {
                            hide()
                            pendingLifecycleConfirm = .archive
                        }
                        Button("Move to Trash", systemImage: "trash", role: .destructive) {
                            hide()
                            pendingLifecycleConfirm = .trash
                        }
                    } label: {
                        Label("Manage Item", systemImage: "ellipsis.circle")
                    }
                    .accessibilityIdentifier("ManageItem")
                    .disabled(model.pending)
                }
            }
        }
        .sheet(isPresented: $showingEditor) {
            MobileEditSheet(item: liveSummary, model: model) {
                Task { detail = await model.detail(for: item.id) }
            }
        }
        .confirmationDialog(
            pendingLifecycleConfirm == .trash ? "Move \"\(liveSummary.name)\" to Trash?" : "Archive \"\(liveSummary.name)\"?",
            isPresented: Binding(
                get: { pendingLifecycleConfirm != nil },
                set: { if !$0 { pendingLifecycleConfirm = nil } }
            ),
            titleVisibility: .visible
        ) {
            if let action = pendingLifecycleConfirm {
                Button(action == .trash ? "Move to Trash" : "Archive", role: action == .trash ? .destructive : nil) {
                    pendingLifecycleConfirm = nil
                    lifecyclePassword = ""
                    pendingLifecycleProof = action
                }
            }
            Button("Cancel", role: .cancel) {
                pendingLifecycleConfirm = nil
            }
        } message: {
            Text(pendingLifecycleConfirm == .trash
                 ? "You can restore this item from Trash later."
                 : "Archived items are hidden from your active vault until unarchived.")
        }
        .alert(
            pendingLifecycleProof == .trash ? "Confirm Move to Trash" : "Confirm Archive",
            isPresented: Binding(
                get: { pendingLifecycleProof != nil },
                set: { if !$0 { pendingLifecycleProof = nil; lifecyclePassword = "" } }
            )
        ) {
            SecureField("Master password", text: $lifecyclePassword)
                .accessibilityIdentifier("LifecycleProof")
            Button("Cancel", role: .cancel) {
                lifecyclePassword = ""
                pendingLifecycleProof = nil
            }
            Button(pendingLifecycleProof == .trash ? "Move to Trash" : "Archive",
                   role: pendingLifecycleProof == .trash ? .destructive : nil) {
                let proof = lifecyclePassword
                let action = pendingLifecycleProof
                lifecyclePassword = ""
                pendingLifecycleProof = nil
                if let action {
                    Task {
                        do {
                            try await model.changeLifecycle(item.id, action: action, password: proof)
                        } catch {
                            fieldAlert = error.localizedDescription
                        }
                    }
                }
            }
            .accessibilityIdentifier("ConfirmLifecycle")
            .disabled(lifecyclePassword.isEmpty || model.pending)
        } message: {
            Text("Enter your master password to confirm this change.")
        }
        #endif
        .sheet(item: $largeTypePayload) { payload in
            MobileLargeTypeSheet(title: payload.title, value: payload.value) { copied in
                model.copyToClipboard(copied, label: payload.title)
            }
        }
        .alert("Verify master password", isPresented: $provingField) {
            SecureField("Master password", text: $fieldProof).accessibilityIdentifier("RevealProof")
            Button("Cancel", role: .cancel) {
                fieldProof = ""
                pendingAction = nil
            }
            Button("Verify Password") {
                let proof = fieldProof
                let action = pendingAction
                fieldProof = ""
                pendingAction = nil
                if let action { executeProtected(action, proof: proof) }
            }.disabled(fieldProof.isEmpty)
        }
        .onAppear { present = true }
        .onChange(of: secretMaskGeneration) {
            revealedFields.removeAll()
            largeTypePayload = nil
            hide()
        }
        .onDisappear {
            present = false
            revealedFields.removeAll()
            largeTypePayload = nil
            fieldProof = ""
            pendingAction = nil
            hide()
        }
        .task(id: DetailRefresh(item: item.id, lastSync: model.vault?.lastSync)) {
            let loaded = await model.detail(for: item.id)
            detail = loaded
            let state = await model.attachmentWriteState(item: item.id)
            if !Task.isCancelled { attachmentWriteState = state }
            if loaded?.hasTOTP == true, !item.reprompt, lease == nil {
                revealTOTP(proof: nil)
            }
        }
        .task(id: revealedFields.keys.sorted().joined(separator: ",")) {
            guard !revealedFields.isEmpty else { return }
            do { try await Task.sleep(for: .seconds(FoldableLayout.revealAutoHideSeconds)) }
            catch { return }
            revealedFields.removeAll()
        }
        .task(id: lease) {
            guard let active = lease else { return }
            while !Task.isCancelled {
                do { try await Task.sleep(for: .seconds(1)) }
                catch { return }
                let refreshed = await model.currentCode(lease: active)
                guard lease == active, !Task.isCancelled else { return }
                code = refreshed
                if refreshed == nil {
                    hide()
                    return
                }
            }
        }
    }

    private var heroHeaderSection: some View {
        Section {
            HStack(spacing: MobileMetrics.Spacing.md) {
                MobileItemBadgeView(
                    name: liveSummary.name,
                    host: liveSummary.host,
                    kind: liveSummary.kind,
                    size: MobileMetrics.Badge.hero
                )
                VStack(alignment: .leading, spacing: MobileMetrics.Spacing.xs) {
                    Text(liveSummary.name)
                        .font(.title3.bold())
                        .lineLimit(2)
                    HStack(spacing: MobileMetrics.Spacing.sm) {
                        Text(liveSummary.host ?? liveSummary.kind.label)
                            .font(.subheadline)
                            .foregroundStyle(.secondary)
                            .lineLimit(1)
                        if liveSummary.reprompt {
                            Label("Protected", systemImage: "lock.shield.fill")
                                .font(.caption2.weight(.semibold))
                                .foregroundStyle(.orange)
                                .padding(.horizontal, MobileMetrics.Spacing.sm)
                                .padding(.vertical, MobileMetrics.Spacing.xxs)
                                .background(Capsule().fill(Color.orange.opacity(MobileMetrics.Opacity.badgeTint)))
                        }
                    }
                    if !liveSummary.tags.isEmpty {
                        ScrollView(.horizontal, showsIndicators: false) {
                            HStack(spacing: MobileMetrics.Spacing.xs) {
                                ForEach(liveSummary.tags, id: \.self) { tag in
                                    Text("#\(tag)")
                                        .font(.caption2.weight(.medium))
                                        .foregroundStyle(Color.accentColor)
                                        .padding(.horizontal, MobileMetrics.Spacing.sm)
                                        .padding(.vertical, MobileMetrics.Spacing.xxs)
                                        .background(Capsule().fill(Color.accentColor.opacity(MobileMetrics.Opacity.badgeTint)))
                                }
                            }
                        }
                    }
                }
                Spacer()
                #if CLAVIGER_WRITE_BUILD
                if model.vault?.stale == false && liveSummary.collectionIDs.isEmpty && !liveSummary.reprompt {
                    Button {
                        Task { await model.toggleFavorite(for: liveSummary) }
                    } label: {
                        Image(systemName: liveSummary.favorite ? "star.fill" : "star")
                            .font(.system(size: MobileMetrics.Typography.favoriteIconSize, weight: .medium))
                            .foregroundStyle(liveSummary.favorite ? .yellow : .secondary)
                            .frame(width: MobileMetrics.Touch.minTarget, height: MobileMetrics.Touch.minTarget)
                            .contentShape(Rectangle())
                    }
                    .buttonStyle(.borderless)
                    .disabled(model.pending)
                    .accessibilityLabel("Favorite")
                    .accessibilityValue(liveSummary.favorite ? "Favorited" : "Not favorited")
                    .accessibilityIdentifier("HeroFavoriteButton")
                } else if liveSummary.favorite {
                    Image(systemName: "star.fill")
                        .foregroundStyle(.yellow)
                        .accessibilityLabel("Favorite")
                        .accessibilityValue("Favorited")
                }
                #else
                if liveSummary.favorite {
                    Image(systemName: "star.fill")
                        .foregroundStyle(.yellow)
                        .accessibilityLabel("Favorite")
                        .accessibilityValue("Favorited")
                }
                #endif
            }
            .padding(.vertical, MobileMetrics.Spacing.xs)
        }
    }

    private var primarySectionTitle: String {
        switch liveSummary.kind {
        case .login: "Credentials"
        case .card: "Card Details"
        case .identity: "Identity"
        case .note: "Details"
        case .sshKey: "SSH Key"
        }
    }

    private func isWebsiteField(_ field: ItemField) -> Bool {
        field.id == "website" || field.id.hasPrefix("uri")
    }

    private func isCustomField(_ field: ItemField) -> Bool {
        field.id.hasPrefix("field-")
    }

    private func credentialFieldRow(_ field: ItemField) -> some View {
        let revealed = revealedFields[field.id]
        let isRevealed = revealed != nil
        let isCopied = copiedFieldID == field.id

        return VStack(alignment: .leading, spacing: MobileMetrics.Spacing.xs) {
            HStack(spacing: MobileMetrics.Spacing.xs) {
                VStack(alignment: .leading, spacing: MobileMetrics.Spacing.xxs) {
                    Text(field.label)
                        .font(.caption)
                        .foregroundStyle(.secondary)
                    Group {
                        if field.secret {
                            if let revealed {
                                ColorCodedSecretText(value: revealed)
                            } else {
                                Text("••••••••••••")
                                    .font(.body.monospaced())
                                    .foregroundStyle(.secondary)
                            }
                        } else if field.id == "notes", let noteValue = field.value, !noteValue.isEmpty {
                            MobileMarkdownNoteText(text: noteValue)
                        } else {
                            Text(field.value ?? "Protected")
                                .font(.body)
                                .foregroundStyle(.primary)
                                .textSelection(.enabled)
                        }
                    }
                    .accessibilityIdentifier("VaultField.\(field.id)")
                }
                .frame(maxWidth: .infinity, alignment: .leading)
                .contentShape(Rectangle())
                .onTapGesture { handleCopy(field: field) }

                HStack(spacing: MobileMetrics.Spacing.none) {
                    if field.secret {
                        MobileIconActionButton(
                            label: isRevealed ? "Hide \(field.label)" : "Reveal \(field.label)",
                            systemImage: isRevealed ? "eye.slash" : "eye",
                            tint: .secondary
                        ) {
                            handleRevealToggle(field: field)
                        }
                        .accessibilityIdentifier("RevealField.\(field.id)")
                        .disabled(model.pending || provingField)

                        MobileIconActionButton(
                            label: "Large Type \(field.label)",
                            systemImage: "textformat.size",
                            tint: .secondary
                        ) {
                            handleLargeType(field: field)
                        }
                        .accessibilityIdentifier("LargeTypeField.\(field.id)")
                        .disabled(model.pending || provingField)
                    }

                    MobileIconActionButton(
                        label: "Copy \(field.label)",
                        systemImage: "doc.on.doc",
                        confirmed: isCopied
                    ) {
                        handleCopy(field: field)
                    }
                    .accessibilityIdentifier("CopyField.\(field.id)")
                    .disabled(model.pending || provingField)
                }
            }

            if field.id == "password", let revealed {
                MobilePasswordStrengthBar(password: revealed)
                    .padding(.top, MobileMetrics.Spacing.xs)
            }
        }
        .padding(.vertical, MobileMetrics.Spacing.xxs)
        .contextMenu {
            Button("Copy \(field.label)", systemImage: "doc.on.doc") {
                handleCopy(field: field)
            }
            if field.secret {
                Button(isRevealed ? "Hide \(field.label)" : "Reveal \(field.label)",
                       systemImage: isRevealed ? "eye.slash" : "eye") {
                    handleRevealToggle(field: field)
                }
                Button("Show in Large Type", systemImage: "textformat.size") {
                    handleLargeType(field: field)
                }
            }
        }
    }

    private func websiteFieldRow(_ field: ItemField) -> some View {
        let raw = field.value ?? ""
        let url = URL(string: raw.contains("://") ? raw : "https://\(raw)")
        let isCopied = copiedFieldID == field.id

        return HStack(spacing: MobileMetrics.Spacing.xs) {
            VStack(alignment: .leading, spacing: MobileMetrics.Spacing.xxs) {
                Text(field.label)
                    .font(.caption)
                    .foregroundStyle(.secondary)
                if let url, !raw.isEmpty {
                    Button {
                        openURL(url)
                    } label: {
                        HStack(spacing: MobileMetrics.Spacing.xs) {
                            Text(raw)
                                .font(.subheadline)
                                .foregroundStyle(Color.accentColor)
                                .lineLimit(1)
                                .truncationMode(.middle)
                            Image(systemName: "arrow.up.right")
                                .font(.caption2)
                                .foregroundStyle(.secondary)
                        }
                    }
                    .buttonStyle(.borderless)
                    .accessibilityIdentifier("VaultField.\(field.id)")
                } else {
                    Text(raw.isEmpty ? "Protected" : raw)
                        .font(.subheadline)
                        .foregroundStyle(.secondary)
                        .accessibilityIdentifier("VaultField.\(field.id)")
                }
            }
            .frame(maxWidth: .infinity, alignment: .leading)

            MobileIconActionButton(
                label: "Copy \(field.label)",
                systemImage: "doc.on.doc",
                confirmed: isCopied
            ) {
                handleCopy(field: field)
            }
            .accessibilityIdentifier("CopyField.\(field.id)")
            .disabled(model.pending || provingField)
        }
        .padding(.vertical, MobileMetrics.Spacing.xxs)
    }

    private func notesFieldRow(_ field: ItemField) -> some View {
        let revealed = revealedFields[field.id] ?? field.value
        let isCopied = copiedFieldID == field.id

        return HStack(alignment: .top, spacing: MobileMetrics.Spacing.xs) {
            Text(revealed ?? "Protected")
                .font(.body)
                .foregroundStyle(revealed == nil ? .secondary : .primary)
                .textSelection(.enabled)
                .frame(maxWidth: .infinity, alignment: .leading)
                .accessibilityIdentifier("VaultField.notes")
                .contentShape(Rectangle())
                .onTapGesture { handleCopy(field: field) }

            MobileIconActionButton(
                label: "Copy Notes",
                systemImage: "doc.on.doc",
                confirmed: isCopied
            ) {
                handleCopy(field: field)
            }
            .accessibilityIdentifier("CopyField.notes")
            .disabled(model.pending || provingField)
        }
        .padding(.vertical, MobileMetrics.Spacing.xxs)
    }

    private var totpRow: some View {
        TimelineView(.periodic(from: .now, by: 1)) { context in
            let period = max(Int(code?.period ?? 30), 1)
            let remaining = period - (Int(context.date.timeIntervalSince1970) % period)
            let isCopied = copiedFieldID == "totp"

            HStack(spacing: MobileMetrics.Spacing.md) {
                VStack(alignment: .leading, spacing: MobileMetrics.Spacing.xxs) {
                    Text("One-time code")
                        .font(.caption)
                        .foregroundStyle(.secondary)
                    Text(code.map { formatTOTPCode($0.code) } ?? "••• •••")
                        .font(.system(size: MobileMetrics.Typography.detailTOTPSize, weight: .bold, design: .monospaced))
                        .monospacedDigit()
                        .foregroundStyle(code == nil ? .secondary : .primary)
                        .accessibilityIdentifier("VaultField.totp")
                }
                .frame(maxWidth: .infinity, alignment: .leading)
                .contentShape(Rectangle())
                .onTapGesture { handleCopyTOTP() }

                if code != nil {
                    MobileTOTPRingView(remaining: remaining, period: period)
                }

                HStack(spacing: MobileMetrics.Spacing.none) {
                    if item.reprompt && code == nil {
                        MobileIconActionButton(label: "Reveal one-time code", systemImage: "eye", tint: .secondary) {
                            requestProtected(.revealTOTP)
                        }
                        .accessibilityIdentifier("RevealField.totp")
                        .disabled(model.pending || requestingCode || provingField)
                    }
                    MobileIconActionButton(
                        label: "Copy one-time code",
                        systemImage: "doc.on.doc",
                        confirmed: isCopied
                    ) {
                        handleCopyTOTP()
                    }
                    .accessibilityIdentifier("CopyField.totp")
                    .disabled(model.pending || provingField)
                }
            }
            .padding(.vertical, MobileMetrics.Spacing.xs)
        }
    }

    private func timestampRow(_ label: LocalizedStringKey, date: Date) -> some View {
        LabeledContent(label) {
            Text(date, format: .dateTime.year().month().day().hour().minute())
                .multilineTextAlignment(.trailing)
        }
        .accessibilityElement(children: .combine)
    }

    private struct DetailRefresh: Equatable {
        let item: UUID
        let lastSync: Date?
    }

    private func handleRevealToggle(field: ItemField) {
        if revealedFields[field.id] != nil {
            revealedFields.removeValue(forKey: field.id)
        } else if item.reprompt {
            requestProtected(.revealField(field.id))
        } else {
            revealField(field.id, proof: nil)
        }
    }

    private func handleCopy(field: ItemField) {
        if let revealed = revealedFields[field.id] {
            model.copyToClipboard(revealed, label: field.label)
            markCopied(field.id)
        } else if !field.secret, let value = field.value, !item.reprompt {
            model.copyToClipboard(value, label: field.label)
            markCopied(field.id)
        } else if item.reprompt {
            requestProtected(.copyField(field.id, field.label))
        } else {
            copyField(field.id, label: field.label, proof: nil)
        }
    }

    private func handleLargeType(field: ItemField) {
        if let revealed = revealedFields[field.id] {
            largeTypePayload = LargeTypePayload(title: field.label, value: revealed)
        } else if item.reprompt {
            requestProtected(.largeType(field.id, field.label))
        } else {
            revealForLargeType(field.id, label: field.label, proof: nil)
        }
    }

    private func handleCopyTOTP() {
        if let code {
            model.copyToClipboard(code.code, label: "One-time code")
            markCopied("totp")
        } else if item.reprompt {
            requestProtected(.copyTOTP)
        } else {
            copyTOTP(proof: nil)
        }
    }

    private func requestProtected(_ action: ProtectedAction) {
        pendingAction = action
        fieldProof = ""
        provingField = true
    }

    private func executeProtected(_ action: ProtectedAction, proof: String) {
        switch action {
        case .revealField(let id):
            revealField(id, proof: proof)
        case .copyField(let id, let label):
            copyField(id, label: label, proof: proof)
        case .largeType(let id, let label):
            revealForLargeType(id, label: label, proof: proof)
        case .revealTOTP:
            revealTOTP(proof: proof)
        case .copyTOTP:
            copyTOTP(proof: proof)
        }
    }

    private func markCopied(_ id: String) {
        copiedFieldID = id
        Task {
            do { try await Task.sleep(for: .seconds(MobileMetrics.Clipboard.checkmarkConfirmSeconds)) }
            catch { return }
            if copiedFieldID == id { copiedFieldID = nil }
        }
    }

    private func revealField(_ field: String, proof: String?) {
        fieldAlert = nil
        Task {
            do {
                let value = try await model.revealField(field, in: item, proof: proof)
                if present, model.vault != nil { revealedFields[field] = value }
            } catch {
                if present, model.vault != nil { fieldAlert = error.localizedDescription }
            }
        }
    }

    private func copyField(_ field: String, label: String, proof: String?) {
        fieldAlert = nil
        Task {
            do {
                try await model.copyField(field, label: label, in: item, proof: proof)
                if present, model.vault != nil { markCopied(field) }
            } catch {
                if present, model.vault != nil { fieldAlert = error.localizedDescription }
            }
        }
    }

    private func revealForLargeType(_ field: String, label: String, proof: String?) {
        fieldAlert = nil
        Task {
            do {
                let value = try await model.revealField(field, in: item, proof: proof)
                if present, model.vault != nil {
                    revealedFields[field] = value
                    largeTypePayload = LargeTypePayload(title: label, value: value)
                }
            } catch {
                if present, model.vault != nil { fieldAlert = error.localizedDescription }
            }
        }
    }

    private func revealTOTP(proof: String?) {
        fieldAlert = nil
        requestingCode = true
        Task {
            defer { requestingCode = false }
            do {
                guard let result = try await model.showCode(for: item, proof: proof) else { return }
                guard present, model.vault != nil else {
                    await model.hideCode(lease: result.lease)
                    return
                }
                lease = result.lease
                code = result.code
            } catch {
                if present, model.vault != nil { fieldAlert = error.localizedDescription }
            }
        }
    }

    private func copyTOTP(proof: String?) {
        fieldAlert = nil
        Task {
            do {
                try await model.copyTOTP(in: item, proof: proof)
                if present, model.vault != nil { markCopied("totp") }
            } catch {
                if present, model.vault != nil { fieldAlert = error.localizedDescription }
            }
        }
    }

    private func hide() {
        code = nil
        guard let active = lease else { return }
        lease = nil
        Task { await model.hideCode(lease: active) }
    }
}

private struct MobilePasswordHistoryRow: View {
    let entry: PasswordHistoryEntry
    let onCopy: (String) -> Void
    @State private var revealed = false
    @State private var copied = false

    private var formattedDate: String {
        guard let raw = entry.lastUsedDate else { return "Previous password" }
        let iso = ISO8601DateFormatter()
        iso.formatOptions = [.withInternetDateTime, .withFractionalSeconds]
        if let date = iso.date(from: raw) ?? ISO8601DateFormatter().date(from: raw) {
            return date.formatted(date: .abbreviated, time: .shortened)
        }
        return raw
    }

    var body: some View {
        HStack(spacing: MobileMetrics.Spacing.xs) {
            VStack(alignment: .leading, spacing: MobileMetrics.Spacing.xxs) {
                Text(formattedDate)
                    .font(.caption)
                    .foregroundStyle(.secondary)
                if revealed {
                    ColorCodedSecretText(value: entry.password, font: .subheadline.monospaced())
                } else {
                    Text("••••••••••••")
                        .font(.subheadline.monospaced())
                        .foregroundStyle(.secondary)
                }
            }
            .frame(maxWidth: .infinity, alignment: .leading)
            .contentShape(Rectangle())
            .onTapGesture { triggerCopy() }

            HStack(spacing: MobileMetrics.Spacing.none) {
                MobileIconActionButton(
                    label: revealed ? "Hide previous password" : "Reveal previous password",
                    systemImage: revealed ? "eye.slash" : "eye",
                    tint: .secondary
                ) {
                    revealed.toggle()
                }
                MobileIconActionButton(
                    label: "Copy previous password",
                    systemImage: "doc.on.doc",
                    confirmed: copied
                ) {
                    triggerCopy()
                }
            }
        }
    }

    private func triggerCopy() {
        onCopy(entry.password)
        copied = true
        Task {
            try? await Task.sleep(for: .seconds(MobileMetrics.Clipboard.checkmarkConfirmSeconds))
            copied = false
        }
    }
}

private struct MobileAttachments: View {
    let detail: ItemDetail
    let model: MobileSession
    @State private var choice: PickerChoice?
    @State private var choosing = false
    @State private var destination: Destination?
    @State private var confirmation: WriteConfirmation?
    @State private var confirmDiscard = false
    @Binding var writeState: AttachmentWriteState
    @State private var transfer: Task<Void, Never>?
    @State private var message: String?

    private struct Selection {
        let attachment: VaultAttachment
        let generation: Int
    }

    private enum PickerChoice {
        case destination(Selection)
        case source(Int)

        var allowed: [UTType] {
            switch self {
            case .destination: [.folder]
            case .source: [.data]
            }
        }

        var generation: Int {
            switch self {
            case .destination(let selection): selection.generation
            case .source(let generation): generation
            }
        }
    }

    private struct Destination: Identifiable {
        let id = UUID()
        let selection: Selection
        let folder: URL
    }

    private struct WriteConfirmation: Identifiable {
        let id = UUID()
        let action: AttachmentChange
        let label: String
        let generation: Int
    }

    private var canAct: Bool { model.vault?.stale == false && !model.pending && transfer == nil }

    var body: some View {
        Group {
            if !detail.attachments.isEmpty || writeState != .unavailable || message != nil {
                Section("Attachments") {
                    if let request = destination {
                        MobileAttachmentConfirmation(name: request.selection.attachment.name,
                                                     requiresProof: detail.summary.reprompt,
                                                     cancel: { destination = nil }) { name, proof in
                            destination = nil
                            save(request, name: name, proof: proof)
                        }
                        .id(request.id)
                    } else if let request = confirmation {
                        MobileAttachmentWriteProof(label: request.label, busy: transfer != nil,
                                                   cancel: { confirmation = nil }) { proof in
                            submit(request, proof: proof)
                        }
                        .id(request.id)
                    } else {
                        ForEach(Array(detail.attachments.enumerated()), id: \.element.id) { index, attachment in
                            HStack(spacing: MobileMetrics.Spacing.sm) {
                                Image(systemName: "doc.fill")
                                    .foregroundStyle(.secondary)
                                Text(attachmentLabel(index, attachment))
                                    .font(.body)
                                    .lineLimit(1)
                                    .truncationMode(.middle)
                                Spacer()
                                MobileIconActionButton(
                                    label: "Save \(attachmentLabel(index, attachment))",
                                    systemImage: "arrow.down.circle"
                                ) {
                                    choose(.destination(.init(attachment: attachment, generation: model.attachmentGeneration)))
                                }
                                .accessibilityIdentifier("SaveAttachment.\(index)")
                                .disabled(!canAct)

                                if writeState == .available {
                                    MobileIconActionButton(
                                        label: "Remove \(attachmentLabel(index, attachment))",
                                        systemImage: "trash",
                                        role: .destructive
                                    ) {
                                        verify(.remove(attachment.id), label: "Remove Attachment")
                                    }
                                    .accessibilityIdentifier("RemoveAttachment.\(index)")
                                    .disabled(!canAct)
                                }
                            }
                        }
                        if writeState == .available {
                            Button("Add Attachment…", systemImage: "paperclip.badge.plus") {
                                choose(.source(model.attachmentGeneration))
                            }
                            .accessibilityIdentifier("AddAttachment")
                            .disabled(!canAct)
                        } else if writeState == .pending {
                            Button("Retry Attachment Change…") { verify(.retry, label: "Retry Attachment Change") }
                                .accessibilityIdentifier("RetryAttachmentChange")
                                .disabled(!canAct)
                            Button("Discard Recovery…", role: .destructive) { confirmDiscard = true }
                                .disabled(!canAct)
                        }
                    }
                    if let message { Text(message).foregroundStyle(.secondary).accessibilityIdentifier("AttachmentStatus") }
                }
            }
        }
        .fileImporter(isPresented: $choosing, allowedContentTypes: choice?.allowed ?? [.data],
                      allowsMultipleSelection: false, onCompletion: importResult)
        .confirmationDialog("Discard Attachment Recovery?", isPresented: $confirmDiscard) {
            Button("Discard Recovery", role: .destructive, action: discardRecovery)
        } message: {
            Text("Any change already saved to the vault will remain.")
        }
        .onDisappear(perform: cancel)
        .onChange(of: model.attachmentGeneration) { cancel() }
    }

    private func attachmentLabel(_ index: Int, _ attachment: VaultAttachment) -> String {
        detail.summary.reprompt && detail.attachments.count > 1 ? "\(attachment.name) \(index + 1)" : attachment.name
    }

    private func choose(_ kind: PickerChoice) {
        guard canAct else { return }
        message = nil
        confirmation = nil
        destination = nil
        choice = kind
        choosing = true
    }

    private func importResult(_ result: Result<[URL], Error>) {
        guard let choice else { return }
        self.choice = nil
        guard choice.generation == model.attachmentGeneration, canAct else { return }
        do {
            guard let url = try result.get().first else { return }
            switch choice {
            case .destination(let selection):
                destination = Destination(selection: selection, folder: url)
            case .source:
                verify(.upload(url), label: "Upload Attachment")
            }
        } catch {
            if (error as NSError).code != NSUserCancelledError { message = error.localizedDescription }
        }
    }

    private func verify(_ action: AttachmentChange, label: String) {
        guard canAct else { return }
        message = nil
        destination = nil
        confirmation = .init(action: action, label: label, generation: model.attachmentGeneration)
    }

    private func updateWriteState() async {
        let state = await model.attachmentWriteState(item: detail.summary.id)
        if !Task.isCancelled { writeState = state }
    }

    private func submit(_ request: WriteConfirmation, proof: String) {
        guard canAct, request.generation == model.attachmentGeneration else { return }
        transfer = Task {
            defer { transfer = nil }
            do {
                let removed = try await model.changeAttachment(request.action, item: detail.summary.id, proof: proof,
                                                               requestedAt: request.generation)
                if !Task.isCancelled {
                    confirmation = nil
                    message = removed ? "Attachment removed." : "Attachment uploaded."
                }
            } catch {
                if !Task.isCancelled {
                    if (error as? PilotError) != .wrongPassword { confirmation = nil }
                    message = error.localizedDescription
                }
            }
            await updateWriteState()
        }
    }

    private func discardRecovery() {
        guard canAct else { return }
        let generation = model.attachmentGeneration
        transfer = Task {
            defer { transfer = nil }
            do {
                try await model.discardAttachmentRecovery(requestedAt: generation)
                if !Task.isCancelled { message = "Attachment recovery discarded." }
            } catch {
                if !Task.isCancelled { message = error.localizedDescription }
            }
            await updateWriteState()
        }
    }

    private func save(_ request: Destination, name: String, proof: String?) {
        transfer = Task {
            defer { transfer = nil }
            do {
                try await model.saveAttachment(request.selection.attachment, item: detail.summary.id, name: name,
                                               directory: request.folder, proof: proof,
                                               requestedAt: request.selection.generation)
                if !Task.isCancelled { message = "Attachment saved." }
            } catch {
                if !Task.isCancelled { message = error.localizedDescription }
            }
        }
    }

    private func cancel() {
        transfer?.cancel()
        choice = nil
        destination = nil
        confirmation = nil
        choosing = false
        confirmDiscard = false
        writeState = .unavailable
        message = nil
    }
}

private struct MobileAttachmentWriteProof: View {
    @State private var password = ""
    let label: String
    let busy: Bool
    let cancel: () -> Void
    let submit: (String) -> Void

    var body: some View {
        VStack(alignment: .leading, spacing: MobileMetrics.Spacing.md) {
            Text(label).font(.headline)
            SecureField("Master password", text: $password)
                .textFieldStyle(.roundedBorder)
                .accessibilityIdentifier("AttachmentWriteProof")
            HStack {
                Button("Cancel", action: cancel).buttonStyle(.borderless)
                Spacer()
                Button(label) {
                    let proof = password
                    password = ""
                    submit(proof)
                }
                .buttonStyle(.borderedProminent)
                .accessibilityIdentifier("ConfirmAttachmentWrite")
                .disabled(password.isEmpty)
            }
        }
        .disabled(busy)
    }
}

private struct MobileAttachmentConfirmation: View {
    @State var name: String
    @State private var password = ""
    let requiresProof: Bool
    let cancel: () -> Void
    let save: (String, String?) -> Void

    var body: some View {
        VStack(alignment: .leading, spacing: MobileMetrics.Spacing.md) {
            Text("Save Attachment").font(.headline).accessibilityIdentifier("AttachmentConfirmation")
            TextField("File name", text: $name)
                .textFieldStyle(.roundedBorder)
            if requiresProof {
                SecureField("Master password", text: $password)
                    .textFieldStyle(.roundedBorder)
            }
            HStack {
                Button("Cancel", action: cancel).buttonStyle(.borderless)
                Spacer()
                Button("Save") {
                    let proof = requiresProof ? password : nil
                    password = ""
                    save(name, proof)
                }
                .buttonStyle(.borderedProminent)
                .accessibilityIdentifier("ConfirmAttachmentSave")
                .disabled(!VaultAttachment.validName(name) || (requiresProof && password.isEmpty))
            }
        }
    }
}

#if CLAVIGER_FIXTURE_BUILD
@MainActor
enum MobileAttachmentFixtureProbe {
    private static func open(server: String, email: String, password: String, ca: Data?,
                             root: URL) async throws -> (MobileSession, VaultSession) {
        let core = VaultSession(stateDirectory: root.appendingPathComponent("vault", isDirectory: true), fixtureCA: ca)
        let model = MobileSession(core: core)
        await model.restore()
        await model.submit(server: server, email: email, password: password, code: "", remember: true, online: true)
        if let alert = model.alert {
            throw NSError(domain: "Claviger attachment fixture", code: 1,
                          userInfo: [NSLocalizedDescriptionKey: alert])
        }
        return (model, core)
    }

    static func run(server: String, email: String, password: String, ca: Data, root: URL) async throws {
        let (model, core) = try await open(server: server, email: email, password: password, ca: ca, root: root)
        guard let item = model.vault?.items.first(where: { $0.name == "Claviger conditional note contender" && $0.reprompt }),
              let detail = await model.detail(for: item.id), detail.attachments.count == 1,
              let attachment = detail.attachments.first, attachment.name == "Protected attachment" else {
            throw PilotError.invalidSnapshot
        }
        let folder = root.appendingPathComponent("export", isDirectory: true)
        try FileManager.default.createDirectory(at: folder, withIntermediateDirectories: true)
        let name = "checked-fixture.txt"
        let generation = model.attachmentGeneration
        for proof in [nil, "incorrect fixture proof"] {
            do {
                try await model.saveAttachment(attachment, item: item.id, name: name, directory: folder,
                                               proof: proof, requestedAt: generation)
                throw PilotError.invalidSnapshot
            } catch PilotError.wrongPassword {}
        }
        try await model.saveAttachment(attachment, item: item.id, name: name, directory: folder,
                                       proof: password, requestedAt: generation)
        let file = folder.appendingPathComponent(name)
        let expected = Data("Claviger synthetic attachment preserved during conditional edit.".utf8)
        guard try Data(contentsOf: file) == expected else { throw PilotError.invalidSnapshot }
        do {
            try MobileAttachmentSave.write(Data(), named: name, in: folder)
            throw PilotError.invalidSnapshot
        } catch CocoaError.fileWriteFileExists {}
        do {
            try MobileAttachmentSave.write(Data(), named: "../escape", in: folder)
            throw PilotError.invalidSnapshot
        } catch CocoaError.fileWriteInvalidFileName {}
        model.lock()
        do {
            try await model.saveAttachment(attachment, item: item.id, name: "locked", directory: folder,
                                           proof: password, requestedAt: generation)
            throw PilotError.invalidSnapshot
        } catch PilotError.locked {}
        guard try Data(contentsOf: file) == expected,
              try FileManager.default.contentsOfDirectory(atPath: folder.path) == [name] else {
            throw PilotError.invalidSnapshot
        }
        try await core.logOut()
    }

    #if CLAVIGER_WRITE_BUILD
    static func runWrite(_ phase: String, server: String, email: String, password: String, ca: Data?,
                         root: URL) async throws {
        guard ["upload", "upload-retry", "remove", "remove-retry"].contains(phase) else { throw PilotError.unavailable }
        let (model, core) = try await open(server: server, email: email, password: password, ca: ca, root: root)
        guard let item = model.vault?.items.first(where: { $0.name == "Claviger protected fixture" && $0.reprompt }),
              let detail = await model.detail(for: item.id) else { throw PilotError.invalidSnapshot }
        let input = root.appendingPathComponent("claviger-mobile-upload-proof.bin")
        let generation = model.attachmentGeneration
        let retry = phase.hasSuffix("-retry")
        let state = await model.attachmentWriteState(item: item.id)
        guard state == (retry ? .pending : .available) else { throw PilotError.invalidSnapshot }
        if retry {
            if phase == "upload-retry" { try FileManager.default.removeItem(at: input) }
            let removed = try await model.changeAttachment(.retry, item: item.id, proof: password, requestedAt: generation)
            guard removed == (phase == "remove-retry"),
                  let verified = await model.detail(for: item.id),
                  verified.attachments.count == (removed ? 0 : 1),
                  await model.attachmentWriteState(item: item.id) == .available else {
                throw PilotError.invalidSnapshot
            }
            if removed { try await core.logOut() }
            return
        }

        let change: AttachmentChange
        if phase == "upload" {
            guard detail.attachments.isEmpty else { throw PilotError.invalidSnapshot }
            try Data("Claviger synthetic attachment preserved during conditional edit.".utf8)
                .write(to: input, options: .atomic)
            change = .upload(input)
            do {
                _ = try await model.changeAttachment(change, item: item.id, proof: "incorrect fixture proof",
                                                     requestedAt: generation)
                throw PilotError.invalidSnapshot
            } catch PilotError.wrongPassword {}
        } else {
            guard detail.attachments.count == 1, let attachment = detail.attachments.first else {
                throw PilotError.invalidSnapshot
            }
            change = .remove(attachment.id)
        }
        do {
            _ = try await model.changeAttachment(change, item: item.id, proof: password, requestedAt: generation)
            throw PilotError.invalidSnapshot
        } catch PilotError.attachmentUncertain {}
        guard await model.attachmentWriteState(item: item.id) == .pending else { throw PilotError.invalidSnapshot }
    }
    #endif
}
#endif

#if CLAVIGER_WRITE_BUILD
private struct MobileCreateSheet: View {
    @Environment(\.dismiss) private var dismiss
    @Environment(\.scenePhase) private var scenePhase
    let model: MobileSession
    @State private var kind = ItemKind.note
    @State private var name = ""
    @State private var notes = ""
    @State private var username = ""
    @State private var password = ""
    @State private var showsPassword = false
    @State private var showsGenerator = false
    @State private var website = ""
    @State private var personal: [String: String] = [:]
    @State private var revealedPersonal: Set<String> = []

    var body: some View {
        NavigationStack {
            Form {
                Section("Item") {
                    Picker("Type", selection: $kind) {
                        ForEach([ItemKind.note, .login, .card, .identity], id: \.self) { type in
                            Text(type.label).tag(type)
                        }
                    }
                    .accessibilityIdentifier("CreateKind")
                    TextField("Item title", text: $name)
                        .accessibilityIdentifier("CreateTitle")
                }

                if kind == .login {
                    Section("Credentials") {
                        TextField("Username", text: $username)
                            .textInputAutocapitalization(.never)
                            .autocorrectionDisabled()
                            .accessibilityIdentifier("CreateUsername")
                        VStack(alignment: .leading, spacing: MobileMetrics.Spacing.sm) {
                            HStack(spacing: MobileMetrics.Spacing.none) {
                                Group {
                                    if showsPassword { TextField("Password", text: $password) }
                                    else { SecureField("Password", text: $password) }
                                }
                                // This field edits a vault record and does not participate in Password AutoFill.
                                .textContentType(.init(rawValue: ""))
                                .textInputAutocapitalization(.never)
                                .autocorrectionDisabled()
                                .accessibilityIdentifier("CreatePassword")

                                MobileIconActionButton(
                                    label: showsPassword ? "Hide password" : "Show password",
                                    systemImage: showsPassword ? "eye.slash" : "eye",
                                    tint: .secondary
                                ) {
                                    showsPassword.toggle()
                                }
                                .accessibilityIdentifier("ToggleCreatePassword")

                                MobileIconActionButton(
                                    label: "Generate password",
                                    systemImage: "dice"
                                ) {
                                    showsGenerator = true
                                }
                                .accessibilityIdentifier("GenerateCreatePassword")
                            }
                            if !password.isEmpty {
                                MobilePasswordStrengthBar(password: password)
                            }
                        }
                    }

                    Section("Website") {
                        TextField("Exact HTTPS address (optional)", text: $website)
                            .keyboardType(.URL)
                            .textInputAutocapitalization(.never)
                            .autocorrectionDisabled()
                            .accessibilityIdentifier("CreateWebsite")
                    }
                }

                if let personalKind {
                    Section(kind == .card ? "Card Details" : "Identity Details") {
                        ForEach(personalKind.inputs) { field in
                            let input = Binding(get: { personal[field.id] ?? "" }, set: { personal[field.id] = $0 })
                            HStack(spacing: MobileMetrics.Spacing.none) {
                                Group {
                                    if field.secret && !revealedPersonal.contains(field.id) {
                                        SecureField(field.label, text: input)
                                    } else {
                                        TextField(field.label, text: input)
                                    }
                                }
                                .keyboardType(kind == .card && ["number", "expMonth", "expYear", "code"].contains(field.id)
                                              ? .numberPad : .default)
                                .accessibilityIdentifier("CreatePersonal.\(field.id)")

                                if field.secret {
                                    let isShown = revealedPersonal.contains(field.id)
                                    MobileIconActionButton(
                                        label: isShown ? "Hide \(field.label)" : "Show \(field.label)",
                                        systemImage: isShown ? "eye.slash" : "eye",
                                        tint: .secondary
                                    ) {
                                        if isShown { revealedPersonal.remove(field.id) }
                                        else { revealedPersonal.insert(field.id) }
                                    }
                                }
                            }
                        }
                    }
                }

                Section("Notes") {
                    TextField("Note", text: $notes, axis: .vertical)
                        .lineLimit(MobileMetrics.Control.notesMinLines...MobileMetrics.Control.notesMaxLines)
                        .accessibilityIdentifier("CreateNotes")
                }

                if let alert = model.alert {
                    Section {
                        Label(alert, systemImage: "exclamationmark.circle")
                            .font(.subheadline)
                            .foregroundStyle(.red)
                    }
                }
            }
            .disabled(model.pending)
            .navigationTitle("New Item")
            .navigationBarTitleDisplayMode(.inline)
            .toolbar {
                ToolbarItem(placement: .cancellationAction) {
                    Button("Cancel", role: .cancel) { dismiss() }.disabled(model.pending)
                }
                ToolbarItem(placement: .confirmationAction) {
                    Button("Save") {
                        let draft = (name, notes, details)
                        Task {
                            if await model.createItem(name: draft.0, notes: draft.1, details: draft.2) { dismiss() }
                        }
                    }
                    .disabled(!canSave)
                    .accessibilityIdentifier("SaveNewItem")
                }
            }
            .sheet(isPresented: $showsGenerator) {
                MobileGeneratorView(
                    onCopy: { model.copyToClipboard($0, label: "Password") },
                    onUse: { generated in password = generated }
                )
            }
        }
        .privacySensitive()
        .overlay {
            if scenePhase != .active {
                Rectangle().fill(.background).ignoresSafeArea().accessibilityHidden(true)
            }
        }
        .interactiveDismissDisabled(model.pending)
        .onChange(of: kind) {
            username = ""
            password = ""
            showsPassword = false
            website = ""
            personal.removeAll()
            revealedPersonal.removeAll()
        }
        .onChange(of: scenePhase) {
            if scenePhase != .active {
                showsPassword = false
                revealedPersonal.removeAll()
            }
        }
    }

    private var personalKind: NewPersonalDetails.Kind? {
        switch kind {
        case .card: .card
        case .identity: .identity
        case .login, .note, .sshKey: nil
        }
    }

    private var details: NewItemDetails? {
        if kind == .login { return .login(NewLogin(username: username, password: password, website: website)) }
        return personalKind.map { .personal(NewPersonalDetails(kind: $0, fields: personal)) }
    }

    private var canSave: Bool {
        !model.pending && model.vault?.itemCreation == .available
            && !name.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty
            && name.utf8.count <= 2048 && notes.utf8.count <= 131_072 && details?.isValid != false
    }
}

private struct MobileLifecycleSheet: View {
    private struct PendingAction {
        let id: UUID
        let name: String
        let action: ItemLifecycleAction
        let title: String
    }

    @Environment(\.dismiss) private var dismiss
    let model: MobileSession
    @State private var pendingAction: PendingAction?
    @State private var password = ""
    @State private var message: String?

    var body: some View {
        NavigationStack {
            Form {
                if let pendingAction {
                    Section(pendingAction.name) {
                        SecureField("Master password", text: $password)
                            .accessibilityIdentifier("LifecycleProof")
                        Button(pendingAction.title) { Task { await submit(pendingAction) } }
                            .accessibilityIdentifier("ConfirmLifecycle")
                            .disabled(password.isEmpty || model.pending)
                    }
                } else {
                    section("Archive", state: .archived)
                    section("Trash", state: .trash)
                }
                if let message {
                    Text(message).accessibilityIdentifier("LifecycleStatus")
                }
            }
            .navigationTitle("Archive & Trash")
            .toolbar {
                ToolbarItem(placement: .cancellationAction) {
                    Button(pendingAction == nil ? "Done" : "Cancel") {
                        if pendingAction == nil { dismiss() }
                        else { pendingAction = nil; password = ""; message = nil }
                    }.disabled(model.pending)
                }
            }
        }
        .privacySensitive()
        .interactiveDismissDisabled(model.pending)
        .onChange(of: model.vault == nil) { if model.vault == nil { dismiss() } }
        .onDisappear { password = "" }
    }

    private func section(_ title: String, state: ItemLifecycleState) -> some View {
        Section(title) {
            let items = model.vault?.inactive.filter { $0.state == state } ?? []
            if items.isEmpty { Text("Empty").foregroundStyle(.secondary) }
            ForEach(items) { item in
                VStack(alignment: .leading) {
                    Text(item.name)
                    if state == .trash {
                        action(item.id, item.name, .restore, "Restore")
                    } else {
                        action(item.id, item.name, .unarchive, "Unarchive")
                        action(item.id, item.name, .trash, "Move to Trash")
                    }
                }
                .accessibilityIdentifier("LifecycleItem.\(state.rawValue)")
            }
        }
    }

    private func action(_ id: UUID, _ name: String, _ action: ItemLifecycleAction, _ title: String) -> some View {
        Button(title) {
            pendingAction = .init(id: id, name: name, action: action, title: title)
            message = nil
        }
        .buttonStyle(.borderless)
        .disabled(model.pending || model.vault?.stale != false)
    }

    private func submit(_ action: PendingAction) async {
        let proof = password
        password = ""
        do {
            try await model.changeLifecycle(action.id, action: action.action, password: proof)
            pendingAction = nil
            message = "Item updated."
        } catch {
            message = error.localizedDescription
        }
    }
}

private struct MobileEditSheet: View {
    @Environment(\.dismiss) private var dismiss
    let item: ItemSummary
    let model: MobileSession
    let didSave: () -> Void

    @State private var draft: ItemEditDraft?
    @State private var proof = ""
    @State private var needsProof = false
    @State private var needsReplacementProof = false

    @State private var name = ""
    @State private var notes = ""
    @State private var username = ""
    @State private var replacement = ""
    @State private var showsReplacement = false
    @State private var showsGenerator = false
    @State private var totp = ""
    @State private var uris: [EditableURI] = []
    @State private var cardFields: [String: String] = [:]
    @State private var identityFields: [String: String] = [:]
    @State private var revealedPersonal: Set<String> = []
    @State private var customFields: [EditableCustomField] = []
    @State private var folderID: UUID?
    @State private var favorite = false
    @State private var reprompt = false

    @State private var attemptedSave = false
    @State private var message: String?

    private func pendingChanges(for draft: ItemEditDraft) -> [ItemEdit]? {
        let trimmedName = name.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmedName.isEmpty, trimmedName.utf8.count <= 256, notes.utf8.count <= 8192 else {
            return nil
        }
        var changes: [ItemEdit] = []

        if trimmedName != draft.name {
            changes.append(.name(trimmedName))
        }
        if notes != (draft.notes ?? "") {
            changes.append(notes.isEmpty ? .clearNotes : .notes(notes))
        }
        if draft.kind == .login {
            if username != (draft.username ?? "") {
                changes.append(.username(username))
            }
            if !replacement.isEmpty {
                guard draft.passwordChangeNeedsProof != nil, replacement.utf8.count <= 4096,
                      !needsReplacementProof || !proof.isEmpty else { return nil }
                changes.append(.password(replacement))
            }
            let trimmedTOTP = totp.trimmingCharacters(in: .whitespacesAndNewlines)
            if trimmedTOTP != (draft.totp ?? "") {
                changes.append(trimmedTOTP.isEmpty ? .clearTotp : .totp(trimmedTOTP))
            }
            let cleanedURIs = uris.filter { !$0.uri.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty }
            if cleanedURIs != draft.uris {
                changes.append(.uris(cleanedURIs))
            }
        } else if draft.kind == .card {
            for input in NewPersonalDetails.Kind.card.inputs {
                let current = cardFields[input.id] ?? ""
                let original = draft.cardFields[input.id] ?? ""
                if current != original {
                    changes.append(.cardField(input.id, current))
                }
            }
        } else if draft.kind == .identity {
            for input in NewPersonalDetails.Kind.identity.inputs {
                let current = identityFields[input.id] ?? ""
                let original = draft.identityFields[input.id] ?? ""
                if current != original {
                    changes.append(.identityField(input.id, current))
                }
            }
        }

        if customFields != draft.customFields {
            changes.append(.customFields(customFields))
        }
        if let metadata = draft.metadata {
            if metadata.folderID != folderID { changes.append(.folder(folderID)) }
            if metadata.favorite != favorite { changes.append(.favorite(favorite)) }
        }
        if reprompt != draft.reprompt {
            changes.append(.reprompt(reprompt))
        }

        return changes.isEmpty ? nil : changes
    }

    var body: some View {
        NavigationStack {
            Form {
                if let draft {
                    Section("Item") {
                        TextField("Name", text: $name)
                            .accessibilityIdentifier("EditName")
                        if let metadata = draft.metadata {
                            Picker("Folder", selection: $folderID) {
                                Text("No folder").tag(nil as UUID?)
                                ForEach(metadata.folders) { folder in
                                    Text(folder.name).tag(Optional(folder.id))
                                }
                            }
                            .accessibilityIdentifier("EditFolder")
                            Toggle("Favorite", isOn: $favorite)
                                .accessibilityIdentifier("EditFavorite")
                        }
                        Toggle("Master password reprompt", isOn: $reprompt)
                    }

                    if draft.kind == .login {
                        Section("Credentials") {
                            TextField("Username", text: $username)
                                .textInputAutocapitalization(.never)
                                .autocorrectionDisabled()
                                .accessibilityIdentifier("EditUsername")

                            if draft.passwordChangeNeedsProof != nil {
                                VStack(alignment: .leading, spacing: MobileMetrics.Spacing.sm) {
                                    HStack(spacing: MobileMetrics.Spacing.none) {
                                        Group {
                                            if showsReplacement { TextField("New password", text: $replacement) }
                                            else { SecureField("New password", text: $replacement) }
                                        }
                                        .textContentType(.init(rawValue: ""))
                                        .textInputAutocapitalization(.never)
                                        .autocorrectionDisabled()
                                        .accessibilityIdentifier("EditNewPassword")

                                        MobileIconActionButton(
                                            label: showsReplacement ? "Hide new password" : "Show new password",
                                            systemImage: showsReplacement ? "eye.slash" : "eye",
                                            tint: .secondary
                                        ) {
                                            showsReplacement.toggle()
                                        }

                                        MobileIconActionButton(
                                            label: "Generate password",
                                            systemImage: "dice"
                                        ) {
                                            showsGenerator = true
                                        }
                                    }
                                    if !replacement.isEmpty {
                                        MobilePasswordStrengthBar(password: replacement)
                                    }
                                }
                                if needsReplacementProof && !replacement.isEmpty {
                                    SecureField("Master password", text: $proof)
                                        .accessibilityIdentifier("EditProof")
                                }
                            }
                        }

                        Section("Authenticator (TOTP)") {
                            MobileOTPFieldEditor(totp: $totp)
                        }

                        Section("Websites") {
                            ForEach($uris) { $entry in
                                VStack(alignment: .leading, spacing: MobileMetrics.Spacing.xs) {
                                    HStack {
                                        TextField("https://example.com", text: $entry.uri)
                                            .keyboardType(.URL)
                                            .textInputAutocapitalization(.never)
                                            .autocorrectionDisabled()
                                        MobileIconActionButton(label: "Remove website", systemImage: "minus.circle.fill", role: .destructive) {
                                            uris.removeAll { $0.id == entry.id }
                                        }
                                    }
                                    Picker("Match", selection: $entry.match) {
                                        Text("Default (Same website domain)").tag(nil as Int?)
                                        Text("Same website domain (recommended)").tag(Optional(0))
                                        Text("Exact host only").tag(Optional(1))
                                        Text("URL starts with").tag(Optional(2))
                                        Text("Exact URL only").tag(Optional(3))
                                        Text("Custom pattern (Regex)").tag(Optional(4))
                                        Text("Never auto-fill").tag(Optional(5))
                                    }
                                    .font(.caption)
                                }
                            }
                            Button("Add Website", systemImage: "plus.circle") {
                                uris.append(EditableURI(uri: ""))
                            }
                        }
                    } else if draft.kind == .card {
                        Section("Card Details") {
                            personalFieldsEditor(inputs: NewPersonalDetails.Kind.card.inputs, storage: $cardFields, isCard: true)
                        }
                    } else if draft.kind == .identity {
                        Section("Identity Details") {
                            personalFieldsEditor(inputs: NewPersonalDetails.Kind.identity.inputs, storage: $identityFields, isCard: false)
                        }
                    }

                    Section("Notes") {
                        TextField("Notes", text: $notes, axis: .vertical)
                            .lineLimit(MobileMetrics.Control.notesMinLines...MobileMetrics.Control.notesMaxLines)
                            .accessibilityIdentifier("EditNotes")
                        if !notes.isEmpty {
                            Button("Clear Notes", role: .destructive) { notes = "" }
                                .disabled(model.pending || attemptedSave)
                        }
                    }

                    Section("Custom Fields") {
                        ForEach($customFields) { $field in
                            VStack(alignment: .leading, spacing: MobileMetrics.Spacing.xs) {
                                HStack {
                                    TextField("Field name", text: $field.name)
                                    MobileIconActionButton(label: "Remove field", systemImage: "minus.circle.fill", role: .destructive) {
                                        customFields.removeAll { $0.id == field.id }
                                    }
                                }
                                Picker("Type", selection: $field.type) {
                                    Text("Text").tag(0)
                                    Text("Hidden").tag(1)
                                    Text("Boolean").tag(2)
                                    if !EditableCustomField.linkedFieldOptions(for: draft.kind).isEmpty {
                                        Text("Linked").tag(3)
                                    }
                                }
                                .font(.caption)
                                if field.type == 2 {
                                    Toggle("Checked", isOn: Binding(
                                        get: { field.value.lowercased() == "true" },
                                        set: { field.value = $0 ? "true" : "false" }
                                    ))
                                } else if field.type == 3 {
                                    let options = EditableCustomField.linkedFieldOptions(for: draft.kind)
                                    Picker("Linked field", selection: $field.linkedId) {
                                        ForEach(options, id: \.id) { opt in
                                            Text(opt.label).tag(Optional(opt.id))
                                        }
                                    }
                                } else if field.type == 1 {
                                    SecureField("Value", text: $field.value)
                                } else {
                                    TextField("Value", text: $field.value)
                                }
                            }
                        }
                        Button("Add Custom Field", systemImage: "plus.circle") {
                            customFields.append(EditableCustomField(name: "", value: ""))
                        }
                    }
                } else if item.reprompt || needsProof {
                    Section("Verify Master Password") {
                        SecureField("Master password", text: $proof)
                            .accessibilityIdentifier("EditProof")
                        Button("Verify Password") {
                            let input = proof
                            proof = ""
                            Task { await prepare(proof: input) }
                        }
                        .disabled(model.pending || proof.isEmpty)
                    }
                }

                if let message {
                    Section {
                        Text(message)
                            .foregroundStyle(.secondary)
                            .accessibilityIdentifier("EditStatus")
                    }
                } else if model.pending {
                    Section {
                        ProgressView()
                    }
                }
            }
            .navigationTitle("Edit Item")
            .navigationBarTitleDisplayMode(.inline)
            .toolbar {
                ToolbarItem(placement: .cancellationAction) {
                    Button("Cancel", action: { dismiss() }).disabled(model.pending)
                }
                if let draft {
                    ToolbarItem(placement: .confirmationAction) {
                        Button("Save") { Task { await save() } }
                            .disabled(model.pending || attemptedSave || pendingChanges(for: draft) == nil)
                    }
                }
            }
            .sheet(isPresented: $showsGenerator) {
                MobileGeneratorView(
                    onCopy: { model.copyToClipboard($0, label: "Password") },
                    onUse: { generated in replacement = generated }
                )
            }
        }
        .privacySensitive()
        .interactiveDismissDisabled(model.pending)
        .task { if !item.reprompt { await prepare(proof: nil) } }
        .onChange(of: model.vault == nil) { if model.vault == nil { dismiss() } }
        .onDisappear {
            let active = draft
            draft = nil
            proof = ""
            replacement = ""
            name = ""
            notes = ""
            if let active { Task { await model.cancelEdit(active) } }
        }
    }

    @ViewBuilder
    private func personalFieldsEditor(
        inputs: [NewPersonalDetails.Input],
        storage: Binding<[String: String]>,
        isCard: Bool
    ) -> some View {
        ForEach(inputs) { field in
            let binding = Binding(
                get: { storage.wrappedValue[field.id] ?? "" },
                set: { storage.wrappedValue[field.id] = $0 }
            )
            HStack(spacing: MobileMetrics.Spacing.none) {
                Group {
                    if field.secret && !revealedPersonal.contains(field.id) {
                        SecureField(field.label, text: binding)
                    } else {
                        TextField(field.label, text: binding)
                    }
                }
                .keyboardType(isCard && ["number", "expMonth", "expYear", "code"].contains(field.id) ? .numberPad : .default)

                if field.secret {
                    let isShown = revealedPersonal.contains(field.id)
                    MobileIconActionButton(
                        label: isShown ? "Hide \(field.label)" : "Show \(field.label)",
                        systemImage: isShown ? "eye.slash" : "eye",
                        tint: .secondary
                    ) {
                        if isShown { revealedPersonal.remove(field.id) }
                        else { revealedPersonal.insert(field.id) }
                    }
                }
            }
        }
    }

    private func prepare(proof: String?) async {
        message = nil
        do {
            let opened = try await model.editDraft(for: item.id, proof: proof)
            name = opened.name
            notes = opened.notes ?? ""
            username = opened.username ?? ""
            replacement = ""
            totp = opened.totp ?? ""
            uris = opened.uris
            cardFields = opened.cardFields
            identityFields = opened.identityFields
            customFields = opened.customFields
            folderID = opened.metadata?.folderID
            favorite = opened.metadata?.favorite ?? false
            reprompt = opened.reprompt
            needsReplacementProof = opened.passwordChangeNeedsProof == true
            draft = opened
        } catch {
            if error as? PilotError == .wrongPassword {
                needsProof = true
                if proof == nil { return }
            }
            message = error.localizedDescription
        }
    }

    private func save() async {
        guard let draft, let changes = pendingChanges(for: draft), !attemptedSave else { return }
        attemptedSave = true
        let passwordProof = proof.isEmpty ? nil : proof
        let includesPassword = changes.contains { if case .password = $0 { true } else { false } }
        proof = ""
        replacement = ""
        do {
            try await model.saveEdits(draft, changes: changes, passwordProof: passwordProof)
            didSave()
            dismiss()
        } catch {
            if includesPassword, error as? PilotError == .wrongPassword {
                needsReplacementProof = true
                attemptedSave = false
            }
            message = error.localizedDescription
        }
    }
}

private struct MobileVaultExportDocument: FileDocument {
    static var readableContentTypes: [UTType] { [.data, .json] }
    let data: Data

    init(data: Data) {
        self.data = data
    }

    init(configuration: ReadConfiguration) throws {
        self.data = configuration.file.regularFileContents ?? Data()
    }

    func fileWrapper(configuration: WriteConfiguration) throws -> FileWrapper {
        FileWrapper(regularFileWithContents: data)
    }
}

private struct MobileImportPreviewSheet: View {
    let plan: VaultImportPlan
    @Binding var duplicateStrategy: VaultImportDuplicateStrategy
    @Binding var importing: Bool
    let onCancel: () -> Void
    let onCommit: () -> Void

    var body: some View {
        NavigationStack {
            List {
                Section("Summary") {
                    LabeledContent("Source", value: plan.format.displayName)
                    LabeledContent("File", value: plan.fileName)
                    LabeledContent("Total Items") {
                        Text("\(plan.totalCount)").monospacedDigit()
                    }
                    LabeledContent("Logins") {
                        Text("\(plan.loginCount)").monospacedDigit()
                    }
                    if plan.noteCount > 0 {
                        LabeledContent("Secure Notes") { Text("\(plan.noteCount)").monospacedDigit() }
                    }
                    if plan.cardCount > 0 {
                        LabeledContent("Cards") { Text("\(plan.cardCount)").monospacedDigit() }
                    }
                    if plan.identityCount > 0 {
                        LabeledContent("Identities") { Text("\(plan.identityCount)").monospacedDigit() }
                    }
                    if plan.sshKeyCount > 0 {
                        LabeledContent("SSH Keys") { Text("\(plan.sshKeyCount)").monospacedDigit() }
                    }
                    LabeledContent("Folders") {
                        Text("\(plan.folders.count)").monospacedDigit()
                    }
                }

                if plan.duplicateCount > 0 {
                    Section("Duplicates (\(plan.duplicateCount))") {
                        Picker("When matching items exist", selection: $duplicateStrategy) {
                            ForEach(VaultImportDuplicateStrategy.allCases) { option in
                                Text(option.displayName).tag(option)
                            }
                        }
                        .pickerStyle(.segmented)
                    }
                }

                if !plan.warnings.isEmpty {
                    Section("Warnings (\(plan.warnings.count))") {
                        ForEach(plan.warnings.prefix(20)) { warning in
                            Text(warning.row.map { "Row \($0) · \(warning.itemName): \(warning.message)" } ?? "\(warning.itemName): \(warning.message)")
                                .font(.footnote)
                                .foregroundStyle(.secondary)
                        }
                    }
                }

                Section("Preview (\(plan.itemsToImport(strategy: duplicateStrategy).count) to import)") {
                    ForEach(plan.items.prefix(50)) { item in
                        VStack(alignment: .leading, spacing: MobileMetrics.Spacing.xxs) {
                            Text(item.name)
                                .font(.body.weight(.medium))
                            Text(item.primarySubtitle)
                                .font(.caption)
                                .foregroundStyle(.secondary)
                        }
                    }
                }
            }
            .navigationTitle("Import Preview")
            .navigationBarTitleDisplayMode(.inline)
            .toolbar {
                ToolbarItem(placement: .cancellationAction) {
                    Button("Cancel", action: onCancel)
                        .disabled(importing)
                }
                ToolbarItem(placement: .confirmationAction) {
                    let count = plan.itemsToImport(strategy: duplicateStrategy).count
                    Button(importing ? "Importing…" : "Import (\(count))", action: onCommit)
                        .disabled(importing || count == 0)
                }
            }
        }
    }
}

private struct MobileMarkdownNoteText: View {
    let text: String
    @State private var showRaw = false

    var body: some View {
        VStack(alignment: .leading, spacing: MobileMetrics.Spacing.xs) {
            HStack {
                Spacer()
                Picker("Note Mode", selection: $showRaw) {
                    Text("Preview").tag(false)
                    Text("Raw").tag(true)
                }
                .labelsHidden()
                .pickerStyle(.segmented)
                .fixedSize()
            }
            if showRaw {
                Text(text)
                    .font(.body.monospaced())
                    .textSelection(.enabled)
            } else {
                Text(safeMarkdown(text))
                    .font(.body)
                    .textSelection(.enabled)
            }
        }
    }

    private func safeMarkdown(_ input: String) -> AttributedString {
        guard var attributed = try? AttributedString(
            markdown: input,
            options: AttributedString.MarkdownParsingOptions(interpretedSyntax: .inlineOnlyPreservingWhitespace)
        ) else {
            return AttributedString(input)
        }
        for run in attributed.runs {
            if let link = run.link {
                let scheme = link.scheme?.lowercased() ?? ""
                if scheme != "https" && scheme != "http" {
                    attributed[run.range].link = nil
                }
            }
        }
        return attributed
    }
}
#endif
